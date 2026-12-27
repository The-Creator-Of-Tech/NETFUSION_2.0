"""Project-scoped, signed Windows export archive: no live collection."""
import heapq,hmac,json,re,sqlite3,threading
from contextlib import contextmanager
from pathlib import Path
from fastapi import APIRouter,File,Form,HTTPException,Query,UploadFile
from starlette.concurrency import run_in_threadpool
from core.access import current_scope,validate_project
from core.runtime_paths import data_dir
from services.endpoint_evidence import normalize_windows,detection_preview,digest,canonical,MAX_BYTES,SCHEMA
from api.evidence.telemetry_router import sign,now
router=APIRouter(prefix="/endpoint",tags=["Offline Windows endpoint evidence"])
ID=re.compile(r"^[a-f0-9]{64}$");SITE=re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
MAX_ARCHIVE=128*1024*1024;MAX_NORMALIZED=16*1024*1024;MAX_RECORDS=100
slots=threading.BoundedSemaphore(2)
@contextmanager
def db():
 folder=data_dir("endpoint")/current_scope().project;folder.mkdir(exist_ok=True,mode=0o700)
 path=folder/"archive.sqlite3";conn=sqlite3.connect(path,timeout=5)
 try:
  path.chmod(0o600);conn.row_factory=sqlite3.Row
  conn.execute("CREATE TABLE IF NOT EXISTS imports(id TEXT PRIMARY KEY,envelope BLOB NOT NULL,mac TEXT NOT NULL,raw BLOB NOT NULL,normalized BLOB NOT NULL)")
  yield conn;conn.commit()
 except sqlite3.Error as e:
  conn.rollback();raise HTTPException(503,"Endpoint archive storage unavailable") from e
 except Exception:conn.rollback();raise
 finally:conn.close()
def verified(row):
 try:
  env=row["envelope"]
  if not isinstance(env,bytes) or len(env)>65536 or not isinstance(row["mac"],str) or not hmac.compare_digest(row["mac"],sign(env,"endpoint-manifest-v1")):raise ValueError
  s=json.loads(env)
  if s["id"]!=row["id"] or s["project_id"]!=current_scope().project or s["schema"]!=SCHEMA:raise ValueError
  return s
 except (ValueError,TypeError,KeyError):raise HTTPException(409,"Endpoint manifest integrity mismatch")
def event_range(parsed):
 stamps=[e["event_time"] for e in parsed["events"]]
 return {"first_event":min(stamps,default=None),"last_event":max(stamps,default=None)}
def load(conn,ident):
 if not ID.fullmatch(ident):raise HTTPException(404,"Endpoint archive not found")
 row=conn.execute("SELECT * FROM imports WHERE id=?",(ident,)).fetchone()
 if row is None:raise HTTPException(404,"Endpoint archive not found")
 s=verified(row);raw,derived=row["raw"],row["normalized"]
 if not isinstance(raw,bytes) or not isinstance(derived,bytes) or len(raw)>MAX_BYTES or len(derived)>MAX_NORMALIZED or digest(raw)!=s["artifact_sha256"] or digest(derived)!=s["normalized_sha256"]:raise HTTPException(409,"Endpoint archive integrity mismatch")
 try:
  p=json.loads(derived)
  if p["schema"]!=SCHEMA or p["artifact_sha256"]!=s["artifact_sha256"] or not isinstance(p["events"],list) or len(p["events"])!=s["coverage"]["unique_events"] or s.get("event_range",event_range(p))!=event_range(p):raise ValueError
 except (ValueError,KeyError,TypeError):raise HTTPException(409,"Endpoint evidence invalid")
 return s,p
def intake(raw,site,sensor,filename):
 if not SITE.fullmatch(site) or not SITE.fullmatch(sensor):raise HTTPException(422,"Invalid site or sensor")
 try:p=normalize_windows(raw)
 except (ValueError,TypeError):raise HTTPException(422,"Invalid or oversized Windows XML JSONL")
 n=canonical(p)
 if len(n)>MAX_NORMALIZED:raise HTTPException(413,"Normalized archive exceeds limit")
 ident=digest(canonical({"site":site,"sensor":sensor,"raw":digest(raw),"schema":SCHEMA}))
 with db() as conn:
  conn.execute("BEGIN IMMEDIATE")
  if conn.execute("SELECT id FROM imports WHERE id=?",(ident,)).fetchone():
   s,_=load(conn,ident);return {"import":s,"duplicate":True}
  count,used=conn.execute("SELECT count(*),coalesce(sum(length(raw)+length(normalized)+length(envelope)),0) FROM imports").fetchone()
  s={"id":ident,"project_id":current_scope().project,"actor":current_scope().user,"site_id":site,"sensor_id":sensor,"filename":filename[:160],"created_at":now(),"schema":SCHEMA,"artifact_sha256":digest(raw),"normalized_sha256":digest(n),"coverage":p["coverage"],"event_range":event_range(p)}
  e=canonical(s)
  if count>=MAX_RECORDS or used+len(raw)+len(n)+len(e)>MAX_ARCHIVE:raise HTTPException(507,"Endpoint archive quota reached")
  conn.execute("INSERT INTO imports VALUES(?,?,?,?,?)",(ident,e,sign(e,"endpoint-manifest-v1"),raw,n))
  return {"import":s,"duplicate":False}
@router.post("/import")
async def retain(file:UploadFile=File(...),site_id:str=Form(...),sensor_id:str=Form(...),projectId:str|None=Form(None)):
 validate_project(projectId)
 if not slots.acquire(False):raise HTTPException(429,"Endpoint workers busy")
 try:return await run_in_threadpool(intake,await file.read(MAX_BYTES+1),site_id,sensor_id,Path((file.filename or "windows-events.jsonl").replace("\\","/")).name)
 finally:await file.close();slots.release()
@router.get("/imports")
def list_imports():
 with db() as conn:rows=[verified(r) for r in conn.execute("SELECT id,envelope,mac FROM imports")]
 return {"imports":sorted(rows,key=lambda r:r["created_at"],reverse=True),"schema":SCHEMA}
@router.get("/imports/{archive_id}")
def events(archive_id:str,offset:int=Query(0,ge=0,le=25000),limit:int=Query(50,ge=1,le=100),event_id:int|None=Query(None,ge=1,le=65535),computer:str|None=Query(None,max_length=253)):
 with db() as conn:s,p=load(conn,archive_id)
 rows=[e for e in p["events"] if (event_id is None or e["event_id"]==event_id) and (computer is None or e["computer"].casefold()==computer.casefold())]
 return {"import":s,"events":[{**e,"source_ref_count":len(e["source_refs"]),"source_refs":e["source_refs"][:16]} for e in rows[offset:offset+limit]],"total":len(rows),"offset":offset,"limit":limit,"limitations":["Offline source claims; no authenticated host identity or live monitoring."]}
@router.get("/imports/{archive_id}/detections")
@router.get("/imports/{archive_id}/detections/{lead_id}")
def previews(archive_id:str,lead_id:str|None=None,offset:int=Query(0,ge=0,le=25000),limit:int=Query(50,ge=1,le=100)):
 if lead_id is not None and not ID.fullmatch(lead_id):raise HTTPException(404,"Lead not found")
 if not slots.acquire(False):raise HTTPException(429,"Endpoint workers busy")
 try:
  with db() as conn:s,p=load(conn,archive_id)
  r=detection_preview(p["events"])
  if lead_id is not None:
   match=[o for o in r["observations"] if o["id"]==lead_id]
   if not match:raise HTTPException(404,"Lead not found")
   r.update(observations=match,total=len(match))
  else:r["observations"]=r["observations"][offset:offset+limit]
  return {"archive_id":s["id"],"artifact_sha256":s["artifact_sha256"],"offset":offset,"limit":limit,**r}
 finally:slots.release()
@router.get("/inbox")
def inbox(site_id:str|None=Query(None,max_length=64),sensor_id:str|None=Query(None,max_length=64),search:str=Query("",max_length=128),offset:int=Query(0,ge=0,le=5000),limit:int=Query(50,ge=1,le=100)):
 if any(v is not None and not SITE.fullmatch(v) for v in (site_id,sensor_id)):raise HTTPException(422,"Invalid site or sensor")
 if not slots.acquire(False):raise HTTPException(429,"Endpoint workers busy")
 try:
  heap=[];total=archives=events=0;capacity=offset+limit;needle=search.strip().casefold()
  with db() as conn:
   conn.execute("BEGIN")
   count,used=conn.execute("SELECT count(*),coalesce(sum(length(raw)+length(normalized)+length(envelope)),0) FROM imports").fetchone()
   if count>MAX_RECORDS or used>MAX_ARCHIVE:raise HTTPException(409,"Endpoint archive quota integrity mismatch")
   for row in conn.execute("SELECT id,envelope,mac FROM imports ORDER BY id"):
    meta=verified(row);site=meta["site_id"];sensor=meta["sensor_id"]
    if (site_id and site_id!=site) or (sensor_id and sensor_id!=sensor):continue
    s,p=load(conn,meta["id"]);archives+=1;events+=len(p["events"])
    for lead in detection_preview(p["events"])["observations"]:
     if needle and not any(needle in str(v).casefold() for v in (lead["name"],lead["rule_id"],lead["computer"])):continue
     order=(lead["last_time"],s["id"],lead["id"]);total+=1
     item={**lead,"archive_id":s["id"],"site_id":site,"sensor_id":sensor,"artifact_sha256":s["artifact_sha256"]}
     if len(heap)<capacity:heapq.heappush(heap,(order,item))
     elif order>heap[0][0]:heapq.heapreplace(heap,(order,item))
  return {"mode":"retained_windows_rule_leads","total":total,"offset":offset,"limit":limit,"archives":archives,"events":events,"observations":[v for _,v in sorted(heap,key=lambda x:x[0],reverse=True)][offset:offset+limit],"limitations":["Offline archive rule leads; overlapping files can repeat observations; no confirmed incident."]}
 finally:slots.release()
