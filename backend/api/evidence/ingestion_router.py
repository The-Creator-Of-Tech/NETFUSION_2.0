"""Durable explicit authorized batch queue. No polling, remote listener or host collection."""
import hmac,json,re,sqlite3,threading
from contextlib import contextmanager
from pathlib import Path
from fastapi import APIRouter,HTTPException,UploadFile,File,Form
from starlette.concurrency import run_in_threadpool
from core.access import current_scope,validate_project
from core.runtime_paths import data_dir
from api.evidence.telemetry_router import canonical,digest,sign,now,archive as retain_telemetry,db as telemetry_db,load_import
from api.evidence.endpoint_router import intake as retain_endpoint,db as endpoint_db,load as load_endpoint
router=APIRouter(prefix="/ingestion",tags=["Authorized staged batch ingestion"])
SOURCES={"windows_xml","zeek_conn","zeek_dns","suricata_eve"};IDENT=re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$");HASH=re.compile(r"^[a-f0-9]{64}$")
MAX_RAW=8*1024*1024;MAX_QUEUE=64*1024*1024;MAX_JOBS=100;MAX_ATTEMPTS=20
slots=threading.BoundedSemaphore(2)
@contextmanager
def db():
 folder=data_dir("ingestion")/current_scope().project;folder.mkdir(exist_ok=True,mode=0o700)
 path=folder/"queue.sqlite3";conn=sqlite3.connect(path,timeout=5)
 try:
  path.chmod(0o600);conn.row_factory=sqlite3.Row
  conn.execute("CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,body BLOB NOT NULL,mac TEXT NOT NULL,raw BLOB)")
  yield conn;conn.commit()
 except sqlite3.Error as e:conn.rollback();raise HTTPException(503,"Queue storage unavailable") from e
 except Exception:conn.rollback();raise
 finally:conn.close()
def checked(row):
 try:
  body=row["body"]
  if not isinstance(body,bytes) or len(body)>32768 or not isinstance(row["mac"],str) or not hmac.compare_digest(sign(body,"ingestion-job-v1"),row["mac"]):raise ValueError
  job=json.loads(body);raw=row["raw"]
  if job["id"]!=row["id"] or job["project"]!=current_scope().project or job["source"] not in SOURCES:raise ValueError
  if job["status"]=="retained":
   if raw is not None or not HASH.fullmatch(job["archive_id"]):raise ValueError
  elif job["status"] in {"queued","retryable","rejected"}:
   if not isinstance(raw,bytes) or len(raw)>MAX_RAW or digest(raw)!=job["sha256"]:raise ValueError
  else:raise ValueError
  return job
 except (KeyError,TypeError,ValueError):raise HTTPException(409,"Queue integrity mismatch")
def store(conn,job,raw):
 b=canonical(job);conn.execute("INSERT INTO jobs VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body,mac=excluded.mac,raw=excluded.raw",(job["id"],b,sign(b,"ingestion-job-v1"),raw))
def stage(raw,source,site,sensor,filename):
 if not raw or len(raw)>MAX_RAW or source not in SOURCES or not IDENT.fullmatch(site) or not IDENT.fullmatch(sensor):raise HTTPException(422,"Invalid batch format or scope")
 sha=digest(raw);ident=digest(canonical({"source":source,"site":site,"sensor":sensor,"sha":sha}))
 with db() as conn:
  conn.execute("BEGIN IMMEDIATE")
  row=conn.execute("SELECT * FROM jobs WHERE id=?",(ident,)).fetchone()
  if row:return {"job":checked(row),"duplicate":True}
  count,size=conn.execute("SELECT count(*),coalesce(sum(coalesce(length(raw),0)+length(body)),0) FROM jobs").fetchone()
  if count>=MAX_JOBS or size+len(raw)+32768>MAX_QUEUE:raise HTTPException(507,"Queue full; data not admitted")
  job={"id":ident,"project":current_scope().project,"actor":current_scope().user,"source":source,"site":site,"sensor":sensor,"filename":filename[:160],"sha256":sha,"created_at":now(),"updated_at":now(),"status":"queued","attempts":0,"archive_id":None,"error":None}
  store(conn,job,raw);return {"job":job,"duplicate":False}
def verify_destination(job,archive_id):
 if job["source"]=="windows_xml":
  with endpoint_db() as conn:s,_=load_endpoint(conn,archive_id)
  return s["artifact_sha256"]==job["sha256"] and s["site_id"]==job["site"] and s["sensor_id"]==job["sensor"]
 with telemetry_db() as conn:s,_,_=load_import(conn,archive_id)
 a=s["artifact"]
 return a["sha256"]==job["sha256"] and a["source"]==job["source"] and a["site_id"]==job["site"] and a["sensor_id"]==job["sensor"]
def process_job(ident):
 if not HASH.fullmatch(ident):raise HTTPException(404,"Job not found")
 with db() as conn:
  conn.execute("BEGIN IMMEDIATE");row=conn.execute("SELECT * FROM jobs WHERE id=?",(ident,)).fetchone()
  if row is None:raise HTTPException(404,"Job not found")
  job=checked(row);raw=row["raw"]
  if job["status"]=="retained":
   if not verify_destination(job,job["archive_id"]):raise HTTPException(409,"Destination mismatch")
   return {"job":job,"duplicate":True}
  if job["status"]=="rejected" or job["attempts"]>=MAX_ATTEMPTS:raise HTTPException(409,"Job cannot be retried")
  job["attempts"]+=1;job["updated_at"]=now()
  try:
   if job["source"]=="windows_xml":r=retain_endpoint(raw,job["site"],job["sensor"],job["filename"])
   else:r=retain_telemetry(raw,job["source"],job["site"],job["sensor"],job["filename"])
   archive_id=r["import"]["id"]
   if not verify_destination(job,archive_id):raise HTTPException(409,"Destination provenance mismatch")
  except HTTPException as e:
   job["status"]="rejected" if e.status_code in {400,413,415,422} else "retryable"
   job["error"]="Batch rejected" if job["status"]=="rejected" else "Retained archive not confirmed; retry available"
   store(conn,job,raw);return {"job":job,"duplicate":False}
  # Both storage transactions are independent: a process crash after destination
  # commit but before this transaction commits leaves staged raw and safe replay.
  job["status"]="retained";job["archive_id"]=archive_id;job["error"]=None;store(conn,job,None)
  return {"job":job,"duplicate":False}
@router.post("/submit")
async def submit(file:UploadFile=File(...),source:str=Form(...),site_id:str=Form(...),sensor_id:str=Form(...),projectId:str|None=Form(None)):
 validate_project(projectId)
 if not slots.acquire(False):raise HTTPException(429,"Intake workers busy")
 try:return await run_in_threadpool(stage,await file.read(MAX_RAW+1),source,site_id,sensor_id,Path((file.filename or "source.jsonl").replace("\\","/")).name)
 finally:await file.close();slots.release()
@router.get("/jobs")
def jobs():
 with db() as conn:
  count,used=conn.execute("SELECT count(*),coalesce(sum(coalesce(length(raw),0)+length(body)),0) FROM jobs").fetchone()
  if count>MAX_JOBS or used>MAX_QUEUE:raise HTTPException(409,"Queue quota integrity mismatch")
  records=[checked(row) for row in conn.execute("SELECT * FROM jobs")]
 return {"jobs":sorted(records,key=lambda j:j["created_at"],reverse=True),"mode":"explicit_authorized_batch_queue"}
@router.post("/jobs/{job_id}/process")
def process(job_id:str):
 if not slots.acquire(False):raise HTTPException(429,"Intake workers busy")
 try:return process_job(job_id)
 finally:slots.release()
