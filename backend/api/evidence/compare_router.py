"""Scoped immutable capture comparisons and separate append-only review revisions."""
from datetime import datetime, timezone
import json
import hashlib
import hmac
import os
from pathlib import Path
import re
import shutil
import tempfile
import threading
from typing import Literal

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from core.access import MAX_COMPARE_UPLOAD, MAX_STORAGE, bounded_upload, current_scope, validate_project, service_token
from core.runtime_paths import data_dir
from services.offline_evidence import EvidenceError, analyze, compare_results, sha256_file

router=APIRouter(prefix="/evidence",tags=["Offline evidence comparisons"])
_lock=threading.RLock()
_upload_slots=threading.BoundedSemaphore(2)
_hex=re.compile(r"^[0-9a-f]{64}$")
MAX_COMPARISONS=1000
MAX_REVISIONS=10000
MAX_COMPARISON_METADATA_BYTES=128*1024*1024
MAX_REVIEW_BYTES=64*1024*1024

def _now(): return datetime.now(timezone.utc).isoformat()

def _key():
    # An explicitly provisioned separate secret is preferred; service-token
    # fallback keeps existing private deployments compatible. Both must remain stable.
    raw=os.getenv("NETFUSION_EVIDENCE_KEY") or service_token()
    if len(raw)<32: raise HTTPException(503,"Evidence integrity key is not configured")
    return hmac.digest(raw.encode(),b"netfusion-evidence-hmac-v1","sha256")

def _signature(domain,payload):
    canonical=json.dumps(payload,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
    return hmac.new(_key(),domain.encode()+b"\0"+current_scope().project.encode()+b"\0"+canonical,hashlib.sha256).hexdigest()

def _seal(domain,payload):
    return {**payload,"integrity":{"scheme":"HMAC-SHA256-v1","signature":_signature(domain,payload)}}

def _verify(domain,data):
    try:
        integrity=data["integrity"]
        payload={k:v for k,v in data.items() if k!="integrity"}
        if integrity["scheme"]!="HMAC-SHA256-v1" or not hmac.compare_digest(integrity["signature"],_signature(domain,payload)):
            raise ValueError("invalid signature")
    except (KeyError,TypeError,ValueError,AttributeError):
        raise HTTPException(409,"Stored evidence integrity mismatch or unsigned legacy evidence; re-import original captures")
    return data

def _checkpoint_path(reviews,comparison_id):
    return reviews/(comparison_id+".checkpoint")

def _checkpoint(reviews,comparison_id,count,head):
    _atomic_json(_checkpoint_path(reviews,comparison_id),
                 _seal("review-checkpoint",{"comparison_id":comparison_id,"count":count,"head":head}))


def _dirs():
    project_dir=data_dir("evidence")/current_scope().project
    project_dir.mkdir(exist_ok=True,mode=0o700)
    dirs=[project_dir/f for f in ("artifacts","comparisons","reviews","staging")]
    for d in dirs: d.mkdir(exist_ok=True,mode=0o700)
    return dirs

def _filename(value):
    clean=Path((value or "capture.pcap").replace("\\","/")).name
    return clean[:160] or "capture.pcap"

def _json_file(folder,id):
    if not _hex.fullmatch(id): raise HTTPException(404,"Comparison not found")
    return folder/(id+".json")

def _load(path):
    if not path.is_file(): raise HTTPException(404,"Comparison not found")
    try:
        with path.open("r",encoding="utf-8") as f: result=json.load(f)
        if not isinstance(result,dict):
            raise ValueError("Stored metadata must be an object")
        return result
    except (OSError,ValueError,RecursionError): raise HTTPException(409,"Stored evidence metadata is unreadable or corrupted")

def _atomic_json(path,obj):
    pending=None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent,mode="w",encoding="utf-8",delete=False) as f:
            pending=Path(f.name)
            json.dump(obj,f,ensure_ascii=False,sort_keys=True,separators=(",",":"))
            f.flush();os.fsync(f.fileno())
        pending.chmod(0o600);os.replace(pending,path)
        # Durable rename on platforms permitting directory fsync.
        if os.name!="nt":
            fd=os.open(path.parent,os.O_RDONLY)
            try: os.fsync(fd)
            finally: os.close(fd)
    finally:
        if pending and pending.exists(): pending.unlink()

def _archive_pair(paths, names):
    # The contextvar actor/project scope is propagated into run_in_threadpool.
    try:
        baseline,current=[analyze(path,name) for path,name in zip(paths,names)]
        result=compare_results(baseline,current)
    except EvidenceError as e:
        raise HTTPException(422,str(e))
    artifacts,comparisons,reviews,_=_dirs()
    with _lock:
        output=_json_file(comparisons,result["comparison_id"])
        existing=output.exists()
        if existing:
            # Reject metadata tampering even on the duplicate POST path.
            return read_comparison(result["comparison_id"])
        if not existing:
            prior_files=list(comparisons.glob("*.json"))
            result_size=len(json.dumps(result,ensure_ascii=False,separators=(",",":")).encode("utf-8"))
            if len(prior_files)>=MAX_COMPARISONS or result_size>4*1024*1024 or sum(f.stat().st_size for f in prior_files)+result_size>MAX_COMPARISON_METADATA_BYTES:
                raise HTTPException(507,"Comparison metadata quota reached")
        unique={}
        for path,record in zip(paths,(baseline,current)):
            sha=record["artifact"]["sha256"]
            unique.setdefault(sha,path)
        additional=0
        for sha,path in unique.items():
            target=artifacts/(sha+".pcap")
            if target.exists():
                if sha256_file(target)!=sha: raise HTTPException(409,"Stored artifact integrity mismatch")
            else:
                additional+=path.stat().st_size
        # Dedicated comparison artifact quota. Legacy capture quota is separately bounded.
        used=sum(f.stat().st_size for f in artifacts.glob("*.pcap") if f.is_file())
        if additional+used>MAX_STORAGE: raise HTTPException(507,"Evidence storage quota reached")
        for sha,path in unique.items():
            target=artifacts/(sha+".pcap")
            if not target.exists():
                os.replace(path,target);target.chmod(0o600)
        result["created_at"]=_now()
        result["created_by"]=current_scope().user
        result=_seal("comparison:"+result["comparison_id"],result)
        _checkpoint(reviews,result["comparison_id"],0,"")
        _atomic_json(output,result)
        return result

@router.post("/compare")
async def upload_comparison(baseline:UploadFile=File(...),current:UploadFile=File(...),projectId:str|None=Form(None)):
    validate_project(projectId)
    if not _upload_slots.acquire(blocking=False):
        raise HTTPException(429,"Comparison worker limit reached")
    paths=[]
    try:
        _,_,_,staging=_dirs()
        for upload in (baseline,current):
            with tempfile.NamedTemporaryFile(dir=staging,suffix=".capture",delete=False) as f:
                paths.append(Path(f.name))
                await bounded_upload(upload,f,MAX_COMPARE_UPLOAD)
        return await run_in_threadpool(_archive_pair,paths,[_filename(baseline.filename),_filename(current.filename)])
    finally:
        for path in paths:
            path.unlink(missing_ok=True)
        await baseline.close();await current.close()
        _upload_slots.release()

@router.get("/comparisons")
def list_comparisons():
    _,comparisons,_,_=_dirs()
    result=[]
    legacy_count=0
    for path in sorted(comparisons.glob("*.json")):
        data=_load(path)
        if data.get("engine_version")=="netfusion-offline-evidence-v1" and "integrity" not in data:
            try:
                old_id=hashlib.sha256(f"netfusion-offline-evidence-v1:{data['baseline']['sha256']}:{data['current']['sha256']}".encode()).hexdigest()
            except (KeyError,TypeError): raise HTTPException(409,"Invalid unsigned legacy comparison")
            if old_id!=path.stem: raise HTTPException(409,"Stored comparison integrity mismatch")
            legacy_count+=1
            continue
        _verify("comparison:"+path.stem,data)
        result.append({k:data[k] for k in ("comparison_id","created_at","baseline","current","engine_version")}|{"findings_count":len(data["findings"])})
    return {"comparisons":sorted(result,key=lambda r:r["created_at"],reverse=True),"unsigned_legacy_count":legacy_count}

@router.get("/compare/{comparison_id}")
def read_comparison(comparison_id:str):
    artifacts,comparisons,_,_=_dirs()
    result=_verify("comparison:"+comparison_id,_load(_json_file(comparisons,comparison_id)))
    if result["comparison_id"]!=comparison_id: raise HTTPException(409,"Stored comparison identity mismatch")
    for sha in {result["baseline"]["sha256"],result["current"]["sha256"]}:
        if not _hex.fullmatch(sha):
            raise HTTPException(409,"Invalid stored artifact digest")
        artifact=artifacts/(sha+".pcap")
        if not artifact.is_file() or sha256_file(artifact)!=sha:
            raise HTTPException(409,"Stored artifact integrity mismatch")
    return result

def _revisions(reviews,comparison_id):
    path=reviews/(comparison_id+".jsonl")
    checkpoint_path=_checkpoint_path(reviews,comparison_id)
    if not checkpoint_path.is_file():
        raise HTTPException(409,"Review checkpoint missing or unsigned legacy log")
    checkpoint=_verify("review-checkpoint",_load(checkpoint_path))
    if checkpoint.get("comparison_id")!=comparison_id:
        raise HTTPException(409,"Review checkpoint identity mismatch")
    rows=[]
    if path.exists():
        try:
            if path.stat().st_size>MAX_REVIEW_BYTES: raise ValueError("Review quota exceeded")
            with path.open("r",encoding="utf-8") as f:
                rows=[json.loads(line) for line in f if line.strip()]
        except (OSError,ValueError):
            raise HTTPException(409,"Review audit log unreadable or corrupted")
    head=""
    for number,row in enumerate(rows,1):
        _verify("review:"+comparison_id,row)
        if row.get("revision")!=number or row.get("previous_signature")!=head:
            raise HTTPException(409,"Review audit sequence mismatch")
        head=row["integrity"]["signature"]
    if checkpoint.get("count")!=len(rows) or checkpoint.get("head")!=head:
        raise HTTPException(409,"Review checkpoint mismatch; log may be truncated or modified")
    return rows

@router.get("/compare/{comparison_id}/dispositions")
def read_dispositions(comparison_id:str):
    comparison=read_comparison(comparison_id)
    _,_,reviews,_=_dirs()
    with _lock:
        latest={}
        revisions=_revisions(reviews,comparison["comparison_id"])
        for row in revisions: latest[row["finding_id"]]=row
    return {"dispositions":list(latest.values()),"verified_revision_count":len(revisions)}

class DispositionRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    status:Literal["benign","needs_investigation","unreviewed"]
    note:str=Field(default="",max_length=2000)

@router.put("/compare/{comparison_id}/dispositions/{finding_id}")
def write_disposition(comparison_id:str,finding_id:str,request:DispositionRequest):
    comparison=read_comparison(comparison_id)
    if finding_id not in {row["id"] for row in comparison["findings"]}:
        raise HTTPException(404,"Finding does not belong to comparison")
    _,_,reviews,_=_dirs()
    with _lock:
        revisions=_revisions(reviews,comparison_id)
        if len(revisions)>=MAX_REVISIONS or sum(f.stat().st_size for f in reviews.glob("*.jsonl"))>MAX_REVIEW_BYTES:
            raise HTTPException(507,"Review audit quota reached")
        row={"finding_id":finding_id,"status":request.status,"note":request.note,
             "updated_at":_now(),"actor":current_scope().user,"revision":len(revisions)+1}
        row["previous_signature"]=revisions[-1]["integrity"]["signature"] if revisions else ""
        row=_seal("review:"+comparison_id,row)
        path=reviews/(comparison_id+".jsonl")
        # A crash between journal append and checkpoint replacement fails closed
        # on subsequent access; coordinated restore is required. Never re-sign
        # unverified history automatically.
        fd=os.open(path,os.O_CREAT|os.O_APPEND|os.O_WRONLY,0o600)
        with os.fdopen(fd,"a",encoding="utf-8") as f:
            f.write(json.dumps(row,ensure_ascii=False,separators=(",",":"))+"\n")
            f.flush();os.fsync(f.fileno())
        _checkpoint(reviews,comparison_id,len(revisions)+1,row["integrity"]["signature"])
        return row
