"""Authorized offline log intake, bounded correlation and analyst review.

SQLite transactions keep archive and metadata together. HMAC verifies data and
derived records against a service-side secret; see docs/TELEMETRY.md for trust
boundaries (not proof against an administrator with access to that secret).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from contextlib import contextmanager
from functools import wraps

from fastapi import APIRouter, File, Form, HTTPException, Query, UploadFile
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from core.access import MAX_TELEMETRY_UPLOAD, current_scope, service_token, validate_project
from core.runtime_paths import data_dir
from services.telemetry_evidence import normalize_telemetry, correlate_telemetry, SCHEMA_VERSION

router = APIRouter(prefix="/telemetry", tags=["Offline telemetry triage"])
MAX_RAW = MAX_TELEMETRY_UPLOAD
MAX_NORMALIZED = 16 * 1024 * 1024
MAX_ARCHIVE = 128 * 1024 * 1024
MAX_IMPORTS = 100
MAX_CASE_IMPORTS = 4
MAX_CASE_EVENTS = 25000
MAX_CASE_OUTPUT = 24 * 1024 * 1024
MAX_CASE_REVISIONS = 5000
HEX = re.compile(r"^[0-9a-f]{64}$")
IDENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
slots = threading.BoundedSemaphore(2)
read_slots = threading.BoundedSemaphore(2)

def bounded_read(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not read_slots.acquire(blocking=False):
            raise HTTPException(429, "Telemetry analysis workers busy")
        try: return fn(*args, **kwargs)
        finally: read_slots.release()
    return wrapper

def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")

def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()

def sign(value: bytes, domain: str) -> str:
    configured = os.getenv("NETFUSION_EVIDENCE_KEY") or None
    if configured is not None and len(configured)<32:
        raise HTTPException(503,"Evidence integrity key must be at least 32 characters")
    secret = (configured if configured is not None else service_token()).encode("utf-8")
    key = hmac.digest(secret, ("netfusion/telemetry/v1/" + current_scope().project + "/" + domain).encode(), "sha256")
    return hmac.new(key, value, hashlib.sha256).hexdigest()

def now() -> str:
    return datetime.now(timezone.utc).isoformat()

def id_guard(value: str):
    if not HEX.fullmatch(value):
        raise HTTPException(404, "Record not found")

@contextmanager
def db():
    directory = data_dir("telemetry") / current_scope().project
    directory.mkdir(exist_ok=True, mode=0o700)
    path = directory / "archive.sqlite3"
    conn = sqlite3.connect(path, timeout=5)
    try:
        path.chmod(0o600)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS imports (
           id TEXT PRIMARY KEY, summary BLOB NOT NULL, manifest_mac TEXT NOT NULL,
           raw BLOB NOT NULL, normalized BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS reviews (
           case_id TEXT NOT NULL, alert_id TEXT NOT NULL, revision INTEGER NOT NULL,
           body BLOB NOT NULL, mac TEXT NOT NULL,
           PRIMARY KEY(case_id, revision));
        CREATE TABLE IF NOT EXISTS heads (
           case_id TEXT PRIMARY KEY, revision INTEGER NOT NULL,
           head_mac TEXT NOT NULL, commit_mac TEXT NOT NULL);
        """)
        yield conn
        conn.commit()
    except sqlite3.Error as e:
        conn.rollback()
        raise HTTPException(503, "Telemetry archive unavailable; no successful write confirmed") from e
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def _stored_bytes(value):
    # SQLite is dynamically typed. A damaged or incorrectly migrated BLOB
    # can otherwise make bytes(value) throw (or allocate for an integer).
    if not isinstance(value, bytes):
        raise HTTPException(409, "Telemetry stored record integrity mismatch")
    return value

def _verified_mac(value,expected):
    return isinstance(value,str) and HEX.fullmatch(value) is not None and hmac.compare_digest(value,expected)

def summary_from(row):
    value = _stored_bytes(row["summary"])
    if not _verified_mac(row["manifest_mac"], sign(value, "manifest")):
        raise HTTPException(409, "Telemetry manifest integrity mismatch")
    try:
        result = json.loads(value)
        if result["id"] != row["id"] or result["project_id"] != current_scope().project:
            raise ValueError
        return result
    except (ValueError, KeyError, TypeError) as e:
        raise HTTPException(409, "Telemetry manifest invalid") from e

def load_import(conn, archive_id):
    id_guard(archive_id)
    row = conn.execute("SELECT * FROM imports WHERE id=?", (archive_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Telemetry import not found")
    summary = summary_from(row)
    raw, normalized = _stored_bytes(row["raw"]), _stored_bytes(row["normalized"])
    if digest(raw) != summary["artifact"]["sha256"] or digest(normalized) != summary["normalized_sha256"]:
        raise HTTPException(409, "Telemetry raw or derived evidence integrity mismatch")
    try:
        result = json.loads(normalized)
    except ValueError as e:
        raise HTTPException(409, "Telemetry record invalid") from e
    return summary, raw, result

def archive(raw, source, site_id, sensor_id, artifact_name):
    if not raw or len(raw) > MAX_RAW:
        raise HTTPException(422 if not raw else 413, "Empty or oversized telemetry input")
    if not IDENT.fullmatch(site_id) or not IDENT.fullmatch(sensor_id):
        raise HTTPException(422, "Site and sensor must be 1–64 safe identifier characters")
    try:
        result = normalize_telemetry(raw, source=source, site_id=site_id, sensor_id=sensor_id, artifact_name=artifact_name)
        normalized = canonical(result)
    except (ValueError, TypeError, UnicodeError) as e:
        raise HTTPException(422, "Unsupported, invalid or over-limit telemetry") from e
    if len(normalized) > MAX_NORMALIZED:
        raise HTTPException(413, "Normalized telemetry exceeds archive limit")
    verified_sha = digest(raw)
    if result["artifact"]["sha256"] != verified_sha:
        raise HTTPException(500, "Parser source integrity mismatch")
    key = digest(canonical({"source":source,"site":site_id,"sensor":sensor_id,"raw":verified_sha}))
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute("SELECT id FROM imports WHERE id=?", (key,)).fetchone()
        if existing:
            summary, _, _ = load_import(conn, key)
            return {"import":summary, "duplicate":True}
        count, used = conn.execute("SELECT count(*), coalesce(sum(length(raw)+length(normalized)+length(summary)),0) FROM imports").fetchone()
        # The manifest includes original source digest, scope, engine/schema,
        # actor/time and the digest of every normalized observation.
        cov = result["coverage"]
        tiny_cov = {k:v for k,v in cov.items() if k != "issues"}
        tiny_cov["issues_preview"] = cov.get("issues", [])[:20]
        summary = {"id":key, "project_id":current_scope().project, "actor":current_scope().user,
                   "created_at":now(), "schema_version":result["schema_version"],
                   "artifact":result["artifact"], "coverage":tiny_cov,
                   "normalized_sha256":digest(normalized), "storage_bytes":len(raw)+len(normalized)}
        s = canonical(summary)
        if count >= MAX_IMPORTS or used + len(raw)+len(normalized)+len(s) > MAX_ARCHIVE:
            raise HTTPException(507, "Telemetry archive quota reached")
        conn.execute("INSERT INTO imports VALUES(?,?,?,?,?)", (key,s,sign(s,"manifest"),raw,normalized))
        return {"import":summary, "duplicate":False}

@router.post("/import")
async def intake(file:UploadFile=File(...),
                 source:Literal["zeek_conn","zeek_dns","suricata_eve"]=Form(...),
                 site_id:str=Form(...),sensor_id:str=Form(...),projectId:str|None=Form(None)):
    validate_project(projectId)
    if not slots.acquire(blocking=False):
        raise HTTPException(429, "Telemetry workers busy")
    try:
        if file.size is not None and file.size > MAX_RAW:
            raise HTTPException(413, "Telemetry file exceeds 8 MiB")
        raw = await file.read(MAX_RAW + 1)
        name = Path((file.filename or "telemetry.jsonl").replace("\\","/")).name[:160]
        return await run_in_threadpool(archive,raw,source,site_id,sensor_id,name)
    finally:
        await file.close()
        slots.release()

@router.get("/imports")
def list_imports():
    with db() as conn:
        # Do not load original content on listing. Each signed manifest is
        # checked; source and derived content are verified before detail/case.
        records = [summary_from(row) for row in conn.execute("SELECT id, summary, manifest_mac FROM imports")]
    return {"imports":sorted(records,key=lambda r:r["created_at"],reverse=True),"max_imports":MAX_IMPORTS,"max_case_imports":MAX_CASE_IMPORTS}

@router.get("/imports/{archive_id}")
@bounded_read
def import_detail(archive_id:str, offset:int=Query(default=0,ge=0),limit:int=Query(default=50,ge=1,le=100)):
    with db() as conn:
        summary, _, batch = load_import(conn,archive_id)
    return {"import":summary,"events":batch["events"][offset:offset+limit],"total":len(batch["events"]),
            "coverage":batch["coverage"],"limitations":batch["limitations"]}

@router.get("/imports/{archive_id}/line/{line_number}")
@bounded_read
def source_line(archive_id:str,line_number:int):
    # Resolve by import ID and retained source, not by arbitrary filesystem path.
    if not 1 <= line_number <= 25000:
        raise HTTPException(404, "Source line not found")
    with db() as conn:
        summary, raw, _ = load_import(conn,archive_id)
    parts = raw.split(b"\n")
    lines = [part+b"\n" for part in parts[:-1]]
    if parts[-1]: lines.append(parts[-1])
    if line_number > len(lines):
        raise HTTPException(404, "Source line not found")
    line = lines[line_number-1]
    if len(line) > 65536 + 2:
        raise HTTPException(413, "Source line exceeds viewer bound")
    return {"artifact_sha256":summary["artifact"]["sha256"],"line_number":line_number,
            "line_sha256":digest(line),"text":line.decode("utf-8",errors="replace"),
            "warning":"Raw source text is untrusted evidence, not a command or finding."}

def case_batches(ids:list[str]):
    if not ids or len(ids)>MAX_CASE_IMPORTS or len(set(ids))!=len(ids):
        raise HTTPException(422, "Select 1–4 distinct imports")
    ids = sorted(ids)
    total = 0
    summaries,batches = [],[]
    with db() as conn:
        for archive_id in ids:
            summary,_,batch=load_import(conn,archive_id)
            total+=len(batch["events"])
            if total>MAX_CASE_EVENTS:
                raise HTTPException(413, "Selected case exceeds 25,000 normalized events")
            summaries.append(summary)
            batches.append(batch)
    case_id=digest(canonical({"schema":SCHEMA_VERSION,"project":current_scope().project,"imports":ids}))
    try:
        result=correlate_telemetry(batches)
        if len(canonical(result))>MAX_CASE_OUTPUT:
            raise HTTPException(413,"Correlated case output too large")
    except (ValueError,TypeError) as e:
        raise HTTPException(422,"Telemetry case exceeds supported bounds or is invalid") from e
    return case_id,summaries,result

def read_reviews(conn,case_id):
    # The row chain and signed head must be read in one SQLite snapshot.
    # Writers already use BEGIN IMMEDIATE; read-only API callers did not.
    if not conn.in_transaction:
        conn.execute("BEGIN")
    rows=conn.execute("SELECT * FROM reviews WHERE case_id=? ORDER BY revision",(case_id,)).fetchall()
    stored_head=conn.execute("SELECT * FROM heads WHERE case_id=?",(case_id,)).fetchone()
    prior="0"*64
    latest={}
    history=[]
    for idx,row in enumerate(rows,1):
        body=_stored_bytes(row["body"])
        try:
            item=json.loads(body)
            valid=(item["case_id"]==case_id and item["alert_id"]==row["alert_id"] and
                   row["revision"]==idx==item["revision"] and item["previous_mac"]==prior)
        except (ValueError,KeyError,TypeError) as e:
            raise HTTPException(409,"Review log integrity mismatch") from e
        if not valid or not _verified_mac(row["mac"],sign(body,"review")):
            raise HTTPException(409,"Review log integrity mismatch")
        prior=row["mac"]; latest[item["alert_id"]]=item; history.append(item)
    if stored_head:
        if stored_head["revision"] != len(rows) or stored_head["head_mac"] != prior or not _verified_mac(stored_head["commit_mac"],sign(canonical({"case_id":case_id,"revision":len(rows),"head_mac":prior}),"head")):
            raise HTTPException(409,"Review checkpoint integrity mismatch")
    elif rows:
        raise HTTPException(409,"Review checkpoint absent")
    return latest, history, prior

@router.get("/correlate")
@bounded_read
def correlate(ids:list[str]=Query(...),offset:int=Query(default=0,ge=0),limit:int=Query(default=50,ge=1,le=100)):
    case_id,summaries,result=case_batches(ids)
    with db() as conn:
        latest,history,_=read_reviews(conn,case_id)
    alerts=result["alerts"]
    page=alerts[offset:offset+limit]
    selected={a["id"] for a in page}
    related=[r for r in result.get("correlations",[]) if r["alert_id"] in selected]
    event_ids={r["related_event_id"] for r in related}
    return {"case_id":case_id,"imports":summaries,"alerts":page,"total_alerts":len(alerts),
            "total_events":len(result["events"]),"correlations":related,
            "related_events":[r for r in result["events"] if r["id"] in event_ids],
            "reviews":{k:v for k,v in latest.items() if k in selected},
            "review_revision":len(history),"limitations":result.get("limitations",[]),
            "interpretation":"Sensor alerts are observations, not confirmed threats. Missing correlation is not evidence of safety."}

class ReviewRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    ids:list[str]=Field(min_length=1,max_length=MAX_CASE_IMPORTS)
    status:Literal["unreviewed","needs_investigation","benign"]
    note:str=Field(min_length=1,max_length=2000)
    expected_revision:int=Field(ge=0,le=MAX_CASE_REVISIONS)

@router.put("/alerts/{alert_id}/review")
@bounded_read
def save_review(alert_id:str,request:ReviewRequest):
    case_id,_,result=case_batches(request.ids)
    if alert_id not in {a["id"] for a in result["alerts"]}:
        raise HTTPException(404,"Alert not part of selected evidence case")
    if not request.note.strip():
        raise HTTPException(422,"Analyst explanation required")
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        _,history,prior=read_reviews(conn,case_id)
        if len(history)!=request.expected_revision:
            raise HTTPException(409,"Review changed; reload the case before saving")
        if len(history)>=MAX_CASE_REVISIONS or conn.execute("SELECT count(*) FROM reviews").fetchone()[0]>=MAX_CASE_REVISIONS:
            raise HTTPException(507,"Review quota reached")
        revision=len(history)+1
        item={"case_id":case_id,"alert_id":alert_id,"revision":revision,"previous_mac":prior,
              "actor":current_scope().user,"updated_at":now(),"status":request.status,"note":request.note.strip()}
        body=canonical(item);mac=sign(body,"review")
        conn.execute("INSERT INTO reviews VALUES(?,?,?,?,?)",(case_id,alert_id,revision,body,mac))
        commit_mac=sign(canonical({"case_id":case_id,"revision":revision,"head_mac":mac}),"head")
        conn.execute("INSERT INTO heads VALUES(?,?,?,?) ON CONFLICT(case_id) DO UPDATE SET revision=excluded.revision, head_mac=excluded.head_mac, commit_mac=excluded.commit_mac",(case_id,revision,mac,commit_mac))
        return item

def markdown_report(report):
    """A concise human handoff, not the machine-verifiable JSON bundle."""
    def safe(value):
        if value is None: return "Unknown"
        clean = str(value).replace("\r"," ").replace("\n"," ").replace("\t"," ")
        return re.sub(r"([\\`*_{}\[\]()<>#!|])",r"\\\1",clean)
    c=report["correlation"]
    lines=["# NetFusion telemetry investigation brief","",
           f"Case: {report['case_id']}",f"Generated UTC: {report['generated_at']}","",
           "## Interpretation","",
           "Observed sensor alerts and corroborating records only; compromise remains unknown.",
           f"Normalized events: {len(c['events'])}; sensor alerts: {len(c['alerts'])}; unambiguous alert links: {len(c.get('correlations',[]))}.",
           "Human dispositions are reviewer judgments, not automated remediation decisions.","",
           "## Evidence sources",""]
    for a in report["imports"]:
        artifact=a["artifact"];cov=a["coverage"]
        lines.extend([f"- {safe(artifact['filename'])} — {safe(artifact['source'])}, {safe(artifact['site_id'])} / {safe(artifact['sensor_id'])}",
                      f"  - SHA-256: {artifact['sha256']}",
                      f"  - Unique events: {cov.get('unique_events')}; malformed: {cov.get('malformed_records')}; duplicates: {cov.get('duplicate_records')}; unsupported: {cov.get('unsupported_records')}",
                      f"  - Observed time: {safe(cov.get('first_seen'))} to {safe(cov.get('last_seen'))}; overall coverage unknown."])
    lines.extend(["","## Alert decisions",""])
    for alert in c["alerts"][:250]:
        rev=report["latest_reviews"].get(alert["id"])
        lines.extend([f"### {safe(alert['attributes'].get('signature') or 'Sensor alert')}",
                      f"- Event {alert['id']}: {safe(alert['event_time'])}; {safe(alert['site_id'])} / {safe(alert['sensor_id'])}",
                      f"- Observed endpoints: {safe(alert['src_ip'])}:{safe(alert['src_port'])} to {safe(alert['dst_ip'])}:{safe(alert['dst_port'])}",
                      f"- Evidence link: {safe(alert.get('correlation_status','unknown'))}; related events: {', '.join(alert.get('related_event_ids',[])) or 'None verified'}",
                      f"- Human disposition: {safe(rev['status'] if rev else 'unreviewed')}"])
        if rev: lines.append(f"- Reviewer rationale (revision {rev['revision']}): {safe(rev['note'])}")
        for ref in alert["source_refs"][:20]:
            lines.append(f"- Source {ref['artifact_sha256']}, line {ref['line_number']}, line SHA-256 {ref['line_sha256']}")
        if len(alert["source_refs"])>20: lines.append("- Additional exact references in JSON report.")
        lines.append("")
    if len(c["alerts"])>250:
        lines.append(f"Brief truncated to 250 of {len(c['alerts'])} alerts; download the full JSON bundle.")
    if not c["alerts"]: lines.append("No sensor alerts in the provided files. This is not evidence of safety.")
    lines.extend(["","## Scope and limitations","","- "+safe(report["statement"])])
    lines.extend("- "+safe(x) for x in c.get("limitations",[]))
    lines.extend(["","For machine-verifiable evidence, export the full JSON bundle from this case. This concise Markdown view is a derived human handoff, not an independent authenticity proof.",""])
    return "\n".join(lines)

@router.get("/report")
@bounded_read
def report(ids:list[str]=Query(...),format:Literal["json","markdown"]="json"):
    case_id,summaries,result=case_batches(ids)
    with db() as conn:
        latest,history,head=read_reviews(conn,case_id)
    report={"report_version":1,"case_id":case_id,"generated_at":now(),
            "project_id":current_scope().project,"imports":summaries,"correlation":result,
            "latest_reviews":latest,"review_history":history,"review_head":head,
            "statement":"Authorized imported telemetry only. A sensor alert or correlation is not a verified compromise. Review decisions are human opinions, not automated action."}
    from fastapi.responses import Response
    if format=="markdown":
        return Response(markdown_report(report),media_type="text/markdown",headers={"Content-Disposition":f'attachment; filename="netfusion-triage-{case_id[:16]}.md"',"Cache-Control":"no-store"})
    raw=canonical(report)
    return Response(canonical({"report":report,"sha256":digest(raw),"server_mac":sign(raw,"report")}),media_type="application/json",
                    headers={"Content-Disposition":f'attachment; filename="netfusion-triage-{case_id[:16]}.json"',"Cache-Control":"no-store"})
