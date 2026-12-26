"""Persistent, project-scoped, human-operated investigation task workflow.

This is deliberately not a shell, network, arbitrary tool, or legacy execution
engine. A rule preview only counts authenticated evidence comparison findings.
A run creates pending internal tasks; only explicit analyst dispositions advance
them. The signed SQLite snapshot is transacted atomically with its audit events.
It detects altered state, not deletion/rollback of the entire workspace or a
same-account attacker who also controls the evidence/service signing key.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
import sqlite3
import tempfile
import uuid
from pathlib import Path
from threading import RLock

from fastapi import HTTPException
from core.access import current_scope, service_token
from core.runtime_paths import data_dir
from api.evidence.compare_router import read_comparison
from services.offline_evidence import VERSION

KINDS = ("all_findings", "new_service", "new_dns_resolution", "dns_failure", "unanswered_syn")
ID = re.compile(r"^[a-f0-9]{32}$")
SHA = re.compile(r"^[a-f0-9]{64}$")
MAX_ITEMS = 250
MAX_EVENTS = 5000
MAX_STATE = 12 * 1024 * 1024
_lock = RLock()

def fail(status, message):
    raise HTTPException(status, message)

def _now():
    return datetime.now(timezone.utc).isoformat()

def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)

def _signature(payload):
    raw = os.getenv("NETFUSION_EVIDENCE_KEY") or service_token()
    if len(raw) < 32:
        fail(503, "Workflow integrity key is not configured")
    key = hmac.digest(raw.encode(), b"netfusion-review-workflow-state-v1", "sha256")
    return hmac.new(key, current_scope().project.encode() + b"\0" + payload.encode(), hashlib.sha256).hexdigest()

def _blank():
    return {"schema": 1, "project": current_scope().project, "playbooks": {}, "rules": {},
            "automations": {}, "executions": {}, "events": []}

def _db_path():
    project = current_scope().project
    # Boundary verifies UUID. Do not construct a path from caller identifiers.
    try:
        if str(uuid.UUID(project)) != project:
            raise ValueError()
    except (ValueError, TypeError):
        fail(403, "Invalid project scope")
    folder = data_dir("review_workflow") / project
    if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        fail(409, "Invalid workflow state location")
    return folder / "workflow.sqlite3"

def _load(conn):
    size = conn.execute("SELECT length(payload) FROM state WHERE id=1").fetchone()
    if not size or not isinstance(size[0], int) or size[0] > MAX_STATE:
        fail(409, "Workflow state is missing or corrupted")
    row = conn.execute("SELECT payload, signature FROM state WHERE id=1").fetchone()
    if not row or not isinstance(row[0], str) or not isinstance(row[1], str) or not SHA.fullmatch(row[1]):
        fail(409, "Workflow state is missing or corrupted")
    if not hmac.compare_digest(row[1], _signature(row[0])):
        fail(409, "Workflow state integrity mismatch")
    try:
        state = json.loads(row[0])
        if state["schema"] != 1 or state["project"] != current_scope().project:
            raise ValueError()
        return state
    except (KeyError, TypeError, ValueError, RecursionError):
        fail(409, "Workflow state schema mismatch")

def _initialize(path):
    """Publish a fully committed, signed empty DB, never an unfinished file.

    First-write validation may fail; a rollback must not leave a virgin path
    permanently unusable. Staging and atomic no-replace publication also let
    different processes initialize concurrently without losing committed work.
    An existing file, even if empty/corrupt, is never replaced or repaired here.
    """
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, pending_name = tempfile.mkstemp(prefix=".workflow-init-", suffix=".sqlite3", dir=path.parent)
    os.close(fd)
    pending = Path(pending_name)
    conn = None
    try:
        conn = sqlite3.connect(pending, timeout=15, isolation_level=None)
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("CREATE TABLE state(id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL, signature TEXT NOT NULL)")
        blank = _canonical(_blank())
        conn.execute("INSERT INTO state VALUES(1,?,?)", (blank, _signature(blank)))
        conn.execute("COMMIT")
        conn.close()
        conn = None
        try:
            # Windows rename refuses an existing destination. POSIX rename
            # would replace it, so publish with a same-directory hard link.
            if os.name == "nt":
                os.rename(pending, path)
            else:
                os.link(pending, path)
        except FileExistsError:
            # Another writer has published first; use only its verified state.
            return
        if os.name != "nt":
            fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    finally:
        if conn is not None:
            conn.close()
        pending.unlink(missing_ok=True)


@contextmanager
def _transaction(write=False):
    if write and current_scope().role not in {"OWNER", "ADMIN", "ANALYST", "INVESTIGATOR"}:
        fail(403, "Viewer cannot mutate workflows")
    with _lock:
        path = _db_path()
        conn = None
        try:
            if path.is_symlink() or (path.exists() and not path.is_file()):
                fail(409, "Workflow state is corrupted")
            if not path.exists():
                if not write:
                    yield _blank()
                    return
                _initialize(path)
            # Check again after concurrent first initialization. Open only a
            # pre-existing DB: a vanished file must not turn into a new one.
            if path.is_symlink() or not path.is_file():
                fail(409, "Workflow state is corrupted")
            if path.stat().st_size > MAX_STATE * 3:
                fail(409, "Workflow database exceeds state limit")
            if write:
                conn = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=15, isolation_level=None)
                conn.execute("PRAGMA synchronous=FULL")
                conn.execute("BEGIN IMMEDIATE")
            else:
                conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=15, isolation_level=None)
                conn.execute("BEGIN")
            state = _load(conn)
            yield state
            if write:
                payload = _canonical(state)
                if len(payload) > MAX_STATE:
                    fail(507, "Workflow state quota reached")
                conn.execute("UPDATE state SET payload=?, signature=? WHERE id=1", (payload, _signature(payload)))
            conn.execute("COMMIT")
        except (sqlite3.Error, OSError):
            fail(409, "Workflow database unavailable or corrupted")
        finally:
            if conn is not None:
                conn.close()

def _record(state, kind, **fields):
    if len(state["events"]) >= MAX_EVENTS:
        fail(507, "Workflow audit quota reached")
    scope = current_scope()
    event = {"seq": len(state["events"]) + 1, "kind": kind, "at": _now(),
             "actor": scope.user, "role": scope.role, "project": scope.project, **fields}
    state["events"].append(event)
    return event

def _get(state, collection, key):
    if not ID.fullmatch(key) or key not in state[collection]:
        fail(404, "Workflow record not found")
    return state[collection][key]

def _new(state, collection):
    if len(state[collection]) >= MAX_ITEMS:
        fail(507, "Workflow record quota reached")
    return uuid.uuid4().hex

def _digest(playbook):
    return hashlib.sha256(_canonical({k: playbook[k] for k in ("id", "revision", "title", "steps")}).encode()).hexdigest()

def _approved(playbook, revision):
    approval = playbook["approval"]
    if playbook["revision"] != revision or not approval or approval["revision"] != revision or approval["digest"] != _digest(playbook):
        fail(409, "Playbook requires approval of the current exact revision")
    return approval

def _clean_text(value, name):
    value = value.strip()
    if not value:
        fail(422, name + " cannot be blank")
    return value

def _playbook_data(title, steps):
    return {"title": _clean_text(title, "Playbook title"), "steps": [_clean_text(s, "Task") for s in steps]}

def list_records(collection):
    with _transaction() as state:
        rows = list(state[collection].values())
        return sorted(rows, key=lambda row: (row["created_at"], row["id"]), reverse=True)

def overview():
    with _transaction() as state:
        runs = list(state["executions"].values())
        return {"playbooks": len(state["playbooks"]), "approved_playbooks": sum(bool(p["approval"]) for p in state["playbooks"].values()),
                "rules": len(state["rules"]), "automations": len(state["automations"]),
                "executions": len(runs), "execution_status": {s: sum(r["status"] == s for r in runs) for s in ("PENDING", "IN_PROGRESS", "COMPLETED", "CANCELLED")},
                "recent_events": list(reversed(state["events"][-20:])), "scope": "human-reviewed internal tasks only"}

def draft(title, steps):
    fields = _playbook_data(title, steps)
    with _transaction(True) as state:
        ident = _new(state, "playbooks")
        playbook = {"id": ident, "revision": 1, **fields, "created_at": _now(), "approval": None}
        state["playbooks"][ident] = playbook
        _record(state, "playbook_drafted", playbook_id=ident, revision=1, digest=_digest(playbook), snapshot=fields)
        return playbook

def edit(ident, revision, title, steps):
    fields = _playbook_data(title, steps)
    with _transaction(True) as state:
        p = _get(state, "playbooks", ident)
        if p["revision"] != revision:
            fail(409, "Playbook revision changed")
        p.update(fields, revision=revision + 1, approval=None)
        _record(state, "playbook_revised", playbook_id=ident, revision=p["revision"], digest=_digest(p), snapshot=fields)
        return p

def approve(ident, revision, digest):
    if current_scope().role not in {"OWNER", "ADMIN"}:
        fail(403, "Project owner approval required")
    with _transaction(True) as state:
        p = _get(state, "playbooks", ident)
        if p["revision"] != revision or not hmac.compare_digest(_digest(p), digest):
            fail(409, "Reviewed playbook revision or digest changed")
        if p["approval"]:
            return p
        event = _record(state, "playbook_approved", playbook_id=ident, revision=revision, digest=digest)
        p["approval"] = {k: event[k] for k in ("at", "actor", "revision", "digest")}
        return p

def playbooks():
    return [{**row, "digest": _digest(row)} for row in list_records("playbooks")]

def create_rule(title, kind, minimum):
    with _transaction(True) as state:
        ident = _new(state, "rules")
        row = {"id": ident, "title": _clean_text(title, "Rule title"), "kind": kind,
               "minimum": minimum, "created_at": _now()}
        state["rules"][ident] = row
        _record(state, "rule_created", rule_id=ident, rule=row)
        return row

def _evaluate(rule, comparison_id):
    if not SHA.fullmatch(comparison_id):
        fail(404, "Evidence comparison not found")
    # Verifies signed metadata, comparison ID and both original PCAP byte hashes.
    comparison = read_comparison(comparison_id)
    if comparison["engine_version"] != VERSION:
        fail(409, "Comparison uses an archived decoder version; re-import both captures before new rule review or automation")
    selected = [row for row in comparison["findings"] if rule["kind"] == "all_findings" or row["kind"] == rule["kind"]]
    return {"rule_id": rule["id"], "comparison_id": comparison_id, "source": "verified offline comparison",
            "engine_version": comparison["engine_version"], "evidence_signature": comparison["integrity"]["signature"],
            "baseline_sha256": comparison["baseline"]["sha256"], "current_sha256": comparison["current"]["sha256"],
            "kind": rule["kind"], "minimum": rule["minimum"], "observed_count": len(selected),
            "matched": len(selected) >= rule["minimum"],
            "matching_findings": [{"id": row["id"], "kind": row["kind"], "evidence": row["evidence"]} for row in selected],
            "compromised": "unknown"}

def evaluate(rule_id, comparison_id):
    with _transaction() as state:
        return _evaluate(_get(state, "rules", rule_id), comparison_id)

def create_automation(title, playbook_id, revision, rule_id):
    with _transaction(True) as state:
        p = _get(state, "playbooks", playbook_id)
        approval = _approved(p, revision)
        _get(state, "rules", rule_id)
        ident = _new(state, "automations")
        row = {"id": ident, "title": _clean_text(title, "Automation title"), "playbook_id": playbook_id,
               "revision": revision, "approval_digest": approval["digest"], "rule_id": rule_id,
               "trigger": "manual", "created_at": _now()}
        state["automations"][ident] = row
        _record(state, "automation_configured", automation_id=ident, playbook_id=playbook_id, revision=revision, rule_id=rule_id)
        return row

def run(automation_id, comparison_id):
    with _transaction(True) as state:
        automation = _get(state, "automations", automation_id)
        p = _get(state, "playbooks", automation["playbook_id"])
        approval = _approved(p, automation["revision"])
        if approval["digest"] != automation["approval_digest"]:
            fail(409, "Automation approval changed")
        preview = _evaluate(_get(state, "rules", automation["rule_id"]), comparison_id)
        if not preview["matched"]:
            fail(409, "Verified evidence does not meet the rule threshold; no tasks created")
        for row in state["executions"].values():
            if row["automation_id"] == automation_id and row["preview"]["comparison_id"] == comparison_id:
                if row["preview"]["evidence_signature"] != preview["evidence_signature"]:
                    fail(409, "Previously reviewed evidence identity changed")
                return {**row, "reused": True}
        ident = _new(state, "executions")
        # Internal task records begin pending. Nothing is automatically completed.
        row = {"id": ident, "automation_id": automation_id, "playbook_id": p["id"], "revision": p["revision"],
               "playbook_title": p["title"], "approval": approval.copy(), "created_at": _now(),
               "status": "PENDING", "preview": preview, "tasks": [{"number": i, "title": task, "status": "PENDING", "note": None}
                                                                for i, task in enumerate(p["steps"], 1)]}
        state["executions"][ident] = row
        _record(state, "internal_tasks_created", execution_id=ident, automation_id=automation_id,
                playbook_id=p["id"], revision=p["revision"], comparison_id=comparison_id, count=len(row["tasks"]))
        return {**row, "reused": False}

def executions():
    # Listing historic state does not falsely imply evidence is still verified.
    return [{k: row[k] for k in ("id", "automation_id", "playbook_id", "playbook_title", "revision", "created_at", "status")} |
            {"tasks_total": len(row["tasks"]), "tasks_completed": sum(t["status"] == "COMPLETED" for t in row["tasks"]),
             "comparison_id": row["preview"]["comparison_id"]} for row in list_records("executions")]

def _verify_run(row):
    preview = row["preview"]
    comparison = read_comparison(preview["comparison_id"])
    if not hmac.compare_digest(comparison["integrity"]["signature"], preview["evidence_signature"]):
        fail(409, "Execution evidence identity changed")

def execution(ident):
    with _transaction() as state:
        row = _get(state, "executions", ident)
        _verify_run(row)
        return {**row, "current_engine_version": VERSION,
                "events": [event for event in state["events"] if event.get("execution_id") == ident]}

def transition(ident, number, action, note):
    note = _clean_text(note, "Human review note") if action == "complete" else note.strip()
    with _transaction(True) as state:
        row = _get(state, "executions", ident)
        _verify_run(row)
        if row["status"] not in {"PENDING", "IN_PROGRESS"} or number < 1 or number > len(row["tasks"]):
            fail(409, "Task is no longer actionable")
        task = row["tasks"][number-1]
        if any(t["status"] != "COMPLETED" for t in row["tasks"][:number-1]):
            fail(409, "Complete previous tasks first")
        if action == "start" and task["status"] == "PENDING":
            task["status"] = "IN_PROGRESS"
            row["status"] = "IN_PROGRESS"
        elif action == "complete" and task["status"] == "IN_PROGRESS":
            task["status"] = "COMPLETED"
            task["note"] = note
            if all(t["status"] == "COMPLETED" for t in row["tasks"]):
                row["status"] = "COMPLETED"
        else:
            fail(409, "Invalid task transition")
        _record(state, "task_" + action, execution_id=ident, task=number, note=note)
        return row

def cancel(ident, note):
    note = _clean_text(note, "Cancellation note")
    with _transaction(True) as state:
        row = _get(state, "executions", ident)
        if row["status"] not in {"PENDING", "IN_PROGRESS"}:
            fail(409, "Execution is no longer actionable")
        # Cancellation is safe even if original evidence was later corrupted.
        for task in row["tasks"]:
            if task["status"] != "COMPLETED":
                task["status"] = "CANCELLED"
        row["status"] = "CANCELLED"
        _record(state, "execution_cancelled", execution_id=ident, note=note)
        return row
