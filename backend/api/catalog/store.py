"""Per-workspace, project-scoped catalog archive.

The local HMAC integrity receipt binds exact imported bytes and the normalized
projection to the source/version/actor. It does NOT authenticate the publisher
or defend against a local user possessing the integrity key.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3

from fastapi import HTTPException
from core.access import current_scope, service_token
from core.runtime_paths import data_dir
from .normalize import SOURCES, canonical, normalize, sha, utc, CatalogError

MAX_SOURCE_BYTES = 64 * 1024 * 1024
MAX_PROJECTION_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 384 * 1024 * 1024
MAX_SNAPSHOTS = 24
_HASH = re.compile(r"^[0-9a-f]{64}$")


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _mac(domain, payload):
    raw = os.getenv("NETFUSION_EVIDENCE_KEY") or service_token()
    if len(raw) < 32:
        raise HTTPException(503, "Catalog integrity key is not configured")
    key = hmac.digest(raw.encode(), b"netfusion-catalog-hmac-v1", "sha256")
    return hmac.new(key, domain.encode() + b"\0" + current_scope().project.encode() + b"\0" + payload,
                    hashlib.sha256).hexdigest()


def _corrupt():
    return HTTPException(409, "Catalog archive integrity mismatch; retain original sources and investigate")


def _db_path():
    base = data_dir("knowledge")
    directory = base / current_scope().project
    if base.is_symlink() or directory.is_symlink():
        raise _corrupt()
    directory.mkdir(mode=0o700, exist_ok=True)
    path = directory / "catalog.sqlite3"
    if path.is_symlink() or any(path.with_name(path.name + x).is_symlink() for x in ("-journal", "-wal", "-shm")):
        raise _corrupt()
    return path


@contextmanager
def _transaction():
    path = _db_path()
    existed = path.exists()
    db = None
    try:
        db = sqlite3.connect(path, timeout=10, isolation_level=None)
        # Do not hide a missing checkpoint in an existing archive.
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS snapshots (
            id TEXT PRIMARY KEY, raw BLOB NOT NULL, projection BLOB NOT NULL,
            manifest BLOB NOT NULL, mac TEXT NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS catalog_head (
            singleton INTEGER PRIMARY KEY CHECK (singleton=1),
            body BLOB NOT NULL, mac TEXT NOT NULL)""")
        if not existed and not db.execute("SELECT 1 FROM catalog_head").fetchone():
            if db.execute("SELECT 1 FROM snapshots LIMIT 1").fetchone():
                raise _corrupt()
            _write_head(db, {"schema": 1, "history": [], "active": {}})
        yield db
        db.commit()
    except sqlite3.Error:
        raise _corrupt() from None
    finally:
        if db is not None:
            db.close()


def _write_head(db, head):
    body = canonical(head)
    db.execute("INSERT OR REPLACE INTO catalog_head VALUES (1, ?, ?)", (body, _mac("head", body)))


def _verified_json(domain, raw, signature):
    try:
        if not isinstance(raw, bytes) or not isinstance(signature, str) or not hmac.compare_digest(signature, _mac(domain, raw)):
            raise ValueError()
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError()
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise _corrupt() from None


def _head(db):
    header = db.execute("SELECT body, mac FROM catalog_head WHERE singleton=1").fetchone()
    if not header:
        raise _corrupt()
    head = _verified_json("head", *header)
    manifests = {}
    rows = db.execute("SELECT id, manifest, mac, length(raw), length(projection) FROM snapshots").fetchall()
    if len(rows) > MAX_SNAPSHOTS:
        raise _corrupt()
    try:
        if head["schema"] != 1 or len(rows) != len(head["history"]):
            raise ValueError()
        for ident, payload, mac, raw_bytes, projection_bytes in rows:
            if not isinstance(ident, str) or not _HASH.fullmatch(ident):
                raise ValueError()
            m = _verified_json("snapshot:" + ident, payload, mac)
            if m["id"] != ident or m["project"] != current_scope().project or m["source"] not in SOURCES:
                raise ValueError()
            if m["raw_bytes"] != raw_bytes or m["projection_bytes"] != projection_bytes or raw_bytes > MAX_SOURCE_BYTES or projection_bytes > MAX_PROJECTION_BYTES:
                raise ValueError()
            manifests[ident] = m
        if set(head["history"]) != set(manifests) or len(set(head["history"])) != len(manifests):
            raise ValueError()
        latest = {}
        for ident in head["history"]:
            m = manifests[ident]
            latest[m["source"]] = ident
        if head["active"] != latest:
            raise ValueError()
    except (KeyError, TypeError, ValueError):
        raise _corrupt() from None
    return head, manifests


def _payload(db, m, raw_only=False):
    # Load and hash exact source bytes on every query; validate signed projection
    # before using it. A database row altered in place must not produce results.
    row = db.execute("SELECT raw, projection FROM snapshots WHERE id=?", (m["id"],)).fetchone()
    if not row:
        raise _corrupt()
    raw, projection = row
    try:
        if sha(raw) != m["sha256"] or sha(projection) != m["projection_sha256"]:
            raise ValueError()
        if raw_only:
            return raw
        value = json.loads(projection)
        if len(value["records"]) != m["record_count"] or len(value["edges"]) != m["edge_count"]:
            raise ValueError()
        return value
    except (TypeError, ValueError, KeyError, UnicodeError, RecursionError):
        raise _corrupt() from None


def _manifest_summary(m, active):
    now = datetime.now(timezone.utc)
    timestamp = datetime.fromisoformat(m["acquired_at"].replace("Z", "+00:00"))
    age = max(0, (now - timestamp).days)
    stale_days = {"nvd-cve": 30, "mitre-enterprise": 180, "threatfox": 7}[m["source"]]
    return {**m, "active": active, "age_days": age, "freshness": "stale" if age >= stale_days else "recent_import",
            "freshness_note": "Local acquisition age, not a live freshness guarantee."}


def _version_tuple(source, v):
    if source == "mitre-enterprise":
        return tuple((list(map(int, v.split("."))) + [0, 0])[:3])
    return v


def ingest(source, raw, expected_sha, acquired_at, release):
    if source not in SOURCES:
        raise HTTPException(404, "Unknown source profile")
    if current_scope().role == "VIEWER":
        raise HTTPException(403, "Viewer cannot import datasets")
    if not _HASH.fullmatch(expected_sha) or sha(raw) != expected_sha:
        raise HTTPException(422, "Imported file SHA-256 does not match the reviewed digest")
    if not raw or len(raw) > MAX_SOURCE_BYTES:
        raise HTTPException(413, "Catalog file exceeds size limit or is empty")
    try:
        acquired = utc(acquired_at)
        if acquired > _now():
            raise CatalogError("Acquisition time cannot be in the future")
        projection = normalize(source, raw, acquired, release)
        packed = canonical(projection)
    except (CatalogError, TypeError, AttributeError, ValueError, KeyError, OverflowError, RecursionError):
        raise HTTPException(422, "Invalid source format, version, acquisition time, or unsupported dataset contents") from None
    if len(packed) > MAX_PROJECTION_BYTES:
        raise HTTPException(413, "Normalized catalog exceeds size limit")
    ident = sha((source + ":" + expected_sha).encode())
    with _transaction() as db:
        head, manifests = _head(db)
        latest_id = head["active"].get(source)
        if ident in manifests:
            if ident != latest_id:
                raise HTTPException(409, "Older archived dataset cannot be reactivated")
            m = manifests[ident]
            _payload(db, m)
            # ThreatFox has no source release number: its version is the
            # reviewed acquisition timestamp. Reimporting identical bytes
            # is idempotent, retaining the ORIGINAL acquisition and age,
            # never treating a copied old file as a newly refreshed feed.
            if source != "threatfox" and projection["version"] != m["version"]:
                raise HTTPException(409, "Archived bytes already bound to a different version")
            return {"dataset": _manifest_summary(m, True), "duplicate": True}
        if latest_id:
            previous = manifests[latest_id]
            _payload(db, previous)
            if _version_tuple(source, projection["version"]) <= _version_tuple(source, previous["version"]):
                raise HTTPException(409, "Dataset version must advance; rollback or conflicting version refused")
        used = sum(m["raw_bytes"] + m["projection_bytes"] for m in manifests.values())
        if len(manifests) >= MAX_SNAPSHOTS or used + len(raw) + len(packed) > MAX_ARCHIVE_BYTES:
            raise HTTPException(507, "Catalog archive capacity reached; preserve/export old sources before further import")
        counts = {}
        for r in projection["records"]:
            counts[r["kind"]] = counts.get(r["kind"], 0) + 1
        m = {"id": ident, "project": current_scope().project, "source": source,
             "publisher": SOURCES[source]["name"], "publisher_url": SOURCES[source]["url"],
             "provenance": "reviewed local file; exact SHA-256 verified; publisher identity not independently authenticated",
             "version": projection["version"], "version_label": projection["label"],
             "sha256": expected_sha, "projection_sha256": sha(packed),
             "raw_bytes": len(raw), "projection_bytes": len(packed),
             "record_count": len(projection["records"]), "edge_count": len(projection["edges"]),
             "counts": counts, "coverage": projection["coverage"],
             "acquired_at": acquired, "imported_at": _now(), "imported_by": current_scope().user}
        body = canonical(m)
        db.execute("INSERT INTO snapshots VALUES (?, ?, ?, ?, ?)", (ident, raw, packed, body, _mac("snapshot:" + ident, body)))
        head["history"].append(ident)
        head["active"][source] = ident
        _write_head(db, head)
        return {"dataset": _manifest_summary(m, True), "duplicate": False}


def datasets():
    with _transaction() as db:
        head, manifests = _head(db)
        # All displayed active inventory counts must be grounded in intact bytes.
        for ident in head["active"].values():
            _payload(db, manifests[ident])
        return {"sources": SOURCES, "datasets": [_manifest_summary(manifests[i], i in head["active"].values())
                                                   for i in reversed(head["history"])],
                "external_sync": "disabled", "interpretation": "Catalog records are source claims, not evidence of a local compromise."}


def source_bytes(ident):
    if not _HASH.fullmatch(ident):
        raise HTTPException(404, "Dataset not found")
    with _transaction() as db:
        _, manifests = _head(db)
        if ident not in manifests:
            raise HTTPException(404, "Dataset not found")
        m = manifests[ident]
        return _payload(db, m, raw_only=True), m["sha256"], m["source"]


def _active(db):
    head, manifests = _head(db)
    result = []
    for source, ident in sorted(head["active"].items()):
        m = manifests[ident]
        payload = _payload(db, m)
        summary = _manifest_summary(m, True)
        result.append((summary, payload))
    return result


def _attach(record, manifest):
    return {**record, "source_ref": {**record["source_ref"], "dataset_id": manifest["id"],
                                     "dataset_sha256": manifest["sha256"], "source": manifest["source"],
                                     "publisher": manifest["publisher"], "version": manifest["version_label"],
                                     "acquired_at": manifest["acquired_at"], "freshness": manifest["freshness"]}}


def _matches(record, query):
    if not query:
        return True
    q = query.casefold()
    terms = [record["id"], record["name"], record["description"],
             *record["fields"].get("aliases", []), record["fields"].get("malware", "")]
    return any(q in str(v).casefold() for v in terms)


def _data_for(kind, active):
    expected = {s for s, v in SOURCES.items() if kind is None or kind in v["kinds"]}
    selected = [(m,p) for m,p in active if m["source"] in expected]
    return selected, sorted(expected - {m["source"] for m,_ in selected})


def search(kind, q, offset, limit):
    with _transaction() as db:
        selected, missing = _data_for(kind, _active(db))
        total = 0
        records = []
        for m, p in selected:
            for r in p["records"]:
                if (kind is None or r["kind"] == kind) and _matches(r, q):
                    if offset <= total < offset + limit:
                        records.append(_attach(r, m))
                    total += 1
        return {"records": records, "total": total, "offset": offset, "limit": limit,
                "missing_sources": missing, "active_sources": [m for m,_ in selected],
                "status": "no_dataset" if not selected else "not_found" if total == 0 else "available",
                "interpretation": "Matches are publisher-reported catalog context only. No local vulnerability or compromise is established."}


def detail(kind, ident):
    with _transaction() as db:
        selected, _ = _data_for(kind, _active(db))
        if not selected:
            raise HTTPException(404, "No active dataset for this category")
        for m,p in selected:
            for r in p["records"]:
                if r["kind"] == kind and r["id"].casefold() == ident.casefold():
                    return {"record": _attach(r, m)}
        raise HTTPException(404, "Record not found in active local dataset")


def graph(q, offset, limit):
    with _transaction() as db:
        active = _active(db)
        nodes = {}
        edges = []
        total = 0
        for m,p in active:
            local = {r["key"]: r for r in p["records"]}
            for e in p["edges"]:
                left, right = local.get(e["source"]), local.get(e["target"])
                if not left or (not right and e["target_kind"] != "reference"):
                    raise _corrupt()
                if q and not (_matches(left,q) or (right and _matches(right,q)) or
                              q.casefold() in (e["target_name"] or "").casefold() or
                              q.casefold() in e["relationship"].casefold()):
                    continue
                if offset <= total < offset + limit:
                    nodes[left["key"]] = _attach(left, m)
                    if right:
                        nodes[right["key"]] = _attach(right, m)
                    else:
                        nodes[e["target"]] = {"key": e["target"], "kind": "reference",
                                              "id": e["target"], "name": e["target_name"]}
                    source_state = left.get("state", "unknown")
                    target_state = right.get("state", "unknown") if right else "reference"
                    historical = any(state.casefold() in {"revoked", "deprecated", "rejected"}
                                     for state in (source_state, target_state))
                    # Preserve exact explicitly sourced edges but disclose
                    # historically retired or rejected endpoints. This is
                    # derived at read time so old signed snapshots don't
                    # require mutation or a weakened integrity signature.
                    edges.append(_attach({**e, "source_state": source_state,
                                          "target_state": target_state,
                                          "historical_endpoint": historical}, m))
                total += 1
        return {"nodes": list(nodes.values()), "edges": edges, "total": total, "offset": offset, "limit": limit,
                "active_sources": [m for m,_ in active],
                "status": "no_dataset" if not active else "not_found" if total == 0 else "available",
                "interpretation": "Only explicit STIX relationships and NVD-listed references; retired/rejected endpoints are historical context. No implied IOC, actor, or vulnerability association."}
