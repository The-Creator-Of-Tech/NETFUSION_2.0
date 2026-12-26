"""Immutable scoped single-capture storage and deterministic packet metadata.

No network lookup, detection verdict, packet injection, or caller-supplied file
paths. This intentionally does not enable the mutable legacy PCAP collector.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import stat
import struct
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

import dpkt
from fastapi import HTTPException

from api.evidence.compare_router import _atomic_json, _seal, _verify
from core.access import MAX_COMPARE_UPLOAD, MAX_STORAGE, current_scope
from core.runtime_paths import data_dir
from services.offline_evidence import (
    EvidenceError, LINK_ETHERNET, LINK_NULL, NULL_VERSION, VERSION, _null_packet,
    analyze, frames, sha256_file,
)

MAX_CAPTURE = MAX_COMPARE_UPLOAD
MAX_RECORDS = 1000
MAX_METADATA = 4 * 1024 * 1024
MAX_ALL_METADATA = 128 * 1024 * 1024
HEX = re.compile(r"^[0-9a-f]{64}$")
LOCK = threading.RLock()
LIMITATIONS = [
    "Observations describe the supplied capture only; capture loss and asymmetric observation can hide traffic.",
    "A completed TCP handshake is an observed responding transport endpoint, not a verified application, vulnerability or compromise.",
    "Only nonfragmented Ethernet or Npcap DLT_NULL IPv4/IPv6 TCP/UDP observations are supported. Unsupported, malformed and truncated frames are counted.",
    "DNS observations are paired UDP port 53 A/AAAA results; encrypted DNS, TCP DNS, and unpaired responses are not resolved.",
    "An unanswered SYN is not evidence of a closed port or malicious behavior.",
    "Flow aggregates show at most 100 directional IP/protocol/scope pairs, with first and last absolute frame references.",
    "Interface and VLAN identifiers belong to this recording, not to a global device identity. Timestamps and protocol fields are untrusted evidence.",
]


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _plain(path: Path, directory: bool = False) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise HTTPException(409, "Redirected capture state is not permitted")
    if directory != stat.S_ISDIR(info.st_mode) or (not directory and not stat.S_ISREG(info.st_mode)):
        raise HTTPException(409, "Unexpected capture state entry")
    return True


def state_dirs() -> dict[str, Path]:
    base = data_dir("capture_workbench")
    if not _plain(base, True):
        raise HTTPException(503, "Capture state is unavailable")
    project = base / current_scope().project
    project.mkdir(mode=0o700, exist_ok=True)
    _plain(project, True)
    result = {}
    for name in ("artifacts", "records", "staging", "sessions"):
        p = project / name
        p.mkdir(mode=0o700, exist_ok=True)
        _plain(p, True)
        result[name] = p
    return result


def safe_filename(value: str | None) -> str:
    name = Path((value or "capture.pcap").replace("\\", "/")).name
    return "".join(c if c.isprintable() else "_" for c in name)[:160] or "capture.pcap"


def stage_path() -> Path:
    staging = state_dirs()["staging"]
    # Fail closed rather than accumulating unbounded orphan files after crashes.
    if len(list(staging.iterdir())) >= 24:
        raise HTTPException(507, "Capture staging quota reached")
    with tempfile.NamedTemporaryFile(dir=staging, suffix=".capture", delete=False) as file:
        return Path(file.name)


def _record_path(capture_id: str, dirs: dict[str, Path]) -> Path:
    if not HEX.fullmatch(capture_id):
        raise HTTPException(404, "Capture not found")
    return dirs["records"] / (capture_id + ".json")


def _artifact_path(capture_id: str, dirs: dict[str, Path]) -> Path:
    if not HEX.fullmatch(capture_id):
        raise HTTPException(404, "Capture not found")
    return dirs["artifacts"] / (capture_id + ".pcap")


def read_json(path: Path, maximum: int = MAX_METADATA) -> dict:
    if not _plain(path):
        raise HTTPException(404, "Capture record not found")
    try:
        if path.stat().st_size > maximum:
            raise ValueError("oversized state")
        with path.open("rb") as f:
            raw = f.read(maximum + 1)
        if len(raw) > maximum:
            raise ValueError("oversized state")
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError("invalid state")
        return value
    except (OSError, ValueError, RecursionError):
        raise HTTPException(409, "Capture state is unreadable or corrupted")


def _verified_record(capture_id: str, dirs: dict[str, Path], *, check_bytes: bool = True) -> tuple[dict, Path]:
    record = _verify("single-capture:" + capture_id, read_json(_record_path(capture_id, dirs)))
    try:
        if record["capture_id"] != capture_id or record["project_id"] != current_scope().project or record["artifact"]["sha256"] != capture_id:
            raise ValueError("identity mismatch")
        size = record["artifact"]["byte_size"]
        if not isinstance(size, int) or not 0 < size <= MAX_CAPTURE:
            raise ValueError("invalid size")
    except (KeyError, TypeError, ValueError):
        raise HTTPException(409, "Capture record identity is invalid")
    artifact = _artifact_path(capture_id, dirs)
    if not _plain(artifact) or artifact.stat().st_size != size or (check_bytes and sha256_file(artifact) != capture_id):
        raise HTTPException(409, "Stored capture bytes failed integrity verification")
    return record, artifact


def read_capture(capture_id: str) -> dict:
    with LOCK:
        return _verified_record(capture_id, state_dirs())[0]


def _summary(record: dict) -> dict:
    return {k: record[k] for k in ("capture_id", "artifact", "source", "created_at", "created_by", "engine_version")}


def list_captures(offset: int, limit: int) -> dict:
    with LOCK:
        dirs = state_dirs()
        paths = list(dirs["records"].glob("*.json"))
        if len(paths) > MAX_RECORDS:
            raise HTTPException(409, "Capture record quota is inconsistent")
        entries = []
        # Verify all manifest identities before ordering/pagination. Full bytes
        # are verified for every returned capture and each detailed operation.
        for path in paths:
            row, _ = _verified_record(path.stem, dirs, check_bytes=False)
            entries.append(row)
        entries.sort(key=lambda x: (x["created_at"], x["capture_id"]), reverse=True)
        page = []
        for record in entries[offset:offset + limit]:
            checked, _ = _verified_record(record["capture_id"], dirs)
            page.append(_summary(checked))
        return {"captures": page, "total": len(entries), "offset": offset, "limit": limit}


def archive_capture(path: Path, filename: str, source: str, *, live: dict | None = None) -> dict:
    """Validate before immutable archive; deduplicate identical content by SHA."""
    if source not in ("offline-upload", "authorized-live") or (source == "authorized-live") != bool(live):
        raise ValueError("invalid capture source")
    try:
        size = path.stat().st_size
        if size < 24 or size > MAX_CAPTURE:
            raise EvidenceError("Capture file size outside supported bounds")
        with path.open("rb") as f:
            magic = f.read(4)
        result = analyze(path, safe_filename(filename))
    except EvidenceError as e:
        raise HTTPException(422, str(e))
    artifact = result["artifact"]
    capture_id = artifact["sha256"]
    artifact["byte_size"] = size
    artifact["format"] = "pcapng" if magic == b"\x0a\x0d\x0d\x0a" else "pcap"
    engine = NULL_VERSION if any(i.get("link_type") == LINK_NULL for i in artifact["interfaces"]) else VERSION
    record = {
        "capture_id": capture_id,
        "project_id": current_scope().project,
        "artifact": artifact,
        "observations": result["observations"],
        "engine_version": engine,
        "source": source,
        "created_at": now(),
        "created_by": current_scope().user,
        "limitations": LIMITATIONS,
        "compromised": "unknown",
    }
    if live:
        record["live_session"] = live
    with LOCK:
        dirs = state_dirs()
        output = _record_path(capture_id, dirs)
        if _plain(output):
            return _verified_record(capture_id, dirs)[0]
        paths = list(dirs["records"].glob("*.json"))
        for p in paths:
            _plain(p)
        record = _seal("single-capture:" + capture_id, record)
        metadata_size = len(json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode())
        if len(paths) >= MAX_RECORDS or metadata_size > MAX_METADATA or sum(p.stat().st_size for p in paths) + metadata_size > MAX_ALL_METADATA:
            raise HTTPException(507, "Capture metadata quota reached")
        target = _artifact_path(capture_id, dirs)
        exists = _plain(target)
        if exists and (target.stat().st_size != size or sha256_file(target) != capture_id):
            raise HTTPException(409, "Stored capture bytes failed integrity verification")
        artifacts = list(dirs["artifacts"].glob("*.pcap"))
        for p in artifacts:
            _plain(p)
        if sum(p.stat().st_size for p in artifacts) + (0 if exists else size) > MAX_STORAGE:
            raise HTTPException(507, "Capture artifact quota reached")
        if sha256_file(path) != capture_id:
            raise HTTPException(409, "Capture changed during analysis")
        if not exists:
            os.replace(path, target)
            target.chmod(0o600)
            # Ensure the original bytes are durable before publishing metadata.
            with target.open("rb+") as f:
                f.flush()
                os.fsync(f.fileno())
        _atomic_json(output, record)
        return record


def frame_row(number, raw, original, interface, timestamp, linktype, endian) -> dict:
    """Expose only decoded frame metadata; never return raw payload bytes."""
    row = {
        "frame_number": number, "captured_bytes": len(raw), "original_bytes": original,
        "section": interface[0], "interface": interface[1], "link_type": linktype,
        "timestamp_ns": str(timestamp) if timestamp is not None else None,
        "status": "unparsed", "source_ip": None, "destination_ip": None,
        "protocol": None, "source_port": None, "destination_port": None, "vlan_ids": [],
    }
    if len(raw) < original:
        row["status"] = "truncated"
        return row
    try:
        if linktype == LINK_NULL:
            packet = _null_packet(raw, endian)
        elif linktype == LINK_ETHERNET:
            eth = dpkt.ethernet.Ethernet(raw)
            packet = eth.data
            row["vlan_ids"] = [v.id for v in getattr(eth, "vlan_tags", [])]
        else:
            row["status"] = "unsupported"
            return row
        if isinstance(packet, dpkt.ip.IP):
            if packet.v != 4 or packet.hl < 5 or packet.len < packet.hl * 4 or packet.len > len(packet):
                raise ValueError("Invalid IPv4 packet length")
            fragmented = bool(packet.mf or packet.offset)
        elif isinstance(packet, dpkt.ip6.IP6):
            if packet.v != 6 or packet.plen != len(packet) - 40:
                raise ValueError("Invalid IPv6 packet length")
            fragmented = 44 in getattr(packet, "extension_hdrs", {})
        else:
            row["status"] = "non_ip" if packet is not None else "unsupported"
            return row
        row["source_ip"] = str(ipaddress.ip_address(packet.src))
        row["destination_ip"] = str(ipaddress.ip_address(packet.dst))
        if fragmented:
            row["status"] = "fragment"
            return row
        transport = packet.data
        if isinstance(transport, dpkt.tcp.TCP) and transport.off >= 5 and transport.off * 4 <= len(transport):
            row["protocol"] = "TCP"
        elif isinstance(transport, dpkt.udp.UDP) and 8 <= transport.ulen <= len(transport):
            row["protocol"] = "UDP"
        else:
            row["status"] = "unsupported"
            return row
        row.update(status="decoded", source_port=transport.sport, destination_port=transport.dport)
    except (dpkt.UnpackError, ValueError, AttributeError, IndexError, TypeError, struct.error):
        row["status"] = "malformed"
    return row


def capture_frames(capture_id: str, offset: int, limit: int) -> dict:
    with LOCK:
        record, path = _verified_record(capture_id, state_dirs())
        rows = []
        try:
            for frame in frames(path):
                number = frame[0]
                if number <= offset:
                    continue
                if number > offset + limit:
                    break
                rows.append(frame_row(*frame))
        except EvidenceError:
            raise HTTPException(409, "Stored capture cannot be decoded")
        if sha256_file(path) != capture_id:
            raise HTTPException(409, "Stored capture changed during decoding")
        return {"capture_id": capture_id, "frames": rows, "total": record["artifact"]["packet_count"],
                "offset": offset, "limit": limit}


def capture_traffic(capture_id: str) -> dict:
    record = read_capture(capture_id)
    observations = record["observations"]
    return {"capture_id": capture_id, "artifact": record["artifact"], "observations": observations,
            "flow_packets_shown": sum(f["packets"] for f in observations["flows"]),
            "limitations": record["limitations"], "compromised": "unknown"}


def download_capture(capture_id: str) -> tuple[dict, bytes]:
    with LOCK:
        record, path = _verified_record(capture_id, state_dirs(), check_bytes=False)
        with path.open("rb") as f:
            raw = f.read(MAX_CAPTURE + 1)
        if len(raw) != record["artifact"]["byte_size"] or hashlib.sha256(raw).hexdigest() != capture_id:
            raise HTTPException(409, "Stored capture bytes failed integrity verification")
        return record, raw
