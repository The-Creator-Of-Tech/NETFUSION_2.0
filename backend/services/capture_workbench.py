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
    EvidenceError, VERSION, HISTORICAL_VERSIONS, LINK_ETHERNET, decode_frame,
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
    "Malformed or ambiguous IP/TCP/UDP length fields and unreviewed encapsulations are excluded from observations.",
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


def _record_path(capture_id: str, dirs: dict[str, Path], *, revision: bool = False) -> Path:
    if not HEX.fullmatch(capture_id):
        raise HTTPException(404, "Capture not found")
    return dirs["records"] / (capture_id + (".v4.json" if revision else ".json"))


def _record_ids(paths: list[Path]) -> set[str]:
    ids=set()
    revisions=set()
    for path in paths:
        _plain(path)
        stem=path.stem
        if HEX.fullmatch(stem):
            ids.add(stem)
        elif stem.endswith(".v4") and HEX.fullmatch(stem[:-3]):
            revisions.add(stem[:-3])
        else:
            raise HTTPException(409,"Unexpected capture record identity")
    if not revisions<=ids:
        raise HTTPException(409,"Capture analysis history is incomplete")
    return ids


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


def _read_manifest(capture_id: str, path: Path) -> dict:
    record = _verify("single-capture:" + capture_id, read_json(path))
    try:
        if record["capture_id"] != capture_id or record["project_id"] != current_scope().project or record["artifact"]["sha256"] != capture_id:
            raise ValueError("identity mismatch")
        size = record["artifact"]["byte_size"]
        if not isinstance(size, int) or not 0 < size <= MAX_CAPTURE:
            raise ValueError("invalid size")
        if record["engine_version"] not in HISTORICAL_VERSIONS|{VERSION}:
            raise ValueError("unrecognized decoder")
    except (KeyError, TypeError, ValueError):
        raise HTTPException(409, "Capture record identity is invalid")
    return record


def _verified_history(capture_id: str, dirs: dict[str, Path], *, check_bytes: bool = True) -> tuple[list[dict], Path]:
    first_path=_record_path(capture_id,dirs)
    revision_path=_record_path(capture_id,dirs,revision=True)
    first=_read_manifest(capture_id,first_path)
    records=[first]
    size=first["artifact"]["byte_size"]
    if _plain(revision_path):
        revision=_read_manifest(capture_id,revision_path)
        if (first["engine_version"] not in HISTORICAL_VERSIONS or revision["engine_version"]!=VERSION
            or revision.get("previous_analysis")!={"engine_version":first["engine_version"],"signature":first["integrity"]["signature"]}
            or revision["artifact"]["byte_size"]!=size or revision["artifact"]["packet_count"]!=first["artifact"]["packet_count"]):
            raise HTTPException(409,"Capture analysis revision does not bind the previous immutable record")
        records.append(revision)
    artifact=_artifact_path(capture_id,dirs)
    if not _plain(artifact) or artifact.stat().st_size!=size or (check_bytes and sha256_file(artifact)!=capture_id):
        raise HTTPException(409,"Stored capture bytes failed integrity verification")
    return records,artifact


def _verified_record(capture_id: str, dirs: dict[str, Path], *, check_bytes: bool = True) -> tuple[dict, Path]:
    records,artifact=_verified_history(capture_id,dirs,check_bytes=check_bytes)
    return records[-1],artifact


def read_capture(capture_id: str) -> dict:
    with LOCK:
        return _verified_record(capture_id, state_dirs())[0]


def capture_history(capture_id: str) -> dict:
    with LOCK:
        records,_=_verified_history(capture_id,state_dirs())
        return {"capture_id":capture_id,"analyses":records}


def _summary(record: dict) -> dict:
    return {k: record[k] for k in ("capture_id", "artifact", "source", "created_at", "created_by", "engine_version")}


def list_captures(offset: int, limit: int) -> dict:
    with LOCK:
        dirs = state_dirs()
        paths = list(dirs["records"].glob("*.json"))
        ids=_record_ids(paths)
        if len(ids)>MAX_RECORDS or len(paths)>2*MAX_RECORDS:
            raise HTTPException(409,"Capture record quota is inconsistent")
        entries = []
        # Verify all manifest identities before ordering/pagination. Full bytes
        # are verified for every returned capture and each detailed operation.
        for capture_id in ids:
            row, _ = _verified_record(capture_id, dirs, check_bytes=False)
            entries.append(_summary(row))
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
    record = {
        "capture_id": capture_id,
        "project_id": current_scope().project,
        "artifact": artifact,
        "observations": result["observations"],
        "engine_version": VERSION,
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
        paths=list(dirs["records"].glob("*.json"))
        ids=_record_ids(paths)
        if _plain(output):
            previous,_=_verified_record(capture_id,dirs)
            if previous["engine_version"]==VERSION:
                return previous
            # The explicit re-upload derives a fresh analysis of the same
            # verified bytes. Never replace or re-sign the historical record.
            output=_record_path(capture_id,dirs,revision=True)
            record["previous_analysis"]={"engine_version":previous["engine_version"],"signature":previous["integrity"]["signature"]}
        record = _seal("single-capture:" + capture_id, record)
        metadata_size = len(json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode())
        if (capture_id not in ids and len(ids)>=MAX_RECORDS) or len(paths)>=2*MAX_RECORDS or metadata_size>MAX_METADATA or sum(p.stat().st_size for p in paths) + metadata_size > MAX_ALL_METADATA:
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
        "source_link_mac": None, "destination_link_mac": None, "advertised_names": [],
    }
    if len(raw) < original:
        row["status"] = "truncated"
        return row
    try:
        packet,vlan_ids,status=decode_frame(raw,linktype,endian)
        row["vlan_ids"]=list(vlan_ids)
        row["status"]=status
        if packet is not None:
            row["source_ip"]=str(ipaddress.ip_address(packet.src))
            row["destination_ip"]=str(ipaddress.ip_address(packet.dst))
            if linktype==LINK_ETHERNET and len(raw)>=14:
                row["source_link_mac"]=raw[6:12].hex(":")
                row["destination_link_mac"]=raw[:6].hex(":")
        if packet is not None and status=="unsupported":
            if isinstance(packet,dpkt.ip.IP) and packet.p==1: row["protocol"]="ICMP"
            elif isinstance(packet,dpkt.ip6.IP6) and packet.p==58: row["protocol"]="ICMPv6"
        if status=="decoded":
            transport=packet.data
            row["protocol"]="TCP" if isinstance(transport,dpkt.tcp.TCP) else "UDP"
            row.update(source_port=transport.sport,destination_port=transport.dport)
            if linktype==LINK_ETHERNET:
                row["advertised_names"]=[{"source":source,"name":name,"frame_numbers":[number]} for source,name in _advertised_hostnames(packet,raw)][:32]
    except (dpkt.UnpackError, ValueError, AttributeError, IndexError, TypeError, struct.error):
        row["status"] = "malformed"
    return row


def _advertised_hostnames(packet, raw):
    """Only observed claims from an endpoint, not queried names or remote probes."""
    udp=packet.data
    if not isinstance(udp,dpkt.udp.UDP) or len(udp.data)>4096: return []
    source=ipaddress.ip_address(packet.src)
    if source.is_unspecified or source.is_multicast: return []
    try:
        if udp.sport==5353:
            dns=dpkt.dns.DNS(udp.data)
            if not dns.qr or dns.tc or dns.rcode or dns.opcode!=dpkt.dns.DNS_QUERY: return []
            names=[]
            for rr in dns.an[:64]:
                if (rr.cls & 0x7fff)!=dpkt.dns.DNS_IN: continue
                addr=getattr(rr,"ip",None) if rr.type==dpkt.dns.DNS_A else getattr(rr,"ip6",None) if rr.type==dpkt.dns.DNS_AAAA else None
                name=rr.name.rstrip(".")
                if addr==packet.src and len(name)<=253 and re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.local",name,re.I):
                    names.append(("mDNS address announcement",name))
            return names
        if source.version==4 and udp.sport==68 and udp.dport==67:
            dhcp=dpkt.dhcp.DHCP(udp.data)
            if dhcp.op!=1 or dhcp.hrd!=1 or dhcp.hln!=6 or dhcp.ciaddr!=int(source) or dhcp.chaddr[:6]!=raw[6:12] or dhcp.magic!=0x63825363: return []
            hosts=[v for k,v in dhcp.opts if k==dpkt.dhcp.DHCP_OPT_HOSTNAME]
            if len(hosts)!=1: return []
            name=hosts[0].decode("ascii")
            if len(name)<=253 and re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*",name): return [("DHCP client hostname",name)]
    except (dpkt.UnpackError,ValueError,AttributeError,IndexError,TypeError,struct.error,UnicodeError): pass
    return []


def capture_identity(capture_id,frame_number,side):
    if side not in {"source","destination"} or not 1<=frame_number<=100000: raise HTTPException(422,"Invalid frame identity selection")
    with LOCK:
        _,path=_verified_record(capture_id,state_dirs())
        try:
            selected=next((frame_row(*f) for f in frames(path) if f[0]==frame_number),None)
            if not selected or not selected[side+"_ip"]: raise HTTPException(404,"Endpoint not present in selected frame")
            ip,mac=selected[side+"_ip"],selected[side+"_link_mac"]
            scope=(selected["section"],selected["interface"]); names={}
            if mac and selected["link_type"]==LINK_ETHERNET:
                for number,raw,original,interface,_,link,endian in frames(path):
                    if interface!=scope or link!=LINK_ETHERNET or len(raw)<original or len(raw)<14 or raw[6:12].hex(":")!=mac: continue
                    try:
                        packet,vlans,status=decode_frame(raw,link,endian)
                        if status!="decoded" or list(vlans)!=selected["vlan_ids"] or str(ipaddress.ip_address(packet.src))!=ip: continue
                        for source,name in _advertised_hostnames(packet,raw):
                            key=(source,name)
                            if key not in names and len(names)>=32: continue
                            refs=names.setdefault(key,[])
                            if len(refs)<16 and number not in refs: refs.append(number)
                    except (dpkt.UnpackError,ValueError,AttributeError,IndexError,TypeError,struct.error): continue
            if sha256_file(path)!=capture_id: raise HTTPException(409,"Stored capture changed during identity analysis")
            return {"capture_id":capture_id,"frame_number":frame_number,"side":side,"ip":ip,"observed_link_mac":mac,
                    "advertised_names":[{"source":source,"name":name,"frame_numbers":refs} for (source,name),refs in sorted(names.items())]}
        except EvidenceError: raise HTTPException(409,"Stored capture cannot be decoded")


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
                "offset": offset, "limit": limit, "frame_decoder_version": VERSION, "stored_engine_version":record["engine_version"]}


def capture_traffic(capture_id: str) -> dict:
    record = read_capture(capture_id)
    observations = record["observations"]
    historical=record["engine_version"] in HISTORICAL_VERSIONS
    limitations=list(record["limitations"])
    if historical:
        limitations.append("Historical stored observations, not fresh validation. Earlier decoder versions could accept inconsistent packet lengths. Re-import the original capture to derive a new current analysis; the signed historical manifest is retained.")
    return {"capture_id": capture_id, "artifact": record["artifact"], "observations": observations,
            "engine_version":record["engine_version"],"historical":historical,
            "flow_packets_shown": sum(f["packets"] for f in observations["flows"]),
            "limitations": limitations, "compromised": "unknown"}


def download_capture(capture_id: str) -> tuple[dict, bytes]:
    with LOCK:
        record, path = _verified_record(capture_id, state_dirs(), check_bytes=False)
        with path.open("rb") as f:
            raw = f.read(MAX_CAPTURE + 1)
        if len(raw) != record["artifact"]["byte_size"] or hashlib.sha256(raw).hexdigest() != capture_id:
            raise HTTPException(409, "Stored capture bytes failed integrity verification")
        return record, raw
