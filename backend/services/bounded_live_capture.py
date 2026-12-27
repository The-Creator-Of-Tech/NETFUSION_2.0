"""Explicit passive host or configured sensor capture; immutable evidence segments."""
from __future__ import annotations

import contextvars
import socket
import struct
import dpkt
import psutil
from dataclasses import dataclass
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
import time
import uuid

from fastapi import HTTPException

from api.evidence.compare_router import _atomic_json, _seal, _verify
from core.access import current_scope, require_live_profile
from services.capture_workbench import (
    LOCK, archive_capture, capture_frames, frame_row, now, read_capture, read_json, stage_path, state_dirs, MAX_CAPTURE,
)
from services.offline_evidence import EvidenceError, frames, decode_frame, MAX_FRAMES
from core.access import MAX_STORAGE

MAX_DURATION = 86400
MAX_PACKETS = MAX_FRAMES # compatibility: per immutable segment
SEGMENT_MIB = 16
DEFAULT_SIZE_MIB = 128
MAX_SIZE_MIB = 256
MIN_FREE_BYTES = 128 * 1024 * 1024
MAX_SEGMENTS = 512
MAX_SESSIONS = 1000
MAX_SESSION_BYTES = 512 * 1024
SESSION_ID = re.compile(r"^[0-9a-f]{32}$")
IFACE_ID = re.compile(r"^[0-9a-f]{24}$")
NATIVE_WIN = re.compile(r"^\\Device\\NPF_(?:Loopback|\{[0-9a-fA-F-]{36}\})$", re.IGNORECASE)
NATIVE_POSIX = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}$")
DISCOVERY = threading.Lock()
ACTIVE_STATES = {"starting", "running", "cancelling", "stopping"}
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16","fc00::/7"))


@dataclass(frozen=True)
class Device:
    id: str
    name: str
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    loopback: bool
    mode: str = "host"
    description: str = ""
    host_name: str | None = None

    def public(self):
        return {"id": self.id, "name": self.name, "scope": [str(n) for n in self.networks],
                "loopback": self.loopback, "mode": self.mode, "description": self.description or self.name, "host_name": self.host_name}


@dataclass
class Job:
    cancel: threading.Event
    thread: threading.Thread | None = None
    stop: threading.Event = None
    active_path: Path | None = None
    offsets: list[int] = None
    byte_size: int = 0
    packets: int = 0
    excluded_frames: int = 0

    def __post_init__(self):
        self.stop = threading.Event()
        self.offsets = []


# The shipped collector is a single worker. The mutex also serializes
# capture-session state transitions and artifact publication.
_ACTIVE: dict[str, Job] = {}


def _loopback(name: str) -> bool:
    return name.casefold() == r"\device\npf_loopback" if os.name == "nt" else name == "lo"


def _native_name(name: str) -> bool:
    if os.name == "nt":
        return bool(NATIVE_WIN.fullmatch(name))
    return bool(NATIVE_POSIX.fullmatch(name)) and name not in {
        "any", "bluetooth-monitor", "nflog", "nfqueue", "dbus-system", "dbus-session", "usbmon"
    } and not name.startswith(("usbmon", "rpcap", "randpkt"))


def _scope_networks() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    raw = os.getenv("NETFUSION_CAPTURE_CIDRS", "").strip()
    if not raw:
        return ()
    try:
        networks = tuple(ipaddress.ip_network(x.strip(), strict=True) for x in raw.split(","))
    except ValueError:
        raise HTTPException(503, "Local capture CIDR configuration is invalid")
    if not 1 <= len(networks) <= 16 or any(
        not any(n.version==private.version and n.subnet_of(private) for private in PRIVATE_NETWORKS)
        for n in networks
    ):
        raise HTTPException(503, "Sensor scope must contain at most sixteen explicitly authorized RFC1918 or IPv6 ULA networks")
    return networks


def _dumpcap() -> Path:
    configured = os.getenv("NETFUSION_TSHARK_PATH") or ("tshark.exe" if os.name == "nt" else "tshark")
    resolved = shutil.which(configured) or configured
    tshark = Path(resolved)
    binary_name = "dumpcap.exe" if os.name == "nt" else "dumpcap"
    expected = "tshark.exe" if os.name == "nt" else "tshark"
    if not tshark.is_absolute() or tshark.name.casefold() != expected or not tshark.is_file():
        raise HTTPException(503, "Trusted local TShark and matching dumpcap are required")
    binary = tshark.with_name(binary_name)
    if not binary.is_file() or binary.resolve(strict=True).name.casefold() != binary_name:
        raise HTTPException(503, "Matching local dumpcap is required")
    if os.name == "nt":
        # Do not call the capture engine on an admin-only Npcap setup; this
        # could display a privilege prompt. Never install/start a driver.
        import ctypes
        import winreg
        try:
            for path in (binary, binary.resolve(strict=True)):
                if ctypes.windll.kernel32.GetDriveTypeW(str(path.anchor)) not in (2, 3):
                    raise OSError("Non-local capture executable")
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"SYSTEM\CurrentControlSet\Services\npcap\Parameters", 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                value, kind = winreg.QueryValueEx(key, "AdminOnly")
                if kind != winreg.REG_DWORD or value != 0:
                    raise OSError("Capture permissions not configured")
        except OSError:
            raise HTTPException(503, "Local Npcap permissions are unavailable; no elevation attempted")
    return binary


def _capture_env() -> dict[str, str]:
    allowed = {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL"}
    return {k: v for k, v in os.environ.items() if k.upper() in allowed} | {"LC_ALL": "C", "LANG": "C"}


def _probe(binary: Path, arg: str) -> str:
    try:
        platform_options = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
        process = subprocess.run([str(binary), arg], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 timeout=10, text=True, errors="replace", check=False, env=_capture_env(), **platform_options)
        if process.returncode or len(process.stdout) > 128 * 1024:
            raise OSError("capture discovery failed")
        return process.stdout
    except (OSError, subprocess.TimeoutExpired):
        raise HTTPException(503, "Local capture tool is unavailable")


def devices() -> tuple[Path, list[Device]]:
    require_live_profile()
    if os.getenv("NETFUSION_ENABLE_BOUNDED_CAPTURE") != "1":
        raise HTTPException(403, "Live capture disabled by local operator configuration")
    if not DISCOVERY.acquire(blocking=False):
        raise HTTPException(429, "Capture interface discovery busy")
    try:
        binary = _dumpcap()
        version = _probe(binary, "--version")
        if os.name == "nt":
            match = re.match(r"^Dumpcap \(Wireshark\) (4\.6|5\.0)\.([0-9]{1,3})(?=\s|$)", version)
            if not match or int(match[2]) < (11 if match[1] == "4.6" else 1):
                raise HTTPException(503, "Supported patched dumpcap is required")
            runtime = re.search(r"(?m)^Runtime info:[ \t]*\r?$", version)
            modern = re.findall(r"(?m)^[ \t]*\+Npcap[ \t]+(1)\.([0-9]{1,3})(?:\.[0-9]+)?,[ \t]+libpcap[ \t]+[0-9]",
                               version[runtime.end():]) if runtime else []
            legacy = re.findall(r"(?m)^[ \t]*(?:Running on[^\r\n]*?[ \t]+)?with[ \t]+Npcap(?:[ \t]+version)?[ \t]+(1)\.([0-9]{1,3})(?:\.[0-9]+)?(?=[ \t\r\n,]|$)", version)
            matches = modern + legacy
            if len(matches) != 1 or int(matches[0][1]) < 90:
                raise HTTPException(503, "Supported running Npcap is required")
        elif not version.startswith("Dumpcap (Wireshark) "):
            raise HTTPException(503, "Matching dumpcap version could not be identified")
        output = _probe(binary, "-D")
        native = re.findall(r"(?m)^\s*[0-9]{1,6}\.\s+(\S+)(?:\s+\(([^\r\n]*)\))?\s*$", output)
        raw = os.getenv("NETFUSION_CAPTURE_INTERFACES", "").strip()
        host_allow = {n.strip().casefold() for n in raw.split(";") if n.strip()}
        sensor_raw = os.getenv("NETFUSION_CAPTURE_SENSOR_INTERFACES", "").strip()
        sensor_names = {n.strip().casefold() for n in sensor_raw.split(";") if n.strip()}
        if len(host_allow | sensor_names)>32 or any(not _native_name(n) for n in host_allow | sensor_names):
            raise HTTPException(503, "Local capture interface configuration is invalid")
        sensor_networks = _scope_networks() if sensor_names else ()
        if sensor_names and not sensor_networks:
            raise HTTPException(503, "Dedicated sensor requires operator-defined authorized network CIDRs")
        try:
            adapters = psutil.net_if_addrs()
            stats = psutil.net_if_stats()
        except OSError:
            raise HTTPException(503, "Local host interface addresses unavailable")
        result = {}
        for n,description in native:
            if not _native_name(n):
                continue
            loop = _loopback(n)
            mode = "sensor" if n.casefold() in sensor_names else "host"
            if mode=="sensor":
                if loop: continue
                scope=sensor_networks
            else:
                if host_allow and n.casefold() not in host_allow: continue
                if loop:
                    scope=(ipaddress.ip_network("127.0.0.1/32"),ipaddress.ip_network("::1/128"))
                else:
                    # Npcap reports the friendly Windows adapter name alongside
                    # its immutable device identifier; accept only exact unique
                    # active OS matches, never guess from a subnet.
                    keys=[k for k in adapters if k.casefold()==(description if os.name=="nt" else n).casefold()]
                    if len(keys)!=1 or keys[0] not in stats or not stats[keys[0]].isup: continue
                    addresses=[]
                    for addr in adapters[keys[0]]:
                        if addr.family not in (socket.AF_INET,socket.AF_INET6): continue
                        try:
                            ip=ipaddress.ip_address(addr.address.split("%",1)[0])
                            if not (ip.is_unspecified or ip.is_multicast or ip.is_loopback):
                                addresses.append(ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}"))
                        except ValueError: continue
                    scope=tuple(dict.fromkeys(addresses))
                if not scope: continue
            identity = hashlib.sha256((mode+":"+n).encode()).hexdigest()[:24]
            result[identity] = Device(identity, n, scope, loop, mode, description, socket.gethostname() if mode=="host" else None)
        return binary, sorted(result.values(), key=lambda d: (d.mode!="host",not d.loopback,d.name))
    finally:
        DISCOVERY.release()


def list_interfaces() -> dict:
    try:
        _, available = devices()
        return {"enabled": bool(available), "interfaces": [d.public() for d in available],
                "reason": None if available else "No authorized local capture interface is available",
                "max_size_mib":MAX_SIZE_MIB,"default_size_mib":DEFAULT_SIZE_MIB,"max_segment_mib":SEGMENT_MIB,"max_segment_frames":MAX_FRAMES,"max_segments":MAX_SEGMENTS,"minimum_free_mib":MIN_FREE_BYTES//(1024*1024)}
    except HTTPException as e:
        if e.status_code == 429:
            raise
        return {"enabled": False, "interfaces": [], "reason": str(e.detail)}


def capture_filter(device: Device, port: int | None, protocol: str = "any") -> str:
    if (port is not None and (type(port) is not int or not 1<=port<=65535)) or protocol not in {"any","tcp","udp","icmp"} or not device.networks:
        raise ValueError("Invalid capture filter scope")
    src=" or ".join(f"src net {n}" for n in device.networks)
    dst=" or ".join(f"dst net {n}" for n in device.networks)
    # Host and dedicated sensor capture require at least one endpoint
    # within the authorized addresses; loopback requires both endpoints.
    scope=f"({src}) {'and' if device.loopback else 'or'} ({dst})"
    filter=f"(ip or ip6) and ({scope})"
    if protocol!="any": filter+= " and "+("(icmp or icmp6)" if protocol=="icmp" else protocol)
    if port is not None: filter+=f" and (tcp or udp) and port {port}"
    return filter


def verify_packet(frame, device: Device, port: int | None, protocol: str) -> dict:
    number,raw,original,_,_,link,endian=frame
    # Full frame capture, strict IP lengths; never expose non-IP or unknown scope.
    if len(raw)!=original: raise EvidenceError("Live packet scope not verifiable")
    try: packet,_,status=decode_frame(raw,link,endian)
    except (ValueError,dpkt.UnpackError,AttributeError,IndexError,struct.error,TypeError):
        raise EvidenceError("Malformed live packet")
    if packet is None: raise EvidenceError("Unsupported live frame")
    ips=[ipaddress.ip_address(packet.src),ipaddress.ip_address(packet.dst)]
    in_scope=[any(ip in n for n in device.networks) for ip in ips]
    if not (all(in_scope) if device.loopback else any(in_scope)):
        raise EvidenceError("Outside capture scope")
    row=frame_row(*frame)
    if protocol in {"tcp","udp"} and row["protocol"]!=protocol.upper(): raise EvidenceError("Protocol filter mismatch")
    if protocol=="icmp" and not (isinstance(packet,dpkt.ip.IP) and packet.p==1 or isinstance(packet,dpkt.ip6.IP6) and packet.p==58):
        raise EvidenceError("Protocol filter mismatch")
    if port is not None and port not in (row["source_port"],row["destination_port"]): raise EvidenceError("Port filter mismatch")
    if row["protocol"] is None and (isinstance(packet,dpkt.ip.IP) and packet.p==1 or isinstance(packet,dpkt.ip6.IP6) and packet.p==58):
        row["protocol"]="ICMP" if isinstance(packet,dpkt.ip.IP) else "ICMPv6"
    return row


def verify_live_bytes(path: Path, device: Device, port: int | None, protocol: str="any") -> int:
    count=0
    if path.stat().st_size>MAX_CAPTURE: raise EvidenceError("Live capture exceeded segment limit")
    for frame in frames(path):
        verify_packet(frame,device,port,protocol)
        count=frame[0]
    return count


def _path(session_id: str) -> Path:
    if not SESSION_ID.fullmatch(session_id):
        raise HTTPException(404, "Live capture session not found")
    return state_dirs()["sessions"] / (session_id + ".json")


def _save(record: dict) -> dict:
    # Only server-derived fields. Existing integrity is replaced for a genuine
    # state transition, never for an unverified or missing record.
    record = {k: v for k, v in record.items() if k != "integrity"}
    record["updated_at"] = now()
    record = _seal("live-session:" + record["session_id"], record)
    _atomic_json(_path(record["session_id"]), record)
    return record


def _read(session_id: str) -> dict:
    row = _verify("live-session:" + session_id, read_json(_path(session_id), MAX_SESSION_BYTES))
    if row.get("session_id") != session_id or row.get("project_id") != current_scope().project:
        raise HTTPException(409, "Live session identity is invalid")
    return row


def _public(row: dict, *, verify_artifacts: bool=True) -> dict:
    result={k:v for k,v in row.items() if k!="integrity"}
    job=_ACTIVE.get(row["session_id"])
    if row["status"] in ACTIVE_STATES and job is None:
        result.update(status="interrupted",reason="Collector stopped before completion; previously signed segments retained")
    elif job is not None:
        result.update(packet_count=job.packets,byte_size=job.byte_size,excluded_frames=job.excluded_frames)
    segments=row.get("segments")
    if segments is not None and job is None and verify_artifacts:
        for segment in segments:
            linked=read_capture(segment["capture_id"])
            if linked["artifact"]["packet_count"]!=segment["packet_count"] or linked["artifact"]["byte_size"]!=segment["byte_size"]:
                raise HTTPException(409,"Live capture segment provenance mismatch")
    elif segments is None and row["status"]=="completed" and verify_artifacts:
        linked=read_capture(row["capture_id"])
        if linked["artifact"]["packet_count"]!=row["packet_count"]:
            raise HTTPException(409,"Live capture provenance mismatch")
    return result


def get_session(session_id: str) -> dict:
    with LOCK:
        return _public(_read(session_id))


def session_frames(session_id: str, offset: int, limit: int) -> dict:
    with LOCK:
        row=_read(session_id)
        segments=row.get("segments")
        if segments is None:
            segments=[{"capture_id":row["capture_id"],"packet_count":row["packet_count"]}] if row.get("capture_id") else []
        collected=[]
        base=0
        for segment in segments:
            count=segment["packet_count"]
            if base+count>offset and len(collected)<limit:
                page=capture_frames(segment["capture_id"],max(0,offset-base),limit-len(collected))
                for frame in page["frames"]:
                    collected.append({**frame,"frame_number":base+frame["frame_number"],"capture_id":segment["capture_id"],"advertised_names":[{**name,"frame_numbers":[base+n for n in name["frame_numbers"]]} for name in frame.get("advertised_names",[])]})
            base+=count
        job=_ACTIVE.get(session_id)
        if job and job.active_path is not None:
            count=len(job.offsets)
            if base+count>offset and len(collected)<limit:
                # Writer and this decoder share LOCK; only complete verified
                # classic PCAP records have been written to this file.
                with job.active_path.open("rb") as packet_file:
                    header=packet_file.read(24)
                    endian="<" if header[:4] in (b"\xd4\xc3\xb2\xa1",b"\x4d\x3c\xb2\xa1") else ">"
                    resolution=10**9 if header[:4] in (b"\x4d\x3c\xb2\xa1",b"\xa1\xb2\x3c\x4d") else 10**6
                    link=struct.unpack_from(endian+"I",header,20)[0]&0xffff
                    for index in range(max(0,offset-base),min(count,max(0,offset-base)+limit-len(collected))):
                        packet_file.seek(job.offsets[index])
                        sec,frac,captured,original=struct.unpack(endian+"IIII",packet_file.read(16))
                        raw=packet_file.read(captured)
                        collected.append(frame_row(base+index+1,raw,original,(0,0),sec*10**9+frac*(10**9//resolution),link,endian))
            base+=count
        return {"session_id":session_id,"frames":collected,"total":base,"offset":offset,"limit":limit}


def list_sessions(offset: int, limit: int) -> dict:
    with LOCK:
        paths = list(state_dirs()["sessions"].glob("*.json"))
        if len(paths) > MAX_SESSIONS:
            raise HTTPException(409, "Live capture session quota is inconsistent")
        rows = [_read(p.stem) for p in paths]
        rows.sort(key=lambda x: (x["created_at"], x["session_id"]), reverse=True)
        return {"sessions": [_public(row,verify_artifacts=False) for row in rows[offset:offset + limit]], "total": len(rows), "offset": offset, "limit": limit}


def _stop_process(process):
    if process.poll() is None:
        try: process.terminate()
        except ProcessLookupError: return
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try: process.kill()
            except ProcessLookupError: return
            process.wait(timeout=3)


def _worker(session_id: str, binary: Path, device: Device, duration: int | None,
            port: int | None, protocol: str, max_size_mib: int, job: Job):
    path=None
    process=None
    watchdog=None
    done=threading.Event()
    stop_reason=[]
    dropped=0
    footer_partial=False
    saved_bytes=0
    saved_packets=0
    count=0
    distinct=set()
    dns_events=0
    segments=[]
    size_budget=max_size_mib*1024*1024
    started=time.monotonic()
    last_disk_check=started
    def stop_at(reason):
        if not stop_reason: stop_reason.append(reason)
        job.stop.set()
    def monitor():
        last_address_check=started
        while not done.wait(0.1):
            if job.cancel.is_set() or job.stop.is_set():
                _stop_process(process)
                return
            if duration is not None and time.monotonic()-started>=duration:
                stop_at("Requested duration reached")
                _stop_process(process)
                return
            if device.mode=="host" and not device.loopback and time.monotonic()-last_address_check>=5:
                last_address_check=time.monotonic()
                try:
                    interfaces=psutil.net_if_addrs()
                    stats=psutil.net_if_stats()
                    name=device.description if os.name=="nt" else device.name
                    keys=[k for k in interfaces if k.casefold()==name.casefold()]
                    valid=set()
                    if len(keys)==1 and keys[0] in stats and stats[keys[0]].isup:
                        for address in interfaces[keys[0]]:
                            if address.family in (socket.AF_INET,socket.AF_INET6):
                                valid.add(ipaddress.ip_address(address.address.split("%",1)[0]))
                    if not all(n.network_address in valid for n in device.networks):
                        stop_at("Host interface addresses changed; start a new authorized session")
                        _stop_process(process)
                        return
                except (OSError,ValueError):
                    stop_at("Host interface addresses could not be verified")
                    _stop_process(process)
                    return
    def allocate():
        nonlocal path,count,distinct,dns_events
        path=stage_path()
        with path.open("wb") as out: out.write(header)
        with LOCK:
            job.active_path=path
            job.offsets=[]
        count=0;distinct=set();dns_events=0
    def seal():
        nonlocal path,count,saved_bytes,saved_packets
        if not count: return
        with LOCK:
            live={"session_id":session_id,"interface":device.name,"mode":device.mode,"scope":[str(n) for n in device.networks],
                  "port":port,"protocol":protocol,"duration_seconds":duration,"segment_number":len(segments)+1,"host_name":_read(session_id).get("interface",{}).get("host_name")}
            if verify_live_bytes(path,device,port,protocol)!=count:
                raise EvidenceError("Capture segment verification count mismatch")
            record=archive_capture(path,f"live-{session_id}-{len(segments)+1:04d}.pcap","authorized-live",live=live)
            seg={"capture_id":record["capture_id"],"packet_count":record["artifact"]["packet_count"],"byte_size":record["artifact"]["byte_size"]}
            segments.append(seg)
            saved_packets+=seg["packet_count"];saved_bytes+=seg["byte_size"]
            _save({**_read(session_id),"segments":segments,"capture_ids":[x["capture_id"] for x in segments],
                   "capture_id":seg["capture_id"],"packet_count":saved_packets,"byte_size":saved_bytes,"excluded_frames":dropped})
            path.unlink(missing_ok=True)
            path=None;count=0
            job.active_path=None;job.offsets=[]
    def terminal(status,reason):
        with LOCK:
            _save({**_read(session_id),"status":status,"reason":reason,
                   "segments":segments,"capture_ids":[x["capture_id"] for x in segments],
                   "capture_id":segments[-1]["capture_id"] if segments else None,
                   "packet_count":saved_packets,"byte_size":saved_bytes,"excluded_frames":dropped,
                   "partial_record_discarded":footer_partial})
            job.packets=saved_packets;job.byte_size=saved_bytes;job.excluded_frames=dropped

    try:
        if job.cancel.is_set():
            terminal("cancelled","Capture cancelled before collection");return
        # One continuous engine stream; rotation is performed by the parent,
        # so the local interface stays open across immutable chunk boundaries.
        args=[str(binary)]
        if device.mode=="host": args+=["-p"]
        args+=["-i",device.name,"-f",capture_filter(device,port,protocol),"-s","65535","-F","pcap","-w","-"]
        options={"stdin":subprocess.DEVNULL,"stdout":subprocess.PIPE,"stderr":subprocess.DEVNULL,"env":_capture_env()}
        if os.name=="nt": options["creationflags"]=subprocess.CREATE_NO_WINDOW
        process=subprocess.Popen(args,**options)
        watchdog=threading.Thread(target=monitor,daemon=True);watchdog.start()
        stream=process.stdout
        header=stream.read(24)
        if len(header)!=24:
            if job.stop.is_set() or job.cancel.is_set():
                terminal("cancelled" if job.cancel.is_set() else "no_packets",stop_reason[0] if stop_reason else "Stopped before packet collection");return
            raise EvidenceError("No classic PCAP stream")
        endian={b"\xd4\xc3\xb2\xa1":"<",b"\x4d\x3c\xb2\xa1":"<",b"\xa1\xb2\xc3\xd4":">",b"\xa1\xb2\x3c\x4d":">"}.get(header[:4])
        if not endian: raise EvidenceError("Unexpected classic PCAP format")
        major,minor,_,_,snaplen,network=struct.unpack(endian+"HHIIII",header[4:])
        link=network & 0xffff
        if (major,minor)!=(2,4) or not snaplen or link not in (0,1) or (link==0 and network>>16): raise EvidenceError("Unsupported live link type")
        resolution=10**9 if header[:4] in (b"\x4d\x3c\xb2\xa1",b"\xa1\xb2\x3c\x4d") else 10**6
        with LOCK:
            if not job.stop.is_set() and not job.cancel.is_set(): _save({**_read(session_id),"status":"running","reason":None})
        allocate()
        while not job.cancel.is_set():
            hdr=stream.read(16)
            if not hdr: break
            if len(hdr)!=16:
                footer_partial=True;break
            sec,frac,captured,original=struct.unpack(endian+"IIII",hdr)
            if captured>snaplen or captured>original or captured>65535 or frac>=resolution: raise EvidenceError("Invalid live record header")
            raw=stream.read(captured)
            if len(raw)!=captured:
                footer_partial=True;break
            frame=(count+1,raw,original,(0,0),sec*10**9+frac*(10**9//resolution),link,endian)
            try: metadata=verify_packet(frame,device,port,protocol)
            except EvidenceError:
                dropped+=1;job.excluded_frames=dropped;continue
            # The offline decoder has a distinct-observation budget; rotate
            # before a high-cardinality segment could exceed it. DNS events
            # count separately because the same tuple can have many queries.
            key=tuple(metadata[k] for k in ("source_ip","destination_ip","protocol","source_port","destination_port"))+tuple(metadata["vlan_ids"])
            dns=53 in (metadata["source_port"],metadata["destination_port"])
            size=path.stat().st_size
            if count and (size+16+captured>SEGMENT_MIB*1024*1024 or count>=MAX_FRAMES or len(distinct)+dns_events>=1500):
                seal()
                if len(segments)>=MAX_SEGMENTS: dropped+=1;stop_at("Evidence segment limit reached");break
                allocate();size=24
            if saved_bytes+size+16+captured>size_budget:
                dropped+=1;stop_at("Requested session storage budget reached");break
            if time.monotonic()-last_disk_check>=1:
                last_disk_check=time.monotonic()
                if shutil.disk_usage(path.parent).free<MIN_FREE_BYTES:
                    dropped+=1;stop_at("Minimum free disk space reached");break
            with LOCK:
                with path.open("ab") as out: out.write(hdr+raw)
                job.offsets.append(size)
                count+=1
                job.packets=saved_packets+count;job.byte_size=saved_bytes+size+16+captured
            distinct.add(key);dns_events+=int(dns)
        if job.cancel.is_set():
            terminal("cancelled","Capture cancelled; unsigned active segment discarded, finalized segments retained");return
        seal()
        if stop_reason:
            status="completed" if segments else "no_packets"
            reason=stop_reason[0]
        elif job.stop.is_set():
            status="completed" if segments else "no_packets";reason="Stopped by operator"
        elif footer_partial or process.wait(timeout=3)!=0:
            status="failed";reason="Capture tool ended unexpectedly; finalized segments retained"
        else:
            status="completed" if segments else "no_packets";reason="Capture tool ended"
        terminal(status,reason)
    except Exception:
        # No raw packet, local path, or tool diagnostics in public errors.
        try:
            if count and not job.cancel.is_set(): seal()
        except Exception: pass
        try: terminal("failed","Capture failed validation or storage; finalized segments retained")
        except Exception: pass
    finally:
        done.set()
        try:
            if process is not None: _stop_process(process)
            if watchdog is not None: watchdog.join(timeout=5)
        finally:
            try:
                if path is not None: path.unlink(missing_ok=True)
            finally:
                with LOCK: _ACTIVE.pop(session_id,None)


def start_live(interface_id: str, duration: int | None, port: int | None, authorization_confirmed: bool,
               protocol: str="any", max_size_mib: int=DEFAULT_SIZE_MIB) -> dict:
    require_live_profile()
    if not authorization_confirmed:
        raise HTTPException(403,"Confirm authorization for this specific capture")
    if (not IFACE_ID.fullmatch(interface_id) or duration is not None and (type(duration) is not int or not 1<=duration<=MAX_DURATION)
        or port is not None and (type(port) is not int or not 1<=port<=65535)
        or protocol not in {"any","tcp","udp","icmp"} or protocol=="icmp" and port is not None
        or type(max_size_mib) is not int or not 1<=max_size_mib<=MAX_SIZE_MIB):
        raise HTTPException(422,"Invalid capture request")
    with LOCK:
        if _ACTIVE: raise HTTPException(409,"A capture is already active")
    binary,available=devices()
    device=next((d for d in available if d.id==interface_id),None)
    if device is None: raise HTTPException(403,"Interface is not authorized for this collector")
    with LOCK:
        if _ACTIVE: raise HTTPException(409,"A capture is already active")
        dirs=state_dirs()
        if len(list(dirs["sessions"].glob("*.json")))>=MAX_SESSIONS: raise HTTPException(507,"Live capture session quota reached")
        remaining=MAX_STORAGE-sum(p.stat().st_size for p in dirs["artifacts"].glob("*.pcap"))
        if remaining<max_size_mib*1024*1024 or shutil.disk_usage(dirs["staging"]).free<max_size_mib*1024*1024+MIN_FREE_BYTES:
            raise HTTPException(507,"Insufficient project storage or disk space for the requested session budget")
        session_id=uuid.uuid4().hex
        row=_save({"session_id":session_id,"project_id":current_scope().project,"actor":current_scope().user,"created_at":now(),
                   "interface":device.public(),"duration_seconds":duration,"port":port,"protocol":protocol,"max_size_mib":max_size_mib,
                   "status":"starting","capture_id":None,"capture_ids":[],"segments":[],"packet_count":0,"byte_size":0,"reason":None})
        job=Job(threading.Event())
        _ACTIVE[session_id]=job
        context=contextvars.copy_context()
        job.thread=threading.Thread(target=context.run,args=(_worker,session_id,binary,device,duration,port,protocol,max_size_mib,job),name="netfusion-passive-capture",daemon=True)
        try: job.thread.start()
        except RuntimeError:
            _ACTIVE.pop(session_id,None)
            _save({**row,"status":"failed","reason":"Local capture worker could not start"})
            raise HTTPException(503,"Capture worker unavailable")
        return _public(row)


def stop_live(session_id: str) -> dict:
    with LOCK:
        row=_read(session_id)
        job=_ACTIVE.get(session_id)
        if job is None or row["status"] not in ACTIVE_STATES or job.cancel.is_set(): return _public(row)
        job.stop.set()
        return _public(_save({**row,"status":"stopping","reason":"Stopping capture and finalizing evidence"}))


def cancel_live(session_id: str) -> dict:
    with LOCK:
        row = _read(session_id)
        job = _ACTIVE.get(session_id)
        if job is None or row["status"] not in ACTIVE_STATES:
            return _public(row)
        job.cancel.set()
        return _public(_save({**row, "status": "cancelling", "reason": "Stopping owned capture process"}))


def shutdown_live() -> None:
    with LOCK:
        jobs = list(_ACTIVE.values())
        for job in jobs:
            job.stop.set()
    for job in jobs:
        if job.thread:
            job.thread.join(timeout=8)
