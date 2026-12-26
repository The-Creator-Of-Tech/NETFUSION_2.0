"""Opt-in bounded passive capture on an explicitly authorized local interface.

No caller-controlled filters, commands, file paths, active probes or promiscuous
capture. Only TCP/UDP IPv4 packets on the selected port and within the locally
configured endpoint scope can be retained, independently checked after capture.
"""
from __future__ import annotations

import contextvars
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
from core.access import current_scope
from services.capture_workbench import (
    LOCK, archive_capture, frame_row, now, read_capture, read_json, stage_path, state_dirs,
)
from services.offline_evidence import EvidenceError, frames

MAX_DURATION = 30
MAX_PACKETS = 1000
MAX_LIVE_BYTES = 4 * 1024 * 1024 + 128 * 1024
MAX_SESSIONS = 1000
MAX_SESSION_BYTES = 32 * 1024
SESSION_ID = re.compile(r"^[0-9a-f]{32}$")
IFACE_ID = re.compile(r"^[0-9a-f]{24}$")
NATIVE_WIN = re.compile(r"^\\Device\\NPF_(?:Loopback|\{[0-9a-fA-F-]{36}\})$", re.IGNORECASE)
NATIVE_POSIX = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}$")
DISCOVERY = threading.Lock()
ACTIVE_STATES = {"starting", "running", "cancelling"}
PRIVATE_NETWORKS = tuple(ipaddress.IPv4Network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


@dataclass(frozen=True)
class Device:
    id: str
    name: str
    networks: tuple[ipaddress.IPv4Network, ...]
    loopback: bool

    def public(self):
        return {"id": self.id, "name": self.name, "scope": [str(n) for n in self.networks],
                "loopback": self.loopback}


@dataclass
class Job:
    cancel: threading.Event
    thread: threading.Thread | None = None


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


def _scope_networks() -> tuple[ipaddress.IPv4Network, ...]:
    raw = os.getenv("NETFUSION_CAPTURE_CIDRS", "").strip()
    if not raw:
        return ()
    try:
        networks = tuple(ipaddress.IPv4Network(x.strip(), strict=True) for x in raw.split(","))
    except ValueError:
        raise HTTPException(503, "Local capture CIDR configuration is invalid")
    if not 1 <= len(networks) <= 4 or any(
        n.prefixlen < 24 or not any(n.subnet_of(private) for private in PRIVATE_NETWORKS)
        for n in networks
    ):
        raise HTTPException(503, "Capture scope must contain at most four explicitly private IPv4 networks of /24 or smaller")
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
        names = re.findall(r"(?m)^\s*[0-9]{1,6}\.\s+(\S+)", output)
        raw = os.getenv("NETFUSION_CAPTURE_INTERFACES", "").strip()
        configured = [s.strip() for s in raw.split(";") if s.strip()] if raw else (
            [r"\Device\NPF_Loopback"] if os.name == "nt" else ["lo"])
        if len(configured) > 8 or any(not _native_name(n) for n in configured):
            raise HTTPException(503, "Local capture interface configuration is invalid")
        configured = {n.casefold() if os.name == "nt" else n for n in configured}
        networks = _scope_networks()
        result = {}
        for n in names:
            if not _native_name(n) or (n.casefold() if os.name == "nt" else n) not in configured:
                continue
            loop = _loopback(n)
            scope = (ipaddress.IPv4Network("127.0.0.1/32"),) if loop else networks
            if not scope:
                continue
            identity = hashlib.sha256(n.encode()).hexdigest()[:24]
            result[identity] = Device(identity, n, scope, loop)
        return binary, sorted(result.values(), key=lambda d: (not d.loopback, d.name))
    finally:
        DISCOVERY.release()


def list_interfaces() -> dict:
    try:
        _, available = devices()
        return {"enabled": bool(available), "interfaces": [d.public() for d in available],
                "reason": None if available else "No authorized local capture interface is available"}
    except HTTPException as e:
        if e.status_code == 429:
            raise
        return {"enabled": False, "interfaces": [], "reason": str(e.detail)}


def capture_filter(device: Device, port: int) -> str:
    # Only validated literal IPv4 networks and an integer port can enter BPF.
    # No arbitrary user-provided filter text, targets, or packet injection.
    if type(port) is not int or not 1 <= port <= 65535 or not device.networks:
        raise ValueError("Invalid capture filter scope")
    src = " or ".join(f"src net {n}" for n in device.networks)
    dst = " or ".join(f"dst net {n}" for n in device.networks)
    return f"ip and ({src}) and ({dst}) and (tcp or udp) and port {port}"


def verify_live_bytes(path: Path, device: Device, port: int) -> int:
    """Independently enforce the requested scope on every retained packet."""
    count = 0
    if path.stat().st_size > MAX_LIVE_BYTES:
        raise EvidenceError("Live capture exceeded byte limit")
    for frame in frames(path):
        count = frame[0]
        if count > MAX_PACKETS:
            raise EvidenceError("Live capture exceeded packet limit")
        row = frame_row(*frame)
        if row["status"] != "decoded" or row["protocol"] not in ("TCP", "UDP"):
            raise EvidenceError("Live frame scope could not be independently verified")
        try:
            ips = [ipaddress.IPv4Address(row[k]) for k in ("source_ip", "destination_ip")]
        except (TypeError, ValueError):
            raise EvidenceError("Live capture included an unsupported address")
        if not all(any(ip in n for n in device.networks) for ip in ips) or port not in (row["source_port"], row["destination_port"]):
            raise EvidenceError("Live capture included a frame outside the authorized scope")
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


def _public(row: dict) -> dict:
    if row["status"] in ACTIVE_STATES and row["session_id"] not in _ACTIVE:
        # A process exit must never falsely claim capture success. Preserve
        # signed journal; this derived state indicates no owned worker.
        return {**{k: v for k, v in row.items() if k != "integrity"}, "status": "interrupted",
                "reason": "Collector stopped before capture completion; no artifact published"}
    if row["status"] == "completed":
        try:
            linked = read_capture(row["capture_id"])
            if linked["artifact"]["packet_count"] != row["packet_count"]:
                raise HTTPException(409, "Live capture provenance mismatch")
        except (KeyError, TypeError, HTTPException):
            raise HTTPException(409, "Completed capture artifact is unavailable or failed verification")
    return {k: v for k, v in row.items() if k != "integrity"}


def get_session(session_id: str) -> dict:
    with LOCK:
        return _public(_read(session_id))


def list_sessions(offset: int, limit: int) -> dict:
    with LOCK:
        paths = list(state_dirs()["sessions"].glob("*.json"))
        if len(paths) > MAX_SESSIONS:
            raise HTTPException(409, "Live capture session quota is inconsistent")
        rows = [_read(p.stem) for p in paths]
        rows.sort(key=lambda x: (x["created_at"], x["session_id"]), reverse=True)
        return {"sessions": [_public(row) for row in rows[offset:offset + limit]], "total": len(rows), "offset": offset, "limit": limit}


def _stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)


def _worker(session_id: str, binary: Path, device: Device, duration: int, port: int, job: Job):
    path = None
    process = None
    try:
        with LOCK:
            row = _read(session_id)
            if job.cancel.is_set():
                _save({**row, "status": "cancelled", "reason": "Capture cancelled before collection"})
                return
        path = stage_path()
        args = [str(binary), "-p", "-i", device.name, "-f", capture_filter(device, port),
                "-s", "2048", "-a", f"duration:{duration}", "-a", "filesize:4096",
                "-c", str(MAX_PACKETS), "-F", "pcap", "-w", str(path)]
        options = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "env": _capture_env()}
        if os.name == "nt":
            options["creationflags"] = subprocess.CREATE_NO_WINDOW
        process = subprocess.Popen(args, **options)
        with LOCK:
            row = _read(session_id)
            if not job.cancel.is_set():
                _save({**row, "status": "running", "reason": None})
        deadline = time.monotonic() + duration + 10
        while process.poll() is None:
            if job.cancel.wait(0.1):
                _stop_process(process)
                break
            if time.monotonic() > deadline or path.stat().st_size > MAX_LIVE_BYTES:
                _stop_process(process)
                raise EvidenceError("Live capture exceeded time or size limit")
        with LOCK:
            row = _read(session_id)
            if job.cancel.is_set():
                _save({**row, "status": "cancelled", "reason": "Capture cancelled; partial data discarded"})
                return
            if process.returncode != 0:
                raise EvidenceError("Local capture tool failed; no artifact published")
            count = verify_live_bytes(path, device, port)
            if count == 0:
                _save({**row, "status": "no_packets", "reason": "No matching frames observed in this window"})
                return
            live = {"session_id": session_id, "interface": device.name, "scope": [str(n) for n in device.networks],
                    "port": port, "duration_seconds": duration}
            record = archive_capture(path, "live-" + session_id + ".pcap", "authorized-live", live=live)
            _save({**row, "status": "completed", "capture_id": record["capture_id"], "packet_count": count, "reason": None})
    except Exception:
        # Do not log tool diagnostics, filesystem paths, packet data or config.
        # If state itself is corrupt, leave it unmodified and fail closed.
        try:
            with LOCK:
                row = _read(session_id)
                _save({**row, "status": "failed", "reason": "Capture session failed validation or local prerequisites; no completed session result"})
        except Exception:
            pass
    finally:
        try:
            if process is not None:
                _stop_process(process)
        finally:
            try:
                if path is not None:
                    path.unlink(missing_ok=True)
            finally:
                with LOCK:
                    _ACTIVE.pop(session_id, None)


def start_live(interface_id: str, duration: int, port: int, authorization_confirmed: bool) -> dict:
    if not authorization_confirmed:
        raise HTTPException(403, "Confirm authorization for this specific local capture")
    if not IFACE_ID.fullmatch(interface_id) or type(duration) is not int or not 1 <= duration <= MAX_DURATION or type(port) is not int or not 1 <= port <= 65535:
        raise HTTPException(422, "Invalid bounded capture request")
    with LOCK:
        if _ACTIVE:
            raise HTTPException(409, "A bounded capture is already active")
    binary, available = devices()
    device = next((d for d in available if d.id == interface_id), None)
    if device is None:
        raise HTTPException(403, "Interface is not authorized for this collector")
    with LOCK:
        if _ACTIVE:
            raise HTTPException(409, "A bounded capture is already active")
        if len(list(state_dirs()["sessions"].glob("*.json"))) >= MAX_SESSIONS:
            raise HTTPException(507, "Live capture session quota reached")
        session_id = uuid.uuid4().hex
        row = _save({"session_id": session_id, "project_id": current_scope().project,
                     "actor": current_scope().user, "created_at": now(),
                     "interface": device.public(), "duration_seconds": duration, "port": port,
                     "status": "starting", "capture_id": None, "packet_count": None, "reason": None})
        job = Job(threading.Event())
        _ACTIVE[session_id] = job
        context = contextvars.copy_context()
        job.thread = threading.Thread(target=context.run, args=(_worker, session_id, binary, device, duration, port, job),
                                      name="netfusion-bounded-capture", daemon=True)
        try:
            job.thread.start()
        except RuntimeError:
            _ACTIVE.pop(session_id, None)
            _save({**row, "status": "failed", "reason": "Local capture worker could not start"})
            raise HTTPException(503, "Capture worker unavailable")
        return _public(row)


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
            job.cancel.set()
    for job in jobs:
        if job.thread:
            job.thread.join(timeout=8)
