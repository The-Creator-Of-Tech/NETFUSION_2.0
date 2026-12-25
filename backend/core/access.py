"""Private, single-owner, single-project pilot boundary.

A same-origin authenticated web gateway is the only intended caller. It must
verify owner/project membership before issuing the server token and headers.
No token or user data is sent to external providers by this module.
"""
from contextvars import ContextVar
from dataclasses import dataclass
import hmac
import ipaddress
import json
import os
from pathlib import Path
import shutil
import threading
import uuid

from fastapi import HTTPException
from starlette.responses import JSONResponse

MAX_UPLOAD = 32 * 1024 * 1024
MAX_COMPARE_UPLOAD = 24 * 1024 * 1024
MAX_TELEMETRY_UPLOAD = 8 * 1024 * 1024
MAX_TELEMETRY_MULTIPART = MAX_TELEMETRY_UPLOAD + 65536
_telemetry_intake_slots = threading.BoundedSemaphore(2)
MAX_JSON = 2 * 1024 * 1024
MAX_STORAGE = 512 * 1024 * 1024
_storage_lock = threading.Lock()

@dataclass(frozen=True)
class Scope:
    user: str
    project: str
    role: str

_scope: ContextVar[Scope | None] = ContextVar("request_scope", default=None)

def configured_scope() -> Scope:
    owner = os.getenv("NETFUSION_OWNER_ID", "")
    project = os.getenv("NETFUSION_PROJECT_ID", "")
    try:
        if str(uuid.UUID(owner)) != owner.lower() or str(uuid.UUID(project)) != project.lower():
            raise ValueError()
    except (ValueError, AttributeError):
        raise HTTPException(503, "Pilot owner/project are not configured")
    return Scope(owner.lower(), project.lower(), "OWNER")

def current_scope() -> Scope:
    return _scope.get() or configured_scope()

def effective_actor() -> str:
    return current_scope().user

def service_token() -> str:
    token = os.getenv("NETFUSION_SERVICE_TOKEN", "")
    if len(token) < 32 or not token.isascii():
        raise HTTPException(503, "Private service authorization not configured")
    return token

def internal_headers() -> dict:
    scope = current_scope()
    return {"Authorization": "Bearer " + service_token(), "X-NetFusion-User": scope.user,
            "X-NetFusion-Project": scope.project, "X-NetFusion-Role": scope.role}

def validate_project(value: str | None = None) -> str:
    expected = current_scope().project
    if value is not None and str(value).lower() != expected:
        raise HTTPException(403, "Project not in authorized scope")
    return expected

def check_body_scope(value, scope):
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {"project_id", "projectId"} and item not in (None, "") and str(item).lower() != scope.project:
                raise HTTPException(403, "Project not in authorized scope")
            elif key in {"userId", "user_id", "ownerId", "createdBy", "updatedBy"} and item not in (None, "") and str(item).lower() != scope.user:
                raise HTTPException(403, "Actor not in authorized scope")
            check_body_scope(item, scope)
    elif isinstance(value, list):
        for item in value:
            check_body_scope(item, scope)

def install_boundary(app):
    from starlette.requests import Request
    from starlette.routing import Match
    @app.middleware("http")
    async def restrict_private_service(request: Request, call_next):
        if request.url.path == "/health/liveness":
            return await call_next(request)
        marker = None
        telemetry_slot = False
        telemetry_overflow = False
        try:
            token = service_token()
            scope = configured_scope()
            credential = request.headers.get("authorization", "")
            if not credential.isascii() or not hmac.compare_digest(credential, "Bearer " + token):
                raise HTTPException(401, "Authentication required")
            user = request.headers.get("x-netfusion-user", "").lower()
            project = request.headers.get("x-netfusion-project", "").lower()
            role = request.headers.get("x-netfusion-role", "").upper()
            if user != scope.user or project != scope.project or role not in {"OWNER", "ADMIN", "ANALYST", "VIEWER", "INVESTIGATOR"}:
                raise HTTPException(403, "Actor/project are outside pilot scope")
            if role == "VIEWER" and request.method not in {"GET", "HEAD", "OPTIONS"}:
                raise HTTPException(403, "Viewer cannot mutate investigations")
            marker = _scope.set(Scope(user, project, role))
            for key, value in request.query_params.multi_items():
                if key in {"projectId","project_id"}:
                    validate_project(value)
                if key in {"userId","user_id","ownerId","createdBy","updatedBy"} and value.lower() != user:
                    raise HTTPException(403, "Actor not in authorized scope")
            for route in app.routes:
                match, child = route.matches(request.scope)
                if match == Match.FULL:
                    params = child.get("path_params", {})
                    for key in ("projectId","project_id"):
                        if key in params:
                            validate_project(params[key])
                    break
            path = request.url.path
            if path.startswith("/debug/"):
                raise HTTPException(404, "Endpoint not available")
            # These legacy APIs depend on unverified graph/caller assertions or
            # process-wide mutable capture state. No environment flag overrides this.
            if path.startswith(("/reasoning/","/host/")) or path in {
                "/correlation/analyze", "/pcap/packet-details", "/pcap/follow-stream",
                "/pcap/traffic-intelligence", "/pcap/http", "/pcap/dns", "/pcap/iocs",
                "/capture/packets", "/capture/network-graph", "/mitre/map", "/ai/investigate",
                "/ai/attack-story", "/ai/investigation-plan", "/ai/host-assessment",
            }:
                raise HTTPException(410, "Legacy endpoint has no verified evidence provenance; use scoped offline evidence comparisons")
            # No customer evidence to an external AI provider without explicit opt-in.
            if (path.startswith("/ai/") or path.startswith("/api/v2/ai/") or path.startswith("/api/ai/") or path in {"/pcap/summary","/pcap/findings"}) and (os.getenv("NETFUSION_ALLOW_EXTERNAL_AI") != "1" or not os.getenv("GROQ_API_KEY")):
                raise HTTPException(503, "External AI is disabled for this private pilot")
            if (path.startswith("/api/v2/workflow/") and (path.endswith("/execute") or path.endswith("/open-wireshark"))) or path.startswith("/api/workflow/execute"):
                raise HTTPException(501, "Automated execution requires action-level scope and approval; disabled in local pilot")
            if (path in {"/ip/info", "/ip/reputation"} or (path.startswith("/intelligence/feeds/") and path.endswith("/sync"))) and os.getenv("NETFUSION_ALLOW_EXTERNAL_LOOKUPS") != "1":
                raise HTTPException(503, "External lookups are disabled for this pilot")
            if request.method not in {"GET","HEAD","OPTIONS"}:
                ct = request.headers.get("content-type","")
                telemetry_intake = path == "/telemetry/import" and request.method == "POST"
                if telemetry_intake and not ct.lower().startswith("multipart/form-data"):
                    raise HTTPException(415,"Telemetry intake requires multipart/form-data")
                maximum = MAX_TELEMETRY_MULTIPART if telemetry_intake else ((2 * MAX_COMPARE_UPLOAD + 131072 if path == "/evidence/compare" else MAX_UPLOAD + 65536) if ct.startswith("multipart/") else MAX_JSON)
                declared = request.headers.get("content-length")
                if declared is not None:
                    try: length = int(declared)
                    except ValueError: raise HTTPException(400, "Invalid Content-Length")
                    if length < 0 or length > maximum:
                        raise HTTPException(413, "Request exceeds pilot size limit")
                elif telemetry_intake or ct.startswith("multipart/"):
                    # Chunked multipart must not spool an unbounded body.
                    raise HTTPException(411, "Upload requires Content-Length")
                if telemetry_intake:
                    # Admit only after authentication and declared length validation,
                    # before Starlette's multipart parser can allocate/spool files.
                    if not _telemetry_intake_slots.acquire(blocking=False):
                        raise HTTPException(429,"Telemetry intake workers busy")
                    telemetry_slot = True
                    receive = request._receive
                    received = 0
                    async def bounded_receive():
                        nonlocal received, telemetry_overflow
                        msg = await receive()
                        if msg["type"]=="http.request":
                            received += len(msg.get("body",b""))
                            if received > MAX_TELEMETRY_MULTIPART:
                                telemetry_overflow = True
                                raise HTTPException(413,"Telemetry multipart body exceeds size limit")
                        return msg
                    request._receive = bounded_receive
                if "application/json" in ct:
                    # Read a bounded stream and hand it to the downstream app.
                    chunks = []
                    total = 0
                    async for chunk in request.stream():
                        total += len(chunk)
                        if total > MAX_JSON:
                            raise HTTPException(413, "JSON too large")
                        chunks.append(chunk)
                    raw = b"".join(chunks)
                    request._body = raw
                    try:
                        check_body_scope(json.loads(raw or b"{}"), current_scope())
                    except (ValueError, RecursionError):
                        raise HTTPException(400, "Invalid JSON")
            result = await call_next(request)
            # The current FastAPI/Starlette parser can wrap receive-limit
            # exceptions into a generic 400. Preserve the explicit safe status.
            if telemetry_overflow:
                return JSONResponse({"detail":"Telemetry multipart body exceeds size limit"}, status_code=413)
            return result
        except HTTPException as e:
            return JSONResponse({"detail": e.detail}, status_code=e.status_code)
        finally:
            if telemetry_slot:
                _telemetry_intake_slots.release()
            if marker is not None:
                _scope.reset(marker)

def authorize_target(target: str) -> str:
    """Scan only one literal address in explicit owner-authorized CIDRs."""
    try:
        ip = ipaddress.ip_address(target.strip())
        cidrs = [ipaddress.ip_network(x.strip(), strict=True) for x in os.getenv("NETFUSION_ALLOWED_CIDRS", "").split(",") if x.strip()]
    except ValueError:
        raise HTTPException(400, "Only a literal address in configured CIDRs may be scanned")
    if ip.is_multicast or ip.is_unspecified or ip.is_link_local or not any(ip.version == n.version and ip in n for n in cidrs):
        raise HTTPException(403, "Address not in authorized scope")
    return str(ip)

def capture_dir() -> Path:
    base = Path(os.getenv("NETFUSION_DATA_DIR", "./runtime-data")).resolve() / "captures" / current_scope().project
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    return base

def capture_usage() -> int:
    return sum(f.stat().st_size for f in capture_dir().iterdir() if f.is_file() and not f.is_symlink())

async def bounded_upload(upload, stream, limit=MAX_UPLOAD):
    """Do not read the whole upload into RAM. Validate capture format."""
    size = 0
    first = True
    while chunk := await upload.read(1024 * 1024):
        if first:
            first = False
            if chunk[:4] not in {b"\x0a\x0d\x0d\x0a", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}:
                raise HTTPException(415, "Unsupported capture format")
        size += len(chunk)
        if size > limit:
            raise HTTPException(413, f"Capture exceeds {limit // (1024 * 1024)} MiB limit")
        stream.write(chunk)
    if first or size < 24:
        raise HTTPException(422, "Empty or incomplete capture")

def retain_capture(path: str) -> str:
    with _storage_lock:
        if capture_usage() + Path(path).stat().st_size > MAX_STORAGE:
            raise HTTPException(507, "Capture storage quota exceeded")
        dest = capture_dir() / (uuid.uuid4().hex + ".pcapng")
        shutil.move(path, dest)
        dest.chmod(0o600)
        return str(dest)
