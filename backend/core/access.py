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
import tempfile
import uuid

from fastapi import HTTPException, Request
from starlette.responses import JSONResponse
from starlette.routing import compile_path

# Set by trusted private launcher before any dotenv configuration is read.
# Never derive this from an HTTP request or browser state.
LAUNCH_PROFILE = os.environ.get("NETFUSION_LAUNCH_PROFILE", "live")
if LAUNCH_PROFILE not in {"live", "offline"}:
    raise RuntimeError("Invalid launch profile")

# The offline profile is a closed allowlist of current registered routes.
# A new route must be explicitly reviewed before it can run offline.
OFFLINE_ROUTES = frozenset(
    [("GET", path) for path in (
        "/health/readiness",
        "/capture-workbench/captures",
        "/capture-workbench/captures/{capture_id}",
        "/capture-workbench/captures/{capture_id}/frames",
        "/capture-workbench/captures/{capture_id}/identity/{frame_number}/{side}",
        "/capture-workbench/captures/{capture_id}/history",
        "/capture-workbench/captures/{capture_id}/traffic",
        "/capture-workbench/captures/{capture_id}/download",
        "/capture-workbench/live",
        "/capture-workbench/live/{session_id}",
        "/capture-workbench/live/{session_id}/frames",
        "/evidence/comparisons",
        "/evidence/compare/{comparison_id}",
        "/evidence/compare/{comparison_id}/dispositions",
        "/endpoint/imports",
        "/endpoint/imports/{archive_id}",
        "/endpoint/imports/{archive_id}/detections",
        "/endpoint/imports/{archive_id}/detections/{lead_id}",
        "/endpoint/inbox",
        "/ingestion/jobs",
        "/telemetry/imports",
        "/telemetry/imports/{archive_id}",
        "/telemetry/imports/{archive_id}/line/{line_number}",
        "/telemetry/pivot", "/telemetry/correlate", "/telemetry/report",
        "/telemetry/inbox",
        "/catalog/datasets", "/catalog/datasets/{dataset_id}/source",
        "/catalog/search", "/catalog/graph",
        # Read-only, retained local catalog categories. No lookup or fetch routes.
        "/catalog/cve", "/catalog/cve/{record_id}",
        "/catalog/mitre", "/catalog/mitre/{record_id}",
        "/catalog/actors", "/catalog/actors/{record_id}",
        "/catalog/campaigns", "/catalog/campaigns/{record_id}",
        "/catalog/ioc", "/catalog/ioc/{record_id}",
        "/api/v2/workflow/case-flow/",
        "/review-workflow/dashboard", "/review-workflow/evidence",
        "/review-workflow/playbooks", "/review-workflow/rules",
        "/review-workflow/automations", "/review-workflow/executions",
        "/review-workflow/executions/{ident}",
    )] + [("POST", path) for path in (
        "/capture-workbench/import", "/evidence/compare", "/endpoint/import",
        "/ingestion/submit", "/ingestion/jobs/{job_id}/process",
        "/telemetry/import", "/catalog/import/{source}",
        "/review-workflow/playbooks", "/review-workflow/playbooks/{ident}/approve",
        "/review-workflow/rules", "/review-workflow/rules/evaluate",
        "/review-workflow/automations", "/review-workflow/automations/{ident}/run",
        "/review-workflow/executions/{ident}/tasks/{number}",
        "/review-workflow/executions/{ident}/cancel",
    )] + [("PUT", path) for path in (
        "/evidence/compare/{comparison_id}/dispositions/{finding_id}",
        "/telemetry/alerts/{alert_id}/review",
        "/review-workflow/playbooks/{ident}",
    )]
)

# Newer FastAPI versions represent included routers as nested dispatchers,
# rather than exposing every leaf in app.routes. The early middleware gate
# matches only explicitly approved full templates; a global API dependency
# independently verifies the concrete route selected by FastAPI.
_OFFLINE_PATHS = tuple(
    (method, template, compile_path(template)[0])
    for method, template in OFFLINE_ROUTES
)
# The one nested router prefix in the reviewed list is explicit. No generic
# suffix matching or wildcard expansion is permitted.
_OFFLINE_LEAF_ALIASES = {
    "/api/v2/workflow/case-flow/": "/case-flow/",
}


def offline_path_admitted(method: str, path: str) -> bool:
    return any(method == allowed and pattern.fullmatch(path)
               for allowed, _, pattern in _OFFLINE_PATHS)


async def enforce_offline_leaf(request: Request):
    """Fail closed if the selected API leaf is not an explicitly reviewed route."""
    if LAUNCH_PROFILE != "offline" or request.url.path == "/health/liveness":
        return
    leaf = getattr(request.scope.get("route"), "path", None)
    if not any(request.method == method and pattern.fullmatch(request.url.path)
               and leaf in (template, _OFFLINE_LEAF_ALIASES.get(template, template))
               for method, template, pattern in _OFFLINE_PATHS):
        raise HTTPException(403, "Unavailable in offline investigation profile")
    for key in ("projectId", "project_id"):
        if key in request.path_params:
            validate_project(request.path_params[key])


def require_live_profile():
    if LAUNCH_PROFILE != "live":
        raise HTTPException(403, "Unavailable in offline investigation profile")


MAX_UPLOAD = 32 * 1024 * 1024
MAX_COMPARE_UPLOAD = 24 * 1024 * 1024
MAX_TELEMETRY_UPLOAD = 8 * 1024 * 1024
MAX_TELEMETRY_MULTIPART = MAX_TELEMETRY_UPLOAD + 65536
MAX_CAPTURE_WORKBENCH_MULTIPART = 24 * 1024 * 1024 + 65536
MAX_CATALOG_IMPORT = 64 * 1024 * 1024
_telemetry_intake_slots = threading.BoundedSemaphore(2)
_capture_intake_slots = threading.BoundedSemaphore(2)
_catalog_intake_slots = threading.BoundedSemaphore(1)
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
        intake_slot = None
        intake_body = None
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
            matched_path = None
            matched_route = False
            for route in app.routes:
                match, child = route.matches(request.scope)
                if match == Match.FULL:
                    matched_route = True
                    matched_path = getattr(route, "path", None)
                    params = child.get("path_params", {})
                    for key in ("projectId","project_id"):
                        if key in params:
                            validate_project(params[key])
                    break
            if LAUNCH_PROFILE == "offline":
                admitted = matched_route and (
                    (request.method, matched_path) in OFFLINE_ROUTES
                    if matched_path is not None else
                    offline_path_admitted(request.method, request.url.path)
                )
                if not admitted:
                    raise HTTPException(403, "Unavailable in offline investigation profile")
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
                # Only these fixed authenticated upload routes admit larger bodies.
                # A separate admission cap applies before the downstream parser or
                # spool can allocate bytes; the receive wrapper also counts actual
                # chunks, even when a client lies about Content-Length.
                intake = None
                if request.method == "POST":
                    if path in {"/telemetry/import","/endpoint/import","/ingestion/submit"}:
                        intake = (MAX_TELEMETRY_MULTIPART, _telemetry_intake_slots, "multipart/form-data")
                    elif path == "/capture-workbench/import":
                        intake = (MAX_CAPTURE_WORKBENCH_MULTIPART, _capture_intake_slots, "multipart/form-data")
                    elif path in {"/catalog/import/nvd-cve", "/catalog/import/mitre-enterprise", "/catalog/import/threatfox"}:
                        intake = (MAX_CATALOG_IMPORT, _catalog_intake_slots, "application/octet-stream")
                if intake and ct.split(";",1)[0].strip().lower() != intake[2]:
                    raise HTTPException(415, "Unexpected intake Content-Type")
                maximum = intake[0] if intake else ((2 * MAX_COMPARE_UPLOAD + 131072 if path == "/evidence/compare" else MAX_UPLOAD + 65536) if ct.startswith("multipart/") else MAX_JSON)
                declared = request.headers.get("content-length")
                if declared is not None:
                    try: length = int(declared)
                    except ValueError: raise HTTPException(400, "Invalid Content-Length")
                    if length < 0 or length > maximum:
                        raise HTTPException(413, "Request exceeds pilot size limit")
                elif intake or ct.startswith("multipart/"):
                    # Chunked intake must not spool an unbounded body.
                    raise HTTPException(411, "Upload requires Content-Length")
                if intake:
                    limit, semaphore, _ = intake
                    if not semaphore.acquire(blocking=False):
                        raise HTTPException(429, "Intake workers busy")
                    intake_slot = semaphore
                    # Receive and bound the real body before invoking the parser.
                    # Spool at most the admitted limit, with small memory use. Raising
                    # inside Starlette's downstream receive task can become an
                    # ExceptionGroup instead of a clean 413, especially for raw
                    # JSON dataset exports. Replay only the successfully bounded
                    # bytes to the downstream request and never trust declared size.
                    receive = request._receive
                    received = 0
                    intake_body = tempfile.SpooledTemporaryFile(max_size=1024 * 1024, mode="w+b")
                    while True:
                        msg = await receive()
                        if msg["type"] != "http.request":
                            raise HTTPException(400, "Upload interrupted")
                        chunk = msg.get("body", b"")
                        received += len(chunk)
                        if received > limit or received > length:
                            raise HTTPException(413, "Intake body exceeds declared or allowed size")
                        intake_body.write(chunk)
                        if not msg.get("more_body", False):
                            break
                    if received != length:
                        raise HTTPException(400, "Intake body does not match Content-Length")
                    intake_body.seek(0)
                    replayed = 0
                    replay_complete = False
                    async def bounded_receive():
                        nonlocal replayed, replay_complete
                        if replay_complete:
                            return await receive()
                        chunk = intake_body.read(min(65536, received - replayed))
                        replayed += len(chunk)
                        replay_complete = replayed == received
                        return {"type":"http.request", "body":chunk, "more_body":not replay_complete}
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
            return result
        except HTTPException as e:
            return JSONResponse({"detail": e.detail}, status_code=e.status_code)
        finally:
            if intake_body is not None:
                intake_body.close()
            if intake_slot is not None:
                intake_slot.release()
            if marker is not None:
                _scope.reset(marker)

def authorize_target(target: str) -> str:
    """Scan only one literal address in explicit owner-authorized CIDRs."""
    require_live_profile()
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
