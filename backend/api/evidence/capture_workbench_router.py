"""Authenticated, project-scoped single capture and passive local collection."""
from __future__ import annotations

import threading
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile

from core.access import bounded_upload, validate_project
from services.capture_workbench import (
    MAX_CAPTURE, archive_capture, capture_frames, capture_identity, capture_history, capture_traffic, download_capture,
    list_captures, read_capture, stage_path,
)
from services.bounded_live_capture import (
    cancel_live, get_session, list_interfaces, list_sessions, shutdown_live, start_live, stop_live, session_frames, DEFAULT_SIZE_MIB, MAX_SIZE_MIB, MAX_DURATION,
)

router = APIRouter(prefix="/capture-workbench", tags=["Immutable single capture workbench"])
_UPLOADS = threading.BoundedSemaphore(2)
MULTIPART_LIMIT = MAX_CAPTURE + 65536


@router.post("/import")
async def import_capture(request: Request):
    # Enter before the multipart parser allocates/spools files. The shared
    # middleware authorizes token/project and rejects viewer mutations first.
    if not request.headers.get("content-type", "").lower().startswith("multipart/form-data;"):
        raise HTTPException(415, "Capture intake requires multipart/form-data")
    declared = request.headers.get("content-length")
    if declared is None:
        raise HTTPException(411, "Upload requires Content-Length")
    if not declared.isascii() or not declared.isdecimal() or len(declared) > 12:
        raise HTTPException(400, "Invalid Content-Length")
    if int(declared) > MULTIPART_LIMIT:
        raise HTTPException(413, "Capture upload exceeds size limit")
    if not _UPLOADS.acquire(blocking=False):
        raise HTTPException(429, "Capture intake busy")
    path = None
    seen = 0
    overflow = False
    receive = request._receive

    async def bounded_receive():
        nonlocal seen, overflow
        message = await receive()
        if message["type"] == "http.request":
            seen += len(message.get("body", b""))
            if seen > MULTIPART_LIMIT:
                overflow = True
                # Starlette may wrap this as a generic parser error; translate
                # it below to the explicit upload-limit status.
                raise HTTPException(413, "Capture multipart exceeds size limit")
        return message

    request._receive = bounded_receive
    try:
        async with request.form(max_files=1, max_fields=2, max_part_size=4096) as form:
            if set(form.keys()) - {"file", "authorized", "projectId"} or any(len(form.getlist(k)) != 1 for k in form.keys()):
                raise HTTPException(400, "Unexpected or duplicate capture intake field")
            upload = form.get("file")
            if not isinstance(upload, UploadFile):
                raise HTTPException(422, "Select one PCAP or PCAPNG capture")
            if form.get("authorized") != "true":
                raise HTTPException(403, "Confirm authorization to analyze this capture")
            project = form.get("projectId")
            if project is not None and not isinstance(project, str):
                raise HTTPException(400, "Invalid project")
            validate_project(project)
            path = stage_path()
            with path.open("wb") as file:
                await bounded_upload(upload, file, MAX_CAPTURE)
            return await run_in_threadpool(archive_capture, path, upload.filename, "offline-upload")
    except Exception:
        if overflow:
            raise HTTPException(413, "Capture multipart exceeds size limit")
        raise
    finally:
        request._receive = receive
        if path is not None:
            path.unlink(missing_ok=True)
        _UPLOADS.release()


@router.get("/captures")
def captures(offset: int = Query(default=0, ge=0, le=1000), limit: int = Query(default=25, ge=1, le=50)):
    return list_captures(offset, limit)


@router.get("/captures/{capture_id}")
def capture(capture_id: str):
    return read_capture(capture_id)


@router.get("/captures/{capture_id}/frames")
def frames(capture_id: str, offset: int = Query(default=0, ge=0, le=100000),
           limit: int = Query(default=50, ge=1, le=100)):
    return capture_frames(capture_id, offset, limit)


@router.get("/captures/{capture_id}/identity/{frame_number}/{side}")
def endpoint_identity(capture_id: str, frame_number: int, side: Literal["source","destination"]):
    return capture_identity(capture_id,frame_number,side)


@router.get("/captures/{capture_id}/history")
def history(capture_id: str):
    return capture_history(capture_id)


@router.get("/captures/{capture_id}/traffic")
def traffic(capture_id: str):
    return capture_traffic(capture_id)


@router.get("/captures/{capture_id}/download")
def original(capture_id: str):
    record, raw = download_capture(capture_id)
    extension = record["artifact"]["format"]
    return Response(raw, media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="netfusion-{capture_id}.{extension}"',
                             "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@router.get("/interfaces")
def interfaces():
    return list_interfaces()


class LiveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    interface_id: Annotated[str, Field(pattern="^[0-9a-f]{24}$")]
    duration_seconds: Annotated[StrictInt, Field(ge=1, le=MAX_DURATION)] | None = None
    port: Annotated[StrictInt, Field(ge=1, le=65535)] | None = None
    protocol: Literal["any","tcp","udp","icmp"] = "any"
    max_size_mib: Annotated[StrictInt, Field(ge=1,le=MAX_SIZE_MIB)] = DEFAULT_SIZE_MIB
    authorization_confirmed: StrictBool


@router.post("/live/start", status_code=202)
def collect(request: LiveRequest):
    return start_live(request.interface_id, request.duration_seconds, request.port, request.authorization_confirmed, request.protocol, request.max_size_mib)


@router.get("/live")
def sessions(offset: int = Query(default=0, ge=0, le=1000), limit: int = Query(default=25, ge=1, le=50)):
    return list_sessions(offset, limit)


@router.get("/live/{session_id}")
def session(session_id: str):
    return get_session(session_id)


@router.get("/live/{session_id}/frames")
def live_frames(session_id: str, offset: int=Query(default=0,ge=0,le=100_000_000),limit: int=Query(default=50,ge=1,le=100)):
    return session_frames(session_id,offset,limit)


@router.post("/live/{session_id}/stop")
async def stop(session_id: str, request: Request):
    async for chunk in request.stream():
        if chunk: raise HTTPException(400,"Stop request must not contain data")
    return await run_in_threadpool(stop_live,session_id)


@router.post("/live/{session_id}/cancel")
async def cancel(session_id: str, request: Request):
    async for chunk in request.stream():
        if chunk:
            raise HTTPException(400, "Cancel request must not contain data")
    return await run_in_threadpool(cancel_live, session_id)


router.add_event_handler("shutdown", shutdown_live)
