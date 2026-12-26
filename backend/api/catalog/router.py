"""Explicit local catalog routes; the legacy intelligence API remains retired."""
import re
import threading
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request, Response
from starlette.concurrency import run_in_threadpool
from core.access import current_scope

from . import store
from .normalize import SOURCES, KINDS

router = APIRouter(prefix="/catalog", tags=["Reviewed local catalog"])
_slots = threading.BoundedSemaphore(1)


@router.post("/import/{source}")
async def import_catalog(source: str, request: Request, sha256: str = Query(min_length=64, max_length=64),
                         acquired_at: str = Query(min_length=20, max_length=40),
                         reviewed: Literal["yes"] = Query(), release: str | None = Query(default=None, max_length=20)):
    if source not in SOURCES:
        raise HTTPException(404, "Unknown catalog profile")
    if current_scope().role == "VIEWER":
        raise HTTPException(403, "Viewer cannot import")
    allowed_query = {"sha256", "acquired_at", "reviewed"}
    if source == "mitre-enterprise":
        allowed_query.add("release")
    if any(k not in allowed_query or len(request.query_params.getlist(k)) != 1
           for k in request.query_params.keys()):
        raise HTTPException(400, "Unexpected or duplicate catalog import query parameter")
    if not re.fullmatch(r"[a-f0-9]{64}", sha256) or (source != "mitre-enterprise" and release is not None):
        raise HTTPException(422, "Invalid profile parameters")
    if request.headers.get("content-type", "").lower() != "application/octet-stream":
        raise HTTPException(415, "Catalog import requires raw local file bytes")
    declared = request.headers.get("content-length")
    if declared is None:
        raise HTTPException(411, "Content-Length required")
    if not re.fullmatch(r"\d{1,10}", declared):
        raise HTTPException(400, "Invalid Content-Length")
    count = int(declared)
    if count <= 0 or count > store.MAX_SOURCE_BYTES:
        raise HTTPException(413, "Local import exceeds allowed size or is empty")
    if not _slots.acquire(blocking=False):
        raise HTTPException(429, "Catalog import busy; retry when current import finishes")
    try:
        out = bytearray()
        async for chunk in request.stream():
            if len(out) + len(chunk) > store.MAX_SOURCE_BYTES or len(out) + len(chunk) > count:
                raise HTTPException(413, "Catalog body exceeds declared or permitted size")
            out.extend(chunk)
        if len(out) != count:
            raise HTTPException(400, "Incomplete catalog upload")
        return await run_in_threadpool(store.ingest, source, bytes(out), sha256, acquired_at, release)
    finally:
        _slots.release()


@router.get("/datasets")
def list_datasets():
    return store.datasets()


@router.get("/datasets/{dataset_id}/source")
def get_source(dataset_id: str):
    raw, digest, source = store.source_bytes(dataset_id)
    return Response(raw, media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="{source}-{digest}.json"',
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@router.get("/search")
def typed_search(kind: str | None = Query(default=None), q: str = Query(default="", max_length=200),
                 offset: int = Query(default=0, ge=0, le=450000), limit: int = Query(default=25, ge=1, le=50)):
    if kind is not None and kind not in KINDS:
        raise HTTPException(422, "Unsupported record kind")
    return store.search(kind, q.strip(), offset, limit)


@router.get("/graph")
def graph(q: str = Query(default="", max_length=200), offset: int = Query(default=0, ge=0, le=400000),
          limit: int = Query(default=20, ge=1, le=30)):
    return store.graph(q.strip(), offset, limit)


# Explicit category routes, not an arbitrary proxy.
_categories = {"cve": "cve", "mitre": "technique", "actors": "actor", "campaigns": "campaign", "ioc": "ioc"}


def _list_endpoint(kind):
    def list_records(q: str = Query(default="", max_length=200), offset: int = Query(default=0, ge=0, le=150000),
                     limit: int = Query(default=25, ge=1, le=50)):
        return store.search(kind, q.strip(), offset, limit)
    return list_records


def _detail_endpoint(kind):
    def get_record(record_id: str):
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,200}", record_id):
            raise HTTPException(404, "Record not found")
        return store.detail(kind, record_id)
    return get_record


for route_name, kind in _categories.items():
    router.add_api_route("/" + route_name, _list_endpoint(kind), methods=["GET"], name="catalog_" + route_name)
    router.add_api_route("/" + route_name + "/{record_id}", _detail_endpoint(kind), methods=["GET"],
                         name="catalog_" + route_name + "_detail")
