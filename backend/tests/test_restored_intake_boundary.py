"""New intake exceptions must not widen legacy/private request boundaries."""
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
import pytest
from core import access

OWNER = "11111111-1111-4111-8111-111111111111"
PROJECT = "22222222-2222-4222-8222-222222222222"
TOKEN = "fixture-only-secret-non-production-000000"
CAPTURE = "/capture-workbench/import"
CATALOG = "/catalog/import/nvd-cve"

@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("NETFUSION_OWNER_ID", OWNER)
    monkeypatch.setenv("NETFUSION_PROJECT_ID", PROJECT)
    monkeypatch.setenv("NETFUSION_SERVICE_TOKEN", TOKEN)
    monkeypatch.setattr(access, "MAX_JSON", 16)
    monkeypatch.setattr(access, "MAX_CAPTURE_WORKBENCH_MULTIPART", 64)
    monkeypatch.setattr(access, "MAX_CATALOG_IMPORT", 64)
    app = FastAPI()
    access.install_boundary(app)
    async def receive(request: Request):
        return {"size": len(await request.body())}
    for path in (CAPTURE, CATALOG, "/catalog/import/unknown", "/other"):
        app.post(path)(receive)
    return TestClient(app)

@pytest.fixture
def headers():
    return {"Authorization": "Bearer " + TOKEN, "X-NetFusion-User": OWNER,
            "X-NetFusion-Project": PROJECT, "X-NetFusion-Role": "OWNER"}

@pytest.mark.parametrize("path,ctype",[(CAPTURE,"multipart/form-data; boundary=fixture"),(CATALOG,"application/octet-stream")])
def test_exact_intake_bounds_and_auth(client, headers, path, ctype):
    hdr={**headers,"Content-Type":ctype}
    assert client.post(path, content=b"x"*32, headers=hdr).json()=={"size":32}
    assert client.post(path, content=b"x"*65, headers=hdr).status_code==413
    # Advertised length is not trusted. A lying sender cannot spool beyond it.
    assert client.post(path, content=b"x"*32, headers={**hdr,"Content-Length":"8"}).status_code==413
    assert client.post(path, content=b"x"*32, headers={**hdr,"X-NetFusion-Role":"VIEWER"}).status_code==403
    assert client.post(path, content=b"x"*32, headers={"Content-Type":ctype}).status_code==401
    assert client.post(path, content=b"x", headers={**headers,"Content-Type":"text/plain"}).status_code==415
    # Invalid requests must release admission slots for later work.
    assert client.post(path, content=b"x"*32, headers=hdr).status_code==200

def test_no_unknown_catalog_exemption_or_legacy_unlock(client,headers):
    hdr={**headers,"Content-Type":"application/octet-stream"}
    assert client.post("/catalog/import/unknown",content=b"x"*32,headers=hdr).status_code==413
    assert client.post("/other",content=b"x"*32,headers=hdr).status_code==413
    assert client.post("/pcap/packet-details",content=b"a",headers=hdr).status_code==410
    assert client.post("/api/v2/workflow/playbooks/old/execute",content=b"a",headers=hdr).status_code==501
