"""Local regression checks: no external providers, scans or real DB required."""
import uuid
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
OWNER = "11111111-1111-4111-8111-111111111111"
PROJECT = "22222222-2222-4222-8222-222222222222"
OTHER = "33333333-3333-4333-8333-333333333333"
TOKEN = "unit-test-placeholder-not-a-real-token-012345"
@pytest.fixture
def client(monkeypatch,tmp_path):
    for name,value in {
        "NETFUSION_OWNER_ID":OWNER, "NETFUSION_PROJECT_ID":PROJECT,
        "NETFUSION_SERVICE_TOKEN":TOKEN,"NETFUSION_ALLOW_EXTERNAL_AI":"0",
        "NETFUSION_ALLOWED_CIDRS":"","NETFUSION_ENABLE_LIVE_CAPTURE":"0",
        "NETFUSION_DATA_DIR":str(tmp_path),
    }.items(): monkeypatch.setenv(name,value)
    import main
    return TestClient(main.app)
@pytest.fixture
def headers():
    return {"Authorization":f"Bearer {TOKEN}","X-NetFusion-User":OWNER,"X-NetFusion-Project":PROJECT,"X-NetFusion-Role":"OWNER"}
def test_health_and_auth(client,headers):
    assert client.get("/health/liveness").status_code==200
    assert client.get("/").status_code==401
    assert client.get("/",headers=headers).status_code==200
def test_cross_project_is_denied(client,headers):
    assert client.get(f"/capture/session/{OTHER}",headers=headers).status_code==403
    assert client.post("/report/executive",headers=headers,json={"projectId":OTHER}).status_code==403
def test_viewer_readonly(client,headers):
    headers["X-NetFusion-Role"]="VIEWER"
    assert client.post("/report/executive",headers=headers,json={}).status_code==403
def test_no_fake_report(client,headers):
    result=client.post("/report/executive",headers=headers,json={})
    assert result.status_code==200
    report=result.json()
    assert report["verified"] is False and report["risk"]=="undetermined"
    assert "Unknown" in report["report"] and "1250" not in report["report"] and "192.168.1.14" not in report["report"]
def test_no_ai_or_automated_execution(client,headers):
    assert client.post("/ai/detective",headers=headers,json={"question":"test"}).status_code==503
    assert client.post("/api/v2/workflow/playbooks/test/execute",headers=headers,json={}).status_code==501
def test_scanning_and_live_capture_disabled(client,headers):
    assert client.post("/scan",headers=headers,json={"target":"127.0.0.1"}).status_code==403
    assert client.post("/capture/start?interface_id=test",headers=headers).status_code==403
def test_invalid_capture_rejected(client,headers):
    result=client.post("/pcap/analyze",headers=headers,data={"projectId":PROJECT},files={"file":("invalid.pcap",b"not pcap","application/octet-stream")})
    assert result.status_code==415
def test_untrusted_session_cannot_be_published(client,headers):
    result=client.post(f"/capture/session/{PROJECT}",headers=headers,json={"packetCount":10000})
    assert result.status_code==405
def test_valid_capture_retained_with_mock_parser(client,headers,monkeypatch,tmp_path):
    import main
    # Only the parser is mocked. No real traffic; storage and route are genuine.
    monkeypatch.setattr(main,"analyze_pcap_file",lambda path:{"total_packets":1,"packets":[],"protocols":{},"evidencePath":Path(path).name})
    monkeypatch.setattr(main.session_repository,"persist_session_to_prisma",lambda *_:None)
    monkeypatch.setattr(main.capture_repository,"persist_investigation_to_prisma",lambda *_:None)
    result=client.post("/pcap/analyze",headers=headers,data={"projectId":PROJECT},files={"file":("fixture.pcap",b"\xd4\xc3\xb2\xa1"+b"\x00"*20,"application/octet-stream")})
    assert result.status_code==200
    assert result.json()["persistence"]["archiveDatabaseSaved"] is False
    assert len(list((tmp_path/"captures"/PROJECT).glob("*.pcapng")))==1
    read=client.get(f"/capture/session/{PROJECT}",headers=headers)
    assert read.status_code==200 and read.json()["packetCount"]==1


def test_html_report_escapes_markup_and_never_invents_observations(client,headers):
    markup='<img src="https://example.invalid/fixture-image">'
    result=client.post("/report/generate",headers=headers,json={"summary":markup,"filename":markup})
    assert result.status_code==200
    html=result.json()["html"]
    assert "<img src=" not in html and "&lt;img" in html
    assert "Encrypted Traffic Detected" not in html
    assert "Multiple Devices on the Network" not in html
    assert "Multicast traffic detected." not in html
    assert "reputation remains unknown" in html

def test_pdf_accepts_only_text_not_image_markup(client,headers):
    marker='<img src="https://example.invalid/fixture-image">'
    result=client.post("/report/pdf",headers=headers,json={"summary":marker})
    assert result.status_code==200 and result.content.startswith(b"%PDF")


def test_legacy_unverified_routes_are_unavailable(client,headers):
    for path in ("/reasoning/query","/reasoning/attack-chain","/reasoning/recommendations","/correlation/analyze","/pcap/packet-details","/pcap/follow-stream","/pcap/iocs","/mitre/map","/ai/investigate","/ai/attack-story","/ai/investigation-plan","/ai/host-assessment"):
        result=client.post(path,headers=headers,json={})
        assert result.status_code==410, path
    for path in ("/reasoning/history","/pcap/traffic-intelligence","/pcap/http","/pcap/dns","/capture/packets","/capture/network-graph","/host/192.0.2.1/summary","/host/192.0.2.1/mitre"):
        assert client.get(path,headers=headers).status_code==410


def test_threat_reasoning_abstains_without_verified_provenance():
    from netfusion_ai.reasoning.risk import RiskEngine
    from netfusion_ai.reasoning.models import ReasoningRequest
    from netfusion_ai.reasoning.service import ATREService
    service=ATREService()
    result=service.query(ReasoningRequest(user_question="Are there any confirmed threats?",investigation_id="empty-test"))
    assert result.status=="abstained"
    assert result.evidence==[] and result.hypotheses==[] and result.recommendations==[]
    assert result.risk_assessment.status=="unknown"
    assert result.risk_assessment.weighted_total_score is None
    assert result.attack_chain.stages==[]
    assert service.memory.get_memory("empty-test") is None
    assert RiskEngine().calculate_risk([]).weighted_total_score is None


def test_offline_profile_allowlist_matches_real_registered_routes(client, headers, monkeypatch):
    import main
    from core import access
    # OpenAPI is generated in process; its HTTP endpoint remains disabled.
    # Included-router leaves are not necessarily exposed in app.routes.
    registered = {(method.upper(), path) for path, item in main.app.openapi()["paths"].items()
                  for method in item if method.upper() in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}}
    assert access.OFFLINE_ROUTES <= registered
    monkeypatch.setattr(access, "LAUNCH_PROFILE", "offline")
    monkeypatch.setattr(main, "LAUNCH_PROFILE", "offline")
    monkeypatch.setenv("NETFUSION_ENABLE_BOUNDED_CAPTURE", "1")
    monkeypatch.setenv("NETFUSION_ENABLE_LIVE_CAPTURE", "1")
    monkeypatch.setenv("NETFUSION_ALLOW_EXTERNAL_LOOKUPS", "1")
    monkeypatch.setenv("NETFUSION_ALLOW_EXTERNAL_AI", "1")
    def forbidden(*args, **kwargs):
        raise AssertionError("active action must not be dispatched")
    monkeypatch.setattr(main.packet_service, "list_interfaces", forbidden)
    assert client.get("/capture/interfaces", headers=headers).status_code == 403
    assert client.get("/capture-workbench/interfaces", headers=headers).status_code == 403
    assert client.post("/capture-workbench/live/start", headers=headers, json={}).status_code == 403
    assert client.post("/scan", headers=headers, json={}).status_code == 403
    assert client.post("/ai/detective", headers=headers, json={}).status_code == 403
    assert client.get("/ip/info", headers=headers).status_code == 403
    # Previously retained/imported source access remains usable.
    assert client.get("/telemetry/imports", headers=headers).status_code == 200
    assert client.get("/endpoint/imports", headers=headers).status_code == 200
    assert client.get("/telemetry/imports").status_code == 401

    # The actual category list/detail endpoints read only the retained catalog.
    # Empty fixture storage has no imported dataset (not an authorization error).
    for category in ("cve", "mitre", "actors", "campaigns", "ioc"):
        path = "/catalog/" + category
        result = client.get(path, headers=headers)
        assert result.status_code == 200, path
        assert result.json()["status"] == "no_dataset", path
        assert client.get(path + "/fixture-not-present", headers=headers).status_code == 404
        assert client.get(path).status_code == 401
        assert client.post(path, headers=headers, json={}).status_code == 403
    assert client.get("/catalog/unreviewed", headers=headers).status_code == 403
