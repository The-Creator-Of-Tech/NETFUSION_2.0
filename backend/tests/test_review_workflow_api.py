"""Actual boundary, signed evidence bytes, task lifecycle and restart acceptance."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from core.access import install_boundary
from api.evidence.compare_router import router as evidence_router
from api.review_workflow.router import router
from tests.golden_pcap import main as build_fixture

OWNER = "11111111-1111-4111-8111-111111111111"
PROJECT = "22222222-2222-4222-8222-222222222222"
OTHER = "33333333-3333-4333-8333-333333333333"
TOKEN = "local-fixture-token-no-production-0123456789"
PREFIX = "/review-workflow"

def fresh_app():
    app = FastAPI()
    install_boundary(app)
    app.include_router(evidence_router)
    app.include_router(router)
    return app

@pytest.fixture
def api(monkeypatch,tmp_path):
    data = tmp_path / "data"
    for k,v in {"NETFUSION_DATA_DIR": str(data), "NETFUSION_OWNER_ID": OWNER, "NETFUSION_PROJECT_ID": PROJECT,
                "NETFUSION_SERVICE_TOKEN": TOKEN,"NETFUSION_EVIDENCE_KEY":"isolated-test-evidence-key-0123456789"}.items():
        monkeypatch.setenv(k,v)
    fixtures = tmp_path / "fixtures"
    build_fixture(fixtures)
    client = TestClient(fresh_app())
    headers = {"Authorization": "Bearer "+TOKEN,"X-NetFusion-User":OWNER,"X-NetFusion-Project":PROJECT,"X-NetFusion-Role":"OWNER"}
    res = client.post("/evidence/compare",headers=headers,files={name: (name+".pcap",(fixtures/(name+".pcap")).read_bytes(),"application/octet-stream") for name in ("baseline","current")})
    assert res.status_code == 200, res.text
    return client,headers,res.json()["comparison_id"],data

def checked(response):
    assert response.status_code == 200, response.text
    return response.json()

def draft(c,h):
    return checked(c.post(PREFIX+"/playbooks",headers=h,json={"title":"Investigate new responder","steps":["Review source frames","Document human conclusion"]}))

def approve(c,h,p):
    read = checked(c.get(PREFIX+"/playbooks",headers=h))["playbooks"][0]
    return checked(c.post(PREFIX+"/playbooks/"+p["id"]+"/approve",headers=h,json={"revision":p["revision"],"digest":read["digest"]}))

def rule(c,h,minimum=1):
    return checked(c.post(PREFIX+"/rules",headers=h,json={"title":"New responder observed","kind":"new_service","minimum":minimum}))

def configure(c,h,p,r):
    return checked(c.post(PREFIX+"/automations",headers=h,json={"title":"Manual review queue","playbook_id":p["id"],"revision":p["revision"],"rule_id":r["id"]}))

def create_run(c,h,cid):
    p = approve(c,h,draft(c,h)); r = rule(c,h); a = configure(c,h,p,r)
    run = checked(c.post(PREFIX+"/automations/"+a["id"]+"/run",headers=h,json={"comparison_id":cid}))
    return p,r,a,run

def test_real_evidence_rule_task_lifecycle_and_process_persistence(api):
    c,h,cid,data = api
    p = draft(c,h); r = rule(c,h)
    config = {"title":"Queue","playbook_id":p["id"],"revision":p["revision"],"rule_id":r["id"]}
    assert c.post(PREFIX+"/automations",headers=h,json=config).status_code == 409
    approved = approve(c,h,p)
    assert approved["approval"]["actor"] == OWNER
    preview = checked(c.post(PREFIX+"/rules/evaluate",headers=h,json={"rule_id":r["id"],"comparison_id":cid}))
    assert preview["matched"] and preview["observed_count"] == 1
    assert preview["matching_findings"][0]["evidence"][0]["frame_numbers"] == [6,7,8]
    assert preview["compromised"] == "unknown"
    # Preview is read-only, not an execution or synthetic status row.
    assert checked(c.get(PREFIX+"/dashboard",headers=h))["executions"] == 0
    a = checked(c.post(PREFIX+"/automations",headers=h,json=config))
    endpoint = PREFIX+"/automations/"+a["id"]+"/run"
    run = checked(c.post(endpoint,headers=h,json={"comparison_id":cid}))
    assert run["status"] == "PENDING" and not run["reused"]
    assert [t["status"] for t in run["tasks"]] == ["PENDING","PENDING"]
    duplicate = checked(c.post(endpoint,headers=h,json={"comparison_id":cid}))
    assert duplicate["id"] == run["id"] and duplicate["reused"]
    url = PREFIX+"/executions/"+run["id"]
    assert c.post(url+"/tasks/2",headers=h,json={"action":"start"}).status_code == 409
    assert c.post(url+"/tasks/1",headers=h,json={"action":"complete","note":"not started"}).status_code == 409
    assert checked(c.post(url+"/tasks/1",headers=h,json={"action":"start"}))["status"] == "IN_PROGRESS"
    assert c.post(url+"/tasks/1",headers=h,json={"action":"complete","note":"  "}).status_code == 422
    assert checked(c.post(url+"/tasks/1",headers=h,json={"action":"complete","note":"Observed frames 6–8"}))["status"] == "IN_PROGRESS"
    checked(c.post(url+"/tasks/2",headers=h,json={"action":"start"}))
    assert checked(c.post(url+"/tasks/2",headers=h,json={"action":"complete","note":"Service needs review; no execution"}))["status"] == "COMPLETED"
    detail = checked(c.get(url,headers=h))
    viewer = h|{"X-NetFusion-Role":"VIEWER"}
    assert checked(c.get(url,headers=viewer)) == detail
    assert c.post(url+"/cancel",headers=viewer,json={"note":"viewer"}).status_code == 403
    assert [e["kind"] for e in detail["events"]] == ["internal_tasks_created","task_start","task_complete","task_start","task_complete"]
    assert all(e["actor"] == OWNER and e["project"] == PROJECT for e in detail["events"])
    assert detail["preview"] == preview
    # New process constructs an independent app and request context; reads the
    # retained SQLite file and re-verifies both source capture artifacts.
    result = subprocess.run([sys.executable,"-m","tests.review_workflow_reopen_probe",url],
        cwd=Path(__file__).resolve().parents[1],check=True,capture_output=True,text=True)
    assert json.loads(result.stdout) == detail
    assert checked(c.get(PREFIX+"/dashboard",headers=h))["execution_status"]["COMPLETED"] == 1

def test_scope_role_input_validation_and_stale_revision(api):
    c,h,cid,data = api
    assert c.get(PREFIX+"/dashboard").status_code == 401
    assert c.get(PREFIX+"/dashboard",headers=h|{"X-NetFusion-Project":OTHER}).status_code == 403
    assert c.get(PREFIX+"/dashboard",headers=h|{"X-NetFusion-User":OTHER}).status_code == 403
    viewer = h|{"X-NetFusion-Role":"VIEWER"}
    assert c.get(PREFIX+"/dashboard",headers=viewer).status_code == 200
    assert c.post(PREFIX+"/playbooks",headers=viewer,json={"title":"x","steps":["Review"]}).status_code == 403
    assert c.post(PREFIX+"/playbooks",headers=h,json={"title":"x","steps":["Review"],"command":"forbidden"}).status_code == 422
    assert c.post(PREFIX+"/playbooks",headers=h,json={"title":"x","steps":["Review"],"project_id":OTHER}).status_code == 403
    assert c.post(PREFIX+"/rules",headers=h,json={"title":"x","kind":"shell","minimum":1}).status_code == 422
    p = draft(c,h); r = rule(c,h)
    current = checked(c.get(PREFIX+"/playbooks",headers=h))["playbooks"][0]
    data = {"revision":1,"digest":current["digest"]}
    assert c.post(PREFIX+"/playbooks/"+p["id"]+"/approve",headers=h|{"X-NetFusion-Role":"ANALYST"},json=data).status_code == 403
    assert c.post(PREFIX+"/playbooks/"+p["id"]+"/approve",headers=h,json=data|{"digest":"a"*64}).status_code == 409
    p = approve(c,h,p); a = configure(c,h,p,r)
    path = PREFIX+"/playbooks/"+p["id"]
    edited = checked(c.put(path,headers=h,json={"revision":1,"title":"Edited","steps":["New review"]}))
    assert edited["revision"] == 2 and edited["approval"] is None
    assert c.post(path+"/approve",headers=h,json=data).status_code == 409
    assert c.post(PREFIX+"/automations/"+a["id"]+"/run",headers=h,json={"comparison_id":cid}).status_code == 409
    assert c.post(PREFIX+"/rules/evaluate",headers=h,json={"rule_id":r["id"],"comparison_id":"0"*64}).status_code == 404
    assert checked(c.get(PREFIX+"/dashboard",headers=h))["executions"] == 0
    # A different configured project cannot see previous state even with same
    # credentials, because state is separately keyed by server-verified scope.
    import os
    os.environ["NETFUSION_PROJECT_ID"] = OTHER
    try:
        other_h = h|{"X-NetFusion-Project":OTHER}
        assert checked(c.get(PREFIX+"/playbooks",headers=other_h))["playbooks"] == []
        assert c.post(PREFIX+"/rules/evaluate",headers=other_h,json={"rule_id":r["id"],"comparison_id":cid}).status_code == 404
    finally:
        os.environ["NETFUSION_PROJECT_ID"] = PROJECT

def test_tampered_evidence_state_and_nonmatch_fail_closed(api):
    c,h,cid,data = api
    p = approve(c,h,draft(c,h)); r = rule(c,h,2); a = configure(c,h,p,r)
    endpoint = PREFIX+"/automations/"+a["id"]+"/run"
    assert not checked(c.post(PREFIX+"/rules/evaluate",headers=h,json={"rule_id":r["id"],"comparison_id":cid}))["matched"]
    assert c.post(endpoint,headers=h,json={"comparison_id":cid}).status_code == 409
    assert checked(c.get(PREFIX+"/dashboard",headers=h))["executions"] == 0
    r = rule(c,h); a = configure(c,h,p,r)
    signed = next(data.glob("evidence/*/comparisons/"+cid+".json")); signed_saved = signed.read_bytes()
    changed = json.loads(signed_saved); changed["findings"][0]["kind"] = "new_dns_resolution"
    signed.write_text(json.dumps(changed))
    assert c.post(PREFIX+"/rules/evaluate",headers=h,json={"rule_id":r["id"],"comparison_id":cid}).status_code == 409
    signed.write_bytes(signed_saved)
    original = next(data.glob("evidence/*/artifacts/*.pcap")); saved = original.read_bytes()
    original.write_bytes(saved+b"modified")
    assert c.post(PREFIX+"/rules/evaluate",headers=h,json={"rule_id":r["id"],"comparison_id":cid}).status_code == 409
    assert c.post(PREFIX+"/automations/"+a["id"]+"/run",headers=h,json={"comparison_id":cid}).status_code == 409
    original.write_bytes(saved)
    run = checked(c.post(PREFIX+"/automations/"+a["id"]+"/run",headers=h,json={"comparison_id":cid}))
    url = PREFIX+"/executions/"+run["id"]
    original.write_bytes(saved+b"modified")
    assert c.get(url,headers=h).status_code == 409
    assert c.post(url+"/tasks/1",headers=h,json={"action":"start"}).status_code == 409
    original.write_bytes(saved)
    db = next(data.glob("review_workflow/*/workflow.sqlite3"))
    con = sqlite3.connect(db)
    try:
        payload = json.loads(con.execute("SELECT payload FROM state").fetchone()[0])
        payload["executions"][run["id"]]["status"] = "COMPLETED"
        con.execute("UPDATE state SET payload=?",(json.dumps(payload),));con.commit()
    finally:
        con.close()
    assert c.get(url,headers=h).status_code == 409
    assert c.post(url+"/tasks/1",headers=h,json={"action":"start"}).status_code == 409

def test_concurrent_runs_are_idempotent_and_cancellation_is_real(api):
    c,h,cid,data = api
    p = approve(c,h,draft(c,h));r=rule(c,h);a=configure(c,h,p,r)
    endpoint=PREFIX+"/automations/"+a["id"]+"/run"
    def submit(_): return checked(c.post(endpoint,headers=h,json={"comparison_id":cid}))
    with ThreadPoolExecutor(max_workers=4) as pool: results=list(pool.map(submit,range(8)))
    assert len({r["id"] for r in results})==1 and sum(not r["reused"] for r in results)==1
    url=PREFIX+"/executions/"+results[0]["id"]
    checked(c.post(url+"/tasks/1",headers=h,json={"action":"start"}))
    cancelled=checked(c.post(url+"/cancel",headers=h,json={"note":"Pause investigation"}))
    assert cancelled["status"]=="CANCELLED" and all(t["status"]=="CANCELLED" for t in cancelled["tasks"])
    assert c.post(url+"/tasks/1",headers=h,json={"action":"complete","note":"no"}).status_code==409
    assert checked(c.get(url,headers=h))["events"][-1]["kind"]=="execution_cancelled"
