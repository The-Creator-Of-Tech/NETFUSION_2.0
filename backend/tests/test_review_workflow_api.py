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


def test_rejected_initial_write_does_not_poison_project(api):
    c,h,cid,data = api
    # Fixture seeds evidence only, not the independent review-workflow DB.
    assert not list(data.glob("review_workflow/*/workflow.sqlite3"))
    assert c.get(PREFIX+"/dashboard",headers=h).status_code == 200
    assert not list(data.glob("review_workflow/*/workflow.sqlite3"))
    # The first write starts a transaction but cannot resolve this playbook.
    # Earlier behavior rolled back the table creation and left a zero-byte DB.
    invalid = c.post(PREFIX+"/playbooks/"+"a"*32+"/approve",headers=h,json={"revision":1,"digest":"b"*64})
    assert invalid.status_code == 404
    assert checked(c.get(PREFIX+"/dashboard",headers=h))["playbooks"] == 0
    assert c.post(PREFIX+"/playbooks",headers=h,json={"title":" ","steps":["Review"]}).status_code == 422
    saved = draft(c,h)
    result = subprocess.run([sys.executable,"-c",
        "import sys,json; from tests.test_review_workflow_api import fresh_app; from fastapi.testclient import TestClient; "
        "r=TestClient(fresh_app()).get(sys.argv[1],headers=json.loads(sys.argv[2])); assert r.status_code==200,r.text; print(json.dumps(r.json()))",
        PREFIX+"/playbooks",json.dumps(h)],cwd=Path(__file__).resolve().parents[1],check=True,capture_output=True,text=True)
    assert json.loads(result.stdout)["playbooks"][0]["id"] == saved["id"]
    assert not list(data.glob("review_workflow/*/.workflow-init-*"))


def test_existing_empty_or_corrupt_state_is_never_silently_reset(api):
    c,h,cid,data = api
    path = data/"review_workflow"/PROJECT/"workflow.sqlite3"
    path.parent.mkdir(parents=True,exist_ok=True)
    for content in (b"",b"known-invalid-database"):
        path.write_bytes(content)
        assert c.get(PREFIX+"/dashboard",headers=h).status_code == 409
        assert c.post(PREFIX+"/playbooks",headers=h,json={"title":"new","steps":["Review"]}).status_code == 409
        assert path.read_bytes() == content


def test_first_writes_in_independent_processes_never_replace_state(api):
    import time
    c,h,cid,data = api
    assert not list(data.glob("review_workflow/*/workflow.sqlite3"))
    backend = Path(__file__).resolve().parents[1]
    barrier = data/"first-writers-go"
    code = """
import json,sys,time
from pathlib import Path
from tests.test_review_workflow_api import fresh_app
from fastapi.testclient import TestClient
ready,go,title,h = sys.argv[1:]
client = TestClient(fresh_app())
Path(ready).touch()
deadline = time.monotonic()+30
while not Path(go).exists():
    assert time.monotonic()<deadline
    time.sleep(.02)
response=client.post("/review-workflow/playbooks",headers=json.loads(h),json={"title":title,"steps":["Review evidence"]})
assert response.status_code==200,response.text
print(json.dumps(response.json()))
"""
    workers = [subprocess.Popen([sys.executable,"-c",code,str(data/f"ready-{i}"),str(barrier),f"concurrent-{i}",json.dumps(h)],
                                cwd=backend,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
               for i in range(3)]
    try:
        deadline = time.monotonic()+30
        while not all((data/f"ready-{i}").exists() for i in range(len(workers))):
            assert all(p.poll() is None for p in workers)
            assert time.monotonic()<deadline
            time.sleep(.02)
        barrier.touch()
        saved=[]
        for p in workers:
            stdout,stderr=p.communicate(timeout=30)
            assert p.returncode==0,stderr
            saved.append(json.loads(stdout)["id"])
    finally:
        for p in workers:
            if p.poll() is None:
                p.kill();p.wait(timeout=5)
    assert len(set(saved)) == len(workers)
    actual=checked(c.get(PREFIX+"/playbooks",headers=h))["playbooks"]
    assert {row["id"] for row in actual} == set(saved)
    overview=checked(c.get(PREFIX+"/dashboard",headers=h))
    assert overview["playbooks"]==3
    assert {e["seq"] for e in overview["recent_events"]}=={1,2,3}
    assert not list(data.glob("review_workflow/*/.workflow-init-*"))


@pytest.mark.parametrize("historical",["netfusion-offline-evidence-v2","netfusion-offline-evidence-v3"])
def test_archived_decoder_cannot_start_new_review_but_history_survives(api,monkeypatch,historical):
    from services import offline_evidence as decoder, review_workflow as workflow
    c,h,cid,data = api
    current = checked(c.get("/evidence/compare/"+cid,headers=h))
    captures = {name:(name+".pcap",(data/"evidence"/PROJECT/"artifacts"/(current[name]["sha256"]+".pcap")).read_bytes(),"application/octet-stream") for name in ("baseline","current")}
    # Generate a signed archive via the same actual ingestion pipeline as a
    # previous release, and a retained execution from that release. Only
    # the engine identity is overridden for this historical fixture.
    with monkeypatch.context() as past:
        past.setattr(decoder,"VERSION",historical)
        if hasattr(decoder,"NULL_VERSION"):
            past.setattr(decoder,"NULL_VERSION",historical)
        past.setattr(workflow,"VERSION",historical)
        archived=checked(c.post("/evidence/compare",headers=h,files=captures))
        old_id=archived["comparison_id"]
        assert archived["engine_version"]==historical
        p,r,a,run=create_run(c,h,old_id)
        execution_url=PREFIX+"/executions/"+run["id"]
        assert checked(c.get(execution_url,headers=h))["current_engine_version"]==historical
    upgraded="netfusion-offline-evidence-v4"
    monkeypatch.setattr(workflow,"VERSION",upgraded)
    assert checked(c.get(PREFIX+"/evidence",headers=h))["required_engine_version"]==upgraded
    preview=c.post(PREFIX+"/rules/evaluate",headers=h,json={"rule_id":r["id"],"comparison_id":old_id})
    assert preview.status_code==409 and "re-import" in preview.json()["detail"]
    execution=c.post(PREFIX+"/automations/"+a["id"]+"/run",headers=h,json={"comparison_id":old_id})
    assert execution.status_code==409
    assert checked(c.get(PREFIX+"/dashboard",headers=h))["executions"]==1
    history=checked(c.get(execution_url,headers=h))
    assert history["preview"]["engine_version"]==historical
    assert history["current_engine_version"]==upgraded
    assert history["status"]=="PENDING"
    assert checked(c.post(execution_url+"/cancel",headers=h,json={"note":"Re-import on current decoder"}))["status"]=="CANCELLED"
    assert checked(c.get("/evidence/compare/"+old_id,headers=h))==archived


def test_corrupt_evidence_can_cancel_existing_open_execution(api):
    c,h,cid,data=api
    p,r,a,run=create_run(c,h,cid)
    url=PREFIX+"/executions/"+run["id"]
    original=next(data.glob("evidence/*/artifacts/*.pcap"))
    original.write_bytes(original.read_bytes()+b"modified")
    assert c.get(url,headers=h).status_code==409
    assert c.post(url+"/tasks/1",headers=h,json={"action":"start"}).status_code==409
    viewer=h|{"X-NetFusion-Role":"VIEWER"}
    assert c.post(url+"/cancel",headers=viewer,json={"note":"source unavailable"}).status_code==403
    cancelled=checked(c.post(url+"/cancel",headers=h,json={"note":"source unavailable"}))
    assert cancelled["status"]=="CANCELLED"
    summaries=checked(c.get(PREFIX+"/executions",headers=h))["executions"]
    assert summaries[0]["id"]==run["id"] and summaries[0]["status"]=="CANCELLED"
    assert c.get(url,headers=h).status_code==409
