"""HTTP boundary, retained evidence and review lifecycle on isolated storage."""
import hashlib
import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

OWNER="11111111-1111-4111-8111-111111111111"
PROJECT="22222222-2222-4222-8222-222222222222"
TOKEN="test-placeholder-token-telemetry-only-0123456789"
CID="1:mM85osTbbocDqDD+ySpvw/qWAkk="

@pytest.fixture
def telemetry_client(monkeypatch,tmp_path):
    for k,v in {"NETFUSION_DATA_DIR":str(tmp_path),"NETFUSION_OWNER_ID":OWNER,
                "NETFUSION_PROJECT_ID":PROJECT,"NETFUSION_SERVICE_TOKEN":TOKEN,
                "NETFUSION_EVIDENCE_KEY":"test-only-independent-canonical-key-12345"}.items():
        monkeypatch.setenv(k,v)
    from main import app
    return TestClient(app),{"Authorization":"Bearer "+TOKEN,"X-NetFusion-Project":PROJECT,"X-NetFusion-User":OWNER,"X-NetFusion-Role":"OWNER"},tmp_path

def file_data(obj, ending=b"\n"):
    return json.dumps(obj,sort_keys=True,separators=(",",":")).encode()+ending

conn={"ts":1766664000,"uid":"C001","id.orig_h":"10.10.0.10","id.orig_p":51000,"id.resp_h":"10.10.0.20","id.resp_p":8443,"proto":"tcp","conn_state":"SF","community_id":CID}
alert={"timestamp":"2025-12-25T09:20:02+00:00","event_type":"alert","flow_id":9007199254741001,"src_ip":"10.10.0.10","src_port":51000,"dest_ip":"10.10.0.20","dest_port":8443,"proto":"TCP","community_id":CID,"alert":{"signature_id":1000001,"signature":"Controlled example","severity":3,"category":"Fictional","action":"allowed"}}
from datetime import datetime,timezone
alert["timestamp"]=datetime.fromtimestamp(conn["ts"]+2,timezone.utc).isoformat()
raw_conn=file_data(conn,b"\r\n")
raw_alert=file_data(alert)

def upload(c,h,raw,source,site="site-a",sensor="sensor-a"):
    return c.post("/telemetry/import",headers=h,files={"file":("fixture.jsonl",raw,"application/json")},data={"source":source,"site_id":site,"sensor_id":sensor})

def test_http_telemetry_evidence_case(telemetry_client):
    c,h,_=telemetry_client
    assert c.get("/telemetry/imports").status_code==401
    assert upload(c,h|{"X-NetFusion-Role":"VIEWER"},raw_conn,"zeek_conn").status_code==403
    assert upload(c,h|{"X-NetFusion-Project":"33333333-3333-4333-8333-333333333333"},raw_conn,"zeek_conn").status_code==403
    assert upload(c,h,b"","zeek_conn").status_code==422
    assert upload(c,h,b"x","unsafe-type").status_code==422
    a=upload(c,h,raw_conn,"zeek_conn"); assert a.status_code==200,a.text
    b=upload(c,h,raw_alert,"suricata_eve"); assert b.status_code==200,b.text
    ids=[a.json()["import"]["id"],b.json()["import"]["id"]]
    assert upload(c,h,raw_conn,"zeek_conn").json()["duplicate"]
    assert len(c.get("/telemetry/imports",headers=h).json()["imports"])==2
    record=c.get("/telemetry/imports/"+ids[0],headers=h).json()["events"][0]
    ref=record["source_refs"][0]
    line=c.get("/telemetry/imports/"+ids[0]+"/line/1",headers=h).json()
    assert line["line_sha256"]==ref["line_sha256"]==hashlib.sha256(raw_conn).hexdigest()
    assert line["text"].encode()==raw_conn
    query=[("ids",i) for i in ids]
    case=c.get("/telemetry/correlate",headers=h,params=query)
    assert case.status_code==200,case.text
    data=case.json()
    assert data["total_alerts"]==1 and data["total_events"]==2
    assert data["alerts"][0]["correlation_status"]=="corroborated"
    assert len(data["correlations"])==1 and data["review_revision"]==0
    alert_id=data["alerts"][0]["id"]
    path="/telemetry/alerts/"+alert_id+"/review"
    request={"ids":ids,"status":"needs_investigation","note":"Review manually","expected_revision":0}
    assert c.put(path,headers=h|{"X-NetFusion-Role":"VIEWER"},json=request).status_code==403
    assert c.put(path,headers=h,json=request).json()["revision"]==1
    assert c.put(path,headers=h,json=request).status_code==409
    result=c.get("/telemetry/report",headers=h,params=query)
    assert result.status_code==200 and result.headers["content-disposition"].startswith("attachment")
    signed=result.json()
    canonical=json.dumps(signed["report"],sort_keys=True,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode()
    assert hashlib.sha256(canonical).hexdigest()==signed["sha256"]
    assert signed["report"]["correlation"]["compromised"]=="unknown"
    assert signed["report"]["latest_reviews"][alert_id]["note"]=="Review manually"
    brief=c.get("/telemetry/report",headers=h,params=query+[("format","markdown")])
    assert brief.status_code==200 and brief.headers["content-type"].startswith("text/markdown")
    assert "compromise remains unknown" in brief.text and "Review manually" in brief.text
    assert hashlib.sha256(raw_alert).hexdigest() in brief.text

def test_tamper_fails_closed(telemetry_client):
    c,h,data=telemetry_client
    first=upload(c,h,raw_conn,"zeek_conn").json()["import"]["id"]
    second=upload(c,h,raw_alert,"suricata_eve").json()["import"]["id"]
    ids=[first,second]; query=[("ids",i) for i in ids]
    result=c.get("/telemetry/correlate",headers=h,params=query).json()
    alert_id=result["alerts"][0]["id"]
    assert c.put("/telemetry/alerts/"+alert_id+"/review",headers=h,json={"ids":ids,"status":"needs_investigation","note":"Review","expected_revision":0}).status_code==200
    path=data/"telemetry"/PROJECT/"archive.sqlite3"
    with sqlite3.connect(path) as db:
        prior=db.execute("SELECT raw FROM imports WHERE id=?",(first,)).fetchone()[0]
        db.execute("UPDATE imports SET raw=? WHERE id=?",(b"tampered",first))
    assert c.get("/telemetry/imports/"+first,headers=h).status_code==409
    assert c.get("/telemetry/correlate",headers=h,params=query).status_code==409
    with sqlite3.connect(path) as db:
        db.execute("UPDATE imports SET raw=? WHERE id=?",(prior,first))
        db.execute("DELETE FROM reviews")
    assert c.get("/telemetry/correlate",headers=h,params=query).status_code==409
    assert c.get("/telemetry/report",headers=h,params=query).status_code==409

def test_case_does_not_correlate_other_site(telemetry_client):
    c,h,_=telemetry_client
    a=upload(c,h,raw_conn,"zeek_conn",site="site-b").json()["import"]["id"]
    b=upload(c,h,raw_alert,"suricata_eve").json()["import"]["id"]
    result=c.get("/telemetry/correlate",headers=h,params=[("ids",a),("ids",b)]).json()
    assert not result["correlations"] and result["alerts"][0]["correlation_status"]=="unmatched"


def test_multipart_guard_precedes_parser_and_counts_stream(telemetry_client):
    c,h,_=telemetry_client
    from core.access import MAX_TELEMETRY_MULTIPART,_telemetry_intake_slots
    ct={"content-type":"multipart/form-data; boundary=fixture"}
    # Authenticate before handling body/size.
    assert c.post("/telemetry/import",headers=ct|{"content-length":str(MAX_TELEMETRY_MULTIPART+1)},content=b"").status_code==401
    assert c.post("/telemetry/import",headers=h|ct|{"content-length":str(MAX_TELEMETRY_MULTIPART+1)},content=b"").status_code==413
    assert c.post("/telemetry/import",headers=h,json={}).status_code==415
    # Simulate an ASGI client with a mismatched declared length; real HTTP
    # servers may reject it earlier. Collector must still count actual bytes.
    body=(b"--fixture\r\nContent-Disposition: form-data; name=\"file\"; filename=\"fixture.jsonl\"\r\nContent-Type: application/json\r\n\r\n"+b"x"*(MAX_TELEMETRY_MULTIPART+1)+b"\r\n--fixture--\r\n")
    result=c.post("/telemetry/import",headers=h|ct|{"content-length":"100"},content=body)
    assert result.status_code==413,result.text
    assert _telemetry_intake_slots.acquire(blocking=False)
    assert _telemetry_intake_slots.acquire(blocking=False)
    try:
        # Invalid boundary would fail with 400 if parsed first.
        result=c.post("/telemetry/import",headers=h|ct,content=b"bad")
        assert result.status_code==429,result.text
    finally:
        _telemetry_intake_slots.release();_telemetry_intake_slots.release()
    assert upload(c,h,raw_conn,"zeek_conn").status_code==200


def test_review_snapshot_survives_concurrent_valid_commit(telemetry_client):
    import threading
    from api.evidence import telemetry_router as t
    c,h,data=telemetry_client
    a=upload(c,h,raw_conn,"zeek_conn").json()["import"]["id"]
    b=upload(c,h,raw_alert,"suricata_eve").json()["import"]["id"]
    ids=[a,b]
    result=c.get("/telemetry/correlate",headers=h,params=[("ids",i) for i in ids]).json()
    case_id=result["case_id"]; alert_id=result["alerts"][0]["id"]
    request={"ids":ids,"status":"needs_investigation","note":"first valid review","expected_revision":0}
    assert c.put("/telemetry/alerts/"+alert_id+"/review",headers=h,json=request).status_code==200
    archive=data/"telemetry"/PROJECT/"archive.sqlite3"
    with t.db() as db:
        _,history,prior=t.read_reviews(db,case_id)
    item={**history[0],"revision":2,"previous_mac":prior,"note":"second valid review"}
    body=t.canonical(item);mac=t.sign(body,"review")
    checkpoint=t.sign(t.canonical({"case_id":case_id,"revision":2,"head_mac":mac}),"head")
    staged=threading.Event();finished=threading.Event();errors=[]
    def writer():
        try:
            with sqlite3.connect(archive,timeout=5) as other:
                other.execute("BEGIN IMMEDIATE")
                other.execute("INSERT INTO reviews VALUES(?,?,?,?,?)",(case_id,alert_id,2,body,mac))
                other.execute("UPDATE heads SET revision=?,head_mac=?,commit_mac=? WHERE case_id=?",(2,mac,checkpoint,case_id))
                staged.set()
            finished.set()
        except Exception as exc:
            errors.append(exc);staged.set()
    worker=None
    try:
        with t.db() as reader:
            class Barrier:
                @property
                def in_transaction(self): return reader.in_transaction
                def execute(self,sql,args=()):
                    nonlocal worker
                    cursor=reader.execute(sql,args)
                    if "FROM reviews" in sql:
                        rows=cursor.fetchall()
                        worker=threading.Thread(target=writer)
                        worker.start()
                        assert staged.wait(timeout=3)
                        assert not errors
                        class Rows:
                            def fetchall(self): return rows
                        return Rows()
                    return cursor
            # Writer's new head exists in its own transaction while the reader
            # sees the earlier coherent state. Reader closure releases the commit.
            _,before,_=t.read_reviews(Barrier(),case_id)
            assert len(before)==1
    finally:
        if worker is not None: worker.join(timeout=6)
    assert not errors and finished.is_set()
    with t.db() as reader:
        assert len(t.read_reviews(reader,case_id)[1])==2

def test_malformed_credentials_fail_closed_without_server_error(telemetry_client):
    c,h,_=telemetry_client
    headers=[(k.encode(),v.encode()) for k,v in h.items() if k.lower() != "authorization"]
    # HTTP permits opaque non-ASCII field bytes; they are not valid bearer tokens.
    headers.append((b"authorization",b"Bearer \xff"))
    assert c.get("/telemetry/imports",headers=headers).status_code==401
    assert c.get("/telemetry/imports",headers=h).status_code==200


def test_invalid_sqlite_storage_types_are_controlled_integrity_conflicts(telemetry_client):
    c,h,data=telemetry_client
    first=upload(c,h,raw_conn,"zeek_conn").json()["import"]["id"]
    second=upload(c,h,raw_alert,"suricata_eve").json()["import"]["id"]
    ids=[first,second]
    query=[("ids",i) for i in ids]
    case=c.get("/telemetry/correlate",headers=h,params=query).json()
    alert_id=case["alerts"][0]["id"]
    assert c.put("/telemetry/alerts/"+alert_id+"/review",headers=h,json={
        "ids":ids,"status":"needs_investigation","note":"fictional regression","expected_revision":0}).status_code==200
    archive=data/"telemetry"/PROJECT/"archive.sqlite3"
    # Each independent mutation changes only a fixture record; restore exact
    # original value after checking that the API neither trusts nor returns it.
    with sqlite3.connect(archive) as db:
        for table,column,key_column,key,bad,path in [
            ("imports","manifest_mac","id",first,b"invalid-text-type","/telemetry/imports/"+first),
            ("imports","manifest_mac","id",first,"non-ascii-\u00ff","/telemetry/imports/"+first),
            ("imports","summary","id",first,123,"/telemetry/imports/"+first),
            ("imports","raw","id",first,456,"/telemetry/imports/"+first),
            ("imports","normalized","id",first,"invalid-binary-type","/telemetry/imports/"+first),
            ("reviews","body","case_id",case["case_id"],"invalid-binary-type","/telemetry/correlate"),
            ("reviews","mac","case_id",case["case_id"],b"invalid-text-type","/telemetry/correlate"),
            ("heads","commit_mac","case_id",case["case_id"],b"invalid-text-type","/telemetry/correlate"),
        ]:
            old=db.execute(f"SELECT {column} FROM {table} WHERE {key_column}=?",(key,)).fetchone()[0]
            try:
                db.execute(f"UPDATE {table} SET {column}=? WHERE {key_column}=?",(bad,key));db.commit()
                params=query if path.endswith("/correlate") else None
                assert c.get(path,headers=h,params=params).status_code==409
            finally:
                db.execute(f"UPDATE {table} SET {column}=? WHERE {key_column}=?",(old,key));db.commit()
            assert c.get(path,headers=h,params=params).status_code==200
