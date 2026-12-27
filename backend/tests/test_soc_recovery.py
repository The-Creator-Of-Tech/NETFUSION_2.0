"""Synthetic authorized regression coverage; no real network or host data."""
import json,sqlite3,hashlib
from tests.test_telemetry_api import telemetry_client,PROJECT,upload,raw_alert
from services.endpoint_evidence import normalize_windows,SECURITY,EVENTLOG
def event(eid=4625,record=1,stamp="2026-12-27T00:00:00Z"):
 provider=EVENTLOG if eid==1102 else SECURITY
 payload=('<UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"><SubjectUserName>qa-admin</SubjectUserName><SubjectDomainName>QA</SubjectDomainName><SubjectUserSid>S-1-5-18</SubjectUserSid><SubjectLogonId>0x123</SubjectLogonId></LogFileCleared></UserData>' if eid==1102 else '<EventData><Data Name="TargetUserName">qa-user</Data></EventData>')
 xml=f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{provider}"/><EventID>{eid}</EventID><EventRecordID>{record}</EventRecordID><TimeCreated SystemTime="{stamp}"/><Channel>Security</Channel><Computer>qa.example.test</Computer></System>{payload}</Event>'
 return (json.dumps({"event_xml":xml})+"\n").encode()
def retain(c,h,raw,site="qa"):
 return c.post("/endpoint/import",headers=h,files={"file":("qa.jsonl",raw,"application/json")},data={"site_id":site,"sensor_id":"qa"})
def test_normalization_and_no_invented_fields():
 e=event();raw=e+e+event(9999,4)+b'{"event_xml":"<!DOCTYPE Event>"}\n'
 result=normalize_windows(raw);assert result["coverage"]["unique_events"]==1
 assert result["coverage"]["duplicates"]==1 and result["coverage"]["unsupported"]==1 and result["coverage"]["malformed"]==1
 assert result["events"][0]["source_refs"][0]["line_sha256"]==hashlib.sha256(e).hexdigest()
 assert "source_ip" not in result["events"][0]["attributes"]
def test_endpoint_archive_leads_integrity(telemetry_client):
 c,h,root=telemetry_client
 raw=b"".join(event(record=i) for i in range(1,6))+event(1102,6)
 assert retain(c,{**h,"X-NetFusion-Role":"VIEWER"},raw).status_code==403
 assert c.get("/endpoint/inbox").status_code==401
 r=retain(c,h,raw);assert r.status_code==200,r.text;ident=r.json()["import"]["id"]
 assert retain(c,h,raw).json()["duplicate"] is True
 result=c.get("/endpoint/inbox",headers=h).json();assert result["total"]==2
 assert {v["rule_id"] for v in result["observations"]}=={"NF-WIN-001","NF-WIN-002"}
 lead=result["observations"][0]
 assert c.get("/endpoint/imports/"+ident+"/detections/"+lead["id"],headers=h).json()["observations"][0]["id"]==lead["id"]
 assert c.get("/endpoint/inbox",headers=h,params={"site_id":"other"}).json()["total"]==0
 with sqlite3.connect(root/"endpoint"/PROJECT/"archive.sqlite3") as db:db.execute("UPDATE imports SET raw=? WHERE id=?",(b"bad",ident))
 assert c.get("/endpoint/inbox",headers=h).status_code==409
def test_network_inbox_actual_retained_signal(telemetry_client):
 c,h,root=telemetry_client
 r=upload(c,h,raw_alert,"suricata_eve");assert r.status_code==200,r.text;ident=r.json()["import"]["id"]
 r=c.get("/telemetry/inbox",headers=h);assert r.status_code==200,r.text
 found=r.json();assert found["total"]==1 and found["observations"][0]["archive_id"]==ident
 assert found["sources"][0]["alerts"]==1
 with sqlite3.connect(root/"telemetry"/PROJECT/"archive.sqlite3") as db:db.execute("UPDATE imports SET raw=? WHERE id=?",(b"bad",ident))
 assert c.get("/telemetry/inbox",headers=h).status_code==409

def test_durable_intake_replay_and_auth(telemetry_client,monkeypatch):
 from api.evidence import ingestion_router as ir
 c,h,root=telemetry_client
 def submit(headers):return c.post("/ingestion/submit",headers=headers,files={"file":("qa.jsonl",event(1102),"application/json")},data={"site_id":"qa","sensor_id":"qa","source":"windows_xml"})
 assert submit({**h,"X-NetFusion-Role":"VIEWER"}).status_code==403
 r=submit(h);assert r.status_code==200,r.text
 job=r.json()["job"];assert job["status"]=="queued" and submit(h).json()["duplicate"]
 # Simulate a failure after the destination commits, before acknowledgement.
 real=ir.store
 def crash(conn,j,raw):
  if j["status"]=="retained":raise RuntimeError("synthetic crash")
  return real(conn,j,raw)
 monkeypatch.setattr(ir,"store",crash)
 try:c.post("/ingestion/jobs/"+job["id"]+"/process",headers=h)
 except RuntimeError:pass
 monkeypatch.setattr(ir,"store",real)
 assert c.get("/ingestion/jobs",headers=h).json()["jobs"][0]["status"]=="queued"
 assert len(c.get("/endpoint/imports",headers=h).json()["imports"])==1
 done=c.post("/ingestion/jobs/"+job["id"]+"/process",headers=h);assert done.status_code==200,done.text
 assert done.json()["job"]["status"]=="retained"
 assert len(c.get("/endpoint/imports",headers=h).json()["imports"])==1
 assert c.post("/ingestion/jobs/"+job["id"]+"/process",headers=h).json()["duplicate"]
