"""Schema-aligned synthetic detection and receipt edge regression tests."""
import hashlib,json
from datetime import datetime,timedelta,timezone
import pytest
from services.endpoint_evidence import normalize_windows,detection_preview,SECURITY,EVENTLOG
from services.source_receipts import SourceReceipts,ReceiptError

BASE=datetime(2026,12,27,tzinfo=timezone.utc)
def event(eid=4625,rec=1,seconds=0,host="host.qa.test",user="qa",domain="QA",provider=None,channel="Security",payload=None):
 provider=provider or (EVENTLOG if eid==1102 else SECURITY)
 if payload is None:
  if eid==1102:
   payload='<UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"><SubjectUserName>qa-admin</SubjectUserName><SubjectDomainName>QA</SubjectDomainName><SubjectUserSid>S-1-5-18</SubjectUserSid><SubjectLogonId>0x123</SubjectLogonId></LogFileCleared></UserData>'
  else:
   data=("" if user is None else f'<Data Name="TargetUserName">{user}</Data>')+f'<Data Name="TargetDomainName">{domain}</Data>'
   payload=f'<EventData>{data}</EventData>'
 stamp=(BASE+timedelta(seconds=seconds)).isoformat()
 xml=f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{provider}"/><EventID>{eid}</EventID><EventRecordID>{rec}</EventRecordID><TimeCreated SystemTime="{stamp}"/><Channel>{channel}</Channel><Computer>{host}</Computer></System>{payload}</Event>'
 return (json.dumps({"event_xml":xml})+"\n").encode()
def batch(rows):
 return normalize_windows(b"".join(rows))
def leads(rows):
 return detection_preview(batch(rows)["events"])
def repeated(n,seconds=0,**kw):
 return [event(rec=i+1,seconds=seconds*i,**kw) for i in range(n)]

def test_official_1102_provider_userdata_source_proof():
 raw=event(1102,17,payload=None)
 b=batch([raw]);o=detection_preview(b["events"])["observations"]
 assert len(o)==1 and o[0]["rule_id"]=="NF-WIN-002" and o[0]["rule_version"]==2
 assert b["events"][0]["attributes"]=={"subject_name":"qa-admin","subject_domain":"QA","subject_sid":"S-1-5-18","subject_logon_id":"0x123"}
 assert o[0]["evidence"][0]["source_ref"]["line_sha256"]==hashlib.sha256(raw).hexdigest()
 assert b["events"][0]["source_refs"][0]["artifact_sha256"]==hashlib.sha256(raw).hexdigest()
def test_wrong_provider_and_channel_not_alerted():
 forged=event(1102,provider=SECURITY)
 wrong_channel=event(1102,channel="System")
 b=batch([forged,wrong_channel])
 assert b["coverage"]["unsupported"]==1 and b["coverage"]["malformed"]==1
 assert detection_preview(b["events"])["total"]==0
def test_audit_clear_ambiguous_payload_rejected():
 dup='<UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"><SubjectUserName>one</SubjectUserName><SubjectUserName>two</SubjectUserName></LogFileCleared></UserData>'
 b=batch([event(1102,payload=dup)])
 assert b["coverage"]["malformed"]==1 and detection_preview(b["events"])["total"]==0
@pytest.mark.parametrize("rows,count",[
 (repeated(4),0),(repeated(5),1),(repeated(5,75),1),(repeated(5,76),0),
 ([event(4624,i+1) for i in range(10)],0),
 ([event(rec=i+1,host=f"qa{i}.test") for i in range(5)],0),
 ([event(rec=i+1,user=f"qa{i}") for i in range(5)],0),
 ([event(rec=i+1,domain=f"QA{i}") for i in range(5)],0),
 ([event(rec=1)]*10,0),
 (list(reversed(repeated(5,1))),1),
])
def test_4625_positive_negative_and_time_identity_boundaries(rows,count):
 assert leads(rows)["total"]==count
def test_unattributed_is_observed_not_silently_alerted():
 p=leads([event(rec=i+1,user=None) for i in range(5)])
 assert p["total"]==0 and p["unattributed_failures"]==5
def test_parser_reports_incomplete_unsupported_and_malformed():
 b=batch([event(),event(9999,2),b'{"event_xml":"<!DOCTYPE Event>"}\n',b'\n'])
 assert b["coverage"]=={"lines":4,"accepted":1,"unique_events":1,"duplicates":0,"malformed":1,"unsupported":1,"blank":1,"complete":False}

def test_ledger_retained_history_limit_requires_checkpoint_policy(tmp_path):
 ledger=SourceReceipts(tmp_path/"ledger.db","qa",b"q"*32)
 ledger.MAX_RECEIPTS=3
 source=ledger.enroll("site","sensor","windows_xml")
 sid,token=source["source_id"],source["credential"]
 raw=b"authorized synthetic record";d=hashlib.sha256(raw).hexdigest()
 for seq in range(1,4):
  ledger.receive(sid,token,seq,raw,d)
  ledger.confirm_retained(sid,seq,"a"*64,lambda **kw:kw["sha256"]==d)
 assert ledger.health(sid)["queued"]==0
 with pytest.raises(ReceiptError,match="backpressure"):
  ledger.receive(sid,token,4,raw,d)
 assert ledger.health(sid)["last_sequence"]==3
 assert ledger.receive(sid,token,3,raw,d)["duplicate"]
