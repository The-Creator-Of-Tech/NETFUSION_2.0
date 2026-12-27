import hashlib,sqlite3
import pytest
from services.source_receipts import SourceReceipts,ReceiptError
def sha(raw):return hashlib.sha256(raw).hexdigest()
@pytest.fixture
def receipt(tmp_path):return SourceReceipts(tmp_path/"receipts.db","test-project",b"x"*32)
def test_scoped_enrollment_rotation_revocation(receipt):
 a=receipt.enroll("qa","a","windows_xml");b=receipt.enroll("qa","b","suricata_eve")
 assert "credential" not in receipt.health(a["source_id"]) and "token_hash" not in receipt.health(a["source_id"])
 with pytest.raises(ReceiptError,match="unauthorized"):receipt.heartbeat(a["source_id"],b["credential"])
 r=receipt.rotate(a["source_id"]);assert r["generation"]==2
 with pytest.raises(ReceiptError,match="unauthorized"):receipt.heartbeat(a["source_id"],a["credential"])
 assert receipt.heartbeat(a["source_id"],r["credential"])["heartbeat_at"]
 receipt.revoke(a["source_id"])
 with pytest.raises(ReceiptError,match="unauthorized"):receipt.heartbeat(a["source_id"],r["credential"])
 assert receipt.health(a["source_id"])["revoked"]
def test_durable_receipt_replay_gap_and_independent_health(receipt):
 a=receipt.enroll("qa","a","windows_xml");ident=a["source_id"];token=a["credential"];raw=b"synthetic"
 with pytest.raises(ReceiptError,match="sequence_gap"):receipt.receive(ident,token,2,raw,sha(raw))
 r=receipt.receive(ident,token,1,raw,sha(raw));assert not r["duplicate"] and r["state"]=="queued"
 # process restart uses a fresh instance and persistent SQLite state
 reopened=SourceReceipts(receipt.path,"test-project",b"x"*32)
 assert reopened.receive(ident,token,1,raw,sha(raw))["duplicate"]
 with pytest.raises(ReceiptError,match="sequence_conflict"):reopened.receive(ident,token,1,b"different",sha(b"different"))
 status=reopened.health(ident);assert status["heartbeat_at"] is None and status["last_receipt_at"] and status["last_retained_at"] is None and status["queued"]==1
 assert reopened.pending(ident,1)["raw"]==raw
 with pytest.raises(ReceiptError,match="archive_unverified"):reopened.confirm_retained(ident,1,"a"*64,lambda **k:False)
 kept=reopened.confirm_retained(ident,1,"a"*64,lambda **k:k["sha256"]==sha(raw) and k["site"]=="qa")
 assert kept["state"]=="retained" and reopened.health(ident)["queued"]==0
 assert reopened.receive(ident,token,1,raw,sha(raw))["state"]=="retained"
def test_quota_tampering_and_project_isolation(receipt):
 a=receipt.enroll("qa","a","windows_xml");ident=a["source_id"];token=a["credential"];receipt.MAX_PENDING=1
 receipt.receive(ident,token,1,b"a",sha(b"a"))
 with pytest.raises(ReceiptError,match="backpressure"):receipt.receive(ident,token,2,b"b",sha(b"b"))
 with pytest.raises(ReceiptError,match="integrity_mismatch"):SourceReceipts(receipt.path,"other",b"x"*32).health(ident)
 with sqlite3.connect(receipt.path) as conn:conn.execute("UPDATE receipts SET raw=?",(b"tampered",))
 with pytest.raises(ReceiptError,match="integrity_mismatch"):receipt.pending(ident,1)

def test_deleted_receipt_detected_by_signed_cursor(receipt):
 a=receipt.enroll("qa","a","windows_xml");ident=a["source_id"];token=a["credential"]
 receipt.receive(ident,token,1,b"one",sha(b"one"))
 with sqlite3.connect(receipt.path) as conn:conn.execute("DELETE FROM receipts")
 with pytest.raises(ReceiptError,match="sequence_history_missing"):receipt.health(ident)
 with pytest.raises(ReceiptError,match="sequence_history_missing"):receipt.receive(ident,token,2,b"two",sha(b"two"))
