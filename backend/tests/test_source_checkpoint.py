"""Synthetic checkpoint policy tests; no real user data or receiver."""
import hashlib,json
import pytest
from services.source_receipts import SourceReceipts,ReceiptError

@pytest.fixture
def ledger(tmp_path):
    r=SourceReceipts(tmp_path/"receipt.db","qa",b"q"*32)
    # Reduced quota tests the same capacity guard without huge fixtures.
    r.MAX_RECEIPTS=3
    enrolled=r.enroll("site","sensor","windows_xml")
    return r,enrolled["source_id"],enrolled["credential"]

def manifest_store(tmp_path):
    directory=tmp_path/"manifests";directory.mkdir()
    def persist(checkpoint_id,body,mac):
        target=directory/checkpoint_id
        record=json.dumps({"body":body.decode(),"mac":mac}).encode()
        if target.exists():return target.read_bytes()==record
        with target.open("xb") as f:
            import os
            f.write(record);f.flush();os.fsync(f.fileno())
        return True
    def verify(checkpoint_id,body,mac):
        stored=json.loads((directory/checkpoint_id).read_bytes())
        return stored=={"body":body.decode(),"mac":mac} and hashlib.sha256(body).hexdigest()==checkpoint_id
    return persist,verify,directory

def stage(r,sid,token,seq,retained=True):
    raw=f"synthetic authorized record {seq}".encode();d=hashlib.sha256(raw).hexdigest()
    r.receive(sid,token,seq,raw,d)
    if retained:r.confirm_retained(sid,seq,"a"*64,lambda **kw:kw["sha256"]==d)
    return raw,d

def test_checkpoint_reclaims_capacity_with_verified_manifest(ledger,tmp_path):
    r,sid,token=ledger;persist,verify,directory=manifest_store(tmp_path)
    old_raw,old_digest=stage(r,sid,token,1);stage(r,sid,token,2);stage(r,sid,token,3)
    with pytest.raises(ReceiptError,match="backpressure"):stage(r,sid,token,4)
    result=r.checkpoint_retained(sid,2,lambda **kw:True,persist,verify)
    manifest=json.loads(json.loads((directory/result["checkpoint_id"]).read_bytes())["body"])
    assert [row["sequence"] for row in manifest["receipts"]]==[1,2]
    assert manifest["receipts"][0]["sha256"]==old_digest and manifest["prior_checkpoint_id"] is None
    assert result["pruned"]==2 and r.health(sid)["hot_receipts"]==1
    # Restart from signed source state, preserve recent exact replay.
    restarted=SourceReceipts(r.path,"qa",b"q"*32);restarted.MAX_RECEIPTS=3
    with pytest.raises(ReceiptError,match="sequence_checkpointed"):restarted.receive(sid,token,1,old_raw,old_digest)
    r3,d3=f"synthetic authorized record 3".encode(),hashlib.sha256(b"synthetic authorized record 3").hexdigest()
    assert restarted.receive(sid,token,3,r3,d3)["duplicate"] is True
    stage(restarted,sid,token,4);stage(restarted,sid,token,5)
    result2=restarted.checkpoint_retained(sid,4,lambda **kw:True,persist,verify)
    m2=json.loads(json.loads((directory/result2["checkpoint_id"]).read_bytes())["body"])
    assert m2["prior_checkpoint_id"]==result["checkpoint_id"] and m2["first_sequence"]==3
    assert restarted.health(sid)["last_sequence"]==5

def test_pending_and_failed_verification_leave_all_rows(ledger,tmp_path):
    r,sid,token=ledger;persist,verify,_=manifest_store(tmp_path)
    stage(r,sid,token,1);stage(r,sid,token,2,retained=False)
    with pytest.raises(ReceiptError,match="checkpoint_pending"):r.checkpoint_retained(sid,2,lambda **kw:True,persist,verify)
    with pytest.raises(ReceiptError,match="archive_unverified"):r.checkpoint_retained(sid,1,lambda **kw:False,persist,verify)
    with pytest.raises(ReceiptError,match="checkpoint_unverified"):r.checkpoint_retained(sid,1,lambda **kw:True,persist,lambda **kw:False)
    assert r.health(sid)["hot_receipts"]==2 and r.health(sid)["queued"]==1 and r.health(sid)["checkpoint_sequence"]==0
    # A retry writes the same deterministic manifest; no premature pruning.
    result=r.checkpoint_retained(sid,1,lambda **kw:True,persist,verify)
    assert result["pruned"]==1 and r.health(sid)["queued"]==1
    assert r.checkpoint_retained(sid,1,lambda **kw:True,persist,verify)["pruned"]==0

def test_checkpoint_never_hides_gaps_or_tampered_state(ledger,tmp_path):
    import sqlite3
    r,sid,token=ledger;persist,verify,_=manifest_store(tmp_path)
    stage(r,sid,token,1);stage(r,sid,token,2);r.checkpoint_retained(sid,1,lambda **kw:True,persist,verify)
    with sqlite3.connect(r.path) as db:db.execute("DELETE FROM receipts WHERE source_id=? AND sequence=2",(sid,))
    with pytest.raises(ReceiptError,match="sequence_history_missing"):r.health(sid)
    with pytest.raises(ReceiptError,match="sequence_history_missing"):stage(r,sid,token,3)
