"""Source-scoped durable receipt foundation, intentionally not a network receiver.

Trusted host code must authenticate owner provisioning and archive verification.
Never expose the internal collector token, this database or privileged methods
to a remote agent. No event collection, listener, command, or host access here.
"""
from __future__ import annotations
import hashlib,hmac,json,re,secrets,sqlite3
from contextlib import contextmanager
from datetime import datetime,timezone
from pathlib import Path

IDENT=re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
HEX=re.compile(r"^[a-f0-9]{64}$")
SOURCES={"windows_xml","suricata_eve","zeek_conn","zeek_dns"}

class ReceiptError(Exception):
    """Fixed reason codes only, never credential or payload text."""

def canon(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def sha(data):return hashlib.sha256(data).hexdigest()
def now():return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00","Z")
def safe_ident(v):return isinstance(v,str) and bool(IDENT.fullmatch(v))

class SourceReceipts:
    MAX_BYTES=8*1024*1024
    MAX_PENDING_BYTES=64*1024*1024
    MAX_PENDING=100
    MAX_RECEIPTS=10000
    MAX_SOURCES=100
    MAX_CHECKPOINT_RECEIPTS=1000
    def __init__(self,path:Path,project:str,key:bytes):
        if not safe_ident(project) or not isinstance(key,bytes) or len(key)<32:raise ValueError("Invalid trusted configuration")
        self.path=Path(path);self.project=project
        self.key=hmac.digest(key,b"netfusion/source-receipts/v1/"+project.encode(),"sha256")
    @contextmanager
    def db(self):
        self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        conn=sqlite3.connect(self.path,timeout=5)
        try:
            self.path.chmod(0o600);conn.row_factory=sqlite3.Row
            conn.executescript("""CREATE TABLE IF NOT EXISTS sources(id TEXT PRIMARY KEY,body BLOB NOT NULL,mac TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS receipts(source_id TEXT NOT NULL,sequence INTEGER NOT NULL,body BLOB NOT NULL,mac TEXT NOT NULL,raw BLOB,PRIMARY KEY(source_id,sequence));""")
            conn.execute("BEGIN IMMEDIATE")
            yield conn;conn.commit()
        except sqlite3.Error as e:conn.rollback();raise ReceiptError("storage_unavailable") from e
        except Exception:conn.rollback();raise
        finally:conn.close()
    def mac(self,domain,body):return hmac.new(self.key,domain.encode()+b"\0"+body,hashlib.sha256).hexdigest()
    def checked(self,row,domain):
        if row is None:raise ReceiptError("not_found")
        try:
            b=row["body"];m=row["mac"]
            if not isinstance(b,bytes) or len(b)>32768 or not isinstance(m,str) or not hmac.compare_digest(self.mac(domain,b),m):raise ValueError
            result=json.loads(b)
            if result["project"]!=self.project:raise ValueError
            if domain=="source" and result["id"]!=row["id"]:raise ValueError
            if domain=="receipt":
                if result["source_id"]!=row["source_id"] or result["sequence"]!=row["sequence"]:raise ValueError
                raw=row["raw"]
                if result["state"]=="queued":
                    if not isinstance(raw,bytes) or len(raw)>self.MAX_BYTES or sha(raw)!=result["sha256"]:raise ValueError
                elif result["state"]=="retained":
                    if raw is not None or not HEX.fullmatch(result["archive_id"]):raise ValueError
                else:raise ValueError
            return result
        except (KeyError,ValueError,TypeError):raise ReceiptError("integrity_mismatch")
    def source(self,conn,ident):
        if not isinstance(ident,str) or not HEX.fullmatch(ident):raise ReceiptError("unauthorized")
        return self.checked(conn.execute("SELECT * FROM sources WHERE id=?",(ident,)).fetchone(),"source")
    def checkpoint_head(self,s):
        # Legacy records have no checkpoint. A signed source record authenticates
        # the watermark and prior manifest digest; never infer from deleted rows.
        seq=s.get("checkpoint_sequence",0)
        ident=s.get("checkpoint_id")
        if type(seq) is not int or not 0<=seq<=s["last_sequence"] or (seq==0 and ident is not None) or (seq>0 and (not isinstance(ident,str) or not HEX.fullmatch(ident))):
            raise ReceiptError("integrity_mismatch")
        return seq,ident
    def check_chain(self,conn,s):
        checkpoint,_=self.checkpoint_head(s)
        count,first,last=conn.execute("SELECT count(*),min(sequence),max(sequence) FROM receipts WHERE source_id=?",(s["id"],)).fetchone()
        if count!=s["last_sequence"]-checkpoint or (count and (first!=checkpoint+1 or last!=s["last_sequence"])):raise ReceiptError("sequence_history_missing")
    def token_hash(self,token):return hmac.new(self.key,b"credential\0"+token.encode(),hashlib.sha256).hexdigest()
    def authenticate(self,conn,ident,token):
        try:s=self.source(conn,ident)
        except ReceiptError as e:
            if str(e)=="integrity_mismatch":raise
            raise ReceiptError("unauthorized") from None
        if not isinstance(token,str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}",token) or s["revoked"] or not hmac.compare_digest(s["token_hash"],self.token_hash(token)):raise ReceiptError("unauthorized")
        return s
    def save_source(self,conn,s):
        b=canon(s);conn.execute("INSERT INTO sources VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body,mac=excluded.mac",(s["id"],b,self.mac("source",b)))
    def save_receipt(self,conn,r,raw):
        b=canon(r);conn.execute("INSERT INTO receipts VALUES(?,?,?,?,?) ON CONFLICT(source_id,sequence) DO UPDATE SET body=excluded.body,mac=excluded.mac,raw=excluded.raw",(r["source_id"],r["sequence"],b,self.mac("receipt",b),raw))
    def enroll(self,site,sensor,kind):
        """Trusted owner-only call when integrated. Returns new secret exactly once."""
        if not safe_ident(site) or not safe_ident(sensor) or not isinstance(kind,str) or kind not in SOURCES:raise ReceiptError("invalid_scope")
        ident=sha(canon({"project":self.project,"site":site,"sensor":sensor,"kind":kind}))
        with self.db() as conn:
            if conn.execute("SELECT id FROM sources WHERE id=?",(ident,)).fetchone():raise ReceiptError("already_enrolled")
            if conn.execute("SELECT count(*) FROM sources").fetchone()[0]>=self.MAX_SOURCES:raise ReceiptError("source_capacity")
            token=secrets.token_urlsafe(32)
            s={"id":ident,"project":self.project,"site":site,"sensor":sensor,"kind":kind,"token_hash":self.token_hash(token),"revoked":False,"generation":1,"last_sequence":0,"checkpoint_sequence":0,"checkpoint_id":None,"enrolled_at":now(),"heartbeat_at":None,"last_receipt_at":None,"last_retained_at":None}
            self.save_source(conn,s)
            return {"source_id":ident,"credential":token,"generation":1}
    def rotate(self,ident):
        with self.db() as conn:
            s=self.source(conn,ident);token=secrets.token_urlsafe(32)
            s.update(token_hash=self.token_hash(token),generation=s["generation"]+1,revoked=False,heartbeat_at=None)
            self.save_source(conn,s);return {"source_id":ident,"credential":token,"generation":s["generation"]}
    def revoke(self,ident):
        with self.db() as conn:
            s=self.source(conn,ident);s["revoked"]=True;self.save_source(conn,s)
    def heartbeat(self,ident,token):
        """Server receipt time only. No implied successful event collection."""
        with self.db() as conn:
            s=self.authenticate(conn,ident,token);s["heartbeat_at"]=now();self.save_source(conn,s)
            return {"source_id":ident,"heartbeat_at":s["heartbeat_at"]}
    def receive(self,ident,token,sequence:int,raw:bytes,claimed_sha:str):
        """Acknowledge only after durable staged receipt. No archive-retention claim."""
        if type(sequence) is not int or not 1<=sequence<2**63 or not isinstance(raw,bytes) or not 0<len(raw)<=self.MAX_BYTES or not isinstance(claimed_sha,str) or not HEX.fullmatch(claimed_sha) or not hmac.compare_digest(sha(raw),claimed_sha):raise ReceiptError("invalid_batch")
        with self.db() as conn:
            s=self.authenticate(conn,ident,token);self.check_chain(conn,s)
            if sequence<=self.checkpoint_head(s)[0]:
                # The exact receipt is outside the hot replay horizon. No false
                # duplicate acknowledgment and no re-admission of an old sequence.
                raise ReceiptError("sequence_checkpointed")
            if sequence<=s["last_sequence"]:
                row=conn.execute("SELECT * FROM receipts WHERE source_id=? AND sequence=?",(ident,sequence)).fetchone()
                if row is None:raise ReceiptError("sequence_history_missing")
                r=self.checked(row,"receipt")
                if r["sha256"]!=claimed_sha:raise ReceiptError("sequence_conflict")
                return {**r,"duplicate":True}
            if sequence!=s["last_sequence"]+1:raise ReceiptError("sequence_gap")
            count,pending,used=conn.execute("SELECT count(*),sum(raw IS NOT NULL),coalesce(sum(length(raw)),0) FROM receipts").fetchone()
            if count>=self.MAX_RECEIPTS or (pending or 0)>=self.MAX_PENDING or used+len(raw)>self.MAX_PENDING_BYTES:raise ReceiptError("backpressure")
            r={"project":self.project,"source_id":ident,"sequence":sequence,"sha256":claimed_sha,"received_at":now(),"state":"queued","archive_id":None,"retained_at":None}
            self.save_receipt(conn,r,raw);s["last_sequence"]=sequence;s["last_receipt_at"]=r["received_at"];self.save_source(conn,s)
            return {**r,"duplicate":False}
    def pending(self,ident,sequence):
        """Trusted worker only: returns verified raw bytes and configured source."""
        with self.db() as conn:
            s=self.source(conn,ident);row=conn.execute("SELECT * FROM receipts WHERE source_id=? AND sequence=?",(ident,sequence)).fetchone();r=self.checked(row,"receipt")
            if r["state"]!="queued":raise ReceiptError("not_pending")
            return {"site":s["site"],"sensor":s["sensor"],"kind":s["kind"],"sha256":r["sha256"],"raw":row["raw"]}
    def confirm_retained(self,ident,sequence,archive_id,verify_destination):
        """Trusted worker only; independently verify archived source and digest."""
        if not isinstance(archive_id,str) or not HEX.fullmatch(archive_id):raise ReceiptError("invalid_archive")
        with self.db() as conn:
            s=self.source(conn,ident);row=conn.execute("SELECT * FROM receipts WHERE source_id=? AND sequence=?",(ident,sequence)).fetchone();r=self.checked(row,"receipt")
            if r["state"]=="retained" and r["archive_id"]!=archive_id:raise ReceiptError("archive_conflict")
            if verify_destination(project=self.project,site=s["site"],sensor=s["sensor"],kind=s["kind"],sha256=r["sha256"],archive_id=archive_id) is not True:raise ReceiptError("archive_unverified")
            if r["state"]=="retained":return r
            r.update(state="retained",archive_id=archive_id,retained_at=now());self.save_receipt(conn,r,None);s["last_retained_at"]=r["retained_at"];self.save_source(conn,s)
            return r
    def checkpoint_retained(self,ident,through_sequence,verify_destination,persist_manifest,verify_manifest):
        """Trusted operator/worker only. Compact a confirmed contiguous prefix.

        No evidence archive is deleted. The exact signed receipt manifest must
        be durably persisted to a separately managed retention store and then
        independently verified before the hot receipt rows can be removed.
        The store must implement immutable, content-addressed writes. Its
        callbacks must not re-enter this ledger or mutate user data. No remote
        transport or automatic policy is configured by this foundation.
        """
        if type(through_sequence) is not int or through_sequence<1:raise ReceiptError("invalid_checkpoint")
        with self.db() as conn:
            s=self.source(conn,ident);self.check_chain(conn,s)
            previous,prior_id=self.checkpoint_head(s)
            if through_sequence==previous:return {"source_id":ident,"checkpoint_id":prior_id,"through_sequence":previous,"pruned":0}
            if through_sequence<previous or through_sequence>s["last_sequence"] or through_sequence-previous>self.MAX_CHECKPOINT_RECEIPTS:
                raise ReceiptError("invalid_checkpoint")
            rows=conn.execute("SELECT * FROM receipts WHERE source_id=? AND sequence>? AND sequence<=? ORDER BY sequence",(ident,previous,through_sequence)).fetchall()
            if len(rows)!=through_sequence-previous:raise ReceiptError("sequence_history_missing")
            receipts=[]
            for expected,row in enumerate(rows,previous+1):
                r=self.checked(row,"receipt")
                if r["sequence"]!=expected:raise ReceiptError("sequence_history_missing")
                if r["state"]!="retained":raise ReceiptError("checkpoint_pending")
                try:
                    verified=verify_destination(project=self.project,site=s["site"],sensor=s["sensor"],kind=s["kind"],sha256=r["sha256"],archive_id=r["archive_id"])
                except Exception:raise ReceiptError("archive_unverified") from None
                if verified is not True:raise ReceiptError("archive_unverified")
                receipts.append(r)
            manifest={"schema":"netfusion-source-checkpoint-v1","project":self.project,"source_id":ident,"site":s["site"],"sensor":s["sensor"],"kind":s["kind"],"prior_checkpoint_id":prior_id,"first_sequence":previous+1,"last_sequence":through_sequence,"receipts":receipts}
            body=canon(manifest);checkpoint_id=sha(body);mac=self.mac("checkpoint",body)
            try:
                # Persist and independent readback verify the exact bytes/MAC.
                # Stable content ID allows identical retry after interrupted commit.
                if persist_manifest(checkpoint_id=checkpoint_id,body=body,mac=mac) is not True or verify_manifest(checkpoint_id=checkpoint_id,body=body,mac=mac) is not True:
                    raise ReceiptError("checkpoint_unverified")
            except Exception:raise ReceiptError("checkpoint_unverified") from None
            changed=conn.execute("DELETE FROM receipts WHERE source_id=? AND sequence>? AND sequence<=?",(ident,previous,through_sequence)).rowcount
            if changed!=len(receipts):raise ReceiptError("sequence_history_missing")
            s.update(checkpoint_sequence=through_sequence,checkpoint_id=checkpoint_id)
            self.save_source(conn,s);self.check_chain(conn,s)
            return {"source_id":ident,"checkpoint_id":checkpoint_id,"through_sequence":through_sequence,"pruned":changed}
    def health(self,ident):
        """Trusted owner dashboard; never returns credential hashes or raw bytes."""
        with self.db() as conn:
            s=self.source(conn,ident);self.check_chain(conn,s);queued=0;oldest=None;pending_bytes=0
            for row in conn.execute("SELECT * FROM receipts WHERE source_id=?",(ident,)):
                r=self.checked(row,"receipt")
                if r["state"]=="queued":
                    queued+=1;pending_bytes+=len(row["raw"])
                    if oldest is None or r["received_at"]<oldest:oldest=r["received_at"]
            checkpoint,checkpoint_id=self.checkpoint_head(s)
            return {k:s[k] for k in ("id","site","sensor","kind","revoked","generation","last_sequence","enrolled_at","heartbeat_at","last_receipt_at","last_retained_at")}|{"queued":queued,"pending_bytes":pending_bytes,"oldest_pending_at":oldest,"checkpoint_sequence":checkpoint,"checkpoint_id":checkpoint_id,"hot_receipts":s["last_sequence"]-checkpoint}
