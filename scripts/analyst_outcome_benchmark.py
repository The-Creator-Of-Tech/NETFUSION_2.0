#!/usr/bin/env python3
"""Compare a direct raw-log review reference against NetFusion's retained API workflow.
Fictional sensor logs only. Machine time is not analyst elapsed time. No network traffic,
customer records, external providers, live capture, or external targets.
"""
import argparse
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone

ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT/"backend"))
from generate_telemetry_fixture import community_v1

BASE=1766664000
SOURCE="192.0.2.10"; DEST="192.0.2.20"; DNS="192.0.2.53"
KEY="fictional-local-benchmark-evidence-key-0123456789"

def sha(raw):return hashlib.sha256(raw).hexdigest()
def canon(obj):return json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode()
def timestamp(t):return datetime.fromtimestamp(t,timezone.utc).isoformat()
def mkconn(uid,port,t=BASE,dest=DEST,dport=8443,proto="tcp"):
    o={"ts":t,"uid":uid,"id.orig_h":SOURCE,"id.orig_p":port,"id.resp_h":dest,"id.resp_p":dport,"proto":proto,"conn_state":"SF"}
    o["community_id"]=community_v1(SOURCE,dest,port,dport,6 if proto=="tcp" else 17)
    return o
def mkdns(conn,query,rcode=0):
    return {**conn,"ts":conn["ts"]+1,"query":query,"trans_id":100,"qtype_name":"A","rcode":rcode,"rcode_name":"NOERROR" if not rcode else "NXDOMAIN","answers":["192.0.2.44"] if not rcode else []}
def mkalert(label,sid,port,t=BASE+2):
    return {"timestamp":timestamp(t),"event_type":"alert","flow_id":sid,"src_ip":SOURCE,"src_port":port,"dest_ip":DEST,"dest_port":8443,"proto":"TCP",
            "community_id":community_v1(SOURCE,DEST,port,8443,6),"alert":{"signature_id":sid,"signature":label,"severity":3,"category":"Fictional workflow benchmark","action":"allowed"}}
def fixture(folder,noise):
    c1=mkconn("exact",51000); b1=mkconn("ambiguous-1",51001); b2=mkconn("ambiguous-2",51001,BASE+5)
    outside=mkconn("time-outside",51002,BASE+400)
    dns=mkconn("linked-dns",53000,dest=DNS,dport=53,proto="udp")
    conn=[c1,c1,b1,b2,outside,dns]
    dnsrows=[mkdns(dns,"updates.example.test"),mkdns({**dns,"uid":"unrelated-dns"},"missing.example.test",3)]
    suricata=[mkalert("Fictional exact related connection",1001,51000),mkalert("Fictional ambiguous related connection",1002,51001),mkalert("Fictional unmatched alert",1003,51002)]
    for i in range(noise):
        conn.append(mkconn("background-"+str(i),20000+i,BASE+i%150,dest="198.51.100.10",dport=443))
    for i in range(noise//2):
        d=mkconn("dns-background-"+str(i),30000+i,BASE+i%150,dest=DNS,dport=53,proto="udp")
        dnsrows.append(mkdns(d,f"benign-{i}.example.test"))
        suricata.append({"timestamp":timestamp(BASE+i%150),"event_type":"stats","stats":{"fictional_count":i}})
    rows={"conn.jsonl":("zeek_conn",conn),"dns.jsonl":("zeek_dns",dnsrows),"eve.jsonl":("suricata_eve",suricata)}
    specs={}
    for filename,(source,items) in rows.items():
        path=folder/filename;path.write_bytes(b"".join(canon(row)+b"\n" for row in items))
        specs[source]=path
    return specs

def tup(row,src):
    if src=="suricata_eve":
        a,b=(row["src_ip"],row["src_port"]),(row["dest_ip"],row["dest_port"])
    else:
        a,b=(row["id.orig_h"],row["id.orig_p"]),(row["id.resp_h"],row["id.resp_p"])
    return (row["proto"].lower(),*sorted((a,b)))
def refs(group):return sorted((x["artifact_sha256"],x["line_number"],x["line_sha256"]) for x in group)
def direct_review(specs):
    # Independent ordinary raw JSONL reading, filtering and comparison. No
    # NetFusion normalizer, correlation, signing or fixture manifest used.
    files={};groups={}
    for source,path in specs.items():
        raw=path.read_bytes();sha_file=sha(raw);group=defaultdict(list)
        lines=raw.splitlines(keepends=True)
        for i,line in enumerate(lines,1):
            row=json.loads(line)
            group[canon(row)].append({"artifact_sha256":sha_file,"line_number":i,"line_sha256":sha(line)})
        groups[source]=[(json.loads(k),v) for k,v in group.items()]
        files[source]={"sha256":sha_file,"rows":len(lines)}
    conn=groups["zeek_conn"]
    out={};edges={}
    for row,proof in groups["suricata_eve"]:
        if row["event_type"]!="alert":continue
        t=datetime.fromisoformat(row["timestamp"]).timestamp()
        match=[(x,p) for x,p in conn if x["community_id"]==row["community_id"] and tup(x,"zeek_conn")==tup(row,"suricata_eve") and abs(x["ts"]-t)<=300]
        out[row["alert"]["signature_id"]]={"status":"corroborated" if len(match)==1 else "ambiguous" if len(match)>1 else "unmatched","source_refs":refs(proof),"related_refs":refs(match[0][1]) if len(match)==1 else [],"candidate_count":len(match)}
    for row,proof in groups["zeek_dns"]:
        match=[(x,p) for x,p in conn if x["uid"]==row["uid"] and tup(x,"zeek_conn")==tup(row,"zeek_dns") and abs(x["ts"]-row["ts"])<=300 and x["community_id"]==row["community_id"]]
        if len(match)==1:edges[row["query"]]={"source_refs":refs(proof),"related_refs":refs(match[0][1])}
    # Manual handoff: review judgment and exact traceable reference list, written
    # directly from file review. It is not signed or authenticated/persistent.
    decision={1001:"needs_investigation",1002:"unreviewed",1003:"unreviewed"}
    return {"alerts":out,"dns_links":edges,"source_files":files,"human_disposition":decision,"compromised":"unknown"}

def no_network(*a,**k):raise OSError("Benchmark forbids network/external programs")
def load_app():
    from fastapi import FastAPI
    from core.access import install_boundary
    from fastapi.testclient import TestClient
    modulefile=ROOT/"backend/api/evidence/telemetry_router.py"
    spec=importlib.util.spec_from_file_location("analyst_benchmark_router",modulefile)
    module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
    def build():
        app=FastAPI();install_boundary(app);app.include_router(module.router);return TestClient(app)
    return build

def workflow(specs,state,build):
    project=str(uuid.uuid4());owner=str(uuid.uuid4());token="fictional-benchmark-private-token-123456789"
    os.environ.update(NETFUSION_OWNER_ID=owner,NETFUSION_PROJECT_ID=project,NETFUSION_SERVICE_TOKEN=token,
      NETFUSION_EVIDENCE_KEY=KEY,NETFUSION_DATA_DIR=str(state),NETFUSION_ALLOW_EXTERNAL_AI="0",
      NETFUSION_ALLOW_EXTERNAL_LOOKUPS="0",NETFUSION_ENABLE_LIVE_CAPTURE="0",NETFUSION_ALLOWED_CIDRS="")
    h={"Authorization":"Bearer "+token,"X-NetFusion-Project":project,"X-NetFusion-User":owner,"X-NetFusion-Role":"OWNER"}
    c=build()
    def get(path,params=None,client=c):
        r=client.get("/telemetry"+path,headers=h,params=params);assert r.status_code==200,(path,r.status_code,r.text[:240]);return r.json()
    begin=time.perf_counter();archives={};summary={}
    for source,path in specs.items():
        r=c.post("/telemetry/import",headers=h,data={"source":source,"site_id":"benchmark-site","sensor_id":"benchmark-sensor"},files={"file":(path.name,path.read_bytes(),"application/octet-stream")})
        assert r.status_code==200,r.text[:250]
        imp=r.json()["import"];archives[imp["artifact"]["sha256"]]=imp["id"];summary[source]=imp
    intake=time.perf_counter()-begin
    q=[("ids",i) for i in archives.values()]
    start=time.perf_counter();case=get("/correlate",q)
    correlate=time.perf_counter()-start
    start=time.perf_counter()
    alert_id=next(x["id"] for x in case["alerts"] if x["attributes"]["signature_id"]==1001)
    reason="Fictional reviewer: exact corroborating connection; compromise remains unverified."
    r=c.put("/telemetry/alerts/"+alert_id+"/review",headers=h,json={"ids":list(archives.values()),"status":"needs_investigation","note":reason,"expected_revision":0})
    assert r.status_code==200,r.text[:250]
    # Resolve exact source lines visible in the selected alert and related flow.
    visible_refs=0
    for ev in [*case["alerts"],*case["related_events"]]:
        for ref in ev["source_refs"]:
            line=get("/imports/"+archives[ref["artifact_sha256"]]+"/line/"+str(ref["line_number"]))
            assert sha(line["text"].encode())==line["line_sha256"]==ref["line_sha256"]
            visible_refs+=1
    review_refs=time.perf_counter()-start
    start=time.perf_counter();signed=get("/report",q);report=signed["report"];payload=canon(report)
    assert sha(payload)==signed["sha256"]
    key=hmac.digest(KEY.encode(),("netfusion/telemetry/v1/"+project+"/report").encode(),"sha256")
    assert hmac.compare_digest(hmac.new(key,payload,hashlib.sha256).hexdigest(),signed["server_mac"])
    brief=c.get("/telemetry/report",headers=h,params=q+[("format","markdown")])
    assert brief.status_code==200 and brief.headers["content-type"].startswith("text/markdown")
    assert reason in brief.text and "compromise remains unknown" in brief.text and "Fictional ambiguous related connection" in brief.text and "Fictional unmatched alert" in brief.text
    c2=build();fresh=get("/correlate",q,client=c2)
    assert fresh["reviews"][alert_id]["note"]==reason and fresh["review_revision"]==1
    handoff=time.perf_counter()-start;total=time.perf_counter()-begin
    corr=report["correlation"];events={e["id"]:e for e in corr["events"]};out={};edges={}
    for a in corr["alerts"]:
        related=[events[i] for i in a["related_event_ids"]]
        out[a["attributes"]["signature_id"]]={"status":a["correlation_status"],"source_refs":refs(a["source_refs"]),
                "related_refs":sorted(v for e in related for v in refs(e["source_refs"]))}
    for link in corr["source_links"]:
        source,related=events[link["event_id"]],events[link["related_event_id"]]
        edges[source["attributes"]["query"]]={"source_refs":refs(source["source_refs"]),"related_refs":refs(related["source_refs"])}
    decisions={a["attributes"]["signature_id"]:report["latest_reviews"].get(a["id"],{}).get("status","unreviewed") for a in corr["alerts"]}
    return {"alerts":out,"dns_links":edges,"source_files":{s:{"sha256":v["artifact"]["sha256"],"rows":v["coverage"]["line_count"]} for s,v in summary.items()},
            "human_disposition":decisions,"compromised":corr["compromised"],
            "unique_events":case["total_events"],"alert_queue":case["total_alerts"],"visible_related":len(case["related_events"]),
            "visible_refs_verified":visible_refs,"signed_report_bytes":len(payload),"human_brief_bytes":len(brief.content),"revision_persisted":True,
            "timing_seconds":{"intake":intake,"correlate":correlate,"review_and_exact_refs":review_refs,"signed_report_and_reopen":handoff,"total":total}}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--noise",type=int,default=2000);p.add_argument("--repeat",type=int,default=3)
    p.add_argument("--output",type=Path);args=p.parse_args()
    assert 1<=args.noise<=4000 and 1<=args.repeat<=5
    # No network connections or external processes beyond this program.
    socket.socket.connect=no_network;socket.socket.connect_ex=no_network;socket.create_connection=no_network;socket.getaddrinfo=no_network;subprocess.Popen=no_network
    build=load_app();runs=[]
    for _ in range(args.repeat):
        with tempfile.TemporaryDirectory(prefix="nf-outcome-benchmark-") as temp:
            folder=Path(temp);specs=fixture(folder,args.noise)
            start=time.perf_counter();manual=direct_review(specs)
            # Include serialized reference handoff as manual-path output.
            (folder/"manual_reference.json").write_bytes(canon(manual))
            baseline_secs=time.perf_counter()-start
            actual=workflow(specs,folder/"state",build)
            assert {k:v["status"] for k,v in manual["alerts"].items()}=={1001:"corroborated",1002:"ambiguous",1003:"unmatched"}
            assert manual["dns_links"].keys()=={"updates.example.test"}
            for aid,val in manual["alerts"].items():
                assert {k:v for k,v in val.items() if k!="candidate_count"}==actual["alerts"][aid],(aid,val,actual["alerts"][aid])
            for key in ["dns_links","source_files","human_disposition","compromised"]:
                assert manual[key]==actual[key],key
            runs.append({"baseline_seconds":baseline_secs,**actual})
    first=runs[0]
    result={"source":"synthetic single-site Zeek conn/DNS and Suricata EVE fixtures",
        "repeats":args.repeat,"source_rows":sum(x["rows"] for x in first["source_files"].values()),
        "unique_events":first["unique_events"],"alert_queue":first["alert_queue"],"visible_related":first["visible_related"],
        "visible_source_refs_independently_verified":first["visible_refs_verified"],"alert_decisions":first["alerts"],
        "source_files":first["source_files"],"dns_links":first["dns_links"],"human_disposition":first["human_disposition"],
        "compromised":first["compromised"],"revision_persisted":first["revision_persisted"],"signed_report_bytes":first["signed_report_bytes"],"human_brief_bytes":first["human_brief_bytes"],
        "outcome_equivalence":"all runs matched direct raw reference, exact source/line hashes, statuses and human disposition",
        "machine_median_seconds":{"baseline_raw_script":statistics.median(r["baseline_seconds"] for r in runs),
            **{k:statistics.median(r["timing_seconds"][k] for r in runs) for k in first["timing_seconds"]}},
        "timing_limitations":"Machine timings only. Direct raw script lacks authentication, durable audit history, signed export and UI. No human time savings, real sensor accuracy, full stack latency, or professional adoption established."}
    encoded=json.dumps(result,indent=2);print(encoded)
    if args.output:args.output.write_text(encoded+"\n")
if __name__=="__main__":main()
