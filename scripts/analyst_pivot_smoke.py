#!/usr/bin/env python3
"""Analyst task acceptance on a disposable local stack, no live sensors or external traffic.

Independent raw JSONL oracle vs authenticated retrospective pivot. All records are
fictional. Machine timing is measured, never interpreted as human analyst time.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from analyst_smoke import env_config

TARGET = "192.0.2.44"
DOMAIN = "portal.example.test"
BASE = 1766664000
START = BASE - 900
END = BASE + 900


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat().replace("+00:00", "Z")


def connection(ts, n, ip):
    return {"ts":ts,"uid":f"C{n}","id.orig_h":"10.10.0.10","id.orig_p":51000+n%1000,
            "id.resp_h":ip,"id.resp_p":443,"proto":"tcp","conn_state":"SF","orig_bytes":64,"resp_bytes":128}


def dns(ts, n, domain, answers):
    return {"ts":ts,"uid":f"D{n}","id.orig_h":"10.10.0.10","id.orig_p":52000+n%1000,
            "id.resp_h":"10.10.0.53","id.resp_p":53,"proto":"udp","query":domain,
            "trans_id":n%65536,"qtype_name":"A","rcode":0,"rcode_name":"NOERROR","answers":answers}


def alert(ts, n, ip):
    return {"timestamp":iso(ts),"event_type":"alert","flow_id":n,"src_ip":"10.10.0.10","src_port":51000,
            "dest_ip":ip,"dest_port":443,"proto":"TCP","alert":{"signature_id":1000001,
            "signature":"Fictional analyst replay; verify observation","severity":3,"category":"Synthetic QA","action":"allowed"}}


def encode(rows):
    return b"".join(json.dumps(row,sort_keys=True,separators=(",",":")).encode()+b"\n" for row in rows)


def make_fixture(tag):
    files=[]
    for i,source in enumerate(("suricata_eve","zeek_conn","zeek_dns","zeek_conn","zeek_dns","zeek_conn")):
        site=tag if i<5 else tag+"-other"
        make=alert if source=="suricata_eve" else connection if source=="zeek_conn" else None
        if make:
            rows=[make(BASE+j%100,i*10000+j,"198.51.100.8") for j in range(500)]
            rows.extend([make(BASE+i,i*10000+9000,TARGET),make(END+60,i*10000+9001,TARGET)])
        else:
            rows=[dns(BASE+j%100,i*10000+j,"unrelated.example.test",["198.51.100.8"]) for j in range(500)]
            rows.extend([dns(BASE+i,i*10000+9000,DOMAIN.upper()+".",[TARGET]),
                         dns(BASE+i+1,i*10000+9001,"not"+DOMAIN,["198.51.100.8"]),
                         dns(END+60,i*10000+9002,DOMAIN,[TARGET])])
        files.append({"site":site,"sensor":f"sensor-{i}","source":source,"name":f"{tag}-{i}.jsonl","raw":encode(rows)})
    return files


def raw_oracle(files, site, kind, value):
    """Independent exact-field search over raw records; no NetFusion parser/correlation code."""
    expected=set(); scanned=0; examined=0
    for file in files:
        if file["site"]!=site:continue
        scanned+=1
        artifact=hashlib.sha256(file["raw"]).hexdigest()
        for n,line in enumerate(file["raw"].splitlines(keepends=True),1):
            examined+=1
            item=json.loads(line)
            ts=item.get("ts")
            if ts is None:ts=datetime.fromisoformat(item["timestamp"].replace("Z","+00:00")).timestamp()
            if not START<=ts<=END:continue
            fields=set()
            if kind=="ip":
                if item.get("id.orig_h",item.get("src_ip"))==value:fields.add("src_ip")
                if item.get("id.resp_h",item.get("dest_ip"))==value:fields.add("dst_ip")
                if value in item.get("answers",[]):fields.add("dns_answer")
            else:
                normal=lambda s:s.lower().rstrip(".")
                if "query" in item and normal(item["query"])==value:fields.add("dns_query")
                if any(normal(x)==value for x in item.get("answers",[])):fields.add("dns_answer")
            if fields:expected.add((artifact,n,hashlib.sha256(line).hexdigest(),tuple(sorted(fields))))
    return expected,scanned,examined


def multipart(file):
    boundary="nf-pivot-"+uuid.uuid4().hex
    pieces=[]
    for name,value in (("site_id",file["site"]),("sensor_id",file["sensor"]),("source",file["source"])):
        pieces.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
    pieces.extend([f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{file["name"]}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode(),file["raw"],b"\r\n",f"--{boundary}--\r\n".encode()])
    return b"".join(pieces),f"multipart/form-data; boundary={boundary}"


def run():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--disposable-pilot",action="store_true",required=True)
    mode=ap.add_mutually_exclusive_group()
    mode.add_argument("--rows-only",action="store_true",help="Exercise independent fixture/oracle only; do not contact loopback")
    mode.add_argument("--in-process",action="store_true",help="Run actual FastAPI app on temporary storage with outbound network and external programs disabled")
    args=ap.parse_args()
    tag="pivot-"+uuid.uuid4().hex[:12]
    files=make_fixture(tag)
    expected={}
    for kind,value,count in (("ip",TARGET,5),("domain",DOMAIN,2)):
        t=time.perf_counter(); rows,scanned,examined=raw_oracle(files,tag,kind,value); elapsed=time.perf_counter()-t
        assert len(rows)==count and scanned==5
        expected[kind]=(rows,elapsed)
        print(f"Oracle {kind}: {len(rows)} correct rows, {scanned} source files, {examined} lines examined, {elapsed*1000:.3f} ms machine scan")
    if args.rows_only:return
    if args.in_process:
        in_process(files,tag,expected);return
    loopback(files,tag,expected)


def loopback(files,tag,expected):
    cfg=env_config()
    base="http://localhost:"+str(int(cfg.get("NETFUSION_PORT","3000")))
    project=str(uuid.UUID(cfg["NETFUSION_PROJECT_ID"]))
    prefix=f"/api/projects/{project}/telemetry"
    public=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    session=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def call(opener,path,method="GET",body=None,content_type=None):
        if not path.startswith("/") or path.startswith("//"):raise ValueError("Loopback relative paths only")
        headers={"Origin":base,"Accept":"application/json"}
        if content_type:headers["Content-Type"]=content_type
        req=urllib.request.Request(base+path,method=method,data=body,headers=headers)
        try:
            with opener.open(req,timeout=90) as response:return response.status,response.read()
        except urllib.error.HTTPError as error:return error.code,error.read()
    def obj(opener,path,method="GET",body=None,content_type=None,expected=(200,)):
        code,raw=call(opener,path,method,body,content_type)
        assert code in expected,f"{method} {path.rsplit('/',1)[-1]} returned {code}"
        return json.loads(raw)
    csrf=obj(session,"/api/auth/csrf")["csrfToken"]
    call(session,"/api/auth/callback/credentials","POST",urllib.parse.urlencode({"csrfToken":csrf,"email":cfg["NETFUSION_OWNER_EMAIL"],"password":cfg["NETFUSION_OWNER_PASSWORD"],"callbackUrl":base+"/dashboard"}).encode(),"application/x-www-form-urlencoded")
    assert any(p["id"]==project for p in obj(session,"/api/projects")["projects"])
    exercise(files,tag,expected,prefix,session,public,call,obj)


def in_process(files,tag,expected):
    from fastapi.testclient import TestClient
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
    with tempfile.TemporaryDirectory(prefix="nf-pivot-replay-") as state:
        project,owner=str(uuid.uuid4()),str(uuid.uuid4());token="fictional-pivot-test-token-only-0123456789"
        os.environ.update(NETFUSION_OWNER_ID=owner,NETFUSION_PROJECT_ID=project,NETFUSION_SERVICE_TOKEN=token,NETFUSION_DATA_DIR=state,
                          NETFUSION_EVIDENCE_KEY="fictional-pivot-test-evidence-key-only-0123456789",NETFUSION_ALLOW_EXTERNAL_AI="0",
                          NETFUSION_ALLOW_EXTERNAL_LOOKUPS="0",NETFUSION_ENABLE_LIVE_CAPTURE="0",NETFUSION_ALLOWED_CIDRS="")
        for key in ("GROQ_API_KEY","ABUSEIPDB_API_KEY","OPENAI_API_KEY"):os.environ.pop(key,None)
        def denied(*a,**k):raise OSError("Replay forbids outbound connections and external programs")
        socket.socket.connect=denied;socket.socket.connect_ex=denied;socket.create_connection=denied;socket.getaddrinfo=denied;subprocess.Popen=denied
        from main import app
        session={"Authorization":"Bearer "+token,"X-NetFusion-Project":project,"X-NetFusion-User":owner,"X-NetFusion-Role":"OWNER"}
        public={};client=TestClient(app)
        def call(opener,path,method="GET",body=None,content_type=None):
            if not path.startswith("/") or path.startswith("//"):raise ValueError("Local API relative paths only")
            headers={**opener,"Accept":"application/json"}
            if content_type:headers["Content-Type"]=content_type
            response=client.request(method,path,headers=headers,content=body)
            return response.status_code,response.content
        def obj(opener,path,method="GET",body=None,content_type=None,expected=(200,)):
            code,raw=call(opener,path,method,body,content_type)
            assert code in expected,f"{method} {path.rsplit('/',1)[-1]} returned {code}"
            return json.loads(raw)
        exercise(files,tag,expected,"/telemetry",session,public,call,obj)
        print("PASS replay used actual main.app with service authentication, isolated storage and outbound execution blocked; not browser/DB gateway verification")


def exercise(files,tag,expected,prefix,session,public,call,obj):
    retained={}; t=time.perf_counter()
    for file in files:
        body,ctype=multipart(file)
        result=obj(session,prefix+"/import","POST",body,ctype,expected=(200,201))
        retained[result["import"]["id"]]=file
        assert result["import"]["artifact"]["sha256"]==hashlib.sha256(file["raw"]).hexdigest()
    print(f"PASS retained six fictional source files in {(time.perf_counter()-t)*1000:.3f} ms machine time (one-time intake)")
    for kind,value in (("ip",TARGET),("domain",DOMAIN)):
        params={"site_id":tag,"kind":kind,"value":value,"start":iso(START),"end":iso(END),"offset":0,"limit":50}
        path=prefix+"/pivot?"+urllib.parse.urlencode(params)
        assert call(public,path)[0]==401
        t=time.perf_counter(); result=obj(session,path); elapsed=time.perf_counter()-t
        rows=set()
        for hit in result["hits"]:
            assert hit["import_id"] in retained
            file=retained[hit["import_id"]];event=hit["event"]
            assert file["site"]==event["site_id"]==tag
            for ref in event["source_refs"]:
                rows.add((ref["artifact_sha256"],ref["line_number"],ref["line_sha256"],tuple(sorted(hit["matched_fields"]))))
                exact=obj(session,prefix+"/imports/"+hit["import_id"]+"/line/"+str(ref["line_number"]))
                assert exact["line_sha256"]==ref["line_sha256"] and exact["artifact_sha256"]==ref["artifact_sha256"]
        assert rows==expected[kind][0],f"{kind} pivot must equal independent exact raw oracle"
        assert result["total"]==len(result["hits"])==len(rows) and result["searched_imports"]==5
        assert result["coverage"]["overall_complete"] is False and result["limitations"]
        print(f"PASS authenticated {kind} pivot: {len(rows)}/{len(rows)} correct hits, 0 unexpected hits, exact verified source lines; one query over 5 retained source files; {elapsed*1000:.3f} ms end-to-end machine request")
    print("PASS retrospective analyst task: initial alert to related source evidence beyond 4-import case limit. Fictional replay only; no claim of human time saved or detection accuracy.")

if __name__=="__main__":run()
