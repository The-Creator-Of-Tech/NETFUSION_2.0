"""End-to-end evidence comparison against deterministic synthetic PCAPs in the disposable local pilot.
This writes comparison/disposition data. It must NOT be run against a real customer project.
No live scans, external network or model calls. Optional actual-loopback mode
uses bounded self-generated traffic on an authorized disposable host only.
"""
from __future__ import annotations
import argparse
import hashlib
import http.cookiejar
import json
import os
import re
import runpy
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

def env_config():
    return dict(line.split("=",1) for line in (ROOT / ".env").read_text(encoding="utf-8-sig").splitlines() if line and not line.startswith("#") and "=" in line)

def multipart(files):
    boundary="nf-" + uuid.uuid4().hex
    parts=[]
    for field,path in files:
        parts += [f"--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{path.name}\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode(),path.read_bytes(),b"\r\n"]
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts),f"multipart/form-data; boundary={boundary}"

def run():
    if not __debug__: raise RuntimeError("Acceptance assertions must not be disabled")
    args=argparse.ArgumentParser(description=__doc__)
    args.add_argument("--disposable-pilot",action="store_true",required=True,help="Confirm a disposable isolated project only")
    args.add_argument("--actual-loopback",action="store_true",help="Also capture only two private local TCP listeners using TShark on an authorized CI runner")
    args.add_argument("--verify-persisted",action="store_true",help="After collector restart, assert original comparison and saved browser disposition remain")
    args.add_argument("--verify-cli-persisted",action="store_true",help="After a disposable CLI restart, assert the original comparison and CLI synthetic disposition remain")
    args.add_argument("--loopback-proof",type=Path,help="Write synthetic loopback comparison manifest for restart verification")
    args.add_argument("--verify-loopback-proof",type=Path,help="Check persisted real-loopback evidence after a fresh app process")
    options=args.parse_args()
    if options.loopback_proof and not options.actual_loopback:
        args.error("--loopback-proof requires --actual-loopback")
    if options.verify_loopback_proof and (options.actual_loopback or options.verify_persisted or options.verify_cli_persisted or options.loopback_proof):
        args.error("--verify-loopback-proof is a separate post-restart mode")
    cfg=env_config()
    base="http://localhost:"+str(int(cfg.get("NETFUSION_PORT","3000")))
    project=str(uuid.UUID(cfg["NETFUSION_PROJECT_ID"]))
    prefix=f"/api/projects/{project}/agent/evidence"
    public=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    session=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def call(opener,route,method="GET",body=None,ctype=None):
        hdr={"Origin":base,"Accept":"application/json"}
        if ctype:hdr["Content-Type"]=ctype
        try:
            with opener.open(urllib.request.Request(base+route,method=method,data=body,headers=hdr),timeout=120) as r:
                return r.status,r.read(),dict(r.headers)
        except urllib.error.HTTPError as ex:
            return ex.code,ex.read(),dict(ex.headers)
    def json_call(opener,path,method="GET",body=None,ctype=None,expected=(200,)):
        code,raw,_=call(opener,path,method,body,ctype)
        assert code in expected, f"{method} {path.rsplit('/',1)[-1]} returned {code}, expected {expected}"
        return json.loads(raw)
    def verify_actual(proof):
        cid=proof["comparison_id"]
        assert isinstance(cid,str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}",cid)
        retrieved=json_call(session,prefix+"/compare/"+cid)
        assert retrieved["comparison_id"]==cid
        assert retrieved["findings"]==proof["findings"]
        assert retrieved["observations"]==proof["observations"]
        assert retrieved["compromised"]=="unknown"
        for name in ("baseline","current"):
            assert retrieved[name]["sha256"]==proof[name]["sha256"]
            assert retrieved[name]["packet_count"]==proof[name]["packet_count"]
        catalog=json_call(session,prefix+"/comparisons")["comparisons"]
        assert sum(x["comparison_id"]==cid for x in catalog)==1
        review=json_call(session,prefix+"/compare/"+cid+"/dispositions")["dispositions"]
        assert any(r["finding_id"]==proof["finding_id"] and r["status"]=="needs_investigation" and r["note"]==proof["note"] for r in review)
        code,raw,_=call(session,f"/api/projects/{project}/evidence-report/{cid}")
        assert code==200 and len(raw)>100
        report=raw.decode("utf-8")
        for name in ("baseline","current"):
            assert proof[name]["sha256"] in report
        assert proof["note"] in report
        assert "needs_investigation" in report.lower() or "needs investigation" in report.lower()
    deadline=time.monotonic()+240
    while True:
        try:
            if call(public,"/login")[0]==200: break
        except OSError: pass
        if time.monotonic()>deadline:raise RuntimeError("Frontend did not become reachable")
        time.sleep(2)
    assert call(public,prefix+"/comparisons")[0]==401
    csrf=json_call(session,"/api/auth/csrf")["csrfToken"]
    call(session,"/api/auth/callback/credentials","POST",urllib.parse.urlencode({"csrfToken":csrf,"email":cfg["NETFUSION_OWNER_EMAIL"],"password":cfg["NETFUSION_OWNER_PASSWORD"],"callbackUrl":base+"/dashboard"}).encode(),"application/x-www-form-urlencoded")
    projects=json_call(session,"/api/projects")["projects"]
    assert any(p["id"]==project for p in projects), "Generated owner did not get provisioned project"
    print("PASS real database-backed owner sign-in and project lookup")
    fake_project=str(uuid.uuid4())
    assert call(session,f"/api/projects/{fake_project}/agent/evidence/comparisons")[0] in (403,404,409)
    print("PASS unrelated project denied")
    if options.verify_loopback_proof:
        proof=json.loads(options.verify_loopback_proof.read_text(encoding="utf-8"))
        verify_actual(proof)
        print("PASS fresh application processes retained real captured PCAP comparison, exact hashes, disposition and report without re-import")
        return
    if options.verify_persisted and options.verify_cli_persisted:
        raise SystemExit("Choose exactly one persistence fixture mode.")
    with tempfile.TemporaryDirectory(prefix="nf-analyst-") as folder:
        from generate_analyst_fixture import main as generate
        f=Path(folder);generate(f)
        manifest=json.loads((f/"manifest.json").read_text())
        if options.verify_persisted or options.verify_cli_persisted:
            wait_end=time.monotonic()+120
            while True:
                code,raw,_=call(session,prefix+"/comparisons")
                if code==200: break
                if time.monotonic()>wait_end:raise RuntimeError("Collector did not recover after restart")
                time.sleep(2)
            records=json.loads(raw)["comparisons"]
            matching=[x for x in records if x["baseline"]["sha256"]==manifest["artifact"]["baseline.pcap"]["sha256"] and x["current"]["sha256"]==manifest["artifact"]["current.pcap"]["sha256"]]
            assert len(matching)==1,"Golden comparison was lost or duplicated after restart"
            cid=matching[0]["comparison_id"]
            comp=json_call(session,prefix+"/compare/"+cid)
            check_comparison(comp,manifest)
            reviews=json_call(session,prefix+"/compare/"+cid+"/dispositions")["dispositions"]
            if options.verify_cli_persisted:
                assert any(r["status"]=="needs_investigation" and r["note"]=="Synthetic CI observation; verify authorized change" for r in reviews),"CLI analyst review was lost after restart"
            else:
                assert any(r["status"]=="benign" and "Browser acceptance:" in r["note"] for r in reviews),"Browser analyst review was lost after restart"
            print("PASS collector restart retained comparison, frames and analyst disposition without re-import")
            return
        body,ct=multipart([("baseline",f/"baseline.pcap"),("current",f/"current.pcap")])
        assert call(public,prefix+"/compare","POST",body,ct)[0]==401,"Anonymous PCAP upload was not denied"
        start=time.perf_counter()
        result=json_call(session,prefix+"/compare","POST",body,ct,expected=(200,201))
        elapsed=time.perf_counter()-start
        check_comparison(result,manifest)
        print(f"PASS actual uploaded bytes -> verified evidence comparison in {elapsed:.3f}s (machine time, not analyst time)")
        cid=result["comparison_id"]
        detail=json_call(session,prefix+"/compare/"+cid)
        assert detail["comparison_id"]==cid
        assert detail["findings"]==result["findings"],"Retrieved evidence differs from original comparison"
        again=json_call(session,prefix+"/compare","POST",body,ct,expected=(200,201))
        assert again["comparison_id"]==cid,"Duplicate comparison was not deduplicated"
        for invalid in ["truncated.pcap","empty.pcap"]:
            bad,bt=multipart([("baseline",f/"baseline.pcap"),("current",f/invalid)])
            code,raw,_=call(session,prefix+"/compare","POST",bad,bt)
            assert code in (400,413,415,422),f"{invalid} returned {code}; must reject explicitly"
        print("PASS immutable result round trip, duplicate idempotence and invalid capture rejection")
        record=result["findings"][0]; fid=record["id"]
        url=prefix+"/compare/"+cid+"/dispositions/"+fid
        rv=json_call(session,url,"PUT",json.dumps({"status":"needs_investigation","note":"Synthetic CI observation; verify authorized change"}).encode(),"application/json",expected=(200,201))
        disp=json_call(session,prefix+"/compare/"+cid+"/dispositions")["dispositions"]
        assert any(x["finding_id"]==fid and x["status"]=="needs_investigation" for x in disp)
        code,report,headers=call(session,f"/api/projects/{project}/evidence-report/{cid}")
        assert code==200 and len(report)>100
        rt=report.decode("utf-8")
        assert manifest["artifact"]["current.pcap"]["sha256"] in rt
        assert "needs_investigation" in rt.lower() or "needs investigation" in rt.lower()
        assert "Synthetic CI observation" in rt
        print("PASS persisted analyst disposition and evidence report including source hash")
        if options.actual_loopback:
            if os.name=="nt":
                actual_generate=runpy.run_path(str(ROOT/"desktop/tests/windows-npcap-loopback.py"))["generate"]
            else:
                from loopback_fixture import generate as actual_generate
            ports=actual_generate(f)
            raw,typ=multipart([("baseline",f/"loopback-baseline.pcap"),("current",f/"loopback-current.pcap")])
            actual=json_call(session,prefix+"/compare","POST",raw,typ,expected=(200,201))
            for name in ("baseline","current"):
                assert actual[name]["sha256"]==hashlib.sha256((f/("loopback-"+name+".pcap")).read_bytes()).hexdigest()
                assert actual[name]["packet_count"]>0
            bports={x["server_port"] for x in actual["observations"]["baseline"]["services"]}
            cports={x["server_port"] for x in actual["observations"]["current"]["services"]}
            assert bports=={ports[0]} and cports==set(ports),(bports,cports,ports)
            additions=[x for x in actual["findings"] if x["kind"]=="new_service"]
            assert len(additions)==1 and actual["compromised"]=="unknown"
            if options.loopback_proof:
                actual_id=actual["comparison_id"]
                actual_fid=additions[0]["id"]
                actual_note="Isolated loopback capture acceptance; review newly observed synthetic service"
                json_call(session,prefix+"/compare/"+actual_id+"/dispositions/"+actual_fid,"PUT",json.dumps({"status":"needs_investigation","note":actual_note}).encode(),"application/json",expected=(200,201))
                proof={"comparison_id":actual_id,"finding_id":actual_fid,"note":actual_note,
                       "findings":actual["findings"],"observations":actual["observations"],
                       **{name:{"sha256":actual[name]["sha256"],"packet_count":actual[name]["packet_count"]} for name in ("baseline","current")}}
                verify_actual(proof)
                # Exclusive creation: never overwrite an existing file. Contains only synthetic
                # fixture IDs/hashes/observations, no credentials or raw packets.
                with options.loopback_proof.open("x",encoding="utf-8") as dest:
                    json.dump(proof,dest)
                print("PASS actual captured evidence and analyst report retained")
            print("PASS actual OS-generated loopback captures: new completed TCP service identified correctly without external traffic")
    print("PASS golden analyst acceptance workflow. This is a controlled fixture test, not an IDS accuracy claim.")

def check_comparison(result,manifest):
    assert result["source"]=="offline-pcap"
    assert result["compromised"]=="unknown"
    for kind,count in [("baseline",5),("current",13)]:
        assert result[kind]["packet_count"]==count
        assert result[kind]["sha256"]==manifest["artifact"][kind+".pcap"]["sha256"]
    ids=[x["id"] for x in result["findings"]]
    assert len(ids)==len(set(ids))
    # Exact semantic assertions are defined against the comparison API's typed contract.
    check_observations(result)
    for x in result["findings"]:
        assert x.get("evidence"), "Untraceable finding"
        for e in x["evidence"]:
            assert e["artifact_sha256"] in (result["current"]["sha256"],result["baseline"]["sha256"])
            limit=13 if e["artifact_sha256"]==result["current"]["sha256"] else 5
            assert e["frame_numbers"] and all(1<=frame<=limit for frame in e["frame_numbers"]),"Invalid frame reference"

def check_observations(result):
    assert len(result["findings"]) == 4, "Expected exactly four evidence-backed changes"
    by_kind={x["kind"]:x for x in result["findings"]}
    assert set(by_kind)=={"new_service","new_dns_resolution","dns_failure","unanswered_syn"}
    expected={"new_service":[6,7,8],"new_dns_resolution":[9,10],"dns_failure":[12,13],"unanswered_syn":[11]}
    for kind,frames in expected.items():
        finding=by_kind[kind]
        assert finding["status"]=="observed"
        assert finding["severity"] in ("info","review")
        observed=set()
        for e in finding["evidence"]:
            if e["artifact_sha256"]==result["current"]["sha256"]:observed.update(e["frame_numbers"])
        assert observed==set(frames),(kind,observed)
    base=result["observations"]["baseline"]
    cur=result["observations"]["current"]
    assert {(i["server_ip"],i["server_port"]) for i in base["services"]}=={("10.10.0.20",443)}
    assert {(i["server_ip"],i["server_port"]) for i in cur["services"]}=={("10.10.0.20",443),("10.10.0.20",8443)}
    assert {(i["server_ip"],i["server_port"]) for i in cur["pending_syn"]}=={("10.10.0.20",9443)}
    dns={i["name"]:i for i in cur["dns"]}
    assert dns["updates.example.test"]["status"]=="resolved" and dns["updates.example.test"]["answers"]==["192.0.2.44"]
    assert dns["missing.example.test"]["status"]=="failure" and dns["missing.example.test"]["rcode"]==3 and not dns["missing.example.test"]["answers"]
    assert result["limitations"],"Visibility limitations must be explicit"

if __name__=="__main__":run()
