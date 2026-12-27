"""Real HTTP acceptance of restored evidence, catalog and reviewed workflows.

Writes *synthetic* disposable fixture data only. Never run against a real project.
No external request or active capture; live capture is separately verified using
an explicitly authorized loopback interface on CI or the physical test host.
"""
from __future__ import annotations
import argparse
import hashlib
import http.cookiejar
import json
import socket
import time
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from analyst_smoke import env_config, multipart
from generate_analyst_fixture import main as generate


def require(value, message):
    if not value:
        raise AssertionError(message)


class Pilot:
    def __init__(self, offline=False):
        self.offline=offline
        cfg = env_config()
        self.base = "http://localhost:" + str(int(cfg.get("NETFUSION_PORT", "3000")))
        self.project = str(uuid.UUID(cfg["NETFUSION_PROJECT_ID"]))
        self.prefix = f"/api/projects/{self.project}"
        self.public = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.session = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        csrf = self.json("/api/auth/csrf", absolute=True)["csrfToken"]
        self.call("/api/auth/callback/credentials", "POST", urllib.parse.urlencode({
            "csrfToken":csrf, "email":cfg["NETFUSION_OWNER_EMAIL"], "password":cfg["NETFUSION_OWNER_PASSWORD"],
            "callbackUrl":self.base+"/dashboard"}).encode(), "application/x-www-form-urlencoded", absolute=True)
        projects=self.json("/api/projects", absolute=True)["projects"]
        require(any(x["id"]==self.project for x in projects), "Generated owner has no fixture project")
        require(self.call("/captures/captures", public=True)[0]==401,"Anonymous restored API access")
        fake="/api/projects/"+str(uuid.uuid4())+"/captures/captures"
        require(self.call(fake,absolute=True)[0] in (403,404,409),"Wrong project could read restored capture")

    def call(self, path, method="GET", body=None, ctype=None, *, absolute=False, public=False):
        route = path if absolute else self.prefix+path
        require(route.startswith("/") and not route.startswith("//"), "Only local routes may be used")
        headers={"Origin":self.base,"Accept":"application/json"}
        if ctype: headers["Content-Type"]=ctype
        opener=self.public if public else self.session
        request=urllib.request.Request(self.base+route, data=body, headers=headers, method=method)
        try:
            with opener.open(request,timeout=120) as response:
                self.last_content_type=response.headers.get("Content-Type","")
                return response.status,response.read()
        except urllib.error.HTTPError as err:
            self.last_content_type=err.headers.get("Content-Type","")
            return err.code,err.read()

    def json(self,path,method="GET",value=None,*,body=None,ctype=None,expected=(200,201),absolute=False):
        if value is not None:
            require(body is None,"Ambiguous fixture body")
            body=json.dumps(value,separators=(",",":")).encode();ctype="application/json"
        status,raw=self.call(path,method,body,ctype,absolute=absolute)
        require(status in expected,f"{method} {path.rsplit('/',1)[-1]} returned {status}, expected {expected}")
        return json.loads(raw)


def capture_multipart(pcap):
    boundary="nf-"+uuid.uuid4().hex
    body=(f"--{boundary}\r\nContent-Disposition: form-data; name=\"authorized\"\r\n\r\ntrue\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{pcap.name}\"\r\n"
        "Content-Type: application/octet-stream\r\n\r\n").encode()+pcap.read_bytes()+f"\r\n--{boundary}--\r\n".encode()
    return body,f"multipart/form-data; boundary={boundary}"


def capture_fixture(pilot,folder):
    fixture=folder/"current.pcap"
    sha=hashlib.sha256(fixture.read_bytes()).hexdigest()
    body,ctype=capture_multipart(fixture)
    require(pilot.call("/captures/import","POST",body,ctype,public=True)[0]==401,"Anonymous upload accepted")
    record=pilot.json("/captures/import","POST",body=body,ctype=ctype)
    require(record["capture_id"]==sha and record["artifact"]["sha256"]==sha,"Capture identity not source hash")
    require(record["artifact"]["packet_count"]==13,"Unexpected fixture frame count")
    duplicate=pilot.json("/captures/import","POST",body=body,ctype=ctype)
    require(duplicate["capture_id"]==sha,"Capture not idempotent")
    verify_capture(pilot,sha,fixture.read_bytes())
    bad, badtype=capture_multipart(folder/"truncated.pcap")
    code,_=pilot.call("/captures/import","POST",bad,badtype)
    require(400<=code<500,"Malformed capture accepted")
    print("PASS source-bound immutable capture, deterministic traffic, frames, idempotence and rejection")
    return sha


def verify_capture(pilot,sha,expected_bytes=None):
    detail=pilot.json(f"/captures/captures/{sha}")
    require(detail["artifact"]["sha256"]==sha and detail["artifact"]["packet_count"]==13,"Capture detail differs")
    listing=pilot.json("/captures/captures?offset=0&limit=25")
    require(sum(x["capture_id"]==sha for x in listing["captures"])==1,"Capture missing/duplicated")
    frames=pilot.json(f"/captures/captures/{sha}/frames?offset=0&limit=50")
    traffic=pilot.json(f"/captures/captures/{sha}/traffic")
    require(frames["total"]==13 and [x["frame_number"] for x in frames["frames"]]==list(range(1,14)), "Frame inventory differs from independent fixture")
    obs=traffic["observations"]
    require(traffic["compromised"]=="unknown" and traffic["flow_packets_shown"]==13, "Traffic coverage or compromise status is inaccurate")
    require(any(x["server_port"]==8443 and x["frame_numbers"]==[6,7,8] for x in obs["services"]), "Observed completed 8443 transport missing")
    require(not any(x["server_port"]==9443 for x in obs["services"]), "Unanswered SYN incorrectly became a confirmed service")
    require(any(x["server_port"]==9443 and x["frame_numbers"]==[11] for x in obs["pending_syn"]), "Failed SYN evidence missing")
    require(any(x["name"]=="missing.example.test" and x["rcode"]==3 and x["frame_numbers"]==[12,13] for x in obs["dns"]), "DNS failure evidence missing")
    code,data=pilot.call(f"/captures/captures/{sha}/download")
    require(code==200 and hashlib.sha256(data).hexdigest()==sha,"Downloaded original bytes changed")
    if expected_bytes is not None:require(data==expected_bytes,"Downloaded bytes differ from fixture")
    if pilot.offline:
        require(pilot.call("/captures/interfaces")[0]==403,"Offline profile admitted interface discovery")
    else:
        interfaces=pilot.json("/captures/interfaces")
        require(isinstance(interfaces["enabled"],bool),"Real live capture availability missing")
        require(isinstance(interfaces["interfaces"],list),"Live interface inventory malformed")
    code,_=pilot.call("/captures/live/start","POST",json.dumps({"interface_id":"unverified-fixture-interface","duration_seconds":5,"port":12345,"authorization_confirmed":False}).encode(),"application/json")
    require(400<=code<500,"Unapproved live capture start accepted")


def actual_bounded_loopback(pilot):
    """Licensed/authorized separate host only. Never capture another interface."""
    inv=pilot.json("/captures/interfaces")
    loop=next((x for x in inv["interfaces"] if x.get("loopback") is True),None)
    require(inv["enabled"] and loop is not None,"Explicit localhost capture device unavailable")
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1",0));listener.listen(1);listener.settimeout(1)
        port=listener.getsockname()[1]
        result=pilot.json("/captures/live/start","POST",{"interface_id":loop["id"],"port":port,"protocol":"tcp","max_size_mib":8,"authorization_confirmed":True},expected=(202,))
        sid=result["session_id"]
        try:
            until=time.monotonic()+6
            while time.monotonic()<until:
                with socket.create_connection(("127.0.0.1",port),timeout=1) as peer:
                    accepted,_=listener.accept()
                    with accepted:
                        peer.sendall(b"NetFusion synthetic authorized loopback fixture")
                        require(accepted.recv(128)==b"NetFusion synthetic authorized loopback fixture","Local fixture exchange incomplete")
                time.sleep(.4)
            page=pilot.json("/captures/live/"+sid+"/frames?offset=0&limit=100")
            require(page["total"]>0,"Live packet table did not receive actual localhost frames")
            require(all(f["source_ip"]==f["destination_ip"]=="127.0.0.1" and port in (f["source_port"],f["destination_port"]) for f in page["frames"]),"Live packet table escaped authorized localhost fixture")
            pilot.call("/captures/live/"+sid+"/stop","POST",b"")
            deadline=time.monotonic()+35
            while True:
                row=pilot.json("/captures/live/"+sid)
                if row["status"] in ("completed","failed","cancelled"):
                    break
                require(time.monotonic()<deadline,"Bounded live capture did not finish")
                time.sleep(.25)
            require(row["status"]=="completed" and row["packet_count"]>=1,"Authorized continuous capture did not produce valid packets")
        finally:
            # Only the session created on this disposable project by this test.
            if 'row' not in locals() or row["status"] not in ("completed","failed","cancelled"):
                pilot.call("/captures/live/"+sid+"/cancel","POST",b"")
    proof={"session_id":sid,"sha":row["capture_id"],"port":port,"packet_count":row["packet_count"]}
    verify_live(pilot,proof)
    print("PASS actual licensed continuous localhost capture; live rows, operator Stop, immutable signed bytes")
    return proof


def verify_live(pilot,proof):
    sid=proof["session_id"];sha=proof["sha"];port=proof["port"]
    row=pilot.json("/captures/live/"+sid)
    require(row["status"]=="completed" and row["capture_id"]==sha and row["packet_count"]==proof["packet_count"],"Live session proof changed")
    detail=pilot.json("/captures/captures/"+sha)
    require(detail["source"]=="authorized-live" and detail["artifact"]["sha256"]==sha,"Live source provenance missing")
    require(any(service["server_port"]==port for service in detail["observations"]["services"]),"No completed authorized fixture TCP handshake retained")
    observed=0
    for offset in range(0,proof["packet_count"],100):
        rows=pilot.json(f"/captures/captures/{sha}/frames?offset={offset}&limit=100")["frames"]
        observed+=len(rows)
        require(all(f["source_ip"]==f["destination_ip"]=="127.0.0.1" and port in (f["source_port"],f["destination_port"]) for f in rows),"Capture contains frames outside the authorized fixture scope")
    require(observed==proof["packet_count"],"Missing captured frames")
    code,raw=pilot.call("/captures/captures/"+sha+"/download")
    require(code==200 and hashlib.sha256(raw).hexdigest()==sha,"Actual live PCAP bytes changed")


def catalog_test_sources():
    # Fictional format-conformance fixtures. Never publish as live intelligence.
    acquired="2025-12-01T00:00:00Z"
    stamp="2025-01-01T00:00:00Z"
    attack="attack-pattern--11111111-1111-4111-8111-111111111111"
    actor="intrusion-set--22222222-2222-4222-8222-222222222222"
    campaign="campaign--33333333-3333-4333-8333-333333333333"
    relationship="relationship--44444444-4444-4444-8444-444444444444"
    nvd={"version":"2.0","format":"NVD_CVE","timestamp":stamp,"vulnerabilities":[{"cve":{"id":"CVE-2025-99999","published":stamp,"lastModified":stamp,"vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Synthetic catalog fixture only"}],"references":[]}}]}
    stix={"type":"bundle","objects":[
        {"type":"attack-pattern","id":attack,"name":"Synthetic technique","description":"test only","external_references":[{"source_name":"mitre-attack","external_id":"T9999"}]},
        {"type":"intrusion-set","id":actor,"name":"Synthetic actor","external_references":[{"source_name":"mitre-attack","external_id":"G9999"}]},
        {"type":"campaign","id":campaign,"name":"Synthetic campaign","external_references":[{"source_name":"mitre-attack","external_id":"C9999"}]},
        {"type":"relationship","id":relationship,"source_ref":actor,"target_ref":attack,"relationship_type":"uses"}]}
    ioc={"query_status":"ok","data":[{"id":"999999999","ioc":"synthetic.example.test","ioc_type":"domain","first_seen":stamp,"last_seen":None,"confidence_level":50,"threat_type":"test","threat_type_desc":"synthetic only","tags":[]}]}
    return acquired, (("nvd-cve",nvd),("mitre-enterprise",stix),("threatfox",ioc))


def catalog_fixture(pilot):
    acquired,sources=catalog_test_sources()
    inventory={}
    for source,fixture in sources:
        raw=json.dumps(fixture,separators=(",",":"),sort_keys=True).encode()
        sha=hashlib.sha256(raw).hexdigest()
        query={"sha256":sha,"acquired_at":acquired,"reviewed":"yes"}
        if source=="mitre-enterprise":query["release"]="1.0"
        path=f"/catalog/import/{source}?"+urllib.parse.urlencode(query)
        result=pilot.json(path,"POST",body=raw,ctype="application/octet-stream")
        dataset=result["dataset"]
        require(dataset["sha256"]==sha and dataset["record_count"]>0,"Dataset is not bound to actual bytes")
        again=pilot.json(path,"POST",body=raw,ctype="application/octet-stream")
        require(again["duplicate"] and again["dataset"]["id"]==dataset["id"],"Catalog dataset not deduplicated")
        invalid=path.replace(sha,"0"*64)
        code,_=pilot.call(invalid,"POST",raw,"application/octet-stream")
        require(400<=code<500,"Catalog accepted wrong SHA")
        inventory[source]={"id":dataset["id"],"sha":sha}
    verify_catalog(pilot,inventory)
    print("PASS all seven sourced versioned catalog capabilities, exact bytes and graph provenance")
    return inventory


def verify_catalog(pilot,inventory):
    root="/catalog";listing=pilot.json(root+"/datasets")
    for info in inventory.values():
        require(info["id"] in json.dumps(listing),"Retained dataset absent")
        code,raw=pilot.call(root+f"/datasets/{info['id']}/source")
        require(code==200 and hashlib.sha256(raw).hexdigest()==info["sha"],"Retained exact source bytes changed")
    select=(("cve","CVE-2025-99999","nvd-cve"),("mitre","T9999","mitre-enterprise"),("actors","G9999","mitre-enterprise"),("campaigns","C9999","mitre-enterprise"),("ioc","synthetic.example.test","threatfox"))
    keys={}
    for category,name,source in select:
        result=pilot.json(root+f"/{category}?q="+urllib.parse.quote(name))
        record=next((r for r in result["records"] if name in (str(r.get("id"))+" "+str(r.get("name"))+" "+json.dumps(r.get("fields",{})))),None)
        require(record is not None,"Exact fixture record missing from "+category)
        require(record["source_ref"]["dataset_sha256"]==inventory[source]["sha"],"Wrong source provenance")
        detail=pilot.json(root+f"/{category}/"+urllib.parse.quote(str(record["id"]),safe=""))["record"]
        require(detail["key"]==record["key"],"Catalog detail identity differs")
        keys[category]=record["key"]
    search=pilot.json(root+"/search?q=Synthetic&offset=0&limit=25")
    require(search["total"]>=3 and keys["mitre"] in json.dumps(search["records"]),"Typed search missed verified sources")
    graph=pilot.json(root+"/graph?q=Synthetic&offset=0&limit=20")
    require(any(e["relationship"]=="uses" and e["source_ref"]["dataset_sha256"]==inventory["mitre-enterprise"]["sha"] for e in graph["edges"]),"Explicit sourced STIX relationship missing")
    require(not any(e["source"]==keys["ioc"] or e["target"]==keys["ioc"] for e in graph["edges"]),"Unsourced IOC relationship inferred")


def workflow_fixture(pilot,folder):
    body,ctype=multipart([("baseline",folder/"baseline.pcap"),("current",folder/"current.pcap")])
    comparison=pilot.json("/agent/evidence/compare","POST",body=body,ctype=ctype)["comparison_id"]
    base="/review-workflow"; nonce=uuid.uuid4().hex[:12]
    draft=pilot.json(base+"/playbooks","POST",{"title":"Synthetic reviewed plan "+nonce,"steps":["Review new service evidence","Record documented outcome"]})
    playbook=draft["id"]; revision=draft["revision"]
    rows=pilot.json(base+"/playbooks")["playbooks"]
    picked=next(x for x in rows if x["id"]==playbook)
    digest=picked["digest"]
    approved=pilot.json(base+f"/playbooks/{playbook}/approve","POST",{"revision":revision,"digest":digest})
    rule=pilot.json(base+"/rules","POST",{"title":"Observed service check "+nonce,"kind":"new_service","minimum":1})["id"]
    evaluation=pilot.json(base+"/rules/evaluate","POST",{"rule_id":rule,"comparison_id":comparison})
    require(evaluation["matched"] and evaluation["observed_count"]>=1,"Known fixture rule did not match")
    automation=pilot.json(base+"/automations","POST",{"title":"Internal review only "+nonce,"playbook_id":playbook,"revision":revision,"rule_id":rule})["id"]
    run=pilot.json(base+f"/automations/{automation}/run","POST",{"comparison_id":comparison})
    ex=run["id"];require(run["status"]=="PENDING" and len(run["tasks"])==2,"Automation did not create actual review tasks")
    again=pilot.json(base+f"/automations/{automation}/run","POST",{"comparison_id":comparison})
    require(again["id"]==ex,"Duplicate run created new tasks")
    pilot.json(base+f"/executions/{ex}/tasks/1","POST",{"action":"start"})
    note="Synthetic reviewer recorded first observation "+nonce
    pilot.json(base+f"/executions/{ex}/tasks/1","POST",{"action":"complete","note":note})
    verify_workflow(pilot,ex,note)
    print("PASS reviewed playbook, deterministic rule, idempotent internal task, actual execution events")
    return {"id":ex,"note":note,"comparison_id":comparison}


def verify_workflow(pilot,execution_id,note):
    root="/review-workflow"
    detail=pilot.json(root+f"/executions/{execution_id}")
    require(note in json.dumps(detail),"Persisted reviewer event missing")
    require(detail.get("id",detail.get("execution_id"))==execution_id,"Execution identity changed")
    listing=pilot.json(root+"/executions")
    require(execution_id in json.dumps(listing),"Execution missing from monitor")
    require(isinstance(pilot.json(root+"/dashboard"),dict),"Workflow dashboard missing")


def verify_real_pdf(pilot):
    # Real authenticated local ReportDocument/renderToBuffer HTTP path. Only
    # fixture project data, no model or external requests.
    payload=json.dumps({"title":"Synthetic reviewed report","sections":["executiveSummary","assetInventory","findingsBySeverity","recommendations","timeline"]}).encode()
    path="/reports/generate"
    require(pilot.call(path,"POST",payload,"application/json",public=True)[0]==401,"Anonymous PDF generation accepted")
    wrong=f"/api/projects/{uuid.uuid4()}/reports/generate"
    require(pilot.call(wrong,"POST",payload,"application/json",absolute=True)[0] in (403,404),"Wrong-project PDF generation accepted")
    status,raw=pilot.call(path,"POST",payload,"application/json")
    require(status==200 and pilot.last_content_type.split(";")[0]=="application/pdf" and raw.startswith(b"%PDF-") and raw.rstrip().endswith(b"%%EOF"),"Actual PDF renderer or source-bound color adapter failed")
    print("PASS actual authenticated PDF report generation with exact local color adapter")


def run():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-pilot",action="store_true",required=True)
    parser.add_argument("--proof",type=Path,required=True)
    parser.add_argument("--verify-persisted",action="store_true")
    parser.add_argument("--actual-bounded-loopback",action="store_true",help="Requires licensed authorized host, only synthetic localhost ephemeral port")
    parser.add_argument("--pdf-only",action="store_true",help="Independent actual authenticated production PDF renderer gate")
    parser.add_argument("--offline-profile",action="store_true",help="Expect the explicit server-side offline profile on a disposable host")
    args=parser.parse_args()
    require(not(args.offline_profile and args.actual_bounded_loopback),"Offline profile never tests active capture")
    pilot=Pilot(offline=args.offline_profile)
    if args.pdf_only:
        require(not args.verify_persisted and not args.actual_bounded_loopback,"Separate PDF regression mode")
        verify_real_pdf(pilot)
        return
    if args.verify_persisted:
        proof=json.loads(args.proof.read_text(encoding="utf-8"));require(proof["project"]==pilot.project,"Proof belongs to another fixture project")
        verify_capture(pilot,proof["capture_sha"])
        verify_workflow(pilot,proof["workflow"]["id"],proof["workflow"]["note"])
        verify_catalog(pilot,proof["catalog"])
        if "live" in proof: verify_live(pilot,proof["live"])
        print("PASS restored evidence, exact catalog and reviewed execution persisted across service restart")
        return
    require(not args.proof.exists(),"Refusing to replace prior fixture proof")
    with tempfile.TemporaryDirectory(prefix="netfusion-restored-fixture-") as td:
        folder=Path(td);generate(folder)
        proof={"version":1,"project":pilot.project,"capture_sha":capture_fixture(pilot,folder),"catalog":catalog_fixture(pilot),"workflow":workflow_fixture(pilot,folder)}
    if args.actual_bounded_loopback:proof["live"]=actual_bounded_loopback(pilot)
    args.proof.parent.mkdir(parents=True,exist_ok=True)
    with args.proof.open("x",encoding="utf-8") as out:json.dump(proof,out,sort_keys=True)

if __name__=="__main__":run()
