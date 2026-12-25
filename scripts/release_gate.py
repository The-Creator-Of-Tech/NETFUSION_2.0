#!/usr/bin/env python3
"""Controlled release-gate checks against a disposable NetFusion 2.0 Compose stack.

Never run against an existing analyst/customer project. Generated synthetic input only;
no external target, network scan, live capture, or provider calls. This intentionally
edits only files produced by its own fixture and restores original bytes, and stops/
restarts its disposable collector to exercise failure handling.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from analyst_smoke import env_config, multipart
from generate_analyst_fixture import frames, pcap_bytes

ROOT = Path(__file__).resolve().parent.parent
HEX = re.compile(r"^[0-9a-f]{64}$")


class GateFailure(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise GateFailure(message)


def safe_project_name(name, environ=os.environ):
    """CI's stock stack is disposable; an operator must use a separate project name."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,60}", name):
        raise GateFailure("Invalid Compose project name")
    is_ci = environ.get("GITHUB_ACTIONS") == "true" and bool(environ.get("GITHUB_RUN_ID"))
    if not name.startswith("nf-release-qa-") and not (is_ci and name == "netfusion2"):
        raise GateFailure("Use isolated Compose project nf-release-qa-<suffix>; stock netfusion2 is CI-only")
    return name


def percentile(values, percent):
    require(bool(values), "Empty latency sample")
    ordered = sorted(values)
    rank = max(0, (len(ordered) * percent + 99) // 100 - 1)
    return ordered[rank]


class Gate:
    def __init__(self, compose_project):
        self.cfg = env_config()
        self.project = str(uuid.UUID(self.cfg["NETFUSION_PROJECT_ID"]))
        self.origin = "http://localhost:" + str(int(self.cfg.get("NETFUSION_PORT", "3000")))
        self.public = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.jar = http.cookiejar.CookieJar()
        self.session = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(self.jar))
        self.prefix = f"/api/projects/{self.project}/agent/evidence"
        self.compose = ["docker", "compose", "--project-name", safe_project_name(compose_project),
                        "--project-directory", str(ROOT), "--env-file", str(ROOT / ".env"),
                        "-f", str(ROOT / "compose.yaml")]
        self.results = []
        self.fixture = None
        self.telemetry = None

    def command(self, args, input=None, timeout=120):
        try:
            result = subprocess.run(args, input=input, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, check=False, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired):
            raise GateFailure("Docker Compose unavailable or timed out; no full-stack gate completed") from None
        require(result.returncode == 0, f"Compose command failed ({result.returncode}); inspect local diagnostics without secrets")
        return result.stdout

    def preflight(self, name):
        # Verify actual containers are the named disposable stack from this checkout;
        # never stop a container merely based on a name.
        for service in ("frontend", "backend", "gateway", "frontend-db", "backend-db"):
            cid = self.command(self.compose + ["ps", "-q", service]).decode().strip()
            require(re.fullmatch(r"[a-f0-9]{12,64}", cid) is not None, f"One running disposable {service} container required")
            raw = self.command(["docker", "inspect", "--format", "{{json .Config.Labels}}", cid])
            labels = json.loads(raw)
            require(labels.get("com.docker.compose.project") == name
                    and labels.get("com.docker.compose.service") == service
                    and Path(labels.get("com.docker.compose.project.working_dir", "")).resolve() == ROOT,
                    "Container ownership does not match isolated checkout/project")
        # Verify this .env points to exactly the running backend before any fixture edits.
        result = json.loads(self.container_python(
            "import os,json; print(json.dumps({'project':os.environ.get('NETFUSION_PROJECT_ID'),"
            "'owner':os.environ.get('NETFUSION_OWNER_ID'),'external_ai':os.environ.get('NETFUSION_ALLOW_EXTERNAL_AI'),"
            "'external_lookup':os.environ.get('NETFUSION_ALLOW_EXTERNAL_LOOKUPS'),'capture':os.environ.get('NETFUSION_ENABLE_LIVE_CAPTURE'),"
            "'targets':os.environ.get('NETFUSION_ALLOWED_CIDRS')}))"))
        require(result["project"] == self.project and result["owner"] == self.cfg["NETFUSION_OWNER_ID"], "Project mismatch")
        require(result["external_ai"] == "0" and result["external_lookup"] == "0"
                and result["capture"] == "0" and not result["targets"], "Unsafe live/provider settings")
        self.record("Compose isolation and external execution disabled")

    def container_python(self, script, *args, input=None):
        return self.command(self.compose + ["exec", "-T", "backend", "python", "-c", script, *args], input=input)

    def http(self, path, method="GET", data=None, content_type=None, *, public=False, origin=None, extra=None):
        require(path.startswith("/") and not path.startswith("//"), "Local path only")
        hdr = {"Origin": origin or self.origin, "Accept": "application/json"}
        if content_type:
            hdr["Content-Type"] = content_type
        hdr.update(extra or {})
        opener = self.public if public else self.session
        req = urllib.request.Request(self.origin + path, method=method, data=data, headers=hdr)
        try:
            with opener.open(req, timeout=120) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()
        except OSError as e:
            raise GateFailure("HTTP request failed (" + type(e).__name__ + ")") from None

    def status(self, path, expected, **kw):
        code, raw = self.http(path, **kw)
        require(code in expected, f"{kw.get('method','GET')} {path.rsplit('/',1)[-1]}: got {code}, expected {expected}")
        return raw

    def obj(self, path, expected=(200,), **kw):
        return json.loads(self.status(path, expected, **kw))

    def record(self, label, **data):
        self.results.append({"gate": label, "status": "pass", **data})
        print("PASS", label, json.dumps(data, separators=(",", ":")) if data else "", flush=True)

    def sign_in(self):
        self.status("/login", (200,), public=True)
        for path in ["/api/projects", "/api/health", self.prefix + "/comparisons"]:
            self.status(path, (401,), public=True)
        self.record("Anonymous protected HTTP routes denied")
        csrf = self.obj("/api/auth/csrf")["csrfToken"]
        body = urllib.parse.urlencode({"csrfToken": csrf, "email": self.cfg["NETFUSION_OWNER_EMAIL"],
                                      "password": self.cfg["NETFUSION_OWNER_PASSWORD"], "callbackUrl": self.origin + "/dashboard"}).encode()
        self.http("/api/auth/callback/credentials", method="POST", data=body, content_type="application/x-www-form-urlencoded")
        projects = self.obj("/api/projects")["projects"]
        require(any(p["id"] == self.project for p in projects), "Scoped owner not provisioned")
        self.record("Real database-backed owner session")

    def health(self, expected_backend):
        obj = self.obj("/api/health")
        require(obj.get("database") == "healthy", "Frontend database not healthy")
        require(obj.get("backend") in expected_backend, f"Backend health incorrect: {obj.get('backend')!r}")
        if expected_backend == {"healthy"}:
            require(obj.get("repositoryServer") == "healthy", "Repository readiness not independently established")
        else:
            require(obj.get("repositoryServer") != "healthy", "Repository falsely healthy while collector unreachable")
        return obj

    def auth_and_abstention(self):
        self.health({"healthy"})
        # Explicit denied cross-project paths and forged scopes, not discovery or scanning.
        other = str(uuid.uuid4())
        self.status(f"/api/projects/{other}/agent/evidence/comparisons", (403, 404, 409))
        self.status(self.prefix + "/comparisons?projectId=" + other, (400, 403))
        test_body = json.dumps({"status":"unreviewed","note":"gate only","projectId":other}).encode()
        self.status(self.prefix + "/compare/" + "0"*64 + "/dispositions/" + "0"*64,
                    (400,403), method="PUT", data=test_body, content_type="application/json")
        self.status(self.prefix + "/compare", (403,), method="POST", data=b"{}",
                    origin="https://example.invalid", content_type="application/json")
        checks = json.loads(self.container_python(BACKEND_PROBE))
        for label, success in checks.items():
            require(success, f"Backend boundary failed: {label}")
        self.record("Project, origin and direct service scope boundary", direct_checks=len(checks))
        # No-evidence inference must return explicit disabled/unavailable status or abstention,
        # not a confident score or recommendation. Checked through public user entry route.
        for op in ("reasoning/recommendations", "reasoning/attack-chain", "correlation/analyze"):
            route = self.prefix.removesuffix("/evidence") + "/" + op
            code, raw = self.http(route, method="POST", data=b'{"user_question":"QA empty evidence","context_node_ids":[]}',
                                  content_type="application/json")
            require(code in (404, 410, 501, 503), f"{op} still exposed an unvalidated legacy response ({code})")
        self.record("Legacy reasoning routes disabled at analyst entry point")

    def import_fixture(self, folder):
        # Distinct timestamps prevent reuse of analyst_smoke/browser fixture IDs.
        stamp = 1766664000 + (uuid.uuid4().int % (86400 * 365))
        out = Path(folder)
        baseline = out / "qa-only-baseline.pcap"
        current = out / "qa-only-current.pcap"
        baseline.write_bytes(pcap_bytes(frames(), stamp))
        current.write_bytes(pcap_bytes(frames(True), stamp + 120))
        body, ctype = multipart([("baseline",baseline),("current",current)])
        result = self.obj(self.prefix + "/compare", (200,201), method="POST", data=body,content_type=ctype)
        cid = result["comparison_id"]
        require(HEX.fullmatch(cid) is not None, "Invalid comparison ID")
        bsha, csha = hashlib.sha256(baseline.read_bytes()).hexdigest(), hashlib.sha256(current.read_bytes()).hexdigest()
        require(result["baseline"]["sha256"] == bsha and result["current"]["sha256"] == csha,
                "Imported source hashes differ from bytes")
        require(result["compromised"] == "unknown" and len(result["findings"]) == 4,
                "Unexpected observation set or fabricated compromise assertion")
        expected = {"new_service":{6,7,8}, "new_dns_resolution":{9,10}, "dns_failure":{12,13}, "unanswered_syn":{11}}
        for finding in result["findings"]:
            refs = {frame for edge in finding["evidence"] if edge["artifact_sha256"]==csha for frame in edge["frame_numbers"]}
            require(refs == expected[finding["kind"]], "Fixture observation has incorrect packet provenance")
        detail = self.prefix + "/compare/" + cid
        require(self.obj(detail)["findings"] == result["findings"], "Immutable observations changed on retrieval")
        fid = result["findings"][0]["id"]
        review_path=detail+"/dispositions/"+fid
        for status in ("needs_investigation", "benign"):
            self.obj(review_path, (200,201), method="PUT",
                data=json.dumps({"status":status,"note":"Disposable QA fixture only"}).encode(),content_type="application/json")
        reviews = self.obj(detail+"/dispositions")["dispositions"]
        require(any(row["finding_id"] == fid and row["status"] == "benign" for row in reviews), "Review not persisted")
        self.fixture={"cid":cid,"fid":fid,"bsha":bsha,"csha":csha,"detail":detail,"findings":result["findings"],"reviews":reviews}
        # A malicious-looking label is not a URL or executable; verify no HTML content leaks here.
        report = self.status(f"/api/projects/{self.project}/evidence-report/{cid}", (200,))
        require(csha.encode() in report and b"Disposable QA fixture only" in report,"Report missing source or review")
        self.record("Synthetic evidence provenance and review/report round trip")

    def storage_path(self, kind, identifier):
        require(kind in {"comparisons","reviews","artifacts"} and HEX.fullmatch(identifier) is not None,
                "Invalid fixture storage identifier")
        require(self.fixture is not None and (identifier == self.fixture["cid"] or
                kind == "artifacts" and identifier in {self.fixture["bsha"], self.fixture["csha"]}),
                "Mutation requested outside QA-generated fixture")
        suffix = {"comparisons":".json","reviews":".jsonl","artifacts":".pcap"}[kind]
        return f"{kind}/{identifier}{suffix}"

    def read_storage(self, path):
        return self.container_python(READ_FILE, self.project,path)

    def write_storage(self, path, content):
        self.container_python(WRITE_FILE,self.project,path,input=content)

    def tamper_check(self, kind, identifier, mutate, endpoint, *, additional_endpoints=()):
        path=self.storage_path(kind,identifier)
        before=self.read_storage(path)
        require(bool(before), "Fixture file missing")
        after=mutate(before)
        require(after!=before,"No-op fault injection")
        try:
            self.write_storage(path,after)
            for route in (endpoint, *additional_endpoints):
                code,_=self.http(route)
                require(code == 409, f"{kind} modification was not detected as an integrity conflict (HTTP {code})")
        finally:
            self.write_storage(path,before)
            require(self.read_storage(path)==before,"Could not restore exact QA fixture bytes")
        restored=self.obj(endpoint)
        return restored

    def integrity(self):
        f=self.fixture
        def edit_metadata(raw):
            obj=json.loads(raw)
            def find_payload(x):
                if isinstance(x,dict):
                    if isinstance(x.get("findings"),list) and x["findings"]: return x
                    for v in x.values():
                        found=find_payload(v)
                        if found is not None: return found
                return None
            payload=find_payload(obj)
            require(payload is not None,"Fixture metadata schema not recognized")
            payload["findings"][0]["title"]="Tampered disposable fixture finding"
            return json.dumps(obj,ensure_ascii=False,separators=(",", ":")).encode()
        def edit_review(raw):
            lines=raw.splitlines()
            row=json.loads(lines[0]); require("status" in row,"Review schema not recognized")
            row["status"]="unreviewed"
            lines[0]=json.dumps(row,separators=(",", ":")).encode()
            return b"\n".join(lines)+b"\n"
        report=f"/api/projects/{self.project}/evidence-report/{f['cid']}"
        x=self.tamper_check("comparisons",f["cid"],edit_metadata,f["detail"],
                            additional_endpoints=(self.prefix+"/comparisons",report))
        require(x["findings"]==f["findings"],"Restored comparison disagreed")
        y=self.tamper_check("reviews",f["cid"],edit_review,f["detail"]+"/dispositions",
                            additional_endpoints=(report,))
        require(y["dispositions"]==f["reviews"],"Restored reviews disagreed")
        self.tamper_check("reviews",f["cid"],lambda raw:b"\n".join(raw.splitlines()[:-1])+b"\n",
                          f["detail"]+"/dispositions")
        self.tamper_check("artifacts",f["csha"],lambda raw:raw+b"qa-test",f["detail"])
        self.record("Metadata/review truncation/row tampering and raw byte tampering fail closed; exact fixture restoration")

    def bounded_and_concurrent(self, folder):
        out=Path(folder)
        base=out/"qa-volume-base.pcap"; cur=out/"qa-volume-current.pcap"
        source=frames(True)[10]  # An unanswered synthetic SYN in a documentation-local fixture
        base.write_bytes(pcap_bytes([source],1766664001))
        cur.write_bytes(pcap_bytes([source]*4096,1766664002))
        body,ctype=multipart([("baseline",base),("current",cur)])
        started=time.perf_counter()
        obj=self.obj(self.prefix+"/compare",(200,201),method="POST",data=body,content_type=ctype)
        elapsed=time.perf_counter()-started
        require(obj["current"]["packet_count"]==4096 and obj["compromised"]=="unknown","Bounded fixture misinterpreted")
        data_size=cur.stat().st_size
        def read_detail(_):
            before=time.perf_counter()
            got=self.obj(self.fixture["detail"])
            require(got["findings"]==self.fixture["findings"],"Inconsistent concurrent read")
            return round((time.perf_counter()-before)*1000,3)
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            samples=list(pool.map(read_detail,range(20)))
        self.record("Bounded fixture and concurrent read consistency",
                    synthetic_frames=4096, bytes=data_size, import_seconds=round(elapsed,3),
                    reads=20, p50_ms=round(statistics.median(samples),3),
                    p95_ms=percentile(samples,95), max_ms=max(samples))

    def telemetry_roundtrip(self, folder):
        prefix=f"/api/projects/{self.project}/telemetry"
        self.status(prefix+"/imports",(401,),public=True)
        self.status(f"/api/projects/{uuid.uuid4()}/telemetry/imports",(403,404,409))
        out=Path(folder)/"telemetry"
        self.command([sys.executable,str(ROOT/"scripts/generate_telemetry_fixture.py"),str(out)])
        manifest=json.loads((out/"manifest.json").read_text())
        site="qa-"+uuid.uuid4().hex[:12]
        archives={}
        def import_log(file,source,site_id=site,expected=(200,201)):
            fields={"source":source,"site_id":site_id,"sensor_id":"sensor-a"}
            boundary="nf-"+uuid.uuid4().hex
            parts=[f"--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"\r\n\r\n{value}\r\n".encode()
                   for key,value in fields.items()]
            parts.extend([f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{file.name}\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode(),
                          file.read_bytes(),f"\r\n--{boundary}--\r\n".encode()])
            return self.status(prefix+"/import",expected,method="POST",data=b"".join(parts),content_type="multipart/form-data; boundary="+boundary)
        for name,artifact in manifest["artifacts"].items():
            source=artifact["source"]
            file=out/name
            imported=json.loads(import_log(file,source))
            summary=imported["import"]
            aid=summary["id"]
            require(HEX.fullmatch(aid) and not imported["duplicate"] and summary["artifact"]["sha256"]==artifact["sha256"],"Telemetry archive hash/id mismatch")
            duplicate=json.loads(import_log(file,source))
            require(duplicate["duplicate"] is True and duplicate["import"]==summary,"Telemetry duplicate not idempotent")
            archives[aid]=(file,summary)
            detail=self.obj(prefix+"/imports/"+aid+"?limit=100")
            for event in detail["events"]:
                for ref in event["source_refs"]:
                    raw=file.read_bytes()
                    exact=raw[ref["byte_offset"]:ref["byte_offset"]+ref["byte_length"]]
                    resolved=self.obj(prefix+"/imports/"+aid+"/line/"+str(ref["line_number"]))
                    require(resolved["artifact_sha256"]==ref["artifact_sha256"]==artifact["sha256"]
                            and resolved["line_sha256"]==ref["line_sha256"]==hashlib.sha256(exact).hexdigest()
                            and resolved["text"].encode()==exact,"Telemetry source line reference mismatch")
            require(detail["total"]==len(detail["events"]),"Telemetry event pagination count mismatch")
        ids=sorted(archives)
        listed=self.obj(prefix+"/imports")["imports"]
        require(all(aid in {r["id"] for r in listed} for aid in ids),"Missing archived telemetry")
        self.status(prefix+"/imports/"+"0"*64,(404,))
        self.status(prefix+"/imports?projectId="+str(uuid.uuid4()),(400,403))
        empty=out/"empty.jsonl";empty.write_bytes(b"")
        import_log(empty,"zeek_conn",expected=(422,))
        import_log(out/"zeek-conn.jsonl","not-supported",expected=(422,))
        query="cli="+uuid.uuid4().hex+"&"+urllib.parse.urlencode([("ids",i) for i in ids])
        case_path=prefix+"/correlate?"+query
        report_path=prefix+"/report?"+query
        case=self.obj(case_path)
        require(case["total_alerts"]==1 and case["total_events"]==5 and len(case["correlations"])==1,"Synthetic telemetry golden result mismatch")
        alert=case["alerts"][0]
        require(alert["correlation_status"]=="corroborated" and case["correlations"][0]["method"]=="community_id","Wrong correlation evidence")
        alien=json.loads(import_log(out/"zeek-conn.jsonl","zeek_conn",site_id=site+"-other"))["import"]["id"]
        alert_archive=next(i for i,(f,_) in archives.items() if f.name=="suricata-eve.jsonl")
        unmatched=self.obj(prefix+"/correlate?"+urllib.parse.urlencode([("ids",alien),("ids",alert_archive)]))
        require(not unmatched["correlations"],"Telemetry cross-site correlation incorrectly accepted")
        review_path=prefix+"/alerts/"+alert["id"]+"/review"
        review_body={"ids":ids,"status":"needs_investigation","note":"Disposable telemetry QA analyst review","expected_revision":0}
        review=self.obj(review_path,method="PUT",data=json.dumps(review_body).encode(),content_type="application/json")
        require(review["revision"]==1 and review["status"]==review_body["status"],"Telemetry review not recorded")
        self.status(review_path,(409,),method="PUT",data=json.dumps(review_body).encode(),content_type="application/json")
        after=self.obj(case_path)
        require(after["review_revision"]==1 and after["reviews"][alert["id"]]==review,"Stale telemetry review mutated history")
        report=self.obj(report_path)
        payload=report["report"]
        claimed=hashlib.sha256(json.dumps(payload,sort_keys=True,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode()).hexdigest()
        require(claimed==report["sha256"] and HEX.fullmatch(report["server_mac"]),"Telemetry report digest/signature envelope invalid")
        require(payload["correlation"]["compromised"]=="unknown" and len(payload["correlation"]["source_links"])==1
                and payload["review_history"]==[review] and payload["case_id"]==after["case_id"]
                and "intentionally_excluded_demo_payload" not in json.dumps(payload),"Telemetry report provenance or abstention violated")
        # Independently compute service-side HMAC; do not expose the private key.
        encoded=json.dumps(payload,sort_keys=True,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode()
        verified=self.container_python("import os,hmac,hashlib,sys; secret=(os.getenv('NETFUSION_EVIDENCE_KEY') or os.environ['NETFUSION_SERVICE_TOKEN']).encode(); key=hmac.digest(secret,('netfusion/telemetry/v1/'+os.environ['NETFUSION_PROJECT_ID']+'/report').encode(),'sha256'); print(hmac.compare_digest(hmac.new(key,sys.stdin.buffer.read(),hashlib.sha256).hexdigest(),sys.argv[1]))",report["server_mac"],input=encoded)
        require(verified.strip()==b"True","Telemetry report server HMAC verification failed")
        self.telemetry={"case":case_path,"review":review,"alert":alert["id"],"prefix":prefix}
        self.record("Offline telemetry archive duplicate, source-line provenance, cross-project/site isolation, stale revision and signed report",
                    unique_events=5, alerts=1, source_links=1)

    def downtime_and_restart(self):
        # Only the verified disposable backend service, no database volumes removed.
        self.command(self.compose+["stop","backend"],timeout=30)
        try:
            h=self.health({"unhealthy","unknown"})
            self.status(self.prefix+"/comparisons",(502,503,504))
            self.status(self.telemetry["prefix"]+"/imports",(502,503,504))
            self.record("Backend outage produces unavailable evidence, not fabricated zeros")
        finally:
            self.command(self.compose+["start","backend"],timeout=30)
        deadline=time.monotonic()+120
        while True:
            try:
                self.health({"healthy"})
                restored=self.obj(self.fixture["detail"])
                require(restored["findings"]==self.fixture["findings"],"Evidence differs after restart")
                require(self.obj(self.fixture["detail"]+"/dispositions")["dispositions"]==self.fixture["reviews"],
                        "Reviews differ after restart")
                reopened=self.obj(self.telemetry["case"])
                require(reopened["review_revision"]==1 and reopened["reviews"][self.telemetry["alert"]]==self.telemetry["review"],"Telemetry archive/review differs after restart")
                break
            except (GateFailure, OSError, ValueError):
                if time.monotonic()>deadline:
                    raise GateFailure("Collector did not recover with intact fixture within 120s")
                time.sleep(2)
        self.record("Collector restart retained source observations and reviews")


# The service credential never leaves the verified container. Only booleans are printed.
BACKEND_PROBE = r"""
import json,os,urllib.request,urllib.error,uuid
base="http://127.0.0.1:8000"
token=os.environ["NETFUSION_SERVICE_TOKEN"]
headers={"Authorization":"Bearer "+token,"X-NetFusion-Project":os.environ["NETFUSION_PROJECT_ID"],"X-NetFusion-User":os.environ["NETFUSION_OWNER_ID"],"X-NetFusion-Role":"OWNER","Content-Type":"application/json"}
def code(path,h=None,body=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(base+path,headers=h or {},data=body),timeout=8) as r:return r.status
    except urllib.error.HTTPError as e:return e.code
probe="/evidence/comparisons"
other=str(uuid.uuid4())
result={
 "liveness":code("/health/liveness")==200,
 "readiness":code("/health/readiness",headers)==200,
 "anonymous":code(probe)==401,
 "invalid_token":code(probe,headers|{"Authorization":"Bearer invalid"})==401,
 "wrong_actor":code(probe,headers|{"X-NetFusion-User":other})==403,
 "wrong_project":code(probe,headers|{"X-NetFusion-Project":other})==403,
 "wrong_role":code(probe,headers|{"X-NetFusion-Role":"GUEST"})==403,
 "viewer_read":code(probe,headers|{"X-NetFusion-Role":"VIEWER"})==200,
 "viewer_write":code("/evidence/compare",headers|{"X-NetFusion-Role":"VIEWER"},b"{}")==403,
 "nested_scope":code("/evidence/compare",headers,json.dumps({"nested":{"projectId":other}}).encode())==403,
 "reasoning_empty_disabled":code("/reasoning/query",headers,b'{"user_question":"QA no evidence","context_node_ids":[]}') in (404,410,501,503),
}
print(json.dumps(result))
"""

# Scope checks are independently repeated inside the container. Never follow symlinks.
FILE_PATH = r"""
import os,re,sys,pathlib
project,relative=sys.argv[1:3]
assert project==os.environ["NETFUSION_PROJECT_ID"]
assert re.fullmatch(r"(comparisons/[0-9a-f]{64}\.json|reviews/[0-9a-f]{64}\.jsonl|artifacts/[0-9a-f]{64}\.pcap)",relative)
root=pathlib.Path(os.environ["NETFUSION_DATA_DIR"]).resolve()/"evidence"/project
path=root/relative
assert path.resolve()==path and path.is_file() and not path.is_symlink()
"""
READ_FILE = FILE_PATH + "\nassert path.stat().st_size <= 32*1024*1024\nsys.stdout.buffer.write(path.read_bytes())\n"
WRITE_FILE = FILE_PATH + r"""
import tempfile,stat
raw=sys.stdin.buffer.read(32*1024*1024+1)
assert len(raw)<=32*1024*1024
mode=stat.S_IMODE(path.stat().st_mode)
pending=None
try:
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        pending=pathlib.Path(f.name)
        f.write(raw);f.flush();os.fsync(f.fileno())
    pending.chmod(mode);os.replace(pending,path)
finally:
    if pending and pending.exists():pending.unlink()
"""


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-pilot", action="store_true", help="Explicitly attest that this project contains only disposable test data")
    parser.add_argument("--compose-project", required=True)
    args=parser.parse_args(argv)
    require(args.disposable_pilot,"Never run against real customer data; --disposable-pilot required")
    safe_project_name(args.compose_project)
    gate=Gate(args.compose_project)
    try:
        gate.preflight(args.compose_project)
        gate.sign_in()
        gate.auth_and_abstention()
        with tempfile.TemporaryDirectory(prefix="nf-release-qa-") as folder:
            gate.import_fixture(folder)
            gate.integrity()
            gate.bounded_and_concurrent(folder)
            gate.telemetry_roundtrip(folder)
            gate.downtime_and_restart()
    except (GateFailure, ValueError, OSError, KeyError) as exc:
        print("FAIL release gate:",str(exc),file=sys.stderr,flush=True)
        return 1
    print(json.dumps({"verified_gates": gate.results, "scope":"disposable single-project Compose QA; synthetic offline fixtures only",
                      "production_certified":False},indent=2))
    return 0


if __name__=="__main__":
    try:
        raise SystemExit(main())
    except GateFailure as exc:
        print("FAIL release gate:",exc,file=sys.stderr)
        raise SystemExit(1)
