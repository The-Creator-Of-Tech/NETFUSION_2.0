"""Local-only Windows offline-profile acceptance on a disposable QA launch.
Inputs are fictional source exports; no capture, external services or real data.
"""
import argparse
import hashlib
import json
import uuid
import urllib.request
from pathlib import Path
from analyst_smoke import env_config
from analyst_pivot_smoke import alert,encode,multipart,BASE,TARGET
from restored_capabilities_smoke import Pilot,require
from verify_case_handoff import verify_handoff


def run():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--disposable-pilot",action="store_true",required=True)
    p.add_argument("--proof",type=Path,required=True)
    p.add_argument("--verify-persisted",action="store_true")
    args=p.parse_args()
    cfg=env_config()
    headers={"Authorization":"Bearer "+cfg["NETFUSION_SERVICE_TOKEN"],
             "X-NetFusion-User":cfg["NETFUSION_OWNER_ID"],"X-NetFusion-Project":cfg["NETFUSION_PROJECT_ID"],
             "X-NetFusion-Role":"OWNER"}
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(urllib.request.Request("http://127.0.0.1:8000/health/readiness",headers=headers),timeout=5) as response:
        state=json.load(response)
    require(state["launch_profile"]=="offline" and state["status"]=="ready" and state["scan_scope_configured"] is False,"Offline readiness not established")
    pilot=Pilot(offline=True)
    require(pilot.call("/captures/interfaces")[0]==403,"Offline profile admitted interface discovery")
    require(pilot.call("/captures/live/start","POST",b'{"authorization_confirmed":false}',"application/json")[0]==403,"Offline profile admitted capture endpoint")
    if args.verify_persisted:
        proof=json.loads(args.proof.read_text(encoding="utf-8"))
        path=args.proof.with_suffix(".jsonl")
    else:
        require(not args.proof.exists(),"Refusing to replace proof")
        tag="offline-qa-"+uuid.uuid4().hex[:10]
        raw=encode([alert(BASE,999,TARGET)])
        path=args.proof.with_suffix(".jsonl")
        with path.open("xb") as f:f.write(raw)
        body,ctype=multipart({"site":tag,"sensor":"fixture","source":"suricata_eve","name":"offline-fixture.jsonl","raw":raw})
        record=pilot.json("/telemetry/import","POST",body=body,ctype=ctype)["import"]
        inbox=pilot.json("/telemetry/inbox?site_id="+tag)
        require(inbox["total"]==1,"Fixture alert missing")
        observation=inbox["observations"][0]
        case=pilot.json("/workflow/cases","POST",{"title":"Offline profile handoff QA","priority":"low","evidence":{"sourceType":"sensor_alert","archiveId":record["id"],"observationId":observation["alert_id"],"offset":observation["triage_offset"]}})
        rows=pilot.json("/workflow/cases/"+case["id"]+"/evidence")["attachments"]
        require(len(rows)==1,"Structured case reference missing")
        proof={"caseId":case["id"],"attachmentId":rows[0]["id"],"originalSha256":hashlib.sha256(raw).hexdigest()}
        with args.proof.open("x",encoding="utf-8") as f:json.dump(proof,f)
    require(hashlib.sha256(path.read_bytes()).hexdigest()==proof["originalSha256"],"QA original changed")
    rows=pilot.json("/workflow/cases/"+proof["caseId"]+"/evidence")["attachments"]
    require(len(rows)==1 and rows[0]["id"]==proof["attachmentId"],"Retained reference not preserved")
    envelope=pilot.json("/workflow/cases/"+proof["caseId"]+"/handoff","POST",{"attachmentIds":[proof["attachmentId"]],"includeNarrative":False})
    result,code=verify_handoff(json.dumps(envelope).encode("utf-8"),[path],envelope["manifestSha256"])
    require(code==0 and result["status"]=="consistent" and result["originAuthenticity"]=="unknown","Offline handoff reference verification failed")
    print("PASS desktop-owned offline profile: readiness, active requests denied, retained case handoff consistency" + (" after restart" if args.verify_persisted else ""))


if __name__=="__main__":
    run()
