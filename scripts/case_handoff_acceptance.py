"""Real browser acceptance on the telemetry test's disposable pilot.
Only fictional, already imported offline evidence; no raw contents in output.
Machine elapsed time and deterministic UI actions are not analyst productivity.
"""
import hashlib
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

from playwright.sync_api import expect


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run_case_handoff_acceptance(page, url, base, project, tag, p, endpoint):
    original = p / f"{tag}-suricata-eve.jsonl"
    assert original.is_file() and endpoint.is_file()
    sensor_refs = [{"artifactSha256": digest(original.read_bytes()), "lineNumber": 1,
                    "lineSha256": digest(original.read_bytes().splitlines(keepends=True)[0])}]
    endpoint_refs = [{"artifactSha256": digest(endpoint.read_bytes()), "lineNumber": 6,
                      "lineSha256": digest(endpoint.read_bytes().splitlines(keepends=True)[5])}]
    title = "Handoff QA " + tag
    private_note = "Synthetic private narrative " + tag
    api = f"/api/projects/{project}/workflow/cases"
    panel = page.get_by_role("region", name="Case evidence attachments")
    modal = page.get_by_role("dialog", name="New Case")
    checkboxes = panel.get_by_role("checkbox", name="Select attachment", exact=False)
    narrative_toggle = panel.get_by_role("checkbox", name="Include analyst-entered case narrative", exact=False)
    export_button = panel.get_by_role("button", name="Download selected evidence manifest")
    elapsed = {}

    def inbox():
        page.get_by_role("navigation", name="Project navigation").get_by_role("link", name="SOC Alert Inbox", exact=True).click()
        expect(page.get_by_role("heading", name="Alert inbox and source coverage")).to_be_visible(timeout=20000)
        page.get_by_label("Site ID", exact=True).fill(tag)
        page.get_by_role("button", name="Apply source filters").click()
        expect(page.get_by_role("heading", name="Sensor alert observations (1)")).to_be_visible(timeout=30000)
        expect(page.get_by_role("heading", name="Windows endpoint rule leads (2)")).to_be_visible(timeout=30000)

    def draft(label):
        row = page.locator("article").filter(has=page.get_by_text(label, exact=True))
        expect(row).to_have_count(1, timeout=20000)
        row.get_by_role("link", name="Draft case", exact=True).click()
        expect(modal).to_be_visible(timeout=25000)
        expect(modal.get_by_text("Structured attachment:", exact=False)).to_be_visible()

    def read_rows(case_id, count):
        expect(checkboxes).to_have_count(count, timeout=30000)
        response = page.request.get(url + api + f"/{case_id}/evidence", timeout=30000)
        assert response.ok, f"Independent evidence GET failed ({response.status})"
        records = response.json()["attachments"]
        assert len(records) == count and len({r["id"] for r in records}) == count
        assert all(r["verification"] == "source_reverified" for r in records)
        return records

    def selected_export(case_id, sensor, excluded, destination):
        expect(checkboxes).to_have_count(2, timeout=30000)
        expect(narrative_toggle).not_to_be_checked()
        expect(export_button).to_be_disabled()
        assert not any(box.is_checked() for box in checkboxes.all())
        selected = panel.get_by_role("checkbox", name=f'Select attachment {sensor["observationLabel"]} {sensor["id"]}', exact=True)
        selected.check()
        start = time.perf_counter()
        with page.expect_response(lambda r: r.url.endswith(api + f"/{case_id}/handoff") and r.request.method == "POST", timeout=30000) as sent, page.expect_download(timeout=30000) as downloaded:
            export_button.click()
        elapsed["export_browser_elapsed_ms"] = round((time.perf_counter()-start)*1000, 1)
        assert sent.value.ok, f"Selected export failed ({sent.value.status})"
        assert sent.value.request.post_data_json == {"attachmentIds": [sensor["id"]], "includeNarrative": False}
        downloaded.value.save_as(destination)
        envelope = json.loads(destination.read_text(encoding="utf-8"))
        assert set(envelope) == {"format", "manifestJson", "manifestSha256"}
        assert envelope["format"] == "netfusion-case-handoff-v1"
        assert digest(envelope["manifestJson"].encode("utf-8")) == envelope["manifestSha256"]
        manifest = json.loads(envelope["manifestJson"])
        assert manifest["schemaVersion"] == 1 and manifest["caseId"] == case_id
        assert manifest["rawIncluded"] is False and manifest["originAuthenticity"] == "unknown"
        assert manifest["narrative"] is None and manifest["attachments"] == [sensor]
        assert excluded["id"] not in envelope["manifestJson"]
        assert private_note not in envelope["manifestJson"] and title not in envelope["manifestJson"]
        assert "intentionally_excluded_demo_payload" not in envelope["manifestJson"]
        assert "<Event xmlns=" not in envelope["manifestJson"]
        expect(panel.get_by_role("status")).to_contain_text("Manifest checksum verified")
        return envelope

    inbox()
    draft("Controlled example: review observed connection")
    modal.get_by_placeholder("Case title...").fill(title)
    modal.get_by_placeholder("Optional...").fill(private_note)
    start = time.perf_counter()
    with page.expect_response(lambda r: r.url.endswith(api) and r.request.method == "POST", timeout=30000) as created:
        modal.get_by_role("button", name="Create Case", exact=True).click()
    elapsed["create_browser_elapsed_ms"] = round((time.perf_counter()-start)*1000, 1)
    assert created.value.status == 201, f"Case creation failed ({created.value.status})"
    descriptor = created.value.request.post_data_json["evidence"]
    assert descriptor["sourceType"] == "sensor_alert"
    case = created.value.json()
    assert case["projectId"] == project and case["title"] == title and case["description"] == private_note
    case_id = case["id"]
    sensor = read_rows(case_id, 1)[0]
    assert sensor["sourceType"] == "sensor_alert" and sensor["sourceFormat"] == "suricata_eve"
    assert sensor["sourceScope"] == {"siteId": tag, "sensorId": "sensor-a"}
    assert sensor["sourceRefs"] == sensor_refs
    for field in ("sourceType", "archiveId", "observationId", "offset"):
        assert sensor[field] == descriptor[field]

    inbox()
    draft("Windows audit log cleared")
    modal.get_by_label("Existing case for attachment").select_option(value=case_id)
    start = time.perf_counter()
    with page.expect_response(lambda r: r.url.endswith(api + f"/{case_id}/evidence") and r.request.method == "POST", timeout=30000) as attached:
        modal.get_by_role("button", name="Attach selected evidence to existing case").click()
    elapsed["attach_browser_elapsed_ms"] = round((time.perf_counter()-start)*1000, 1)
    assert attached.value.status == 201, f"Existing case attachment failed ({attached.value.status})"
    assert attached.value.request.post_data_json["sourceType"] == "windows_rule"
    rows = read_rows(case_id, 2)
    assert sensor in rows
    other = next(r for r in rows if r["id"] != sensor["id"])
    assert other["sourceType"] == "windows_rule" and other["sourceFormat"] == "windows_xml"
    assert other["sourceScope"] == {"siteId": tag, "sensorId": "endpoint-qa"}
    assert other["sourceRefs"] == endpoint_refs
    assert attached.value.json()["attachment"]["id"] == other["id"]

    page.goto(url + base + "/workflow/cases?case=" + case_id, wait_until="domcontentloaded")
    after = read_rows(case_id, 2)
    assert {r["id"]: r for r in after} == {r["id"]: r for r in rows}
    reviewer = p / "independent-review"
    reviewer.mkdir()
    shutil.copyfile(Path(__file__).with_name("verify_case_handoff.py"), reviewer / "verify_case_handoff.py")
    shutil.copyfile(original, reviewer / "received-original.jsonl")
    shutil.copyfile(endpoint, reviewer / "wrong-original.jsonl")
    output = reviewer / "handoff.json"
    envelope = selected_export(case_id, sensor, other, output)
    trusted = envelope["manifestSha256"]

    def check_cli(filename, sources, code, status, expected_digest=None):
        args = [sys.executable, "-I", "verify_case_handoff.py", filename]
        for source in sources:
            args += ["--source", source]
        if expected_digest is not None:
            args += ["--expected-digest", expected_digest]
        start = time.perf_counter()
        run = subprocess.run(args, cwd=reviewer, capture_output=True, text=True, timeout=20)
        ms = round((time.perf_counter()-start)*1000, 1)
        assert run.returncode == code, f"Reviewer expected {code}, got {run.returncode}"
        result = json.loads(run.stdout)
        assert result["status"] == status and result["originAuthenticity"] == "unknown"
        assert result["claimSemantics"] == "not_verified"
        assert private_note not in run.stdout and "intentionally_excluded_demo_payload" not in run.stdout
        return result, ms

    result, elapsed["standalone_verify_process_elapsed_ms"] = check_cli("handoff.json", ["received-original.jsonl"], 0, "consistent", trusted)
    assert result["referenceCounts"] == {"consistent":len(sensor_refs), "missing_source":0, "line_mismatch":0}
    check_cli("handoff.json", [], 3, "missing_source")
    wrong, _ = check_cli("handoff.json", ["wrong-original.jsonl"], 3, "missing_source")
    assert wrong["unmatchedFileCount"] == 1
    (reviewer / "modified-original.jsonl").write_bytes(original.read_bytes()+b"\n")
    check_cli("handoff.json", ["modified-original.jsonl"], 3, "missing_source")
    bad = dict(envelope)
    bad["manifestJson"] += " "
    (reviewer / "bad-digest.json").write_text(json.dumps(bad), encoding="utf-8")
    check_cli("bad-digest.json", ["received-original.jsonl"], 1, "mismatch")
    altered = json.loads(envelope["manifestJson"])
    altered["attachments"][0]["sourceRefs"][0]["lineSha256"] = "0"*64
    bad["manifestJson"] = json.dumps(altered, separators=(",", ":"))
    bad["manifestSha256"] = digest(bad["manifestJson"].encode("utf-8"))
    (reviewer / "bad-line.json").write_text(json.dumps(bad), encoding="utf-8")
    line, _ = check_cli("bad-line.json", ["received-original.jsonl"], 1, "mismatch")
    assert line["referenceCounts"]["line_mismatch"] == 1
    check_cli("bad-line.json", ["received-original.jsonl"], 1, "mismatch", trusted)

    # Mixed selected export must verify genuine server-generated network AND
    # Windows refs. Narrative inclusion is a separate deliberate choice.
    panel.get_by_role("checkbox", name=f'Select attachment {other["observationLabel"]} {other["id"]}', exact=True).check()
    narrative_toggle.check()
    with page.expect_response(lambda r: r.url.endswith(api + f"/{case_id}/handoff") and r.request.method=="POST", timeout=30000) as mixed_response, page.expect_download(timeout=30000) as mixed_download:
        export_button.click()
    assert mixed_response.value.ok
    selected=mixed_response.value.request.post_data_json
    assert set(selected["attachmentIds"])=={sensor["id"],other["id"]} and selected["includeNarrative"] is True
    mixed_path=reviewer/"mixed-handoff.json"
    mixed_download.value.save_as(mixed_path)
    mixed_envelope=json.loads(mixed_path.read_text(encoding="utf-8"))
    mixed_manifest=json.loads(mixed_envelope["manifestJson"])
    assert mixed_manifest["rawIncluded"] is False
    assert mixed_manifest["narrative"]=={"title":title,"description":private_note,"label":"analyst judgment; not verified truth"}
    assert {r["id"]:r for r in mixed_manifest["attachments"]}=={sensor["id"]:sensor,other["id"]:other}
    mixed_result,_=check_cli("mixed-handoff.json",["received-original.jsonl","wrong-original.jsonl"],0,"consistent",mixed_envelope["manifestSha256"])
    assert mixed_result["referenceCounts"]["consistent"]==len(sensor_refs)+len(endpoint_refs)
    missing_mixed,_=check_cli("mixed-handoff.json",["received-original.jsonl"],3,"missing_source")
    assert missing_mixed["referenceCounts"]["missing_source"]==len(endpoint_refs)

    # An already existing distinct case cannot export a reference belonging to
    # this case. Synthetic invalid selection must not create an orphan case.
    cases_response=page.request.get(url+api,timeout=20000)
    assert cases_response.ok
    other_case=next(c["id"] for c in cases_response.json()["cases"] if c["id"]!=case_id)
    cross=page.request.post(url+api+f"/{other_case}/handoff",
        data={"attachmentIds":[sensor["id"]],"includeNarrative":False},
        headers={"Origin":url},timeout=20000)
    assert cross.status==404
    rejected_title="Rejected synthetic selection "+tag
    rejected=page.request.post(url+api,data={"title":rejected_title,"priority":"low",
        "evidence":{"sourceType":"sensor_alert","archiveId":"0"*64,"observationId":sensor["observationId"],"offset":0}},
        headers={"Origin":url},timeout=30000)
    assert rejected.status==409
    after_reject=page.request.get(url+api,timeout=20000)
    assert after_reject.ok and not any(c["title"]==rejected_title for c in after_reject.json()["cases"])

    page.reload(wait_until="domcontentloaded")
    reloaded = read_rows(case_id, 2)
    assert {r["id"]:r for r in reloaded} == {r["id"]:r for r in rows}
    reexport = selected_export(case_id, sensor, other, reviewer / "handoff-reloaded.json")
    check_cli("handoff-reloaded.json", ["received-original.jsonl"], 0, "consistent", reexport["manifestSha256"])
    print("PASS real browser case source attachment, separate narrative, existing case attachment, selected-only handoff, persisted reload and independent offline verifier (wrong/missing/tampered input rejected)")
    print("HANDOFF machine/browser elapsed ms (one scripted QA run; not human time):",json.dumps(elapsed,sort_keys=True))
    print("HANDOFF baseline: prior telemetry fixture manual draft-to-create path executed two clicks (open draft, create case) with prefilled fields; candidate QA executes two clicks plus two field edits for synthetic privacy markers; selected portable case manifest was absent in baseline, so no equivalent full-task action reduction or analyst-time claim.")
