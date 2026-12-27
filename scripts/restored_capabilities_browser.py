"""Authenticated Playwright checks for all 15 restored project workspaces.

Run only against the disposable local stack after restored_capabilities_smoke.py.
The fixture is synthetic and no external intelligence or network capture is run.
"""
import argparse
import hashlib
import json
import re
import shutil
import tempfile
import uuid
from pathlib import Path
from playwright.sync_api import sync_playwright, expect, TimeoutError as PlaywrightTimeout
from analyst_smoke import env_config
from generate_analyst_fixture import main as generate
from restored_capabilities_smoke import catalog_test_sources


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-pilot",action="store_true",required=True)
    parser.add_argument("--proof",type=Path,required=True)
    parser.add_argument("--screenshots",type=Path)
    args=parser.parse_args();cfg=env_config();proof=json.loads(args.proof.read_text(encoding="utf-8"))
    project=cfg["NETFUSION_PROJECT_ID"];assert proof["project"]==project
    base="http://localhost:"+str(int(cfg.get("NETFUSION_PORT","3000")))
    project_path=f"/dashboard/projects/{project}"
    with tempfile.TemporaryDirectory(prefix="nf-restoration-ui-") as d,sync_playwright() as pw:
        root=Path(d);generate(root)
        browser=pw.chromium.launch(headless=True,executable_path=shutil.which("google-chrome") or shutil.which("chromium") or None)
        context=browser.new_context(viewport={"width":1440,"height":960},accept_downloads=True)
        page=context.new_page();errors=[];page.on("pageerror",lambda e:errors.append(str(e)))
        def nav(suffix,heading):
            path=project_path+suffix
            link=page.get_by_role("navigation",name="Project navigation").locator(f'a[href="{path}"]')
            expect(link).to_be_visible(timeout=15000)
            previous=page.url;link.click()
            try:page.wait_for_url("**"+path,timeout=8000)
            except PlaywrightTimeout:
                if page.url!=previous:raise
                link.click();page.wait_for_url("**"+path,timeout=20000)
            expect(page.get_by_role("heading",name=heading,exact=True).first).to_be_visible(timeout=20000)
            page.wait_for_function("document.documentElement.scrollWidth <= document.documentElement.clientWidth + 2",timeout=10000)
        def snap(name):
            if args.screenshots:
                args.screenshots.mkdir(parents=True,exist_ok=True)
                page.evaluate("document.fonts.ready");page.screenshot(path=str(args.screenshots/(name+".png")),full_page=True,animations="disabled")
        try:
            page.goto(base+"/login",wait_until="domcontentloaded")
            page.get_by_label("Email").fill(cfg["NETFUSION_OWNER_EMAIL"]);page.get_by_label("Password").fill(cfg["NETFUSION_OWNER_PASSWORD"])
            page.get_by_role("button",name="Sign In").click();page.wait_for_url("**/dashboard**",timeout=30000)
            page.goto(base+project_path,wait_until="domcontentloaded")
            nav("/pcap","Single PCAP Analysis")
            page.get_by_label("PCAP/PCAPNG file (24 MiB maximum)").set_input_files(str(root/"current.pcap"))
            page.get_by_label("I am authorized to analyze and retain this capture within this project.").check()
            page.get_by_role("button",name="Import capture",exact=True).click()
            expect(page.get_by_role("heading",name="Packet frame metadata")).to_be_visible(timeout=60000)
            expect(page.get_by_text(proof["capture_sha"],exact=False).first).to_be_visible()
            page.get_by_role("button",name=re.compile(r"Inspect source IP .*frame 1$")).click()
            identity=page.get_by_role("dialog",name="Packet endpoint identity")
            expect(identity).to_be_visible()
            expect(identity.get_by_text("02:00:00:00:00:10",exact=True)).to_be_visible()
            identity.get_by_role("button",name="Close identity").click()

            with page.expect_download() as downloading:page.get_by_role("link",name="Download original verified bytes").click()
            path=downloading.value.path();assert hashlib.sha256(Path(path).read_bytes()).hexdigest()==proof["capture_sha"]
            snap("restored-single-pcap")
            page.get_by_role("link",name="Inspect observed traffic").click();page.wait_for_url("**/traffic?capture=**",timeout=20000)
            expect(page.get_by_role("heading",name="Traffic Intelligence",exact=True)).to_be_visible()
            expect(page.get_by_role("heading",name="Observed TCP responders")).to_be_visible(timeout=20000)
            expect(page.get_by_text("8443",exact=False).first).to_be_visible();snap("restored-traffic")
            nav("/capture","Live Capture")
            expect(page.get_by_role("heading",name="Capture scope and prerequisites")).to_be_visible(timeout=20000)
            # Docker deliberately does not grant raw-packet privileges. The UI
            # must report availability honestly; licensed native gate tests start.
            expect(page.get_by_role("heading",name="Recorded live sessions")).to_be_visible(timeout=20000);snap("restored-live-capture")
            print("PASS actual capture upload, verified byte download, sourced traffic UI and live eligibility page")

            nav("/workflow/cases","Case Flow")
            name="QA synthetic browser case "+uuid.uuid4().hex[:8]
            page.get_by_role("button",name="+ New Case").click()
            page.get_by_placeholder("Case title...").fill(name)
            page.get_by_placeholder("Optional...").fill("Fixture only; not a real incident")
            page.get_by_role("dialog",name="New Case").get_by_role("button",name="Create Case",exact=True).click()
            case_row=page.get_by_role("row").filter(has_text=name)
            expect(case_row).to_be_visible(timeout=20000)
            case_row.click()
            page.get_by_placeholder("New task title...").fill("Review synthetic PCAP")
            page.get_by_role("button",name="Add",exact=True).click()
            expect(page.get_by_text("Review synthetic PCAP",exact=True)).to_be_visible()
            page.get_by_label("Status for Review synthetic PCAP").select_option("done")
            expect(page.get_by_label("Status for Review synthetic PCAP")).to_have_value("done")
            page.get_by_role("button",name="+ Add note").click()
            page.get_by_placeholder("Write a note...").fill("QA synthetic analyst note")
            with page.expect_response(lambda response: "/workflow/cases/" in response.url and response.url.endswith("/notes") and response.request.method=="POST",timeout=15000) as note_save:
                page.get_by_role("button",name="Save",exact=True).click()
            assert note_save.value.ok, note_save.value.text()
            assert any(n["content"]=="QA synthetic analyst note" for n in note_save.value.json()["notes"])
            expect(page.get_by_text("QA synthetic analyst note",exact=True)).to_be_visible()
            case_row.get_by_title("Close",exact=True).click()
            expect(case_row).to_contain_text("closed")
            case_row.get_by_title("Reopen",exact=True).click()
            expect(case_row).to_contain_text("reopened")
            page.reload()
            expect(case_row).to_be_visible(timeout=20000)
            case_row.click()
            expect(page.get_by_text("QA synthetic analyst note",exact=True)).to_be_visible()
            expect(page.get_by_label("Status for Review synthetic PCAP")).to_have_value("done")
            snap("restored-manual-case")
            print("PASS actual DB case create, task completion, note, close, reopen and reload")

            nav("/knowledge/cve","CVE Explorer")
            acquired,sources=catalog_test_sources();source,nvd=sources[0]
            raw=json.dumps(nvd,separators=(",",":"),sort_keys=True).encode();fixture=root/"nvd-synthetic-reviewed.json";fixture.write_bytes(raw)
            summary=page.get_by_text("Dataset inventory & reviewed import",exact=True)
            if not summary.locator("xpath=..").evaluate("element => element.open"):
                summary.click()
            page.get_by_label("Official source profile").select_option(source)
            page.get_by_label("Reviewed local JSON file").set_input_files(str(fixture))
            page.get_by_label("Expected SHA-256 of reviewed original").fill(hashlib.sha256(raw).hexdigest())
            page.get_by_label("UTC acquisition time (ISO 8601)").fill(acquired)
            page.get_by_label(re.compile("I reviewed the original public dataset")).check()
            page.get_by_role("button",name="Import reviewed snapshot").click()
            expect(page.get_by_text(re.compile("Identical active source already archived|Reviewed snapshot retained"))).to_be_visible(timeout=60000)
            for suffix,title,term,record in [
                ("/knowledge/cve","CVE Explorer","CVE-2025-99999","CVE-2025-99999"),
                ("/knowledge/mitre","MITRE ATT&CK","T9999","Synthetic technique"),
                ("/knowledge/threats","Threat actors","G9999","Synthetic actor"),
                ("/knowledge/campaigns","Campaigns","C9999","Synthetic campaign"),
                ("/knowledge/ioc","IOC Explorer","synthetic.example.test","synthetic.example.test"),
                ("/knowledge/search","Knowledge search","Synthetic technique","Synthetic technique")]:
                if not page.url.endswith(suffix):nav(suffix,title)
                page.get_by_label("Search local records").fill(term)
                page.get_by_role("button",name="Search",exact=True).click()
                result=page.locator("summary").filter(has_text=record).first;expect(result).to_be_visible(timeout=30000);result.click()
                expect(result.locator("xpath=..").get_by_text("Source SHA-256:",exact=False)).to_be_visible();snap("restored-"+suffix.rsplit('/',1)[-1])
            nav("/knowledge/graph","Intelligence graph")
            page.get_by_label("Search local explicit relationships").fill("Synthetic")
            page.get_by_role("button",name="Search",exact=True).click()
            relation=page.get_by_text("Relationship provenance",exact=False).first;expect(relation).to_be_visible(timeout=30000);snap("restored-graph")
            print("PASS all seven intelligence pages use actual imported snapshot records, citations and explicit graph")

            nonce=uuid.uuid4().hex[:8];play_title="UI reviewed fixture "+nonce;rule_title="UI observed rule "+nonce;auto_title="UI internal automation "+nonce;note="Synthetic UI review recorded "+nonce
            nav("/workflow","Workflow Center");expect(page.get_by_role("heading",name="Verified stored activity")).to_be_visible(timeout=20000);snap("restored-workflow-dashboard")
            nav("/workflow/playbooks","Playbooks")
            page.get_by_label("Title",exact=True).fill(play_title);page.get_by_label("Manual task text, one task per line (1–12 tasks)").fill("Inspect referenced evidence\nRecord conclusion")
            page.get_by_role("button",name="Save draft").click()
            card=page.locator("article").filter(has_text=play_title);expect(card).to_be_visible(timeout=20000)
            card.get_by_role("button",name="Approve displayed revision").click();expect(card.get_by_text("Approved",exact=True)).to_be_visible(timeout=20000);snap("restored-playbooks")
            nav("/workflow/rules","Rules")
            page.get_by_label("Rule name").fill(rule_title);page.get_by_label("Observation type").select_option("new_service");page.get_by_label("Minimum matching observations").fill("1")
            page.get_by_role("button",name="Save rule").click();expect(page.locator("strong").filter(has_text=rule_title)).to_be_visible(timeout=20000)
            page.get_by_label("Rule",exact=True).select_option(label=rule_title);page.get_by_label("Comparison",exact=True).select_option(value=proof["workflow"]["comparison_id"])
            page.get_by_role("button",name="Evaluate without actions").click();expect(page.get_by_text("Threshold met",exact=False)).to_be_visible(timeout=20000);snap("restored-rules")
            nav("/workflow/automation","Automation")
            page.get_by_label("Automation title").fill(auto_title);page.get_by_label("Approved playbook").select_option(label=play_title+" · Rev 1");page.get_by_label("Rule",exact=True).select_option(label=rule_title)
            page.get_by_role("button",name="Save configuration").click();expect(page.locator("strong").filter(has_text=auto_title)).to_be_visible(timeout=20000)
            page.get_by_label("Configuration",exact=True).select_option(label=auto_title);page.get_by_label("Archived comparison").select_option(value=proof["workflow"]["comparison_id"])
            page.get_by_role("button",name="Preview verified evidence").click();expect(page.get_by_text("Threshold met",exact=False)).to_be_visible(timeout=20000);snap("restored-automation")
            page.get_by_role("button",name="Create pending internal review tasks").click();page.get_by_role("link",name="Open execution monitor").click();page.wait_for_url("**/workflow/executions/**",timeout=20000)
            expect(page.get_by_role("heading",name="Execution Monitor",exact=True)).to_be_visible();page.get_by_role("button",name="Start task 1").click()
            page.get_by_label("Human review note (required for completion or cancellation)").fill(note);page.get_by_role("button",name="Record completed manual task 1").click();expect(page.get_by_text(note,exact=False).first).to_be_visible(timeout=20000)
            snap("restored-execution-monitor");page.reload(wait_until="domcontentloaded");expect(page.get_by_text(note,exact=False).first).to_be_visible(timeout=20000)
            print("PASS real draft, approved exact revision, rule preview, internal tasks, execution and persisted note UI")
            assert not errors, "Unhandled browser errors: "+str(errors[:5])
        finally:
            context.close();browser.close()

if __name__=="__main__":main()
