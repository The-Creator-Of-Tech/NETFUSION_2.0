"""End-to-end browser acceptance on an explicitly disposable local pilot; genuine backend, synthetic evidence."""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

from playwright.sync_api import sync_playwright, expect, TimeoutError as PlaywrightTimeout
from analyst_smoke import env_config
from case_handoff_acceptance import run_case_handoff_acceptance

def run():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-pilot",action="store_true",required=True)
    parser.add_argument("--screenshot",type=Path)
    args=parser.parse_args()
    subprocess.run([sys.executable,"-m","unittest","discover","-s",str(Path(__file__).parent),"-p","test_verify_case_handoff.py"],check=True)
    cfg=env_config()
    url=f"http://localhost:{int(cfg.get('NETFUSION_PORT','3000'))}"
    project=str(uuid.UUID(cfg["NETFUSION_PROJECT_ID"]))
    with tempfile.TemporaryDirectory(prefix="nf-telemetry-ui-") as tmp,sync_playwright() as pw:
        p=Path(tmp)
        subprocess.run([sys.executable,str(Path(__file__).with_name("generate_telemetry_fixture.py")),str(p)],check=True)
        manifest=json.loads((p/"manifest.json").read_text())
        tag="browser-"+uuid.uuid4().hex[:10]
        browser=pw.chromium.launch(headless=True,executable_path=shutil.which("google-chrome") or shutil.which("chromium") or None)
        try:
            context=browser.new_context(viewport={"width":1440,"height":960},accept_downloads=True)
            page=context.new_page()
            errors=[]
            page.on("pageerror",lambda e:errors.append(str(e)))
            page.goto(url+"/login",wait_until="domcontentloaded")
            page.get_by_label("Email").fill(cfg["NETFUSION_OWNER_EMAIL"])
            page.get_by_label("Password").fill(cfg["NETFUSION_OWNER_PASSWORD"])
            page.get_by_role("button",name="Sign In").click()
            page.wait_for_url("**/dashboard**",timeout=30000)
            base=f"/dashboard/projects/{project}"
            page.locator(f'a[href="{base}"]:visible').first.click()
            page.wait_for_url("**"+base,timeout=20000)
            # Wait for the overview's hydrated data, then use the exact project
            # navigation link. A fast SSR-visible link can receive a click while
            # the route is still hydrating; retry the same observed link once,
            # only if we are still on the known overview, never bypass navigation.
            expect(page.get_by_role("region",name="Project stored record counts")).to_be_visible(timeout=20000)
            link=page.get_by_role("navigation",name="Project navigation").locator(f'a[href="{base}/telemetry"]')
            expect(link).to_be_visible(timeout=20000)
            link.click()
            try:page.wait_for_url("**"+base+"/telemetry",timeout=8000)
            except PlaywrightTimeout:
                if not page.url.endswith(base):raise
                link.click();page.wait_for_url("**"+base+"/telemetry",timeout=20000)
            expect(page.get_by_role("heading",name="Alert triage")).to_be_visible(timeout=20000)
            page.get_by_label("Site",exact=True).fill(tag)
            page.get_by_label("Sensor",exact=True).fill("sensor-a")
            names=[]
            retained=page.get_by_role("button",name="Retain and normalize")
            for name,artifact in manifest["artifacts"].items():
                renamed=f"{tag}-{name}"
                (p/renamed).write_bytes((p/name).read_bytes())
                names.append(renamed)
                page.get_by_label("Log source").select_option(artifact["source"])
                page.get_by_label("Authorized log file").set_input_files(str(p/renamed))
                retained.click()
                checkbox=page.get_by_role("checkbox",name="Select "+renamed)
                expect(checkbox).to_be_checked(timeout=30000)
                expect(retained).to_be_disabled()
            expect(page.get_by_text("3/4 selected",exact=True)).to_be_visible()
            page.get_by_role("button",name="Correlate selected logs").click()
            expect(page.get_by_role("heading",name=re.compile("1 sensor alerts.*5 normalized events"))).to_be_visible(timeout=30000)
            details=page.get_by_label("Alert details")
            expect(details.get_by_text("Sensor observation / Corroborated")).to_be_visible()
            expect(details.locator("summary").filter(has_text=re.compile(r"^Community id · .*s ·"))).to_be_visible()
            page.get_by_role("button",name="Open source line").first.click()
            source=page.get_by_label("Raw source evidence")
            expect(source.get_by_role("heading",name="Verified source line 1")).to_be_visible(timeout=15000)
            original=(p/"suricata-eve.jsonl").read_bytes().splitlines(keepends=True)[0]
            assert hashlib.sha256(original).hexdigest() in source.inner_text()
            source.get_by_role("button",name="Close").click()
            rationale="Browser QA: reviewed fictional alert and corroborating connection"
            page.get_by_label("Disposition").select_option("needs_investigation")
            page.get_by_label("Review rationale").fill(rationale)
            page.get_by_role("button",name="Save analyst review").click()
            expect(details.get_by_text("Saved revision 1",exact=False)).to_be_visible(timeout=15000)
            with page.expect_download(timeout=30000) as brief_dl:
                page.get_by_role("button",name="Export analyst brief").click()
            brief=p/"triage.md";brief_dl.value.save_as(brief)
            assert "NetFusion telemetry investigation brief" in brief.read_text()
            assert rationale in brief.read_text()
            # A genuine backend-generated JSON envelope is downloaded by the frontend.
            with page.expect_download(timeout=30000) as dl:
                page.get_by_role("button",name="Export traceable report").click()
            export=p/"triage.json";dl.value.save_as(export)
            obj=json.loads(export.read_text())
            canonical=json.dumps(obj["report"],sort_keys=True,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode()
            assert hashlib.sha256(canonical).hexdigest()==obj["sha256"]
            assert re.fullmatch(r"[0-9a-f]{64}",obj["server_mac"])
            assert obj["report"]["correlation"]["compromised"]=="unknown"
            assert obj["report"]["review_history"][-1]["note"]==rationale
            assert {i["artifact"]["sha256"] for i in obj["report"]["imports"]}=={a["sha256"] for a in manifest["artifacts"].values()}
            for viewport,label in [({"width":1440,"height":960},"desktop"),({"width":390,"height":844},"mobile")]:
                page.set_viewport_size(viewport)
                page.wait_for_function("document.documentElement.scrollWidth <= document.documentElement.clientWidth + 2",timeout=10000)
                details.scroll_into_view_if_needed()
                expect(details.get_by_text("Saved revision 1",exact=False)).to_be_visible()
                if args.screenshot:
                    args.screenshot.parent.mkdir(parents=True,exist_ok=True)
                    screenshot=args.screenshot if label=="desktop" else args.screenshot.with_name(args.screenshot.stem+"-mobile.png")
                    page.screenshot(path=str(screenshot),animations="disabled")
            # Reload the actual archive and reselect; no implicit client retention.
            page.reload(wait_until="domcontentloaded")
            expect(page.get_by_role("heading",name="Alert triage")).to_be_visible(timeout=20000)
            for name in names:
                page.get_by_role("checkbox",name="Select "+name).check(timeout=20000)
            page.get_by_role("button",name="Correlate selected logs").click()
            expect(page.get_by_label("Review rationale")).to_have_value(rationale,timeout=20000)
            # Real analyst task: begin with an unmatched alert from one selected
            # EVE file, discover the missing connection across the archive, and
            # select its verified import. The complete archive was already retained.
            for name in names:
                if "suricata-eve" not in name:
                    page.get_by_role("checkbox",name="Select "+name).uncheck()
            expect(page.get_by_text("1/4 selected",exact=True)).to_be_visible()
            page.get_by_role("button",name="Correlate selected logs").click()
            expect(details.get_by_text("Sensor observation / Unmatched")).to_be_visible(timeout=20000)
            details.get_by_role("button",name="Pivot destination IP").click()
            expect(page.get_by_role("heading",name="Retrospective evidence pivot")).to_be_visible(timeout=15000)
            expect(page.get_by_text("2 matching observations",exact=True)).to_be_visible(timeout=30000)
            page.locator("summary").filter(has_text=re.compile(r"^Exact source references \(\d+\)$")).first.click()
            page.get_by_role("button",name="Open pivot source line").first.click()
            expect(page.get_by_text(re.compile(r"^Verified pivot source line [0-9]+$")).first).to_be_visible(timeout=15000)
            raw_pivot=page.get_by_label("Pivot raw source evidence").locator("pre").text_content()
            assert hashlib.sha256(raw_pivot.encode()).hexdigest()==hashlib.sha256((p/"zeek-conn.jsonl").read_bytes().splitlines(keepends=True)[0]).hexdigest()
            if args.screenshot:
                for view,label in [({"width":1440,"height":960},"desktop"),({"width":390,"height":844},"mobile")]:
                    page.set_viewport_size(view)
                    page.get_by_role("heading",name="Retrospective evidence pivot").scroll_into_view_if_needed()
                    page.wait_for_function("document.documentElement.scrollWidth <= document.documentElement.clientWidth + 2",timeout=10000)
                    page.screenshot(path=str(args.screenshot.with_name(f"netfusion-pivot-{label}.png")),animations="disabled")
            page.wait_for_function("document.documentElement.scrollWidth <= document.documentElement.clientWidth + 2",timeout=10000)
            page.get_by_role("button",name="Add import to case").click()
            expect(page.get_by_text("2/4 selected",exact=True)).to_be_visible()
            page.get_by_role("button",name="Correlate selected logs").click()
            expect(details.get_by_text("Sensor observation / Corroborated")).to_be_visible(timeout=20000)
            print("PASS unmatched alert → exact destination pivot → source-line evidence → add missing archive → corroborated connection")
            page.set_viewport_size({"width":1440,"height":960})
            page.get_by_role("link",name="Draft case from alert").click()
            expect(page.get_by_role("heading",name="New Case")).to_be_visible(timeout=25000)
            assert "Not a confirmed incident" in page.get_by_placeholder("Optional...").input_value()
            assert "line SHA-256" in page.get_by_placeholder("Optional...").input_value()
            title=page.get_by_placeholder("Case title...").input_value()
            page.get_by_role("dialog",name="New Case").get_by_role("button",name="Create Case",exact=True).click()
            expect(page.get_by_role("row").filter(has_text=title).first).to_be_visible(timeout=20000)

            # Rebuilt SOC acceptance: real DB source expectation, review, endpoint source and durable queue.
            nav=page.get_by_role("navigation",name="Project navigation")
            nav.get_by_role("link",name="SOC Alert Inbox",exact=True).click()
            expect(page.get_by_role("heading",name="Alert inbox and source coverage")).to_be_visible(timeout=20000)
            page.get_by_label("Site ID",exact=True).fill(tag)
            page.get_by_role("button",name="Apply source filters").click()
            expect(page.get_by_role("heading",name="Sensor alert observations (1)")).to_be_visible(timeout=30000)
            page.get_by_label("Expected site ID",exact=True).fill(tag)
            page.get_by_label("Expected sensor ID",exact=True).fill("sensor-a")
            page.get_by_role("combobox",name="Expected source",exact=True).select_option("suricata_eve")
            with page.expect_response(lambda r:r.url.endswith("/soc/sources") and r.request.method=="PATCH",timeout=20000) as expected_saved:
                page.get_by_role("button",name="Save expectation",exact=True).click()
            assert expected_saved.value.ok,expected_saved.value.text()
            page.get_by_role("button",name="Update queue",exact=True).click()
            page.get_by_role("combobox",name="Queue status",exact=True).select_option("investigating")
            page.get_by_label("Decision note",exact=True).fill("Synthetic SOC investigation")
            page.get_by_role("combobox",name="Linked case",exact=True).select_option(label=title+" (open)")
            with page.expect_response(lambda r:r.url.endswith("/soc/triage") and r.request.method=="PATCH",timeout=20000) as review:
                page.get_by_role("button",name="Save queue decision",exact=True).click()
            assert review.value.ok and review.value.json()["record"]["linkedCaseId"],review.value.text()
            page.reload()
            expect(page.get_by_role("heading",name="Alert inbox and source coverage")).to_be_visible(timeout=20000)
            page.get_by_label("Site ID",exact=True).fill(tag)
            page.get_by_role("button",name="Apply source filters").click()
            expect(page.get_by_text("investigating",exact=True)).to_be_visible(timeout=30000)
            nav.get_by_role("link",name="Endpoint events",exact=True).click()
            expect(page.get_by_role("heading",name="Windows endpoint events")).to_be_visible(timeout=20000)
            def win_event(eid,record):
                provider="Microsoft-Windows-Eventlog" if eid==1102 else "Microsoft-Windows-Security-Auditing"
                payload=('<UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"><SubjectUserName>qa-admin</SubjectUserName><SubjectDomainName>QA</SubjectDomainName></LogFileCleared></UserData>' if eid==1102 else '<EventData><Data Name="TargetUserName">qa-user</Data></EventData>')
                xml=f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{provider}"/><EventID>{eid}</EventID><EventRecordID>{record}</EventRecordID><TimeCreated SystemTime="2026-12-27T00:00:00Z"/><Channel>Security</Channel><Computer>qa.example.test</Computer></System>{payload}</Event>'
                return json.dumps({"event_xml":xml})+"\n"
            endpoint=p/"windows-qa.jsonl"
            endpoint.write_text("".join(win_event(4625,i) for i in range(1,6))+win_event(1102,6),encoding="utf-8")
            page.get_by_label("Site ID",exact=True).fill(tag)
            page.get_by_label("Sensor ID",exact=True).fill("endpoint-qa")
            page.get_by_label("Windows XML JSONL",exact=True).set_input_files(str(endpoint))
            page.get_by_label("I am authorized to retain these endpoint events.").check()
            with page.expect_response(lambda r:r.url.endswith("/endpoint/import") and r.request.method=="POST",timeout=20000) as ep:
                page.get_by_role("button",name="Retain Windows events",exact=True).click()
            assert ep.value.ok and ep.value.json()["import"]["coverage"]["unique_events"]==6
            page.get_by_role("button",name="Preview detection rules",exact=True).click()
            expect(page.get_by_text("Windows audit log cleared · NF-WIN-002",exact=True)).to_be_visible(timeout=20000)
            page.locator("article").filter(has_text="Windows audit log cleared").get_by_role("link",name="Draft case from rule lead").click()
            expect(page.get_by_role("dialog",name="New Case")).to_be_visible(timeout=20000)
            assert "line SHA-256" in page.get_by_placeholder("Optional...").input_value()
            page.get_by_role("link",name="Open source evidence").click()
            expect(page.get_by_text("Windows audit log cleared · NF-WIN-002",exact=True)).to_be_visible(timeout=20000)
            nav.get_by_role("link",name="SOC Alert Inbox",exact=True).click()
            page.get_by_label("Site ID",exact=True).fill(tag)
            page.get_by_role("button",name="Apply source filters").click()
            expect(page.get_by_role("heading",name="Windows endpoint rule leads (2)")).to_be_visible(timeout=30000)
            nav.get_by_role("link",name="Ingestion queue",exact=True).click()
            expect(page.get_by_role("heading",name="Ingestion queue")).to_be_visible(timeout=20000)
            page.get_by_label("Site ID",exact=True).fill(tag+"-queue")
            page.get_by_label("Sensor ID",exact=True).fill("endpoint-qa")
            page.get_by_role("combobox",name="Source format",exact=True).select_option("windows_xml")
            page.get_by_label("Authorized batch file",exact=True).set_input_files(str(endpoint))
            page.get_by_label("I am authorized to retain this file.").check()
            with page.expect_response(lambda r:r.url.endswith("/ingestion/submit") and r.request.method=="POST",timeout=20000) as staged:
                page.get_by_role("button",name="Stage batch").click()
            assert staged.value.ok and staged.value.json()["job"]["status"]=="queued"
            with page.expect_response(lambda r:r.url.endswith("/process") and "/ingestion/jobs/" in r.url,timeout=20000) as retained_queue:
                page.get_by_role("button",name="Process batch").click()
            assert retained_queue.value.ok and retained_queue.value.json()["job"]["status"]=="retained"
            page.reload()
            expect(page.get_by_text("retained",exact=True)).to_be_visible(timeout=20000)
            print("PASS real SOC source expectation, linked review, Windows evidence pivot, unified inbox and durable queue")

            run_case_handoff_acceptance(page,url,base,project,tag,p,endpoint)
            assert not errors,"Browser JavaScript errors were recorded"
            print("PASS real telemetry page navigation, three imports, correlation/source references, review, report digest, reload persistence and desktop/mobile viewport")
        finally:
            browser.close()

if __name__=="__main__":run()
