"""Real browser acceptance of the local disposable pilot, no request interception."""
import argparse
import json
import shutil
import tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
from analyst_smoke import env_config
from generate_analyst_fixture import main as generate

def run():
    arg=argparse.ArgumentParser(description=__doc__)
    arg.add_argument("--disposable-pilot",action="store_true",required=True)
    arg.add_argument("--screenshot",type=Path)
    args=arg.parse_args()
    cfg=env_config()
    url=f"http://localhost:{int(cfg.get('NETFUSION_PORT','3000'))}"
    project=cfg["NETFUSION_PROJECT_ID"]
    with tempfile.TemporaryDirectory(prefix="nf-analyst-ui-") as tmp,sync_playwright() as pw:
        p=Path(tmp);generate(p)
        manifest=json.loads((p/"manifest.json").read_text())
        browser=pw.chromium.launch(headless=True, executable_path=shutil.which("google-chrome") or shutil.which("chromium") or None)
        context=browser.new_context(viewport={"width":1440,"height":960},accept_downloads=True)
        try:
            page=context.new_page()
            failures=[]
            page.on("pageerror",lambda e:failures.append(str(e)))
            page.goto(url+"/login",wait_until="domcontentloaded")
            page.get_by_label("Email").fill(cfg["NETFUSION_OWNER_EMAIL"])
            page.get_by_label("Password").fill(cfg["NETFUSION_OWNER_PASSWORD"])
            page.get_by_role("button",name="Sign In").click()
            page.wait_for_url("**/dashboard**",timeout=30000)
            page.goto(f"{url}/dashboard/projects/{project}/evidence")
            expect(page.get_by_role("heading",name="Evidence Workbench")).to_be_visible(timeout=20000)
            page.get_by_label("Baseline capture").set_input_files(str(p/"baseline.pcap"))
            page.get_by_label("Current capture").set_input_files(str(p/"current.pcap"))
            page.get_by_role("button",name="Compare captures").click()
            queue=page.get_by_role("region",name="Observation queue")
            expect(queue).to_be_visible(timeout=60000)
            item=queue.get_by_role("button").filter(has_text="8443")
            expect(item).to_have_count(1)
            item.click()
            detail=page.get_by_role("region",name="Selected observation details")
            expect(detail.get_by_text("Frame(s) 6, 7, 8")).to_be_visible()
            expect(detail.get_by_text(manifest["artifact"]["current.pcap"]["sha256"],exact=True)).to_be_visible()
            expect(queue.get_by_role("button").filter(has_text="9443")).to_have_count(1)
            page.get_by_label("Disposition").select_option("benign")
            page.get_by_label("Analyst note").fill("Browser acceptance: authorized test service confirmed in synthetic fixture")
            page.get_by_role("button",name="Save disposition").click()
            expect(item).to_contain_text("Benign (analyst)",timeout=10000)
            expect(detail.get_by_text("Saved by",exact=False)).to_be_visible(timeout=10000)
            # A real server-generated download, not client fabricated text.
            with page.expect_download(timeout=15000) as dl:
                page.get_by_role("link",name="Export evidence report").click()
            report=p/"evidence-report.md";dl.value.save_as(report)
            s=report.read_text()
            assert manifest["artifact"]["current.pcap"]["sha256"] in s
            assert "Browser acceptance: authorized test service" in s and "Benign (analyst)" in s
            expect(page.get_by_text("Compromise remains unknown.",exact=False)).to_be_visible()
            if args.screenshot:
                args.screenshot.parent.mkdir(parents=True,exist_ok=True)
                page.screenshot(path=str(args.screenshot),full_page=True,animations="disabled")
            assert not failures,"Browser reported JavaScript errors"
            print("PASS real browser sign-in, PCAP upload, evidence review, saved analyst decision and report download")
        finally:
            browser.close()
if __name__=="__main__":run()
