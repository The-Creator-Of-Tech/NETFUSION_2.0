"""Real browser acceptance of the local disposable pilot, no request interception."""
import argparse
import json
import shutil
import tempfile
import time
from pathlib import Path
from playwright.sync_api import sync_playwright, expect, TimeoutError as PlaywrightTimeout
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
            def capture(name, full=True):
                if args.screenshot:
                    args.screenshot.parent.mkdir(parents=True,exist_ok=True)
                    page.evaluate("document.fonts.ready")
                    page.screenshot(path=str(args.screenshot.parent/name),full_page=full,animations="disabled")
            def no_page_overflow(label):
                page.wait_for_function("document.documentElement.scrollWidth <= document.documentElement.clientWidth + 2",timeout=10000)
                print(f"PASS {label} page fits viewport without horizontal overflow")
            def contrast(locator,label):
                ratio=locator.evaluate("""el => {
                    const canvas=document.createElement('canvas');
                    canvas.width=canvas.height=1;
                    const ctx=canvas.getContext('2d',{willReadFrequently:true});
                    function color(value){ctx.clearRect(0,0,1,1);ctx.fillStyle=value;ctx.fillRect(0,0,1,1);return Array.from(ctx.getImageData(0,0,1,1).data).map(v=>v/255);}
                    const blend=(fg,bg)=>[0,1,2].map(i=>fg[i]*fg[3]+bg[i]*(1-fg[3])).concat(1);
                    const ancestors=[];for(let e=el;e;e=e.parentElement)ancestors.unshift(e);
                    let bg=[1,1,1,1];for(const e of ancestors)bg=blend(color(getComputedStyle(e).backgroundColor),bg);
                    const fg=blend(color(getComputedStyle(el).color),bg);
                    const lum=c=>c.slice(0,3).map(v=>v<=.04045?v/12.92:Math.pow((v+.055)/1.055,2.4)).reduce((sum,v,i)=>sum+v*[.2126,.7152,.0722][i],0);
                    const a=lum(fg),b=lum(bg);return (Math.max(a,b)+.05)/(Math.min(a,b)+.05);
                }""")
                assert ratio>=4.5,f"{label} text contrast {ratio:.2f}:1 is below 4.5:1"
                print(f"PASS {label} text contrast {ratio:.2f}:1")
            page.goto(url+"/login",wait_until="domcontentloaded")
            expect(page.get_by_label("Email")).to_be_visible()
            no_page_overflow("desktop login")
            contrast(page.get_by_role("button",name="Sign In"),"sign-in action")
            capture("netfusion-login-desktop.png",False)
            page.get_by_label("Email").fill(cfg["NETFUSION_OWNER_EMAIL"])
            page.get_by_label("Password").fill(cfg["NETFUSION_OWNER_PASSWORD"])
            page.get_by_role("button",name="Sign In").click()
            page.wait_for_url("**/dashboard**",timeout=30000)
            project_path=f"/dashboard/projects/{project}"
            workbench_path=project_path+"/evidence"
            expect(page.locator("main, [role='main']").first).to_be_visible(timeout=15000)
            no_page_overflow("desktop dashboard")
            project_link=page.locator(f'a[href="{project_path}"]:visible').first
            expect(project_link).to_be_visible(timeout=15000)
            # Capture actual loaded investigation data, not the route's loading shell.
            page.evaluate("document.fonts.ready")
            capture("netfusion-investigations-desktop.png",False)
            previous=page.url;project_link.click()
            try:page.wait_for_url("**"+project_path,timeout=8000)
            except PlaywrightTimeout:
                if page.url!=previous:raise
                project_link.click();page.wait_for_url("**"+project_path,timeout=20000)
            no_page_overflow("desktop project")
            expect(page.get_by_role("region",name="Project stored record counts")).to_be_visible(timeout=20000)
            evidence_link=page.get_by_role("navigation",name="Project navigation").locator(f'a[href="{workbench_path}"]')
            expect(evidence_link).to_be_visible(timeout=15000)
            capture("netfusion-project-desktop.png",False)
            previous=page.url;evidence_link.click()
            try:page.wait_for_url("**"+workbench_path,timeout=8000)
            except PlaywrightTimeout:
                if page.url!=previous:raise
                evidence_link.click();page.wait_for_url("**"+workbench_path,timeout=20000)
            print("PASS meaningful project and evidence navigation links")
            expect(page.get_by_role("heading",name="Evidence Workbench")).to_be_visible(timeout=20000)
            page.get_by_label("Baseline capture").set_input_files(str(p/"baseline.pcap"))
            page.get_by_label("Current capture").set_input_files(str(p/"current.pcap"))
            compare_button=page.get_by_role("button",name="Compare captures")
            contrast(compare_button,"compare capture action")
            start=time.perf_counter()
            compare_button.click()
            queue=page.get_by_role("region",name="Observation queue")
            expect(queue).to_be_visible(timeout=60000)
            item=queue.get_by_role("button").filter(has_text="8443")
            expect(item).to_have_count(1)
            print(f"PASS uploaded bytes to visible observation: {time.perf_counter()-start:.3f}s (controlled fixture machine/UI time)")
            page.keyboard.press("Tab")
            item.focus()
            assert item.evaluate("""el => {
                const style=getComputedStyle(el);
                return document.activeElement===el && ((style.outlineStyle!=='none' && parseFloat(style.outlineWidth)>0) || style.boxShadow!=='none');
            }"""), "Keyboard-selected observation lacks visible focus"
            page.keyboard.press("Enter")
            print("PASS visible keyboard focus and observation activation")
            detail=page.get_by_role("region",name="Selected observation details")
            expect(detail.get_by_text("Frame(s) 6, 7, 8")).to_be_visible()
            hash_text=detail.get_by_text(manifest["artifact"]["current.pcap"]["sha256"],exact=True)
            expect(hash_text).to_be_visible()
            contrast(hash_text,"SHA-256 evidence reference")
            expect(queue.get_by_role("button").filter(has_text="9443")).to_have_count(1)
            draft_note="Unsaved local analyst draft; preserve across observation changes"
            page.get_by_label("Analyst note").fill(draft_note)
            pending_row=queue.get_by_role("button").filter(has_text="9443")
            pending_row.click()
            expect(detail.get_by_text("Frame(s) 11")).to_be_visible()
            item.click()
            expect(page.get_by_label("Analyst note")).to_have_value(draft_note)
            print("PASS analyst note draft preserved across observation selection")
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
            page.evaluate("window.scrollTo(0,0); document.querySelectorAll('main').forEach(el=>el.scrollTop=0)")
            no_page_overflow("desktop evidence")
            heading=page.get_by_role("heading",name="Evidence Workbench")
            assert heading.evaluate("""el => {
                const r=el.getBoundingClientRect();
                const hit=document.elementFromPoint(r.left+4,r.top+Math.min(10,r.height/2));
                return r.top>=0 && !!hit && (hit===el||el.contains(hit));
            }"""),"Evidence title is clipped or overlaid by header"
            assert item.bounding_box()["y"] < 800, "Observation queue is buried below the first desktop screen"
            assert detail.bounding_box()["y"] < 800, "Evidence inspector is buried below the first desktop screen"
            qbox=queue.bounding_box(); dbox=detail.bounding_box()
            assert qbox and dbox and abs(qbox["y"]-dbox["y"])<=1, "Queue and inspector are not aligned"
            assert qbox["x"]+qbox["width"] < dbox["x"], "Queue and inspector overlap"
            print("PASS desktop heading unobstructed; observation queue and inspector align in first screen")
            if args.screenshot:
                args.screenshot.parent.mkdir(parents=True,exist_ok=True)
                page.evaluate("document.fonts.ready")
                page.screenshot(path=str(args.screenshot),full_page=False,animations="disabled")
            # Actual same workbench in a small viewport, not a separate mockup.
            page.set_viewport_size({"width":390,"height":844})
            no_page_overflow("mobile evidence")
            item_mobile=queue.get_by_role("button").filter(has_text="9443")
            item_mobile.scroll_into_view_if_needed()
            capture("netfusion-mobile-queue.png",False)
            item_mobile.click()
            detail.scroll_into_view_if_needed()
            expect(detail.get_by_text("Frame(s) 11")).to_be_visible()
            expect(detail.get_by_text(manifest["artifact"]["current.pcap"]["sha256"],exact=True)).to_be_visible()
            no_page_overflow("mobile evidence inspector")
            capture("netfusion-evidence-mobile.png",False)
            page.goto(url+"/dashboard")
            expect(page.locator("main, [role='main']").first).to_be_visible(timeout=15000)
            expect(page.locator(f'a[href="{project_path}"]:visible').first).to_be_visible(timeout=15000)
            no_page_overflow("mobile dashboard")
            capture("netfusion-investigations-mobile.png",False)
            page.locator(f'a[href="{project_path}"]:visible').first.click()
            page.wait_for_url("**"+project_path,timeout=20000)
            no_page_overflow("mobile project")
            mobile_evidence_link=page.locator(f'a[href="{workbench_path}"]:visible').first
            expect(mobile_evidence_link).to_be_visible(timeout=15000)
            mobile_evidence_link.click()
            page.wait_for_url("**"+workbench_path,timeout=20000)
            expect(page.get_by_role("heading",name="Evidence Workbench")).to_be_visible(timeout=20000)
            print("PASS mobile project-to-evidence navigation")
            assert not failures,"Browser reported JavaScript errors"
            print("PASS real browser sign-in, PCAP upload, evidence review, saved analyst decision and report download")
        finally:
            browser.close()
if __name__=="__main__":run()
