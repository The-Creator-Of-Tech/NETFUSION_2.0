"""Controlled browser UI contract test. Uses real synthetic PCAP input bytes, but
intercepts HTTP responses with expected fixture observations; does NOT verify
collector analysis or database login. Run from frontend: python tests/browser/evidence_smoke.py <fixture-dir>.
Requires Python Playwright and its installed Chromium headless shell, or CHROMIUM_PATH.
"""
import json, os, pathlib, subprocess, sys, tempfile, time, urllib.request
from playwright.sync_api import sync_playwright, expect

ROOT=pathlib.Path(__file__).resolve().parents[2]
FIX=pathlib.Path(sys.argv[1]).resolve()
manifest=json.loads((FIX/"manifest.json").read_text())
base_hash=manifest["artifact"]["baseline.pcap"]["sha256"]
cur_hash=manifest["artifact"]["current.pcap"]["sha256"]
def artifact(name,sha,count):
 return {"filename":name,"sha256":sha,"packet_count":count,"coverage":{"scope":"offline-pcap","full_network":False}}
def ref(frames):return [{"source":"current","artifact_sha256":cur_hash,"frame_numbers":frames}]
def finding(id,kind,title,explanation,frames,details):
 return {"id":id,"kind":kind,"title":title,"severity":"review" if kind in ("unanswered_syn","dns_failure") else "info","status":"observed","explanation":explanation,"evidence":ref(frames),"details":details}
comparison={"comparison_id":"controlled-fixture","created_at":"2026-12-25T12:00:00Z","source":"offline-pcap","compromised":"unknown","baseline":artifact("baseline.pcap",base_hash,5),"current":artifact("current.pcap",cur_hash,13),
 "findings":[finding("new-service","new_service","New completed TCP handshake to 10.10.0.20:8443","Completed handshake observed. Service version unknown.",[6,7,8],{"dst_ip":"10.10.0.20","dst_port":8443}), finding("new-dns","new_dns_resolution","New resolution updates.example.test","Query and response observed.",[9,10],{"qname":"updates.example.test","answers":["192.0.2.44"]}), finding("syn-only","unanswered_syn","Unanswered SYN to 10.10.0.20:9443","Attempt only; no response captured.",[11],{"dst_port":9443}), finding("dns-failure","dns_failure","Unresolved DNS missing.example.test","NXDOMAIN response observed.",[12,13],{"rcode":3})],
 "observations":{"baseline":{"services":[{"dst_ip":"10.10.0.20","dst_port":443}],"dns":[],"pending_syn":[]},"current":{"services":[{"dst_ip":"10.10.0.20","dst_port":443},{"dst_ip":"10.10.0.20","dst_port":8443}],"dns":[{"qname":"updates.example.test","answers":["192.0.2.44"]}],"pending_syn":[{"dst_port":9443}]}},
 "limitations":["Synthetic offline packet captures; no network access."]}
state={"recorded":False,"dispositions":[],"mode":"ok","uploads":0,"review_fail":False}
def intercept(route):
 req=route.request; path=req.url.split("/agent/evidence/")[-1].split("?")[0]
 if state["mode"]=="unavailable":return route.fulfill(status=503,json={"error":"Collector unavailable"})
 if state["mode"]=="denied":return route.fulfill(status=403,json={"error":"Forbidden"})
 if path=="comparisons":
  data=[{k:comparison[k] for k in ("comparison_id","created_at","baseline","current")}|{"findings_count":4}] if state["recorded"] else []
  return route.fulfill(json={"comparisons":data})
 if path=="compare" and req.method=="POST":
  payload=req.post_data_buffer or b""
  assert b'name="baseline"' in payload and b'name="current"' in payload
  # Chromium CDP multipart interception omits file content; validate filenames
  # and input byte sizes separately. The full-stack smoke verifies actual data.
  assert b'filename="baseline.pcap"' in payload and b'filename="current.pcap"' in payload
  state["uploads"]+=1;state["recorded"]=True
  return route.fulfill(json=comparison)
 if path=="compare/controlled-volume":
  volume={**comparison,"comparison_id":"controlled-volume","findings":[finding("volume-"+str(i),"new_service","Synthetic volume marker-"+str(i).zfill(4),"Controlled UI fixture, not observed network traffic.",[1],{"fixture":i}) for i in range(2000)]}
  return route.fulfill(json=volume)
 if path=="compare/controlled-volume/dispositions":return route.fulfill(json={"dispositions":[]})
 if path=="compare/controlled-fixture":return route.fulfill(json=comparison)
 if path=="compare/controlled-fixture/dispositions":
  if state["review_fail"]:return route.fulfill(status=503,json={"error":"Review records unavailable"})
  return route.fulfill(json={"dispositions":state["dispositions"]})
 if path=="compare/controlled-fixture/dispositions/new-service" and req.method=="PUT":
  body=req.post_data_json
  assert body=={"status":"needs_investigation","note":"Validate known service with inventory"}
  state["dispositions"]=[{"finding_id":"new-service",**body,"updated_at":"2026-12-25T12:00:30Z","actor":"fixture-analyst"}]
  return route.fulfill(json={"saved":True})
 return route.fulfill(status=404,json={"error":"Unhandled test route"})

# This public harness exists only during test and is removed in finally.
harness=ROOT/"src/app/evidence-ui-test-private"
assert not harness.exists(), "Refusing to overwrite existing harness"
harness.mkdir()
(harness/"page.tsx").write_text('''import Workbench from "@/components/evidence/EvidenceWorkbench";
import NotesClient from "@/components/notes/NotesClient";
import ProjectSidebar from "@/components/project/ProjectSidebar";
import WorkflowDashboardClient from "@/components/workflow/WorkflowDashboardClient";
export default async function Page({searchParams}:{searchParams:Promise<{role?:string;configured?:string;comparison?:string;mode?:string}>}){const p=await searchParams;if(p.mode==="notes")return <NotesClient projectId="pilot" initialNote={null}/>;if(p.mode==="nav")return <ProjectSidebar projectId="pilot"/>;if(p.mode==="workflow")return <WorkflowDashboardClient projectId="pilot"/>;return <Workbench projectId="pilot" role={p.role==="VIEWER"?"VIEWER":"ANALYST"} configured={p.configured!=="false"} initialComparison={p.comparison}/>;}
''')
port=33297
env={**os.environ,"DATABASE_URL":"mysql://dummy:dummy@127.0.0.1:33306/dummy","AUTH_SECRET":"browser-contract-test-only-not-real-secret","AUTH_URL":f"http://localhost:{port}","NEXT_TELEMETRY_DISABLED":"1"}
log=tempfile.TemporaryFile()
server=subprocess.Popen([str(ROOT/"node_modules/.bin/next"),"dev","-H","127.0.0.1","-p",str(port)],cwd=ROOT,env=env,stdout=log,stderr=log)
base=f"http://localhost:{port}/evidence-ui-test-private"
try:
 for _ in range(100):
  try:
   if urllib.request.urlopen(base,timeout=3).status==200:break
  except Exception:time.sleep(.3)
 else:raise RuntimeError("UI test harness didn't start")
 with sync_playwright() as playwright:
  browser=playwright.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH") or None,headless=True,args=["--no-sandbox"])
  context=browser.new_context(viewport={"width":1440,"height":900})
  context.route("**/api/projects/pilot/agent/evidence/**",intercept)
  page=context.new_page();errors=[];page.on("pageerror",lambda error:errors.append(str(error)))
  page.goto(base)
  expect(page.get_by_text("No comparisons recorded yet.")).to_be_visible()
  expect(page.get_by_role("button",name="Compare captures")).to_be_disabled()
  page.get_by_label("Baseline capture").set_input_files(str(FIX/"baseline.pcap"));page.get_by_label("Current capture").set_input_files(str(FIX/"current.pcap"))
  assert page.get_by_label("Baseline capture").evaluate("el=>el.files[0].size")==manifest["artifact"]["baseline.pcap"]["bytes"]
  assert page.get_by_label("Current capture").evaluate("el=>el.files[0].size")==manifest["artifact"]["current.pcap"]["bytes"]
  page.get_by_role("button",name="Compare captures").click()
  expect(page.get_by_role("region",name="Observation queue")).to_be_visible()
  queue=page.get_by_role("region",name="Observation queue")
  expect(queue.get_by_text("New completed TCP handshake to 10.10.0.20:8443")).to_be_visible()
  expect(queue.get_by_text("Unanswered SYN to 10.10.0.20:9443")).to_be_visible()
  detail=page.get_by_role("region",name="Selected observation details")
  expect(detail.get_by_text("Frame(s) 6, 7, 8")).to_be_visible()
  expect(detail.get_by_text(cur_hash)).to_be_visible()
  expect(page.get_by_role("link",name="Export evidence report")).to_have_attribute("href","/api/projects/pilot/evidence-report/controlled-fixture")
  page.get_by_label("Disposition").select_option("needs_investigation");page.get_by_label("Analyst note").fill("Validate known service with inventory")
  expect(detail.get_by_text("Unsaved changes")).to_be_visible()
  queue.get_by_text("Unanswered SYN to 10.10.0.20:9443").click()
  expect(detail.get_by_text("Frame(s) 11")).to_be_visible()
  queue.get_by_text("New completed TCP handshake to 10.10.0.20:8443").click()
  expect(page.get_by_label("Analyst note")).to_have_value("Validate known service with inventory")
  page.get_by_role("button",name="Save disposition").click()
  expect(detail.get_by_text("Saved by fixture-analyst",exact=False)).to_be_visible()
  # At a desktop content width comparable to the actual shell (after its rail),
  # queue and inspector must share the same top edge and leave the decision visible.
  page.set_viewport_size({"width":1208,"height":900})
  qbox=queue.bounding_box();dbox=detail.bounding_box()
  assert qbox and dbox and abs(qbox["y"]-dbox["y"])<=1, (qbox,dbox)
  assert qbox["x"]+qbox["width"]<dbox["x"], (qbox,dbox)
  assert qbox["y"]<420, qbox
  decision=page.get_by_label("Disposition").bounding_box()
  assert decision and decision["y"]+decision["height"]<840, decision
  assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "desktop evidence overflow"
  page.set_viewport_size({"width":390,"height":844})
  qbox=queue.bounding_box();dbox=detail.bounding_box()
  assert qbox and dbox and dbox["y"]>=qbox["y"]+qbox["height"], (qbox,dbox)
  assert abs(qbox["x"]-dbox["x"])<=1, (qbox,dbox)
  tab_heights=page.locator(".nf-evidence-tabs button").evaluate_all("els=>els.map(e=>e.getBoundingClientRect().height)")
  assert max(tab_heights)-min(tab_heights)<=1, tab_heights
  assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "mobile evidence overflow"
  page.get_by_text("Comparison identity & engine",exact=True).click()
  assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "expanded identity overflow"
  page.get_by_text("Comparison identity & engine",exact=True).click()
  page.set_viewport_size({"width":1440,"height":900})
  screenshot_dir=os.environ.get("NF_SCREENSHOT_DIR")
  if screenshot_dir:
   out=pathlib.Path(screenshot_dir);out.mkdir(parents=True,exist_ok=True)
   page.screenshot(path=str(out/"evidence-desktop-controlled.png"),full_page=True)
   page.set_viewport_size({"width":1208,"height":900})
   page.screenshot(path=str(out/"evidence-content-width-controlled.png"),full_page=True)
   page.set_viewport_size({"width":390,"height":844})
   assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "mobile evidence overflow"
   page.screenshot(path=str(out/"evidence-mobile-controlled.png"),full_page=True)
   page.set_viewport_size({"width":1440,"height":900})
   page.goto(f"http://localhost:{port}/login")
   expect(page.get_by_role("button",name="Sign In")).to_be_visible()
   page.screenshot(path=str(out/"login-desktop.png"))
   page.set_viewport_size({"width":390,"height":844})
   assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "mobile login overflow"
   page.screenshot(path=str(out/"login-mobile.png"))
   page.set_viewport_size({"width":1440,"height":900})
   page.goto(base+"?comparison=controlled-fixture");expect(page.get_by_role("region",name="Observation queue")).to_be_visible()
  page.get_by_label("Search observations").fill("9443");expect(queue.get_by_text("New completed TCP handshake to 10.10.0.20:8443")).not_to_be_visible()
  expect(detail.get_by_text("Frame(s) 11")).to_be_visible()
  # A failed review refresh after an accepted save must not claim verified success.
  page.get_by_label("Search observations").fill("")
  queue.get_by_text("New completed TCP handshake to 10.10.0.20:8443").click()
  state["review_fail"]=True
  page.get_by_role("button",name="Save disposition").click()
  expect(page.get_by_text("Collector accepted the review, but its refreshed record is unavailable. Reopen to verify.")).to_be_visible()
  expect(page.get_by_role("button",name="Export unavailable")).to_be_disabled()
  state["review_fail"]=False
  page.goto(base+"?role=VIEWER&comparison=controlled-fixture")
  expect(page.get_by_text("Read-only access: open recorded comparisons from the history.")).to_be_visible();expect(page.get_by_label("Disposition")).to_be_disabled()
  expect(page.get_by_text("Saved by fixture-analyst",exact=False)).to_be_visible()
  page.goto(base+"?configured=false")
  expect(page.get_by_text("Collector not configured for this project")).to_be_visible()
  state["mode"]="unavailable";page.goto(base);expect(page.get_by_text("History unavailable. No synthetic records displayed.")).to_be_visible();expect(page.get_by_role("alert").filter(has_text="Collector unavailable")).to_be_visible()
  state["mode"]="denied";page.goto(base);expect(page.get_by_role("alert").filter(has_text="Access denied")).to_be_visible()
  # Large accepted-payload queue is bounded to 50 DOM rows; last-page filtering remains exact.
  state["mode"]="ok";page.goto(base+"?comparison=controlled-volume");queue=page.get_by_role("region",name="Observation queue")
  expect(queue.locator(".nf-queue-row")).to_have_count(50)
  expect(page.get_by_text("Page 1 of 40",exact=True)).to_be_visible()
  page.get_by_role("button",name="Next",exact=True).click();expect(page.get_by_text("Page 2 of 40",exact=True)).to_be_visible()
  page.get_by_label("Search observations").fill("marker-1999")
  expect(queue.locator(".nf-queue-row")).to_have_count(1)
  expect(queue.get_by_text("Synthetic volume marker-1999")).to_be_visible()
  # Notes failure must not present blank editable state. Synthetic storage errors only.
  context.route("**/api/projects/pilot/notes",lambda route: route.fulfill(status=503,json={"error":"Storage unavailable"}))
  page.goto(base+"?mode=notes");expect(page.get_by_text("Notebook storage unavailable.",exact=False)).to_be_visible()
  expect(page.get_by_role("button",name="Commit notes")).to_be_disabled()
  assert page.locator('.tiptap[contenteditable=true]').count()==0
  # Mobile keyboard focus enters rail, cycles within it, Escape restores trigger.
  page.set_viewport_size({"width":390,"height":844});page.goto(base+"?mode=nav")
  page.get_by_role("button",name="Open navigation").focus();page.keyboard.press("Enter")
  expect(page.get_by_role("button",name="Close navigation",exact=True)).to_be_focused()
  page.keyboard.press("Shift+Tab")
  assert page.evaluate("!!document.activeElement.closest('#project-rail')")
  page.keyboard.press("Escape");expect(page.get_by_role("button",name="Open navigation")).to_be_focused()
  # Paused automation dashboard cannot manufacture healthy zeros.
  page.goto(base+"?mode=workflow");expect(page.get_by_text("Paused capabilities",exact=True)).to_be_visible()
  expect(page.get_by_text("Counts and success rate are unavailable",exact=False)).to_be_visible()
  assert state["uploads"]==1 and not errors, errors
  print("PASS browser UI: empty, input file sizes and multipart names, known artifact/frame, report link, persisted disposition, draft switch, filtered inspector, review refresh failure, read-only, unconfigured, unavailable, denied; 2k queue pagination, notebook failure, mobile keyboard focus, paused automation; zero page errors")
  browser.close()
finally:
 server.terminate()
 try:server.wait(timeout=15)
 except subprocess.TimeoutExpired:server.kill();server.wait()
 (harness/"page.tsx").unlink();harness.rmdir()
