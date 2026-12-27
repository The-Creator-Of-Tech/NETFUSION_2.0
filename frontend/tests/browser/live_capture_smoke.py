"""Browser contract for actual CaptureWorkbenchClient, with controlled HTTP fixtures.

No network capture or database login. Run from frontend with Python Playwright
and Chromium installed (CHROMIUM_PATH optional). Backend tests separately verify
capture bytes and the real collector.
"""
import os
from pathlib import Path
import subprocess
import shutil
import tempfile
import time
import urllib.request
from urllib.parse import urlparse, parse_qs

from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[2]
HOST = {"id": "a" * 24, "name": "fixture-host", "description": "Fixture Ethernet",
        "scope": ["192.0.2.11/32"], "loopback": False, "mode": "host"}
SENSOR = {"id": "b" * 24, "name": "fixture-sensor", "description": "Fixture SPAN",
          "scope": ["192.0.2.0/24"], "loopback": False, "mode": "sensor"}
SID = "c" * 32
CAPTURE1, CAPTURE2 = "d" * 64, "e" * 64
state = {"session": None, "starts": [], "stops": 0, "requests": []}
segments = [{"capture_id": CAPTURE1, "packet_count": 50, "byte_size": 3200},
            {"capture_id": CAPTURE2, "packet_count": 15, "byte_size": 960}]


def intercept(route):
    req = route.request
    url = urlparse(req.url)
    path = url.path.split("/captures/")[-1]
    state["requests"].append((req.method, path))
    if path == "interfaces":
        return route.fulfill(json={"enabled": True, "interfaces": [HOST, SENSOR], "reason": None,
                                   "max_size_mib": 256, "default_size_mib": 128,
                                   "max_segment_frames": 100000, "max_segment_mib": 16})
    if path == "live":
        return route.fulfill(json={"sessions": [state["session"]] if state["session"] else []})
    if path == "live/start" and req.method == "POST":
        payload = req.post_data_json
        state["starts"].append(payload)
        device = HOST if payload["interface_id"] == HOST["id"] else SENSOR
        state["session"] = {**payload, "session_id": SID, "interface": device, "status": "running",
                            "capture_id": None, "capture_ids": [CAPTURE1], "segments": segments[:1],
                            "packet_count": 65, "byte_size": 4160, "reason": None,
                            "created_at": "2026-12-27T00:00:00Z"}
        return route.fulfill(status=202, json=state["session"])
    if path == f"live/{SID}":
        return route.fulfill(json=state["session"])
    if path == f"live/{SID}/frames":
        q = parse_qs(url.query)
        offset, limit = int(q["offset"][0]), int(q["limit"][0])
        frames = [{"frame_number": n, "timestamp_ns": "1000000000",
                   "source_ip": "192.0.2.11", "destination_ip": "192.0.2.12",
                   "source_port": 12345, "destination_port": 8080, "protocol": "TCP",
                   "captured_bytes": 64, "original_bytes": 64, "status": "decoded",
                   "section": 0, "interface": 0, "link_type": 1}
                  for n in range(offset + 1, min(offset + limit, 65) + 1)]
        return route.fulfill(json={"session_id": SID, "offset": offset, "limit": limit,
                                   "total": 65, "frames": frames})
    if path == f"live/{SID}/stop" and req.method == "POST":
        assert not req.post_data
        state["stops"] += 1
        state["session"].update(status="completed", capture_id=CAPTURE2,
                                capture_ids=[CAPTURE1, CAPTURE2], segments=segments)
        return route.fulfill(json=state["session"])
    return route.fulfill(status=404, json={"error": "Unhandled browser contract route"})


def main():
    # This deliberately unauthenticated UI harness is test-only, loopback-bound,
    # and always removed before returning.
    harness = ROOT / "src/app/live-capture-ui-test-private"
    assert not harness.exists(), "Refusing to overwrite existing harness"
    harness.mkdir()
    (harness / "page.tsx").write_text('''import Capture from "@/components/capture/CaptureWorkbenchClient";
export default async function Page({searchParams}:{searchParams:Promise<{role?:string}>}) {
  const p=await searchParams;
  return <Capture projectId="pilot" role={p.role==="VIEWER"?"VIEWER":"ANALYST"} configured={true} mode="live"/>;
}
''')
    port = 33321
    env = {**os.environ, "DATABASE_URL": "mysql://dummy:dummy@127.0.0.1:33306/dummy",
           "AUTH_SECRET": "browser-contract-only", "AUTH_URL": f"http://localhost:{port}",
           "NEXT_TELEMETRY_DISABLED": "1"}
    log = tempfile.TemporaryFile()
    server = subprocess.Popen([str(ROOT / "node_modules/.bin/next"), "dev", "-H", "127.0.0.1",
                               "-p", str(port)], cwd=ROOT, env=env, stdout=log, stderr=log)
    base = f"http://localhost:{port}/live-capture-ui-test-private"
    try:
        for _ in range(100):
            try:
                if urllib.request.urlopen(base, timeout=3).status == 200:
                    break
            except Exception:
                time.sleep(.3)
        else:
            raise RuntimeError("UI test harness did not start")
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH") or None,
                                         headless=True, args=["--no-sandbox"])
            context = browser.new_context(viewport={"width": 1280, "height": 900})
            context.route("**/api/projects/pilot/captures/**", intercept)
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(base)
            expect(page.get_by_label("Authorized interface")).to_be_visible()
            start = page.get_by_role("button", name="Start capture")
            expect(start).to_be_disabled()
            expect(page.get_by_label("Duration in seconds (optional)")).to_have_value("")
            expect(page.get_by_label("TCP/UDP port (optional)")).to_have_value("")
            page.get_by_label("I am authorized to collect and retain").check()
            start.click()
            expect(page.get_by_role("heading", name="Live packet metadata")).to_be_visible()
            assert state["starts"] == [{"interface_id": HOST["id"], "duration_seconds": None,
                                        "port": None, "protocol": "any", "max_size_mib": 128,
                                        "authorization_confirmed": True}]
            expect(page.get_by_text("51–65 of 65")).to_be_visible()
            page.get_by_role("button", name="Previous", exact=True).click()
            expect(page.get_by_text("1–50 of 65")).to_be_visible()
            expect(page.get_by_text("192.0.2.11:12345").first).to_be_visible()
            expect(page.get_by_label("Follow latest packets")).not_to_be_checked()
            page.get_by_role("button", name="Stop and save capture").click()
            expect(page.get_by_text("2 verified segments")).to_be_visible()
            expect(page.get_by_role("link", name="Inspect packets")).to_have_count(2)
            assert state["stops"] == 1
            page.get_by_label("Authorized interface").select_option(SENSOR["id"])
            expect(page.get_by_text("I am authorized by the network owner/operator", exact=False)).to_be_visible()
            expect(start).to_be_disabled()
            page.get_by_label("Protocol filter").select_option("icmp")
            expect(page.get_by_label("TCP/UDP port (optional)")).to_be_disabled()
            page.get_by_label("I am authorized by the network owner/operator").check()
            page.get_by_label("Duration in seconds (optional)").fill("90")
            expect(start).to_be_disabled()
            page.get_by_label("I am authorized by the network owner/operator").check()
            start.click()
            expect(page.get_by_role("button", name="Stop and save capture")).to_be_visible()
            assert state["starts"][-1]["protocol"] == "icmp"
            assert state["starts"][-1]["duration_seconds"] == 90
            assert state["starts"][-1]["port"] is None
            page.goto(base + "?role=VIEWER")
            expect(page.get_by_role("heading", name="Live packet metadata")).to_be_visible()
            expect(page.get_by_role("button", name="Stop and save capture")).to_have_count(0)
            expect(page.get_by_role("button", name="Cancel unsealed segment")).to_have_count(0)
            assert not errors, errors
            browser.close()
        print("PASS: live capture UI host/sensor authorization, optional typed filters, paging, stop and segment links, read-only controls")
    except Exception:
        log.seek(0)
        print(log.read().decode(errors="replace"))
        raise
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
        log.close()
        (harness / "page.tsx").unlink()
        harness.rmdir()
        # Next emits temporary route declarations under its generated cache.
        # Remove these generated types after the test-only route is removed;
        # otherwise a subsequent standalone tsc sees a nonexistent page.
        shutil.rmtree(ROOT / ".next/types", ignore_errors=True)


if __name__ == "__main__":
    main()
