"""Read-only local pilot smoke test. Does not launch captures/scans or send data outside localhost."""
import json
import os
import sys
import time
import urllib.request
import urllib.parse
import urllib.error
import http.cookiejar
from pathlib import Path

root = Path(__file__).resolve().parent.parent
def read_env():
    return dict(line.split("=", 1) for line in (root / ".env").read_text(encoding="utf-8-sig").splitlines() if line and not line.startswith("#") and "=" in line)

cfg = read_env()
base = "http://localhost:" + cfg.get("NETFUSION_PORT", "3000")
def call(opener, path, data=None):
    req = urllib.request.Request(base + path)
    if data is not None:
        req = urllib.request.Request(base + path, data=urllib.parse.urlencode(data).encode(), headers={"Content-Type":"application/x-www-form-urlencoded"})
    try:
        with opener.open(req, timeout=8) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as ex:
        return ex.code, ex.read()

public = urllib.request.build_opener()
deadline = time.monotonic() + 180
while True:
    try:
        status, _ = call(public, "/login")
        if status == 200: break
    except OSError:
        pass
    if time.monotonic() > deadline: raise RuntimeError("Frontend did not start")
    time.sleep(3)
print("PASS login page reachable")
assert call(public, "/")[0] == 200, "Public landing route unavailable"
assert call(public, "/favicon.ico")[0] == 200, "Favicon route unavailable"
assert call(public, "/api/health")[0] == 401, "Unauthenticated health API did not reject request"
print("PASS landing, favicon and protected health routes")
if os.environ.get("NF_MANAGED_WORKSPACE") and (root/"runtime/frontend-prepared/app/server.js").is_file():
    assert call(public, "/_next/image?url=%2Ffavicon.ico&w=64&q=75")[0] == 404, "Unused desktop image optimizer was not disabled"
    print("PASS compact desktop image optimization disabled; ordinary static favicon served")
assert call(public, "/api/projects")[0] == 401, "Unauthenticated projects API did not reject request"
print("PASS unauthenticated project access denied")
jar = http.cookiejar.CookieJar()
session = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
status, data = call(session, "/api/auth/csrf")
assert status == 200, "CSRF endpoint unavailable"
csrf = json.loads(data)["csrfToken"]
call(session, "/api/auth/callback/credentials", {
    "csrfToken": csrf,
    "email": cfg["NETFUSION_OWNER_EMAIL"],
    "password": cfg["NETFUSION_OWNER_PASSWORD"],
    "callbackUrl": base + "/dashboard",
})
status, data = call(session, "/api/projects")
assert status == 200, f"Authenticated projects endpoint failed: {status}"
projects = json.loads(data)["projects"]
assert any(p["id"] == cfg["NETFUSION_PROJECT_ID"] for p in projects), "Provisioned project not found"
print("PASS generated owner can sign in and view provisioned project")
status, data = call(session, "/api/projects/" + cfg["NETFUSION_PROJECT_ID"])
assert status == 200, f"Provisioned project unavailable: {status}"
print("PASS scoped project detail available")
status, data = call(session, "/api/health")
assert status == 200, f"Authenticated health endpoint failed: {status}"
assert json.loads(data).get("database") == "healthy", "Authenticated database readiness failed"
print("PASS authenticated health and database readiness")
print("Local smoke passed. No live network action was attempted.")
