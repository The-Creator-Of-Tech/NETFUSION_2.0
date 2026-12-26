"""Synthetic local listeners for testing actual process ownership, not NetFusion."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import os
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
child_only = "--fixture-child" in sys.argv
ROLE = "child" if child_only else "parent"


def note(stage):
    # Only fixed synthetic event names; never write environment/config or
    # exceptions (which could contain invisible host-specific information).
    with (ROOT / f"{ROLE}-trace.fixture").open("a", encoding="ascii") as trace:
        trace.write(stage + "\n")

note("entry")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path == "/login":
            note("login-request")
        body = b"fictional lifecycle fixture"
        self.send_response(200 if self.path == "/login" else 404)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

# Create actual listeners in the launched child. Test cancellation while
# starting without creating any listeners (not a timing-based readiness claim).
if (ROOT / "delay.fixture").exists():
    time.sleep(90)

# One listener belongs to a genuine descendant; the production job must
# clean it up even if this synthetic parent exits without stopping it.
if not child_only:
    try:
        child = subprocess.Popen([sys.executable, "-I", str(Path(__file__).resolve()), "--fixture-child"],
                                 cwd=ROOT, stdin=subprocess.DEVNULL)
        (ROOT / "child.fixture").write_text(str(child.pid), encoding="ascii")
        note("child-spawned")
    except Exception:
        note("child-spawn-failed")
        raise

servers = []
try:
    for port in ((8000,) if child_only else (3000, 4000)):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
            servers.append(server)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            note(f"bound-{port}")
        except Exception:
            note(f"bind-failed-{port}")
            raise
    if not child_only:
        (ROOT / "started.fixture").write_text(str(os.getpid()), encoding="ascii")
    child_ready = child_only
    while True:
        if not child_ready:
            child_trace = ROOT / "child-trace.fixture"
            child_ready = child_trace.exists() and "bound-8000" in child_trace.read_text(encoding="ascii")
            if not child_ready and child.poll() is not None:
                note("child-exited-before-ready")
                raise RuntimeError("Synthetic fixture descendant exited before readiness")
            if child_ready:
                note("child-ready")
        time.sleep(0.2)
finally:
    for server in servers:
        server.shutdown()
        server.server_close()
