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

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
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

child_only = "--fixture-child" in sys.argv
# One listener belongs to a genuine descendant; the production job must
# clean it up even if this synthetic parent exits without stopping it.
if not child_only:
    child = subprocess.Popen([sys.executable, "-I", str(Path(__file__).resolve()), "--fixture-child"],
                             cwd=ROOT)
    (ROOT / "child.fixture").write_text(str(child.pid), encoding="ascii")

servers = []
try:
    for port in ((8000,) if child_only else (3000, 4000)):
        server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    if not child_only:
        (ROOT / "started.fixture").write_text(str(os.getpid()), encoding="ascii")
    while True:
        time.sleep(0.2)
finally:
    for server in servers:
        server.shutdown()
        server.server_close()
