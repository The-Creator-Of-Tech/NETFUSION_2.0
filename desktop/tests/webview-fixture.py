"""Fictional local-only fixture for independent WebView2 origin isolation tests.

The allowed and denied servers are both disposable loopback listeners. A CORS
failure alone is not proof of network isolation: the denied listener records
every request before replying so the smoke test can prove no request reached it.
No actual NetFusion service, credentials, customer data or external hosts.
"""
from __future__ import annotations

import argparse
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PAGE = b"""<!doctype html><html><head><meta charset="utf-8"><title>NetFusion desktop fixture</title></head>
<body><main id="fixture-marker">Fictional local-only browser fixture</main>
<script>
(async () => {
  const marker = document.getElementById('fixture-marker');
  const health = await fetch('/same-origin-probe', {cache: 'no-store'});
  if (!health.ok || (await health.text()) !== 'same-origin-ok') return;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1500);
  const attempt = fetch('http://localhost:3001/canary?kind=fetch', {signal: controller.signal})
    .catch(() => undefined);
  const aliasAttempt = fetch('http://127.0.0.1:3000/alias-canary', {signal: controller.signal})
    .catch(() => undefined);
  const frame = document.createElement('iframe');
  frame.src = 'http://localhost:3001/canary?kind=frame';
  document.body.append(frame);
  try { window.open('http://localhost:3001/canary?kind=popup', '_blank'); } catch (_) {}
  // Touch the denied loopback origin through an image as well as fetch. Even
  // without CORS, a real request would be visible in the canary listener log.
  const img = new Image();
  img.src = 'http://localhost:3001/canary?kind=image';
  document.body.append(img);
  await Promise.all([attempt, aliasAttempt]);
  clearTimeout(timer);
  await new Promise(resolve => setTimeout(resolve, 500));
  const ready = await fetch('/smoke-ready', {cache: 'no-store'});
  if (!ready.ok) return;
  marker.textContent = 'Same-origin JS completed';
  window.__netfusionDesktopSmokeDone = true;
})();
</script></body></html>"""


def serve(port: int, logfile: Path, allowed: bool) -> ThreadingHTTPServer:
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, _format: str, *_args: object) -> None:
            return

        def record(self) -> None:
            with lock, logfile.open("a", encoding="utf-8") as f:
                f.write(json.dumps({"method": self.command, "path": self.path}) + "\n")

        def do_GET(self) -> None:
            self.record()
            if not allowed:
                # Never permit a real request to be mistaken for a CORS
                # block: even OPTIONS and simple GETs are recorded above.
                body, status, mime = b"unexpected-cross-origin-request", 200, "text/plain"
            elif self.path in ("/", "/login"):
                body, status, mime = PAGE, 200, "text/html; charset=utf-8"
            elif self.path == "/same-origin-probe":
                body, status, mime = b"same-origin-ok", 200, "text/plain"
            elif self.path == "/smoke-ready":
                body, status, mime = b"ready", 200, "text/plain"
            else:
                body, status, mime = b"not-found", 404, "text/plain"
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def do_OPTIONS(self) -> None:
            self.record()
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path)
    p = parser.parse_args().output.resolve()
    p.mkdir(parents=True, exist_ok=True)
    servers = []
    try:
        for port, allowed in [(3000, True), (3001, False)]:
            log = p / ("allowed.jsonl" if allowed else "denied.jsonl")
            log.write_text("", encoding="utf-8")
            server = serve(port, log, allowed)
            servers.append(server)
            threading.Thread(target=server.serve_forever, daemon=True).start()
        (p / "ready").write_text("ready", encoding="ascii")
        while True:
            time.sleep(0.2)
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    main()
