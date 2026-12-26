"""Verify the actual Windows service-only fixture's prepared deployment.

Called AFTER the real local application has stopped, with its original
private synthetic account and dedicated database fixture. Never creates or
updates a receipt. No paths, secrets or arbitrary process output are printed.
"""
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys

if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
    raise SystemExit("This gate is confined to the disposable hosted runner.")
root = Path(__file__).resolve().parents[2]
node = shutil.which("node")
if not node:
    raise SystemExit("Expected Node runtime missing.")
version = subprocess.check_output([node, "--version"], text=True, stdin=subprocess.DEVNULL).strip()
runtime_version = f"{sys.version}|{sys.executable}|{version}|{node}"
receipt = root / "runtime" / "prepared-dependencies.json"
helper = runpy.run_path(str(root / "scripts/prepared_dependencies.py"))
if not helper["valid_receipt"](root, receipt, runtime_version):
    baseline = root/"runtime"/"ci-receipt-inventory.json"
    if baseline.is_file():
        previous = json.loads(baseline.read_text(encoding="utf-8"))
        observed = {}
        helper["input_fingerprint"](root,runtime_version,observed)
        helper["prepared_fingerprint"](root,inventory=observed)
        # Repo/dependency relative filenames only, no digest, content or secrets.
        changed = sorted(key for key in set(previous)|set(observed) if previous.get(key)!=observed.get(key))
        print(f"Exact immutable tree mismatch: {len(changed)} filesystem entries.")
        for key in changed[:40]:
            print(("added" if key not in previous else "removed" if key not in observed else "changed") + ": " + key.encode("unicode_escape").decode("ascii"))
    raise SystemExit("Real prepared dependency receipt changed after the actual Next application ran.")
route_cache = root / "runtime/frontend-prepared/app/.next/server/route-cache"
if route_cache.exists() and any(route_cache.rglob("*")):
    raise SystemExit("Unexpected route cache was written inside the verified build.")
print("PASS complete prepared receipt verified after real application requests, with no mutable route artifacts in the build.")
