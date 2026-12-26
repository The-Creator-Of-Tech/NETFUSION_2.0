"""Isolated second-interpreter fixture replay, with network and subprocess blocked."""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time


def blocked(*args, **kwargs):
    raise OSError("External network/process disabled in persistence probe")


socket.socket.connect = blocked
socket.socket.connect_ex = blocked
socket.create_connection = blocked
socket.getaddrinfo = blocked
subprocess.Popen = blocked

from tests.test_review_workflow_api import fresh_app, OWNER, PROJECT, TOKEN, EVIDENCE_KEY
from tests.test_offline_evidence import EXPECTED_SHA
from fastapi.testclient import TestClient


def fixture_directory():
    credentials = {"NETFUSION_OWNER_ID": OWNER, "NETFUSION_PROJECT_ID": PROJECT,
                   "NETFUSION_SERVICE_TOKEN": TOKEN, "NETFUSION_EVIDENCE_KEY": EVIDENCE_KEY}
    if any(os.getenv(key) != value for key, value in credentials.items()):
        raise SystemExit("Refusing non-fixture authorization")
    raw = Path(os.environ["NETFUSION_DATA_DIR"])
    directory = raw.resolve()
    if (not raw.is_absolute() or raw.is_symlink() or raw.parent.is_symlink()
        or not directory.is_relative_to(Path(tempfile.gettempdir()).resolve())
        or directory.name != "data" or not directory.is_dir()):
        raise SystemExit("Refusing non-temporary fixture store")
    fixtures = directory.parent / "fixtures"
    if fixtures.is_symlink() or not fixtures.is_dir():
        raise SystemExit("Refusing non-fixture captures")
    for name, digest in zip(("baseline", "current"), EXPECTED_SHA):
        capture = fixtures / (name + ".pcap")
        if (capture.is_symlink() or not capture.is_file() or capture.stat().st_size > 16 * 1024
            or hashlib.sha256(capture.read_bytes()).hexdigest() != digest):
            raise SystemExit("Refusing non-golden fixture capture")
    return directory


def run():
    args = sys.argv[1:]
    if len(args) == 1 and (args[0] == "/review-workflow/playbooks"
                           or re.fullmatch(r"/review-workflow/executions/[a-f0-9]{32}", args[0])):
        worker = None
        reopen = args[0]
    elif len(args) == 2 and args[0] == "--first-write" and args[1] in {"0", "1", "2"}:
        worker = args[1]
        reopen = None
    else:
        raise SystemExit("Expected an exact disposable workflow probe mode")

    directory = fixture_directory()
    headers = {"Authorization": "Bearer " + TOKEN, "X-NetFusion-User": OWNER,
               "X-NetFusion-Project": PROJECT, "X-NetFusion-Role": "OWNER"}
    with TestClient(fresh_app()) as client:
        if worker is None:
            response = client.get(reopen, headers=headers)
        else:
            # No caller-provided paths or payloads. Every worker publishes a
            # fixed ready marker and observes the fixture's fixed zero-byte
            # barrier before attempting its first transaction.
            if not directory.parent.name.startswith("test_first_writes_in_independe"):
                raise SystemExit("Refusing first writes outside concurrency fixture")
            ready = directory / ("ready-" + worker)
            go = directory / "first-writers-go"
            if go.exists() or go.is_symlink() or ready.exists() or ready.is_symlink():
                raise SystemExit("Unexpected concurrency probe marker")
            ready.touch(exist_ok=False)
            deadline = time.monotonic() + 30
            while not go.exists():
                if go.is_symlink() or time.monotonic() >= deadline:
                    raise SystemExit("Concurrency fixture barrier unavailable")
                time.sleep(.02)
            if go.is_symlink() or not go.is_file() or go.stat().st_size != 0:
                raise SystemExit("Invalid concurrency fixture barrier")
            response = client.post("/review-workflow/playbooks", headers=headers,
                                   json={"title": "concurrent-" + worker, "steps": ["Review evidence"]})
        if response.status_code != 200:
            raise RuntimeError("Fixture workflow probe failed (" + str(response.status_code) + ")")
        print(json.dumps(response.json()))


if __name__ == "__main__":
    run()
