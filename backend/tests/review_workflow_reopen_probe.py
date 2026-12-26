"""Isolated second-interpreter fixture replay, with network and subprocess blocked."""
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile


def blocked(*args, **kwargs):
    raise OSError("External network/process disabled in persistence probe")

socket.socket.connect = blocked
socket.socket.connect_ex = blocked
socket.create_connection = blocked
socket.getaddrinfo = blocked
subprocess.Popen = blocked

from tests.test_review_workflow_api import fresh_app, OWNER, PROJECT, TOKEN
from fastapi.testclient import TestClient


def run():
    if len(sys.argv)!=2 or not re.fullmatch(r"/review-workflow/executions/[a-f0-9]{32}",sys.argv[1]):
        raise SystemExit("Expected a disposable execution fixture path")
    if any(os.getenv(key)!=value for key,value in {"NETFUSION_OWNER_ID":OWNER,"NETFUSION_PROJECT_ID":PROJECT,"NETFUSION_SERVICE_TOKEN":TOKEN}.items()):
        raise SystemExit("Refusing non-fixture authorization")
    directory=Path(os.environ["NETFUSION_DATA_DIR"]).resolve()
    if not directory.is_relative_to(Path(tempfile.gettempdir()).resolve()) or directory.name!="data":
        raise SystemExit("Refusing non-temporary fixture store")
    headers={"Authorization":"Bearer "+TOKEN,"X-NetFusion-User":OWNER,"X-NetFusion-Project":PROJECT,"X-NetFusion-Role":"OWNER"}
    with TestClient(fresh_app()) as client:
        response=client.get(sys.argv[1],headers=headers)
        if response.status_code!=200:raise RuntimeError("Fixture execution could not be reopened")
        print(json.dumps(response.json()))

if __name__=="__main__":run()
