"""All root backend tests, with outbound network and live collectors blocked."""
import os
import re
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import uuid
import pytest

os.environ.setdefault("NETFUSION_OWNER_ID",str(uuid.uuid4()))
os.environ.setdefault("NETFUSION_PROJECT_ID",str(uuid.uuid4()))
os.environ.setdefault("NETFUSION_SERVICE_TOKEN","ci-local-only-test-token-"*2)
state=tempfile.TemporaryDirectory(prefix="nf-offline-suite-")
os.environ["NETFUSION_DATA_DIR"]=state.name
os.environ["NETFUSION_ALLOW_EXTERNAL_AI"]="0"
os.environ["NETFUSION_ALLOW_EXTERNAL_LOOKUPS"]="0"
os.environ["NETFUSION_ENABLE_LIVE_CAPTURE"]="0"
os.environ["NETFUSION_ALLOWED_CIDRS"]=""
for key in ("GROQ_API_KEY","ABUSEIPDB_API_KEY","OPENAI_API_KEY"):os.environ.pop(key,None)

def blocked(*a,**k): raise OSError("Outbound network disabled in test")
socket.socket.connect=blocked
socket.socket.connect_ex=blocked
socket.create_connection=blocked
socket.getaddrinfo=blocked
real_popen=subprocess.Popen
tshark=shutil.which(os.environ.get("NETFUSION_TSHARK_PATH","tshark"))

def safe_popen(args,*a,**kw):
    if isinstance(args,(tuple,list)):
        arguments=list(args)
        if arguments==[sys.executable,"-c","import time; time.sleep(10)"]:
            return real_popen(arguments,*a,**kw)
        if (arguments[:3]==[sys.executable,"-m","tests.review_workflow_reopen_probe"]
            and ((len(arguments)==4 and
                  (arguments[3]=="/review-workflow/playbooks" or
                   re.fullmatch(r"/review-workflow/executions/[a-f0-9]{32}",arguments[3])))
                 or (len(arguments)==5 and arguments[3]=="--first-write" and arguments[4] in {"0","1","2"}))
            and not a and set(kw)=={"cwd","stdout","stderr","text"}
            and Path(kw["cwd"]).resolve()==Path(__file__).resolve().parents[1]
            and kw["stdout"]==subprocess.PIPE and kw["stderr"]==subprocess.PIPE
            and kw["text"] is True):
            # Only fixed, disposable workflow probe modes. The child blocks
            # sockets/subprocesses itself and verifies synthetic scope/path.
            return real_popen(arguments,*a,**kw)
        # Exact fixed localhost PCAP emitter only; no caller arguments,
        # arbitrary source text, executable path, shell or network access.
        fixture_env={k:v for k,v in os.environ.items()
                     if k.upper() in {"PATH","SYSTEMROOT","WINDIR","TEMP","TMP","TMPDIR","LANG","LC_ALL"}}
        fixture_env.update(LC_ALL="C",LANG="C")
        if (arguments==[sys.executable,"-m","tests.capture_stream_probe"]
            and not a and set(kw)=={"cwd","stdin","stdout","stderr","env"}
            and Path(kw["cwd"]).resolve()==Path(__file__).resolve().parents[1]
            and kw["stdin"]==subprocess.DEVNULL and kw["stdout"]==subprocess.PIPE
            and kw["stderr"]==subprocess.DEVNULL and kw["env"]==fixture_env):
            return real_popen(arguments,*a,**kw)
        if tshark and arguments and Path(arguments[0]).resolve()==Path(tshark).resolve() and "-r" in arguments and "-i" not in arguments and "-w" not in arguments:
            idx=arguments.index("-r")
            local=Path(arguments[idx+1]).resolve()
            if local.is_file() and local.is_relative_to(Path(tempfile.gettempdir()).resolve()) and local.name=="synthetic_arp.pcap":
                if "-n" not in arguments: arguments.insert(1,"-n")
                return real_popen(arguments,*a,**kw)
    raise OSError("External process blocked in offline suite")
subprocess.Popen=safe_popen

class FailSkip:
    def pytest_sessionfinish(self,session,exitstatus):
        reporter=session.config.pluginmanager.get_plugin("terminalreporter")
        if reporter and reporter.stats.get("skipped") and os.getenv("NETFUSION_REQUIRE_TSHARK_TESTS","1")=="1":
            session.exitstatus=1

# Invocation: python -m tests.run_offline_suite
# The only intentional deselection is the real licensed/authorized loopback
# capture. The outbound-blocked offline suite cannot create live traffic;
# the real native Windows gate exercises it through the authenticated API.
code=pytest.main(["-q","-p","no:cacheprovider","--strict-markers","--deselect=tests/test_capture_workbench_api.py::test_actual_local_loopback_capture","tests"],plugins=[FailSkip()])
raise SystemExit(code)
