#!/usr/bin/env python3
"""Cold backup and exact-image restore validation on disposable Compose only.

Creates synthetic evidence in source, pauses source, archives named volumes/config,
restarts source, restores into a new disposable stack, verifies and removes only
that restore stack. Never use with customer data or on a shared production host.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

from release_gate import Gate, GateFailure, require, safe_project_name, ROOT

MOUNTS = {"frontend_db":("frontend-db","/var/lib/mysql"),
          "backend_db":("backend-db","/var/lib/postgresql/data"),
          "legacy_db":("gateway","/data"),"evidence":("backend","/data")}
SERVICES=("frontend","backend","gateway","frontend-db","backend-db")
MAX_BYTES=4*1024**3
# MySQL 8.4 container creates this runtime socket link; the live socket is
# outside the data volume and is recreated on server start. Do not copy it.
# Unrecognized targets and every other link remain in the archive and are
# then rejected by validate_tar(), never extracted.
MYSQL_BACKUP_TAR = r"""
if [ -L ./mysql.sock ] && [ "$(readlink ./mysql.sock)" = "/var/run/mysqld/mysqld.sock" ]; then
  exec tar --anchored --exclude='./mysql.sock' -cpf - .
else
  exec tar -cpf - .
fi
"""
def archive_command(logical):
    require(logical in MOUNTS,"Unknown volume")
    return "cd /volume && " + ("("+MYSQL_BACKUP_TAR+")" if logical=="frontend_db" else "tar -cpf - .")


def sha(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):h.update(chunk)
    return h.hexdigest()

def secure_write(path,data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as f:f.write(data);f.flush();os.fsync(f.fileno())

def validate_tar(path):
    require(path.is_file() and not path.is_symlink(),"Archive is not a regular file")
    require(0<path.stat().st_size<=MAX_BYTES,"Archive outside disposable drill size limit")
    total=0;names=set()
    volume=path.stem if path.stem in MOUNTS else "test archive"
    with tarfile.open(path,"r:") as archive:
        for member in archive:
            name=PurePosixPath(member.name)
            # Only synthetic disposable data. Escape control characters and
            # truncate; never display link targets, file contents or secrets.
            label=f"{volume}: member={ascii(member.name[:160])} type={member.type.hex()}"
            require(not name.is_absolute() and ".." not in name.parts
                    and "\\" not in member.name and name not in names,"Archive contains duplicate/escaping path ("+label+")")
            require(member.isfile() or member.isdir(),"Archive contains unsupported symbolic links, hard links, devices or special files ("+label+")")
            require(member.mode&0o6000==0,"Archive contains setuid/setgid modes ("+label+")")
            names.add(name);total+=member.size
            require(total<=MAX_BYTES,"Archive contents exceed disposable drill bound")
    require(names,"Empty backup archive")
    return {"sha256":sha(path),"bytes":path.stat().st_size,"members":len(names)}

def validate_snapshot(folder,manifest):
    require(set(manifest["volumes"])==set(MOUNTS),"Backup omits named volume")
    require(sha(folder/"source.env")==manifest["config_sha256"],"Snapshot config checksum mismatch")
    for name,expected in manifest["volumes"].items():
        require(validate_tar(folder/(name+".tar"))==expected,"Volume archive manifest mismatch: "+name)
    return True

def command(args,*,env=None,stdout=subprocess.PIPE,stdin=None,timeout=300):
    try:
        completed=subprocess.run(args,env=env,stdout=stdout,stdin=stdin,stderr=subprocess.PIPE,timeout=timeout)
    except (OSError,subprocess.TimeoutExpired):
        raise GateFailure("Docker operation unavailable/timed out; no recovery verified") from None
    require(completed.returncode==0,"Docker operation failed; no recovery verified (inspect local daemon, not config secrets)")
    return completed.stdout

def inspect_container(cid):
    require(re.fullmatch(r"[a-f0-9]{12,64}",cid or "") is not None,"Missing/ambiguous stack container")
    return json.loads(command(["docker","inspect",cid]))[0]

def source_layout(gate,name):
    snapshots={}
    for service in SERVICES:
        cid=command(gate.compose+["ps","-q",service]).decode().strip()
        info=inspect_container(cid)
        require(info["State"]["Running"] and info["Config"]["Labels"].get("com.docker.compose.project")==name,"Source service ownership mismatch")
        snapshots[service]=info
    volumes={}
    for logical,(service,dest) in MOUNTS.items():
        matches=[r for r in snapshots[service]["Mounts"] if r["Destination"]==dest]
        require(len(matches)==1 and matches[0]["Type"]=="volume" and matches[0]["Name"]==name+"_"+logical,"Unexpected source volume mapping")
        volume=matches[0]["Name"]
        labels=json.loads(command(["docker","volume","inspect",volume]))[0]["Labels"]
        require(labels.get("com.docker.compose.project")==name and labels.get("com.docker.compose.volume")==logical,"Source volume ownership mismatch")
        volumes[logical]=volume
    require(len(set(volumes.values()))==len(MOUNTS),"Source volumes unexpectedly alias")
    return snapshots,volumes

def helper(image,volume,readonly,shell):
    require(re.fullmatch(r"sha256:[0-9a-f]{64}",image) and re.fullmatch(r"[a-z0-9][a-z0-9_-]*",volume),"Unsafe helper image or volume")
    binding=f"type=volume,source={volume},target=/volume"+(",readonly" if readonly else "")
    return ["docker","run","--rm","-i","--pull=never","--network","none","--read-only",
            "--user","0:0","--security-opt","no-new-privileges","--mount",binding,
            "--entrypoint","/bin/sh",image,"-c",shell]

def snapshot(gate,folder,name,images,volumes):
    manifest={"version":1,"source_project":name,"volumes":{},"config_sha256":sha(ROOT/".env")}
    secure_write(folder/"source.env",(ROOT/".env").read_bytes())
    try:
        gate.command(gate.compose+["stop"],timeout=120)
        for logical,volume in volumes.items():
            users=command(["docker","ps","-q","--filter","volume="+volume]).decode().strip()
            require(not users,"Volume still has running container(s); abort cold backup")
            archive=folder/(logical+".tar")
            fd=os.open(archive,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"wb") as f:
                try:
                    command(helper(images["backend-db"]["Image"],volume,True,archive_command(logical)),stdout=f)
                except GateFailure as e:
                    raise GateFailure("Snapshot helper failed for "+logical) from e
                f.flush();os.fsync(f.fileno())
            manifest["volumes"][logical]=validate_tar(archive)
        secure_write(folder/"manifest.json",(json.dumps(manifest,sort_keys=True)+"\n").encode())
        validate_snapshot(folder,manifest)
    finally:
        gate.command(gate.compose+["start"],timeout=120)
    return manifest

def choose_port():
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]

def ensure_unused(name):
    require(not command(["docker","ps","-aq","--filter","label=com.docker.compose.project="+name]).strip(),"Restore project already exists")
    require(not command(["docker","volume","ls","-q","--filter","label=com.docker.compose.project="+name]).strip(),"Restore project already owns volumes")
    for logical in MOUNTS:
        existing=command(["docker","volume","ls","-q","--filter","name=^"+name+"_"+logical+"$"]).decode().splitlines()
        require(not existing,"Restore volume name already exists")

def config_with_port(raw,port):
    lines=raw.decode("utf-8-sig").splitlines()
    changed=[line for line in lines if not line.startswith("NETFUSION_PORT=")]
    changed.append(f"NETFUSION_PORT={port}")
    return ("\n".join(changed)+"\n").encode()

def check_restore(gate):
    gate.health({"healthy"})
    f=gate.fixture
    require(gate.obj(f["detail"])["findings"]==f["findings"],"Restored PCAP observations differ")
    require(gate.obj(f["detail"]+"/dispositions")["dispositions"]==f["reviews"],"Restored PCAP review differs")
    t=gate.telemetry
    reopened=gate.obj(t["case"])
    require(reopened["review_revision"]==1 and reopened["reviews"][t["alert"]]==t["review"],"Restored telemetry review differs")
    report_path=t["case"].replace("/correlate?","/report?")
    report=gate.obj(report_path)
    canonical=json.dumps(report["report"],sort_keys=True,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode()
    require(hashlib.sha256(canonical).hexdigest()==report["sha256"] and report["report"]["correlation"]["compromised"]=="unknown","Restored telemetry report mismatch")
    comparable=dict(report["report"]);comparable.pop("generated_at",None)
    return comparable

def restore(gate,folder,manifest,source,before):
    validate_snapshot(folder,manifest)
    name="nf-release-qa-restore-"+uuid.uuid4().hex[:12]
    safe_project_name(name);ensure_unused(name)
    port=choose_port()
    env_file=folder/"restore.env"
    secure_write(env_file,config_with_port((folder/"source.env").read_bytes(),port))
    # Same built images, not whatever mutable registry tag happens to be current.
    # Compose receives existing local source names with --pull never; created FKs are
    # verified against immutable source Image IDs before writing destination data.
    override=folder/"restore.compose.json"
    secure_write(override,json.dumps({"services":{s:{"image":source[s]["Config"]["Image"]} for s in SERVICES}}).encode())
    compose=["docker","compose","--project-name",name,"--project-directory",str(ROOT),"--env-file",str(env_file),
             "-f",str(ROOT/"compose.yaml"),"-f",str(override)]
    env={k:v for k,v in os.environ.items() if k not in gate.cfg and not k.startswith("COMPOSE_")}
    created=False
    try:
        created=True
        command(compose+["create","--no-build","--pull","never"],env=env)
        containers={}
        for service in SERVICES:
            cid=command(compose+["ps","-a","-q",service],env=env).decode().strip()
            info=inspect_container(cid);containers[service]=info
            require(info["Config"]["Labels"].get("com.docker.compose.project")==name and info["Image"]==source[service]["Image"]
                    and not info["State"]["Running"],"Restore stack image/ownership mismatch or service prematurely started")
        for logical,(service,dest) in MOUNTS.items():
            mount=[v for v in containers[service]["Mounts"] if v["Destination"]==dest]
            volume=name+"_"+logical
            require(len(mount)==1 and mount[0]["Type"]=="volume" and mount[0]["Name"]==volume,"Restore volume mapping mismatch")
            labels=json.loads(command(["docker","volume","inspect",volume]))[0]["Labels"]
            require(labels.get("com.docker.compose.project")==name and labels.get("com.docker.compose.volume")==logical,"Restore volume ownership mismatch")
            require(not command(["docker","ps","-q","--filter","volume="+volume]).strip(),"Destination volume is being used")
            image=source["backend-db"]["Image"]
            # refuse any pre-existing file, including Docker's image copy-up data
            command(helper(image,volume,False,'test -z "$(ls -A /volume)"'))
            archive=folder/(logical+".tar")
            require(validate_tar(archive)==manifest["volumes"][logical],"Archive changed before restore")
            with archive.open("rb") as f:
                command(helper(image,volume,False,"cd /volume && tar --numeric-owner -xpf -"),stdin=f)
        command(compose+["up","-d","--no-build","--pull","never"],env=env,timeout=360)
        # Fresh authenticated browser-like session; never reimport or rewrite destination.
        restored=Gate(name);restored.origin=f"http://localhost:{port}"
        restored.fixture=gate.fixture;restored.telemetry=gate.telemetry
        deadline=time.monotonic()+180
        while True:
            try:
                restored.sign_in()
                require(check_restore(restored)==before,"Restored full telemetry report content differs from original")
                break
            except (GateFailure,OSError,ValueError,KeyError):
                if time.monotonic()>=deadline:raise GateFailure("Restored project did not pass read-only evidence/login verification")
                time.sleep(2)
        print("PASS cold restore into separate named volumes: fresh login, evidence findings and both analyst reviews")
    finally:
        if created:
            # Only a generated unique project, after proving it did not exist.
            command(compose+["down","--volumes","--remove-orphans"],env=env,timeout=120)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--disposable-pilot",action="store_true",required=True)
    p.add_argument("--compose-project",required=True)
    opts=p.parse_args(argv)
    require(opts.disposable_pilot,"Explicit disposable synthetic data attestation required")
    name=safe_project_name(opts.compose_project)
    gate=Gate(name);gate.preflight(name);gate.sign_in();gate.health({"healthy"})
    with tempfile.TemporaryDirectory(prefix="nf-cold-recovery-") as tmp:
        folder=Path(tmp)
        require(folder.stat().st_mode&0o077==0,"Private backup directory required")
        gate.import_fixture(folder);gate.telemetry_roundtrip(folder)
        before=check_restore(gate)
        images,volumes=source_layout(gate,name)
        manifest=snapshot(gate,folder,name,images,volumes)
        restore(gate,folder,manifest,images,before)
        require(check_restore(gate)==before,"Source telemetry report changed after restore")
        print("PASS source remains intact; temporary backup and configuration secret removed at exit")
if __name__=="__main__":
    try:main()
    except (GateFailure,ValueError,OSError,KeyError,tarfile.TarError) as e:
        print("FAIL disposable recovery drill:",type(e).__name__,str(e),file=sys.stderr)
        raise SystemExit(1)
