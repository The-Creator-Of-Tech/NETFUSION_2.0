"""Build exact Windows-x64 standalone payload from the clean tracked source ZIP.

Only synthetic build settings are inherited, never operator configuration.
The source archive digest/revision and pinned Node version bind the payload to
the matching installer. Actual package SHA and runtime receipt are separate.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

NODE_VERSION = "v24.22.3"
PAYLOAD = "NetFusion-Frontend-win-x64.zip"
MANIFEST = "Frontend-Prebuilt-Manifest.json"


def sha(path):
    with path.open("rb") as stream: return hashlib.file_digest(stream,"sha256").hexdigest()


def run(args,cwd,env):
    subprocess.run([str(x) for x in args],cwd=cwd,env=env,stdin=subprocess.DEVNULL,check=True)


def safe_source_extract(archive,root):
    # Trusted clean git archive only, but do not rely on extractall.
    total=0
    seen=set()
    with zipfile.ZipFile(archive) as source:
        for item in source.infolist():
            if not item.filename.startswith("NetFusion-2.0/frontend/"):
                continue
            relative=item.filename.removeprefix("NetFusion-2.0/").rstrip("/")
            parts=relative.split("/")
            if any(not part or part in (".","..") or "\\" in part or ":" in part or part.endswith(("."," ")) for part in parts):
                raise ValueError("Unsafe tracked frontend archive path.")
            mode=(item.external_attr>>16)&0o170000
            if mode not in (0,stat.S_IFREG,stat.S_IFDIR):
                raise ValueError("Unsupported tracked frontend archive type.")
            if relative.casefold() in seen:
                raise ValueError("Tracked frontend archive duplicate path.")
            seen.add(relative.casefold())
            total+=item.file_size
            if total>512*1024*1024:
                raise ValueError("Tracked frontend archive size limit.")
            target=root.joinpath(*parts)
            if item.is_dir():
                target.mkdir(parents=True,exist_ok=True)
            else:
                target.parent.mkdir(parents=True,exist_ok=True)
                with source.open(item) as inp, target.open("xb") as out:
                    shutil.copyfileobj(inp,out)
    if not (root/"frontend/package-lock.json").is_file():
        raise ValueError("Tracked frontend lockfile missing.")
    if any((root/"frontend"/name).exists() for name in (".env",".env.native",".env.local",".env.production",".env.production.local","node_modules",".next")):
        raise ValueError("Private configuration or local build state in source archive refused.")


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--source-archive",type=Path,required=True)
    parser.add_argument("--workspace-sha",required=True)
    parser.add_argument("--revision",required=True)
    parser.add_argument("--resources",type=Path,required=True)
    args=parser.parse_args()
    if os.name!="nt":
        raise SystemExit("Use a Windows x64 build host for this payload.")
    if not re.fullmatch(r"[a-f0-9]{64}",args.workspace_sha) or not re.fullmatch(r"[a-f0-9]{40}",args.revision):
        raise ValueError("Source identity format refused.")
    if sha(args.source_archive)!=args.workspace_sha:
        raise ValueError("Tracked workspace archive checksum mismatch.")
    source_root=Path(__file__).resolve().parents[1]
    helper=runpy.run_path(str(source_root/"scripts/prepared_dependencies.py"))
    deploy=runpy.run_path(str(source_root/"scripts/frontend_deployment.py"))
    node,npm=shutil.which("node"),shutil.which("npm")
    if not node or not npm or subprocess.check_output([node,"--version"],text=True,stdin=subprocess.DEVNULL).strip()!=NODE_VERSION:
        raise ValueError("Pinned Windows Node runtime required.")
    if subprocess.check_output([node,"-p","process.platform+'-'+process.arch"],text=True).strip()!="win32-x64":
        raise ValueError("Windows x64 Node required.")
    resources=args.resources.resolve()
    payload=resources/PAYLOAD
    manifest=resources/MANIFEST
    if payload.exists() or manifest.exists():raise ValueError("Choose fresh release resources.")
    with tempfile.TemporaryDirectory(prefix="netfusion-frontend-payload-") as tmp:
        root=Path(tmp)
        safe_source_extract(args.source_archive,root)
        front=root/"frontend"
        cache=root/"package-cache";cache.mkdir()
        for name in ("empty-user.npmrc","empty-global.npmrc"):(cache/name).write_text("",encoding="ascii")
        env=helper["build_environment"](os.environ,cache)
        env["NETFUSION_BUILD_STANDALONE"]="1"
        run([sys.executable, "-B", front/"vendor/build-local-hsl.py"],front,env)
        run([sys.executable, "-B", front/"vendor/build-report-runtime.py"],front,env)
        run([npm,"ci","--no-audit","--no-fund"],front,env)
        run([node,front/"node_modules/prisma/build/index.js","generate"],front,env)
        run([npm,"run","build"],front,env)
        deploy["prepare"](root,node,env,quarantine_build=False)
        prepared=deploy["prepared_layout"](root)
        files=[]
        total=0
        for file in sorted(prepared.rglob("*")):
            mode=file.lstat()
            if file.is_symlink() or getattr(mode,"st_file_attributes",0)&0x400:
                raise ValueError("Prepared package contains redirected paths.")
            if file.is_dir():continue
            if not file.is_file():raise ValueError("Prepared package contains special file.")
            rel=file.relative_to(prepared).as_posix()
            if re.match(r"(?i)^(npcap.*\.(?:exe|msi|dll|sys|zip|cab)|wpcap\.dll|packet\.dll|npfinstall\.exe)$",file.name):
                raise ValueError("Restricted packet driver binary refused.")
            if file.name in (".env",".env.native",".env.local",".env.production",".env.production.local"):
                raise ValueError("Private configuration refused.")
            files.append((file,rel))
            total+=file.stat().st_size
        with zipfile.ZipFile(payload,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
            for file,relative in files:archive.write(file,relative)
        record={"layout":deploy["LAYOUT"],"node_version":NODE_VERSION,
                "source_revision":args.revision,"workspace_sha256":args.workspace_sha,
                "archive_sha256":sha(payload),"files":len(files),"uncompressed_bytes":total}
        manifest.write_text(json.dumps(record,sort_keys=True)+"\n",encoding="ascii")
        print(f"Prepared actual Windows standalone/migration payload: {len(files):,} files, {total/2**20:.1f} MiB, compressed {payload.stat().st_size/2**20:.1f} MiB.")
if __name__=="__main__":main()
