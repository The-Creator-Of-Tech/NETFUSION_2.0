"""Local launcher (no Docker). Requires dedicated MySQL and PostgreSQL databases."""
import os, runpy, shutil, socket, subprocess, sys, time, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FRONT, BACK = ROOT / "frontend", ROOT / "backend"
launch_policy=runpy.run_path(str(ROOT / "scripts/launch_profile.py"))
profile=launch_policy["validate_launch_profile"](globals().get("_DESKTOP_LAUNCH_PROFILE", "live"))
RUNTIME = ROOT / "runtime"
RUNTIME.mkdir(exist_ok=True)
def phase(name):
    # The desktop consumes a fixed allowlist of phase markers, never arbitrary
    # installer output, connection strings, package commands or credentials.
    print("NF_DESKTOP:PHASE_" + name, flush=True)
def read_env(path):
    return dict(x.split("=",1) for x in path.read_text(encoding="utf-8-sig").splitlines() if x.strip() and not x.lstrip().startswith("#") and "=" in x)
def cmd(name):
    result = shutil.which(name)
    if not result:
        raise SystemExit(f"Required command not found: {name}")
    return result
def run(args, cwd, env):
    subprocess.run([str(x) for x in args], cwd=cwd, env=env, check=True, stdin=subprocess.DEVNULL)
def port_ready(port):
    try:
        with socket.create_connection(("127.0.0.1",port),0.5): return True
    except OSError: return False
def wait_port(proc, port, timeout=120):
    start=time.monotonic()
    while time.monotonic()-start < timeout:
        if proc.poll() is not None: raise RuntimeError(f"Service exited: port {port}; inspect runtime logs")
        if port_ready(port): return
        time.sleep(0.5)
    raise RuntimeError(f"Service not ready: port {port}; inspect runtime logs")

if not (ROOT/".env").exists():
    run([sys.executable,"-B",ROOT/"scripts/setup.py"],ROOT,os.environ.copy())
if not (ROOT/".env.native").exists():
    raise SystemExit("Copy .env.native.example to .env.native; configure dedicated local MySQL and PostgreSQL DSNs first.")
managed = ((ROOT / ".managed-workspace").is_file() and
           os.path.normcase(str(ROOT)) == os.path.normcase(os.environ.get("NF_MANAGED_WORKSPACE", "")))
try:
    cfg = runpy.run_path(str(ROOT / "scripts/setup.py"))["read_private_config"](ROOT/".env", managed=managed)
except RuntimeError as error:
    raise SystemExit(str(error)) from None
native = read_env(ROOT/".env.native")
for k in ("NF_NATIVE_MYSQL_URL","NF_NATIVE_POSTGRES_URL"):
    if k not in native or "YOUR_LOCAL_PASSWORD" in native[k]:
        raise SystemExit(f"Configure {k} in private .env.native")
npm,npx,node = cmd("npm"),cmd("npx"),cmd("node")
version = subprocess.check_output([node,"--version"],text=True,stdin=subprocess.DEVNULL).strip()
if not version.startswith("v24."):
    raise SystemExit("Use Node.js 24 for the validated dependency setup.")
if sys.version_info[:2] != (3,12):
    raise SystemExit("Run this script with Python 3.12.")
port=int(cfg.get("NETFUSION_PORT","3000"))
for p in (4000,8000,port):
    if port_ready(p): raise SystemExit(f"Local port {p} is in use. Stop its existing service or choose a free frontend port.")
common={**os.environ, "PYTHONDONTWRITEBYTECODE":"1", **{k:cfg[k] for k in ("NETFUSION_OWNER_ID","NETFUSION_OWNER_EMAIL","NETFUSION_PROJECT_ID","NETFUSION_SERVICE_TOKEN")}, "NETFUSION_BIND_HOST":"127.0.0.1", "NETFUSION_BACKEND_URL":"http://127.0.0.1:8000",
    "PRISMA_API_BASE_URL":"http://127.0.0.1:4000", "NETFUSION_DATA_DIR":str(RUNTIME/"evidence"),
    "NETFUSION_SQLITE_URL":"file:"+str(RUNTIME/"legacy.db").replace("\\","/"),
    "NETFUSION_ALLOWED_CIDRS":"", "NETFUSION_ENABLE_LIVE_CAPTURE":"0", "NETFUSION_ALLOW_EXTERNAL_AI":"0", "NETFUSION_ALLOW_EXTERNAL_LOOKUPS":"0"}
# The verified workbench is separate from disabled legacy capture. Native
# installations offer only loopback by default; each session needs explicit
# authorization and bounded scope. Exact non-loopback interface/CIDR allowlists
# can only come from the private operator-controlled native configuration.
common["NETFUSION_ENABLE_BOUNDED_CAPTURE"] = native.get("NETFUSION_ENABLE_BOUNDED_CAPTURE", "1")
if profile == "live" and common["NETFUSION_ENABLE_BOUNDED_CAPTURE"] not in {"0", "1"}:
    raise SystemExit("NETFUSION_ENABLE_BOUNDED_CAPTURE must be 0 or 1")
common["NETFUSION_CAPTURE_INTERFACES"] = native.get("NETFUSION_CAPTURE_INTERFACES", "")
common["NETFUSION_CAPTURE_CIDRS"] = native.get("NETFUSION_CAPTURE_CIDRS", "")
common["NETFUSION_CAPTURE_SENSOR_INTERFACES"] = native.get("NETFUSION_CAPTURE_SENSOR_INTERFACES", "")
common=launch_policy["apply_launch_profile"](common,profile)
common["NETFUSION_TSHARK_PATH"]=native.get("TSHARK_PATH") or shutil.which("tshark") or ("C:/Program Files/Wireshark/tshark.exe" if os.name=="nt" else "tshark")
common["NETFUSION_NMAP_PATH"]=native.get("NMAP_COMMAND") or shutil.which("nmap") or "nmap"
# No user secrets are printed, and only child-process environments receive credentials.
be={**common,"NETFUSION_EVIDENCE_KEY":cfg.get("NETFUSION_EVIDENCE_KEY",""),"DATABASE_URL":native["NF_NATIVE_POSTGRES_URL"],"PORT":"4000"}
fe={**common,"NETFUSION_OWNER_PASSWORD":cfg["NETFUSION_OWNER_PASSWORD"],"DATABASE_URL":native["NF_NATIVE_MYSQL_URL"],"AUTH_SECRET":cfg["NF_AUTH_SECRET"],
    "NEXTAUTH_SECRET":cfg["NF_AUTH_SECRET"],"AUTH_URL":f"http://localhost:{port}","NEXTAUTH_URL":f"http://localhost:{port}",
    "AUTH_TRUST_HOST":"true","NEXT_TELEMETRY_DISABLED":"1"}
venv=RUNTIME/"venv"; py=venv/("Scripts/python.exe" if os.name=="nt" else "bin/python")
helper = runpy.run_path(str(ROOT / "scripts/prepared_dependencies.py"))
receipt = RUNTIME / "prepared-dependencies.json"
runtime_version = f"{sys.version}|{sys.executable}|{version}|{node}"
cache = RUNTIME / "package-cache"
cache.mkdir(exist_ok=True)
for name in ("empty-user.npmrc", "empty-global.npmrc"):
    path = cache / name
    if path.is_symlink(): raise RuntimeError("Package cache configuration redirected.")
    path.write_text("", encoding="ascii")
build_be = helper["build_environment"](os.environ, cache, backend=True)
build_fe = helper["build_environment"](os.environ, cache)
if managed: build_fe["NETFUSION_BUILD_STANDALONE"] = "1"
frontend_deployment = runpy.run_path(str(ROOT/"scripts/frontend_deployment.py"))
def prisma(workspace, schema_args, env):
    executable = workspace / "node_modules/prisma/build/index.js"
    if not executable.is_file():
        raise RuntimeError("Prepared Prisma CLI missing. Reopen NetFusion to repair dependencies.")
    run([node, executable, *schema_args], workspace, env)

def check_progress():
    started = last_report = time.monotonic()
    files = 0
    def report():
        nonlocal files, last_report
        files += 1
        now = time.monotonic()
        if now - last_report >= 5:
            print(f"NF_DESKTOP:HASH_PROGRESS:{files}:{int(now - started)}", flush=True)
            last_report = now
    return report

phase("VERIFY_DEPS")
prepared = managed and helper["valid_receipt"](ROOT, receipt, runtime_version, check_progress())
if not prepared:
    receipt.unlink(missing_ok=True)
    print("Preparing verified local application dependencies and builds.", flush=True)
    if managed and venv.exists():
        venv.rename(RUNTIME / ("venv-rejected-" + uuid.uuid4().hex))
    phase("PYTHON")
    if not py.exists(): run([sys.executable, "-B", "-m", "venv", venv], ROOT, build_be)
    # The managed runtime always runs with -B and PYTHONDONTWRITEBYTECODE.
    # Do not manufacture duplicate package .pyc files during installation.
    run([py, "-B", "-m", "pip", "install", "-r", "requirements.txt", "-c", "requirements.lock.txt", *(["--no-compile"] if managed else [])], BACK, build_be)
    phase("BACKEND")
    run([npm,"ci","--no-audit","--no-fund"],BACK,build_be)
    prisma(BACK, ["generate","--schema","prisma/schema.prisma"],build_be)
    prisma(BACK, ["generate","--schema","schema.sqlite.backup.prisma"],build_be)
    run([npm,"run","build"],BACK,build_be)
    if managed:
        frontend_deployment["compact_backend"](ROOT)
    prebuilt = managed and os.path.normcase(str(ROOT)) == os.path.normcase(os.environ.get("NF_PREBUILT_FRONTEND_READY",""))
    if prebuilt:
        frontend_deployment["check_layout"](frontend_deployment["prepared_layout"](ROOT))
        phase("PREBUILT_FRONTEND")
        print("Verified bundled standalone frontend; no frontend npm install or build needed.",flush=True)
    else:
        phase("FRONTEND")
        run([sys.executable, "-B", FRONT / "vendor/build-local-hsl.py"], FRONT, build_fe)
        run([sys.executable, "-B", FRONT / "vendor/build-report-runtime.py"], FRONT, build_fe)
        run([npm,"ci","--no-audit","--no-fund"],FRONT,build_fe)
        prisma(FRONT, ["generate"],build_fe)
        run([npm,"run","build"],FRONT,build_fe)
        if managed:
            frontend_deployment["prepare"](ROOT, node, build_fe)
    if managed:
        phase("RECEIPT")
        helper["write_receipt"](ROOT, receipt, runtime_version, check_progress())
else:
    print("Verified prepared application dependencies; offline restart without rebuilding.", flush=True)

# Only prepared local schema/provisioning CLIs receive actual app credentials.
phase("SCHEMAS")
be_cli = frontend_deployment["managed_prisma_cli_environment"](BACK, cache, be, "backend") if managed else be
prisma(BACK, ["db","push","--schema","prisma/schema.prisma","--skip-generate"],be_cli)
prisma(BACK, ["db","push","--schema","schema.sqlite.backup.prisma","--skip-generate"],be_cli)
run([node,"dist/pilot-provision.js"],BACK,be)
if managed:
    standalone, migration = frontend_deployment["check_layout"](frontend_deployment["prepared_layout"](ROOT))
    fe_cli = frontend_deployment["managed_prisma_cli_environment"](migration, cache, fe, "frontend")
    prisma(migration, ["migrate","deploy", "--schema", str(FRONT/"prisma/schema.prisma")], fe_cli)
    run([node,standalone/"bootstrap.cjs"],standalone,fe)
else:
    prisma(FRONT, ["migrate","deploy"],fe)
    tsx = FRONT / "node_modules/tsx/dist/cli.mjs"
    if not tsx.is_file(): raise RuntimeError("Prepared local provisioning CLI missing.")
    run([node,tsx,"prisma/bootstrap.ts"],FRONT,fe)
procs=[]; handles=[]
def spawn(name,args,cwd,env):
    f=(RUNTIME/(name+".log")).open("ab"); handles.append(f)
    p=subprocess.Popen([str(x) for x in args],cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT)
    procs.append(p); return p
try:
    phase("SERVICES")
    gateway=spawn("gateway",[node,"dist/index.js"],BACK,be); wait_port(gateway,4000)
    backend=spawn("backend",[py,"-B","-m","uvicorn","main:app","--host","127.0.0.1","--port","8000","--workers","1"],BACK,be); wait_port(backend,8000)
    if managed:
        frontend=spawn("frontend",[node,standalone/"server.js"],standalone,{**fe,"HOSTNAME":"127.0.0.1","PORT":str(port),"NODE_ENV":"production"})
    else:
        frontend=spawn("frontend",[node,str(FRONT/"node_modules/next/dist/bin/next"),"start","--hostname","127.0.0.1","--port",str(port)],FRONT,fe)
    wait_port(frontend,port)
    print(f"NetFusion local candidate: http://localhost:{port} — Ctrl+C to stop. Review runtime logs locally.")
    while all(p.poll() is None for p in procs): time.sleep(1)
    raise RuntimeError("A service exited. See runtime logs.")
except KeyboardInterrupt:
    print("Stopping services; data preserved.")
finally:
    for p in reversed(procs):
        if p.poll() is None: p.terminate()
    for p in reversed(procs):
        try: p.wait(timeout=10)
        except subprocess.TimeoutExpired: p.kill(); p.wait()
    for f in handles: f.close()
