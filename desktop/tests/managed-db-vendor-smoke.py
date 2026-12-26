"""Hosted Windows only, exact vendor runtimes and real managed_databases lifecycle.

The test-only desktop executable acquires the pinned production MySQL and EDB
packages and creates a private disposable root. Each child requires its START
handshake after assignment to the production kill-on-close Windows Job. No
Npcap, no external DB, no capture, no user data or credential output.
"""
from __future__ import annotations

import hashlib
from contextlib import contextmanager
import json
import os
from pathlib import Path, PureWindowsPath
import re
import runpy
import secrets
import subprocess
import tempfile
from unittest.mock import patch
import sys
import time


PHASES = {"token-setup", "preflight", "new-configuration", "retained-configuration", "database-startup",
          "fixture-preflight", "mysql-startup", "postgres-startup", "mysql-initialize", "postgres-initdb",
          "mysql-listener", "postgres-listener", "mysql-admin-provision", "postgres-provision",
          "mysql-app-readiness", "postgres-admin-readiness", "postgres-app-readiness", "mysql-version", "postgres-version", "mysql-binding", "postgres-binding",
          "mysql-identity", "postgres-identity", "postgres-role", "mysql-grants",
          "mysql-insert", "postgres-insert", "mysql-row", "postgres-row",
          "database-stop", "shutdown", "integrity"}
# Exact names only from the checked-in production helper. Never print arbitrary
# exception messages, paths, arguments, vendor output, credentials, or hashes.
HELPER_FUNCTIONS = {"managed_databases", "establish_mysql", "establish_pg",
                    "wait_owned", "wait_authenticated", "listener_pids", "descendants",
                    "quiet", "launch", "publish_initial_mysql_auth", "_move_new_file",
                    "mysql_admin", "mysql_app_ready", "pg_admin", "pg_admin_ready",
                    "pg_app_ready", "stop_mysql", "stop_pg", "app_password",
                    "validated_password", "config"}
SAFE_ERRORS = {
    "Private database startup exited.": "startup-exited",
    "Private database startup timed out.": "startup-timeout",
    "Local database port taken by another process; existing services were untouched.": "listener-owner-refused",
    "Private database listener changed during startup; existing services were untouched.": "listener-owner-changed",
    "Private database listener changed during startup.": "listener-owner-changed",
    "Private MySQL administrator initialization failed.": "mysql-admin-init",
    "Private MySQL account provisioning failed.": "mysql-provision",
    "Private MySQL initialization incomplete; evidence preserved.": "mysql-init-incomplete",
    "Initial private database credential unavailable.": "mysql-init-credential",
    "Private MySQL app database authentication or readiness timed out.": "mysql-app-readiness",
    "Private PostgreSQL administrator authentication or readiness timed out.": "postgres-admin-readiness",
    "Private PostgreSQL app database authentication or readiness timed out.": "postgres-app-readiness",
}
# Only fixed, nonsecret classifications of vendor messages; never retain
# or report text, filenames, command lines, usernames, passwords or snippets.
PG_INIT_CLASSES = {
    "privileged-token": (b"cannot be run as root", b"administrative permissions", b"administrator privileges", b"administrative privileges", b"restricted token", b"privileged user"),
    "permission-denied": (b"permission denied", b"access is denied", b"access denied", b"operation not permitted"),
    "path-too-long": (b"path too long", b"filename too long", b"file name too long", b"filename or extension is too long", b"file name or extension is too long"),
    "missing-file": (b"no such file or directory", b"the system cannot find the file", b"could not find the file"),
    "child-postgres-failed": (b"program \"postgres", b"program \'postgres", b"child process exited", b"child process failed", b"could not execute", b"could not start process"),
    "directory-create": (b"could not create directory", b"could not change directory", b"could not access directory", b"could not open directory"),
    "directory-not-empty": (b"exists but is not empty", b"directory is not empty", b"directory exists but is not empty"),
    "password-file": (b"could not open password file", b"could not read password file", b"password file is empty"),
    "locale": (b"invalid locale", b"locale name", b"could not find suitable text search configuration"),
    "shared-memory": (b"shared memory", b"shmem"),
    "bootstrap-failed": (b"bootstrap script", b"running bootstrap script", b"post-bootstrap initialization"),
    "dll-load": (b"could not load library", b"entry point", b"cannot load", b"dll was not found", b"dll not found"),
}


def pg_init_categories(data):
    lowered = data.lower()
    return sorted(category for category, patterns in PG_INIT_CLASSES.items()
                  if any(pattern in lowered for pattern in patterns))


PG_PROGRESS = {
    b"the files belonging to this database system": "owner-check",
    b"creating directory": "data-directory",
    b"fixing permissions on existing directory": "data-directory",
    b"creating subdirectories": "data-subdirectories",
    b"selecting dynamic shared memory implementation": "dynamic-shared-memory",
    b"selecting default max_connections": "max-connections",
    b"selecting default shared_buffers": "shared-buffers",
    b"selecting default time zone": "time-zone",
    b"creating configuration files": "configuration-files",
    b"running bootstrap script": "bootstrap",
    b"performing post-bootstrap initialization": "post-bootstrap",
    b"syncing data to disk": "sync"
}
PG_PERMISSION_OPERATIONS = {
    b"could not open file": "open-file",
    b"could not access file": "access-file",
    b"could not read": "read-file",
    b"could not write": "write-file",
    b"could not create directory": "create-directory",
    b"could not access directory": "access-directory",
    b"could not change permissions": "change-permissions",
    b"could not execute": "execute-child",
    b"could not start process": "execute-child",
    b"could not remove": "remove-path",
    b"could not re-execute": "restricted-reexec",
}


def pg_permission_detail(data, args):
    # Compare only fixed path kinds from the actual fixture invocation. No raw
    # path or vendor line is retained or reported. Normalize Windows separators.
    def norm(value):
        return value.lower().replace(b"\\", b"/")
    def path_bytes(value):
        return norm(str(value).encode("utf-8", errors="replace"))
    pgdata = PureWindowsPath(args[args.index("-D") + 1])
    password = PureWindowsPath(next(arg.split("=", 1)[1] for arg in args if arg.startswith("--pwfile=")))
    vendor = PureWindowsPath(args[0]).parent.parent
    kinds = [
        (path_bytes(password), "password-file"),
        (path_bytes(pgdata), "data-path"),
        (path_bytes(pgdata.parent), "staging-parent"),
        (path_bytes(vendor / "bin"), "vendor-bin"),
        (path_bytes(vendor / "share"), "vendor-share"),
        (path_bytes(vendor / "lib"), "vendor-lib"),
        (path_bytes(vendor), "vendor-root"),
        (path_bytes(pgdata.parent.parent), "database-parent"),
        (path_bytes(pgdata.parent.parent.parent), "workspace"),
        (path_bytes(pgdata.parent.parent.parent.parent), "fixture-root"),
        (path_bytes(pgdata.parent.parent.parent.parent.parent), "fixture-parent"),
    ]
    details = set()
    progress = "before-owner-check"
    lowered = norm(data)
    for marker, label in PG_PROGRESS.items():
        if marker in lowered:
            progress = label
    for line in lowered.splitlines():
        if not any(marker in line for marker in PG_INIT_CLASSES["permission-denied"]):
            continue
        operation = next((label for marker, label in PG_PERMISSION_OPERATIONS.items() if marker in line), "bare-permission")
        if operation == "open-file":
            if b"for reading" in line:
                operation = "open-read"
            elif b"for writing" in line:
                operation = "open-write"
        # Specific fields first, broad ancestors last. Never emit the value.
        location = next((label for value, label in kinds if value and value in line), "unknown-path")
        details.add(operation + ":" + location)
    return sorted(details), progress


def intercept_pg_initdb(run, root):
    def wrapped(args, **kwargs):
        # Only the production helper's exact PostgreSQL initialization. Keep
        # all original invocation args/env/check/timeouts/ownership; only route
        # discarded output to unnamed private scratch streams for classification.
        if not isinstance(args, (list, tuple)) or not args or PureWindowsPath(str(args[0])).name.lower() != "initdb.exe":
            return run(args, **kwargs)
        if kwargs.get("stdout") != subprocess.DEVNULL or kwargs.get("stderr") != subprocess.DEVNULL:
            return run(args, **kwargs)
        with tempfile.TemporaryFile(dir=root) as stdout, tempfile.TemporaryFile(dir=root) as stderr:
            try:
                return run(args, **dict(kwargs, stdout=stdout, stderr=stderr))
            except subprocess.CalledProcessError as exc:
                stdout.seek(0)
                stderr.seek(0)
                data = stdout.read(65536) + b"\n" + stderr.read(65536)
                exc.pg_init_categories = pg_init_categories(data)
                exc.pg_permission_detail, exc.pg_progress = pg_permission_detail(data, args)
                raise
    return wrapped


PG_SERVER_CLASSES = {
    "admin-token-refused": (b"execution of postgresql by a user with administrative permissions", b"server must be started under an unprivileged user"),
    "permission-denied": PG_INIT_CLASSES["permission-denied"],
    "bind-failed": (b"could not bind", b"could not create any tcp/ip sockets", b"address already in use"),
    "data-lock": (b"lock file", b"postmaster.pid"),
    "data-invalid": (b"not a database cluster directory", b"database files are incompatible", b"could not access the server configuration file"),
    "dll-load": PG_INIT_CLASSES["dll-load"],
    "shared-memory": PG_INIT_CLASSES["shared-memory"],
    "locale": PG_INIT_CLASSES["locale"],
}


def pg_server_categories(data):
    lowered = data.lower()
    return sorted(category for category, patterns in PG_SERVER_CLASSES.items()
                  if any(pattern in lowered for pattern in patterns))


@contextmanager
def capture_pg_server(root, pg):
    # The exact production postgres command still runs with all original args,
    # token, Job, flags and timeouts. Only its otherwise discarded output is
    # redirected to private temporary files for bounded fixed classification.
    original = subprocess.Popen
    with tempfile.TemporaryFile(dir=root) as stdout, tempfile.TemporaryFile(dir=root) as stderr:
        def wrapped(args, **kwargs):
            if (isinstance(args, (list, tuple)) and args and Path(args[0]) == pg / "postgres.exe"
                    and "-D" in args and kwargs.get("stdout") == subprocess.DEVNULL
                    and kwargs.get("stderr") == subprocess.DEVNULL):
                return original(args, **dict(kwargs, stdout=stdout, stderr=stderr))
            return original(args, **kwargs)
        try:
            with patch.object(subprocess, "Popen", wrapped):
                yield
        except Exception as exc:
            stdout.seek(0)
            stderr.seek(0)
            exc.pg_server_categories = pg_server_categories(stdout.read(65536) + b"\n" + stderr.read(65536))
            raise


TOKEN_FAILURES = {"host-guard", "job-inheritance", "token-group", "token-open", "token-restrict",
                  "token-user", "handle-list", "process-create", "child-token", "child-resume",
                  "child-handshake", "child-timeout", "child-exit", "child-events", "child-start-timeout",
                  "child-ack-timeout", "child-wait", "checkpoint-invalid", "native-probe-create",
                  "native-probe-token", "native-probe-resume", "native-probe-timeout", "native-probe-wait", "native-probe-exit",
                  "python-probe-create", "python-probe-token", "python-probe-resume", "python-probe-timeout", "python-probe-wait",
                  "python-probe-exit", "python-probe-marker", "token-dacl-read", "token-dacl-write", "token-dacl-verify"}


def token_failure(root, phase, exc, token=None):
    proof = root / (phase + ".json")
    if not proof.exists():
        category = getattr(exc, "category", "other")
        last = token["last_checkpoint"](root, phase)[1] if token else "none"
        status = getattr(exc, "exit_status", None)
        with proof.open("x", encoding="utf-8") as output:
            json.dump({"status":"FAIL", "phase":phase, "step":last if last in PHASES else "token-setup",
                       "checkpoint_stage":last, "error_type":"RuntimeError",
                       "token_failure":category if category in TOKEN_FAILURES else "other",
                       "launcher_exit_status":status if type(status) is int and 0 <= status <= 0xffffffff else None,
                       "token_dacl":token["token_dacl_status"](root, phase) if token else "none"}, output)
    return 1


EXCEPTION_TYPES = {"RuntimeError", "CalledProcessError", "TimeoutExpired", "OSError",
                   "FileNotFoundError", "PermissionError", "UnicodeDecodeError",
                   "ValueError", "KeyError", "TypeError"}


def failure_diagnostic(exc):
    origin = component = "fixture"
    operation = "other"
    trace = exc.__traceback__
    while trace is not None:
        code = trace.tb_frame.f_code
        if Path(code.co_filename).name == "managed_databases.py" and code.co_name in HELPER_FUNCTIONS:
            origin = code.co_name
            if origin in {"establish_mysql", "establish_pg", "stop_mysql", "stop_pg", "managed_databases"}:
                component = origin
        trace = trace.tb_next
    kind = type(exc).__name__
    # Inspect only the exact command basename and fixed switch, never retain or
    # report a command line or SQL argument. The fixture cannot emit arbitrary
    # executable names, paths, passwords or user input through this category.
    if isinstance(exc, (subprocess.CalledProcessError, subprocess.TimeoutExpired)) and isinstance(exc.cmd, (list, tuple)) and exc.cmd:
        name = PureWindowsPath(str(exc.cmd[0])).name.lower()
        if name == "mysqld.exe" and "--initialize" in exc.cmd:
            operation = "mysql-initialize"
        elif name == "initdb.exe":
            operation = "postgres-initdb"
        elif name == "psql.exe" and component == "establish_pg":
            operation = "postgres-provision"
        elif name == "mysql.exe" and component == "establish_mysql":
            operation = "mysql-admin"
        elif name == "netstat.exe":
            operation = "listener-inspection"
    # Only bounded, known process exit classes; never emit process argv.
    code = exc.returncode & 0xffffffff if isinstance(exc, subprocess.CalledProcessError) else None
    exit_class = {1: "exit-1", 2: "exit-2", 3: "exit-3", 0xC0000135: "dll-missing",
                  0xC0000142: "dll-init", 0xC0000005: "access-violation"}.get(code, "other")
    return {"component": component, "origin": origin, "operation": operation, "error_type": kind if kind in EXCEPTION_TYPES else "other",
            "exit_class": exit_class, "pg_init_categories": getattr(exc, "pg_init_categories", []),
            "pg_permission_detail": getattr(exc, "pg_permission_detail", []),
            "pg_progress": getattr(exc, "pg_progress", "unknown"),
            "pg_server_categories": getattr(exc, "pg_server_categories", []),
            "reason": SAFE_ERRORS.get(str(exc), "unspecified") if type(exc) is RuntimeError else "unspecified"}

ROW = "NetFusion managed database synthetic acceptance row"


def require(condition, message="Synthetic managed database assertion failed"):
    if not condition:
        raise RuntimeError(message)


def fixture_root():
    require(os.name == "nt" and os.getenv("GITHUB_ACTIONS") == "true" and
            os.getenv("RUNNER_ENVIRONMENT") == "github-hosted" and
            (len(sys.argv) == 3 or (len(sys.argv) == 6 and sys.argv[3] == "--restricted-child" and
                                   all(re.fullmatch(r"[0-9]{1,20}", value) for value in sys.argv[4:]))) and
            sys.argv[2] in {"cold", "repeat"}, "Hosted Windows test only")
    root = Path(sys.argv[1]).resolve(strict=True)
    profile = Path(os.environ["LOCALAPPDATA"]).resolve(strict=True)
    require(root.parent == profile and re.fullmatch(r"NetFusion2-Managed-DB-QA-[a-f0-9]{32}", root.name) and root.is_dir(),
            "A private hosted fixture root is required")
    # The production desktop wrapper intentionally waits on the same private
    # pipe before the process is permitted to launch local services.
    # The initial C# child still receives the original private pipe START.
    # The nested restricted child instead uses bounded inherited native events.
    if len(sys.argv) == 3:
        import msvcrt
        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
        require(sys.stdin.buffer.readline(16).strip() == b"START", "Owned test startup handshake required")
    return root


def quiet_query(args, password_env, sql):
    # Fixed localhost query argv, no passwords or SQL in command lines, and
    # read only tiny non-secret synthetic SELECT results. Never emit errors or
    # output from the vendor process.
    env = {k: v for k, v in os.environ.items() if k.upper() not in
           {"MYSQL_PWD", "PGPASSWORD", "PGSERVICE", "PGOPTIONS", "PGPASSFILE", "PGHOST", "PGPORT", "PGUSER", "PGDATABASE", "PGSERVICEFILE"}}
    env.update(password_env)
    result = subprocess.run([str(x) for x in args], input=sql, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="strict",
                            timeout=15, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
    require(len(result.stdout) <= 4096, "Unexpected synthetic SQL output size")
    return result.stdout.strip()


def probes(db, mysql, pg, native):
    mysql_app = db["app_password"](native["NF_NATIVE_MYSQL_URL"], "mysql", db["MYSQL_PORT"], "netfusion2_frontend")
    pg_app = db["app_password"](native["NF_NATIVE_POSTGRES_URL"], "postgresql", db["PG_PORT"], "netfusion2_backend")
    def my(sql):
        return quiet_query([mysql / "mysql.exe", "--no-defaults", "--protocol=tcp", "--host=127.0.0.1",
                            f"--port={db['MYSQL_PORT']}", "--user=" + db["APP_USER"], "--database=netfusion2_frontend",
                            "--ssl-mode=REQUIRED", "--connect-timeout=3", "--batch", "--raw", "--skip-column-names"],
                           {"MYSQL_PWD": mysql_app}, sql)
    def post(sql):
        return quiet_query([pg / "psql.exe", "-h", "127.0.0.1", "-p", str(db["PG_PORT"]), "-U", db["APP_USER"],
                            "-d", "netfusion2_backend", "-X", "-w", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1"],
                           {"PGPASSWORD": pg_app, "PGCONNECT_TIMEOUT": "3"}, sql)
    return my, post


def wait_closed(db):
    end = time.monotonic() + 30
    ports = (db["MYSQL_PORT"], db["PG_PORT"])
    while time.monotonic() < end:
        if not any(db["listener_pids"](port) for port in ports):
            return
        time.sleep(0.25)
    # Do not stop or terminate an unknown listener; the owning desktop smoke
    # process closes its own Job on exit/timeout.
    raise RuntimeError("Private fixture ports did not close")


def persisted_state(workspace):
    base = workspace / "private-databases"
    protected = [workspace / ".env", workspace / ".env.native", workspace / ".managed-workspace",
                 base / ".mysql-provisioned", base / ".postgres-provisioned"]
    require(all(path.is_file() for path in protected), "Missing private configuration/provision markers")
    require(not (base / ".mysql-initial-password").exists(), "Bootstrap credential was not cleared")
    require((base / "mysql").is_dir() and (base / "postgres").is_dir(), "Expected managed database data missing")
    # Only in the temporary proof file, not in stdout/CI artifacts. Hashes
    # compare exact config bytes across separate Python processes.
    return {"marker_hashes": [hashlib.sha256(p.read_bytes()).hexdigest() for p in protected],
            "initialization_dirs": sorted(p.name for p in base.iterdir() if p.is_dir() and "-initializing-" in p.name)}


@contextmanager
def checkpoint_db_operations(db, mark):
    # Wrap only fixture invocation boundaries; each real production helper
    # still receives exactly the same arguments and runs normally.
    # @contextmanager returns a contextlib wrapper; its own globals are
    # contextlib's, not the runpy-loaded production helper. Unwrap once,
    # then require the exact callable identities before instrumenting them.
    managed = db.get("managed_databases")
    helper = getattr(getattr(managed, "__wrapped__", None), "__globals__", None)
    names = ("managed_databases", "establish_mysql", "establish_pg", "quiet",
             "wait_owned", "wait_authenticated", "mysql_admin", "pg_admin")
    require(isinstance(helper, dict) and
            all(callable(db.get(name)) and helper.get(name) is db.get(name) for name in names),
            "Managed database checkpoint helper identity refused")
    def wrapped(name, stage):
        original = helper[name]
        def call(*args, **kwargs):
            label = stage(*args, **kwargs) if callable(stage) else stage
            if label:
                mark(label)
            return original(*args, **kwargs)
        return call
    def quiet_stage(args, **kwargs):
        tool = PureWindowsPath(str(args[0])).name.lower()
        if tool == "mysqld.exe" and "--initialize" in args:
            return "mysql-initialize"
        if tool == "initdb.exe":
            return "postgres-initdb"
        return None
    def auth_stage(port, proc, probe, label, timeout=30):
        return {"Private MySQL app database":"mysql-app-readiness",
                "Private PostgreSQL administrator":"postgres-admin-readiness",
                "Private PostgreSQL app database":"postgres-app-readiness"}.get(label)
    with patch.dict(helper, {
        "establish_mysql": wrapped("establish_mysql", "mysql-startup"),
        "establish_pg": wrapped("establish_pg", "postgres-startup"),
        "quiet": wrapped("quiet", quiet_stage),
        "wait_owned": wrapped("wait_owned", lambda port, *a, **k: "mysql-listener" if port == db["MYSQL_PORT"] else "postgres-listener"),
        "wait_authenticated": wrapped("wait_authenticated", auth_stage),
        "mysql_admin": wrapped("mysql_admin", lambda mysql, password, sql=None: "mysql-admin-provision"),
        "pg_admin": wrapped("pg_admin", lambda pg, password, sql, timeout=90: "postgres-provision" if sql != "SELECT 1;" else None),
    }):
        yield


def exercise(root, phase, token):
    previous = None
    def mark(stage):
        nonlocal previous
        if stage != previous:
            token["checkpoint"](root, phase, stage)
            previous = stage
    mark("fixture-preflight")
    repo = Path(__file__).resolve().parents[2]
    db = runpy.run_path(str(repo / "scripts/managed_databases.py"))
    setup = runpy.run_path(str(repo / "scripts/setup.py"))
    mysql = Path(os.environ["NF_MANAGED_MYSQL"]).resolve(strict=True)
    pg = Path(os.environ["NF_MANAGED_POSTGRES"]).resolve(strict=True)
    # The C# parent publishes exact verified vendor paths below this root;
    # refuse a path that could refer to a pre-existing machine installation.
    require(mysql.is_relative_to(root) and pg.is_relative_to(root) and (mysql / "mysqld.exe").is_file() and
            (pg / "postgres.exe").is_file(), "Only the supplied disposable pinned runtime paths may be used")
    # No competing local services are taken over, even on a disposable host.
    require(not any(db["listener_pids"](port) for port in (db["MYSQL_PORT"], db["PG_PORT"])), "Fixture DB ports already occupied")
    workspace = root / "managed-workspace"
    proof = root / (phase + ".json")
    require(not proof.exists(), "A new phase proof is required")
    step = "new-configuration" if phase == "cold" else "retained-configuration"
    mark(step)
    try:
        if phase == "cold":
            # The C# fixture root already grants only the explicit current user,
            # SYSTEM and administrators. Inherit that ACL; Python 3.12.4+ on
            # Windows gives mode=0700 a separate OWNER RIGHTS ACL, which can
            # deny PostgreSQL's restricted token when the runner is elevated.
            workspace.mkdir()
            (workspace / ".managed-workspace").write_text("a" * 64, encoding="ascii")
            require(setup["publish_new_config"](workspace / ".env", setup["new_config"]()))
            native = {
                "NF_NATIVE_MYSQL_URL": "mysql://netfusion2local:" + secrets.token_hex(32) + "@127.0.0.1:33307/netfusion2_frontend",
                "NF_NATIVE_POSTGRES_URL": "postgresql://netfusion2local:" + secrets.token_hex(32) + "@127.0.0.1:35433/netfusion2_backend?schema=public",
            }
            require(setup["publish_new_config"](workspace / ".env.native", native))
        else:
            cold = json.loads((root / "cold.json").read_text(encoding="utf-8"))
            require(cold.get("status") == "PASS" and cold.get("phase") == "cold" and cold.get("ports_closed") is True)
            before = persisted_state(workspace)
            require(before == cold["state"], "Private configuration changed before repeat launch")
            native = db["config"](workspace / ".env.native")
        setup["read_private_config"](workspace / ".env", managed=True)
        my, post = probes(db, mysql, pg, native)
        step = "database-startup"
        mark(step)
        started = time.monotonic()
        with capture_pg_server(root, pg), patch.object(subprocess, "run", intercept_pg_initdb(subprocess.run, root)), checkpoint_db_operations(db, mark), db["managed_databases"](workspace):
            ready_seconds = round(time.monotonic() - started, 3)
            step = "mysql-version"
            mark(step)
            require(my("SELECT VERSION();").startswith("8.4.9"), "Unexpected pinned MySQL version")
            step = "postgres-version"
            mark(step)
            require(post("SHOW server_version;").startswith("17.12"), "Unexpected pinned EDB PostgreSQL version")
            step = "mysql-binding"
            mark(step)
            require(my("SELECT @@port, @@bind_address;") == "33307\t127.0.0.1", "MySQL did not bind only the private local port")
            step = "postgres-binding"
            mark(step)
            require(post("SELECT current_setting('port'), current_setting('listen_addresses');") == "35433|127.0.0.1",
                    "PostgreSQL did not bind only the private local port")
            step = "mysql-identity"
            mark(step)
            require(my("SELECT CURRENT_USER();").startswith("netfusion2local@"), "Unexpected MySQL app identity")
            step = "postgres-identity"
            mark(step)
            require(post("SELECT current_user;") == "netfusion2local", "Unexpected PostgreSQL app identity")
            step = "postgres-role"
            mark(step)
            require(post("SELECT rolsuper, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname=current_user;") == "f|f|f",
                    "PostgreSQL app unexpectedly privileged")
            step = "mysql-grants"
            mark(step)
            grants = my("SHOW GRANTS;").splitlines()
            require(any("netfusion2_frontend" in line for line in grants) and
                    all("*.*" not in line or line.startswith("GRANT USAGE") for line in grants), "MySQL app unexpectedly globally privileged")
            if phase == "cold":
                setup_sql = "CREATE TABLE nf_managed_fixture(v VARCHAR(100) PRIMARY KEY); INSERT INTO nf_managed_fixture VALUES ('" + ROW + "');"
                step = "mysql-insert"
                mark(step)
                my(setup_sql)
                step = "postgres-insert"
                mark(step)
                post(setup_sql)
            # Repeat phase never recreates state: both rows must already exist.
            step = "mysql-row"
            mark(step)
            require(my("SELECT v FROM nf_managed_fixture;") == ROW, "Managed MySQL synthetic row missing or changed")
            step = "postgres-row"
            mark(step)
            require(post("SELECT v FROM nf_managed_fixture;") == ROW, "Managed PostgreSQL synthetic row missing or changed")
            step = "database-stop"
            mark(step)
            stopping = time.monotonic()
        step = "shutdown"
        mark(step)
        wait_closed(db)
        stop_seconds = round(time.monotonic() - stopping, 3)
        step = "integrity"
        mark(step)
        after = persisted_state(workspace)
        require(len(after["initialization_dirs"]) == 2, "Unexpected number of database initializations")
        if phase == "repeat":
            require(after == before, "Repeat startup changed private credentials or initialized new database data")
        with proof.open("x", encoding="utf-8") as output:
            json.dump({"status":"PASS", "phase":phase, "ready_seconds":ready_seconds, "stop_seconds":stop_seconds,
                       "app_queries_verified":True, "ports_closed":True, "nonadmin_job_owned":True,
                       "token_dacl":token["token_dacl_status"](root, phase), "state":after}, output)
        mark("proof-written")
    except Exception as exc:
        # Never print exception text or vendor logs; only fixed phase and type.
        if step in PHASES and not proof.exists():
            with proof.open("x", encoding="utf-8") as output:
                json.dump({"status":"FAIL", "phase":phase, "step":step, "checkpoint_stage":token["last_checkpoint"](root, phase)[1],
                           "token_dacl":token["token_dacl_status"](root, phase), **failure_diagnostic(exc)}, output)
        return 1
    return 0


def main():
    try:
        root = fixture_root()
    except Exception:
        return 1
    phase = sys.argv[2]
    token = None
    try:
        # Python -I excludes script directory from sys.path. Load only the
        # exact sibling test module after hosted/root/START guards.
        token = runpy.run_path(str(Path(__file__).resolve().with_name("managed_db_hosted_token.py")))
        if len(sys.argv) == 6:
            token["await_restricted_start"](root, phase, int(sys.argv[4]), int(sys.argv[5]))
        elif token["current_is_privileged"]():  # also checks current Job
            code = token["run_restricted_fixture"](root, phase, __file__)
            if code:
                return token_failure(root, phase, token["TokenFixtureError"]("child-exit", code), token)
            return 0
        return exercise(root, phase, token)
    except Exception as exc:
        return token_failure(root, phase, exc, token)


if __name__ == "__main__":
    raise SystemExit(main())
