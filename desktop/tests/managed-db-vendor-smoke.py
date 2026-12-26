"""Hosted Windows only, exact vendor runtimes and real managed_databases lifecycle.

The test-only desktop executable acquires the pinned production MySQL and EDB
packages and creates a private disposable root. Each child requires its START
handshake after assignment to the production kill-on-close Windows Job. No
Npcap, no external DB, no capture, no user data or credential output.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import subprocess
import sys
import time


PHASES = {"preflight", "new-configuration", "retained-configuration", "cold-sql", "repeat-sql", "shutdown", "integrity"}
ROW = "NetFusion managed database synthetic acceptance row"


def require(condition, message="Synthetic managed database assertion failed"):
    if not condition:
        raise RuntimeError(message)


def fixture_root():
    require(os.name == "nt" and os.getenv("GITHUB_ACTIONS") == "true" and
            os.getenv("RUNNER_ENVIRONMENT") == "github-hosted" and len(sys.argv) == 3 and
            sys.argv[2] in {"cold", "repeat"}, "Hosted Windows test only")
    root = Path(sys.argv[1]).resolve(strict=True)
    runner = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    require(root.parent == runner and re.fullmatch(r"netfusion-managed-db-[a-f0-9]{32}", root.name) and root.is_dir(),
            "A private hosted fixture root is required")
    # The production desktop wrapper intentionally waits on the same private
    # pipe before the process is permitted to launch local services.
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


def exercise(root, phase):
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
    try:
        if phase == "cold":
            workspace.mkdir(mode=0o700)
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
        step = "cold-sql" if phase == "cold" else "repeat-sql"
        started = time.monotonic()
        with db["managed_databases"](workspace):
            ready_seconds = round(time.monotonic() - started, 3)
            require(my("SELECT VERSION();").startswith("8.4.9"), "Unexpected pinned MySQL version")
            require(post("SHOW server_version;").startswith("17.12"), "Unexpected pinned EDB PostgreSQL version")
            require(my("SELECT @@port, @@bind_address;") == "33307\t127.0.0.1", "MySQL did not bind only the private local port")
            require(post("SELECT current_setting('port'), current_setting('listen_addresses');") == "35433|127.0.0.1",
                    "PostgreSQL did not bind only the private local port")
            require(my("SELECT CURRENT_USER();").startswith("netfusion2local@"), "Unexpected MySQL app identity")
            require(post("SELECT current_user;") == "netfusion2local", "Unexpected PostgreSQL app identity")
            require(post("SELECT rolsuper, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname=current_user;") == "f|f|f",
                    "PostgreSQL app unexpectedly privileged")
            grants = my("SHOW GRANTS;").splitlines()
            require(any("netfusion2_frontend" in line for line in grants) and
                    all("*.*" not in line or line.startswith("GRANT USAGE") for line in grants), "MySQL app unexpectedly globally privileged")
            if phase == "cold":
                setup_sql = "CREATE TABLE nf_managed_fixture(v VARCHAR(100) PRIMARY KEY); INSERT INTO nf_managed_fixture VALUES ('" + ROW + "');"
                my(setup_sql)
                post(setup_sql)
            # Repeat phase never recreates state: both rows must already exist.
            require(my("SELECT v FROM nf_managed_fixture;") == ROW and post("SELECT v FROM nf_managed_fixture;") == ROW,
                    "Managed database synthetic row missing or changed")
            stopping = time.monotonic()
        step = "shutdown"
        wait_closed(db)
        stop_seconds = round(time.monotonic() - stopping, 3)
        step = "integrity"
        after = persisted_state(workspace)
        require(len(after["initialization_dirs"]) == 2, "Unexpected number of database initializations")
        if phase == "repeat":
            require(after == before, "Repeat startup changed private credentials or initialized new database data")
        with proof.open("x", encoding="utf-8") as output:
            json.dump({"status":"PASS", "phase":phase, "ready_seconds":ready_seconds, "stop_seconds":stop_seconds,
                       "app_queries_verified":True, "ports_closed":True, "state":after}, output)
    except Exception as exc:
        # Never print exception text or vendor logs; only fixed phase and type.
        if step in PHASES and not proof.exists():
            with proof.open("x", encoding="utf-8") as output:
                json.dump({"status":"FAIL", "phase":phase, "step":step, "error_type":type(exc).__name__}, output)
        return 1
    return 0


def main():
    try:
        root = fixture_root()
        return exercise(root, sys.argv[2])
    except Exception:
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
