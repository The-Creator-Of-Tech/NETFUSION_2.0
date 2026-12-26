"""Offline tests of the real managed DB helper policy and startup/shutdown ownership."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch, MagicMock

spec = importlib.util.spec_from_file_location("managed_databases", Path(__file__).resolve().parents[2] / "scripts/managed_databases.py")
db = importlib.util.module_from_spec(spec)
spec.loader.exec_module(db)
config_spec = importlib.util.spec_from_file_location("private_config", Path(__file__).resolve().parents[2] / "scripts/setup.py")
private_config = importlib.util.module_from_spec(config_spec)
config_spec.loader.exec_module(private_config)


class ManagedDatabasePolicy(unittest.TestCase):
    def test_valid_generated_credential(self):
        p = "aB" * 32
        self.assertEqual(db.app_password(f"mysql://netfusion2local:{p}@127.0.0.1:33307/netfusion2_frontend",
                                         "mysql",33307,"netfusion2_frontend"), p)

    def test_disallow_remote_privileged_wrong_database_and_port(self):
        p = "a" * 64
        for url in (f"mysql://root:{p}@127.0.0.1:33307/netfusion2_frontend",
                    f"mysql://netfusion2local:{p}@192.0.2.1:33307/netfusion2_frontend",
                    f"mysql://netfusion2local:{p}@127.0.0.1:3306/netfusion2_frontend",
                    f"mysql://netfusion2local:{p}@127.0.0.1:33307/mysql",
                    "mysql://netfusion2local:bad@127.0.0.1:33307/netfusion2_frontend"):
            with self.subTest(url=url), self.assertRaises(RuntimeError):
                db.app_password(url,"mysql",33307,"netfusion2_frontend")

    def test_owned_loopback_only(self):
        with patch.object(db, "descendants", return_value={10,11}):
            for listeners, expected in [
                ([], False), ([("127.0.0.1:33307",11)], True),
                ([("0.0.0.0:33307",11)], False),
                ([("127.0.0.1:33307",12)], False),
                ([("127.0.0.1:33307",11), ("[::]:33307",11)], False)]:
                with patch.object(db,"listener_pids",return_value=listeners):
                    self.assertEqual(db.owned_listener(33307,10), expected)

    def test_foreign_port_refuses_start(self):
        with patch.object(db,"descendants",return_value={10}), patch.object(db,"listener_pids",return_value=[("127.0.0.1:33307",99)]):
            child=MagicMock(pid=10)
            with self.assertRaises(RuntimeError): db.wait_owned(33307,child)
            child.terminate.assert_not_called()

    def test_never_send_shutdown_to_nonowned_listener(self):
        proc=MagicMock(pid=123)
        with patch.object(db,"owned_listener",return_value=False), patch.object(db,"quiet") as quiet:
            db.stop_mysql(Path("fictional"),proc,"a"*64)
            db.stop_pg(Path("fictional"),Path("fictional"),proc)
            quiet.assert_not_called()

    def test_admin_credentials_only_environment_and_stdin(self):
        password="a"*64
        with patch.object(db,"quiet") as call:
            db.mysql_admin(Path("bin"),password,"SELECT 1;")
            args, kwargs=call.call_args
            self.assertNotIn(password, repr(args))
            self.assertEqual(kwargs["secret_env"], {"MYSQL_PWD": password})
            self.assertEqual(kwargs["input_text"], "SELECT 1;")

    def test_sql_injection_candidate_refused(self):
        for value in ("a' ; DROP DATABASE", "", "YOUR_LOCAL_PASSWORD", "a"*129):
            with self.assertRaises(RuntimeError): db.validated_password(value)


    def test_listener_appears_between_poll_iterations(self):
        child = MagicMock(pid=10)
        child.poll.return_value = None
        # The old implementation consumed both snapshots in one iteration,
        # treating the second (owned) socket as foreign and aborting startup.
        snapshots = [[], [("127.0.0.1:33307", 11)]]
        with patch.object(db, "listener_pids", side_effect=snapshots) as listeners, \
             patch.object(db, "descendants", return_value={10, 11}), patch.object(db.time, "sleep"):
            db.wait_owned(33307, child)
            self.assertEqual(listeners.call_count, 2)
            child.terminate.assert_not_called()

    def test_authenticated_probe_retries_and_checks_ownership(self):
        child = MagicMock(pid=10)
        probe = MagicMock(side_effect=[False, subprocess.TimeoutExpired("fixture", 5), True])
        with patch.object(db, "owned_listener", return_value=True), patch.object(db.time, "sleep"):
            db.wait_authenticated(33307, child, probe, "fixture")
        self.assertEqual(probe.call_count, 3)
        blocked = MagicMock(return_value=True)
        with patch.object(db, "owned_listener", return_value=False):
            with self.assertRaisesRegex(RuntimeError, "listener changed"):
                db.wait_authenticated(33307, child, blocked, "fixture")
        blocked.assert_not_called()
        with patch.object(db, "owned_listener", side_effect=[True, False]):
            with self.assertRaisesRegex(RuntimeError, "listener changed"):
                db.wait_authenticated(33307, child, blocked, "fixture")
        blocked.assert_called_once()

    def test_authenticated_probe_has_bounded_deadline(self):
        child = MagicMock(pid=10)
        probe = MagicMock(return_value=False)
        with patch.object(db, "owned_listener", return_value=True), patch.object(db.time, "sleep"), \
             patch.object(db.time, "monotonic", side_effect=[0, 0, 31]):
            with self.assertRaisesRegex(RuntimeError, "authentication or readiness timed out"):
                db.wait_authenticated(33307, child, probe, "fixture", timeout=30)
        probe.assert_called_once()

    def test_mysql_initial_auth_is_durable_before_database_promotion(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            secret = "synthetic-initial-password"
            proc = MagicMock(pid=10)
            def initialize(args, **kwargs):
                datadir = next(x.split("=",1)[1] for x in args if str(x).startswith("--datadir="))
                logfile = next(x.split("=",1)[1] for x in args if str(x).startswith("--log-error="))
                Path(datadir,"synthetic.fixture").write_text("new initialized database")
                Path(logfile).write_text("temporary password is generated for root@localhost: " + secret + "\n")
            def launch(args):
                self.assertTrue((base / "mysql/synthetic.fixture").exists())
                self.assertEqual((base / ".mysql-initial-password").read_text(), secret)
                return proc
            with patch.object(db,"quiet",side_effect=initialize), patch.object(db,"launch",side_effect=launch), \
                 patch.object(db,"wait_owned"), patch.object(db,"wait_authenticated"), \
                 patch.object(db,"mysql_admin",return_value=MagicMock(returncode=0)):
                self.assertIs(db.establish_mysql(Path("bin"),base,"a"*64,"b"*64),proc)
            self.assertTrue((base / ".mysql-provisioned").exists())
            self.assertFalse((base / ".mysql-initial-password").exists())

    def test_mysql_initial_auth_failure_never_promotes_or_launches_database(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            def initialize(args, **kwargs):
                datadir = next(x.split("=",1)[1] for x in args if str(x).startswith("--datadir="))
                logfile = next(x.split("=",1)[1] for x in args if str(x).startswith("--log-error="))
                Path(datadir,"synthetic.fixture").write_text("new initialized database")
                Path(logfile).write_text("temporary password is generated for root@localhost: fictional\n")
            with patch.object(db,"quiet",side_effect=initialize), patch.object(db,"launch") as launch, \
                 patch.object(db.os,"fsync",side_effect=OSError("synthetic interrupted auth write")):
                with self.assertRaises(OSError):
                    db.establish_mysql(Path("bin"),base,"a"*64,"b"*64)
                launch.assert_not_called()
            self.assertFalse((base / "mysql").exists())
            self.assertFalse((base / ".mysql-initial-password").exists())
            self.assertEqual(len(list(base.glob("mysql-initializing-*/data/synthetic.fixture"))),1)
            self.assertFalse(list(base.glob(".mysql-initial-password.initializing-*")))

    def test_mysql_stale_initial_auth_preserved_and_existing_data_stops_retry(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            target = base / ".mysql-initial-password"
            target.write_text("fictional earlier unpromoted credential")
            db.publish_initial_mysql_auth(base,"fictional new credential")
            self.assertEqual(target.read_text(),"fictional new credential")
            previous = list(base.glob(".mysql-initial-password.previous-*"))
            self.assertEqual(len(previous),1)
            self.assertEqual(previous[0].read_text(),"fictional earlier unpromoted credential")
            (base / "mysql").mkdir()
            evidence = base / "mysql/synthetic.fixture"
            evidence.write_bytes(b"retain fictional private data")
            with self.assertRaisesRegex(RuntimeError,"Existing private MySQL data"):
                db.publish_initial_mysql_auth(base,"must not overwrite")
            self.assertEqual(target.read_text(),"fictional new credential")
            self.assertEqual(evidence.read_bytes(),b"retain fictional private data")
            self.assertEqual(list(base.glob(".mysql-initial-password.previous-*")),previous)

    def test_provisioned_mysql_probes_dedicated_account_before_return(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            (base / "mysql").mkdir()
            (base / ".mysql-provisioned").write_text("1")
            proc = MagicMock(pid=10)
            with patch.object(db, "launch", return_value=proc), patch.object(db, "wait_owned"), \
                 patch.object(db, "mysql_admin") as admin, patch.object(db, "mysql_app_ready", return_value=True) as app, \
                 patch.object(db, "owned_listener", return_value=True):
                self.assertIs(db.establish_mysql(Path("bin"), base, "a"*64, "b"*64), proc)
                admin.assert_not_called()
                app.assert_called_once_with(Path("bin"), "a"*64)
            with patch.object(db, "launch", return_value=proc), patch.object(db, "wait_owned"), \
                 patch.object(db, "wait_authenticated", side_effect=RuntimeError("fixture authentication failed")), \
                 patch.object(db, "stop_mysql") as stop:
                with self.assertRaisesRegex(RuntimeError, "fixture authentication failed"):
                    db.establish_mysql(Path("bin"), base, "a"*64, "b"*64)
                stop.assert_called_once()
                self.assertTrue((base / ".mysql-provisioned").exists())

    def test_provisioned_postgres_probes_admin_and_app_accounts(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            (base / "postgres").mkdir()
            (base / ".postgres-provisioned").write_text("1")
            proc = MagicMock(pid=10)
            with patch.object(db, "launch", return_value=proc), patch.object(db, "wait_owned"), \
                 patch.object(db, "pg_admin_ready", return_value=True) as admin, \
                 patch.object(db, "pg_app_ready", return_value=True) as app, \
                 patch.object(db, "owned_listener", return_value=True):
                self.assertIs(db.establish_pg(Path("bin"), base, "a"*64, "b"*64), proc)
                admin.assert_called_once_with(Path("bin"), "b"*64)
                app.assert_called_once_with(Path("bin"), "a"*64)

    def test_app_probe_argv_uses_dedicated_database_and_short_private_auth(self):
        password = "a"*64
        with patch.object(db, "quiet", return_value=MagicMock(returncode=0)) as call:
            self.assertTrue(db.mysql_app_ready(Path("bin"), password))
            args, kwargs = call.call_args
            self.assertNotIn(password, repr(args))
            self.assertIn("--database=netfusion2_frontend", args[0])
            self.assertIn("--user=netfusion2local", args[0])
            self.assertEqual(kwargs["timeout"], 5)
            self.assertEqual(kwargs["secret_env"], {"MYSQL_PWD": password})
            self.assertTrue(db.pg_app_ready(Path("bin"), password))
            args, kwargs = call.call_args
            self.assertNotIn(password, repr(args))
            self.assertIn("netfusion2_backend", args[0])
            self.assertIn("netfusion2local", args[0])
            self.assertEqual(kwargs["timeout"], 5)
            self.assertEqual(kwargs["secret_env"]["PGPASSWORD"], password)


class PrivateConfigPolicy(unittest.TestCase):
    def test_interrupted_initial_write_does_not_publish_partial_config(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / ".env"
            with patch.object(private_config.os, "fsync", side_effect=OSError("synthetic interrupted write")):
                with self.assertRaises(OSError):
                    private_config.publish_new_config(path, private_config.new_config())
            self.assertFalse(path.exists())
            self.assertEqual(list(path.parent.iterdir()), [])
            config = private_config.new_config()
            self.assertTrue(private_config.publish_new_config(path, config))
            self.assertEqual(private_config.read_private_config(path, managed=True), config)

    def test_existing_partial_or_competing_config_never_overwritten(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / ".env"
            original = b"NETFUSION_PORT=3000\n"
            path.write_bytes(original)
            self.assertFalse(private_config.publish_new_config(path, private_config.new_config()))
            self.assertEqual(path.read_bytes(), original)
            with self.assertRaisesRegex(RuntimeError, "incomplete.*preserved"):
                private_config.read_private_config(path, managed=True)
            self.assertEqual(path.read_bytes(), original)
            path.unlink()
            winner = private_config.new_config()
            promote = private_config._promote_new
            def competing_publish(staged, target):
                target.write_text("".join(f"{k}={v}\n" for k,v in winner.items()))
                promote(staged, target)
            with patch.object(private_config, "_promote_new", side_effect=competing_publish):
                self.assertFalse(private_config.publish_new_config(path, private_config.new_config()))
            self.assertEqual(private_config.read_private_config(path, managed=True), winner)
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_missing_config_with_durable_state_refused_but_prebuilt_cache_allowed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / ".env"
            (root / "runtime/frontend-prepared").mkdir(parents=True)
            private_config.require_new_workspace(path)
            data = root / "runtime/evidence"
            data.mkdir()
            artifact = data / "private.fixture"
            artifact.write_bytes(b"synthetic evidence")
            with self.assertRaisesRegex(RuntimeError, "missing.*existing local data"):
                private_config.require_new_workspace(path)
            self.assertFalse(path.exists())
            self.assertEqual(artifact.read_bytes(), b"synthetic evidence")

if __name__ == "__main__":
    unittest.main(verbosity=2)
