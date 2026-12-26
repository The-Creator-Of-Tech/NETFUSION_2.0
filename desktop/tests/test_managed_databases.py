"""Offline tests of the real managed DB helper policy and startup/shutdown ownership."""
import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch, MagicMock

spec = importlib.util.spec_from_file_location("managed_databases", Path(__file__).resolve().parents[2] / "scripts/managed_databases.py")
db = importlib.util.module_from_spec(spec)
spec.loader.exec_module(db)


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
        with patch.object(db,"owned_listener",return_value=False), patch.object(db,"listener_pids",return_value=[("127.0.0.1:33307",99)]):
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

if __name__ == "__main__":
    unittest.main(verbosity=2)
