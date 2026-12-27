"""Policy and negative startup tests; no live capture, driver install or real Npcap positive."""
from __future__ import annotations
import ast
import contextlib
import importlib.util
import io
import os
import runpy
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[2] / "scripts" / "start_desktop_native.py"
SPEC = importlib.util.spec_from_file_location("netfusion_desktop_wrapper", SOURCE)
wrapper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wrapper)

class PrerequisitePolicyTests(unittest.TestCase):
    def test_private_offline_profile_is_distinct_complete_and_fail_closed(self):
        self.assertEqual(wrapper.desktop_profile(b"START",terminated=True),"live")
        self.assertEqual(wrapper.desktop_profile(b"START_OFFLINE",terminated=True),"offline")
        self.assertEqual(wrapper.desktop_profile(b"START_OFFLINE\r",terminated=True),"offline")
        for value, terminated in ((b"START_OFFLINE",False),(b"START_OFFLINE ",True),(b"UNKNOWN",True),(b"",False)):
            with self.subTest(value=value), self.assertRaises(SystemExit):
                wrapper.desktop_profile(value,terminated=terminated)

    def test_offline_keeps_decoder_check_and_never_runs_npcap_probe(self):
        from types import SimpleNamespace
        fake_os=SimpleNamespace(name="nt",environ=os.environ)
        candidate=Path("fictional-tshark")
        with patch.object(wrapper,"os",fake_os),patch.object(wrapper,"native_tshark_path",return_value=candidate),patch.object(wrapper,"bounded_tool",return_value=b"TShark (Wireshark) 4.6.11\n") as decoder,patch.object(wrapper,"validate_windows_npcap",side_effect=AssertionError("driver probe not allowed in offline profile")),contextlib.redirect_stdout(io.StringIO()) as stdout:
            wrapper.validate_tshark(Path("fictional-native"),profile="offline")
            decoder.assert_called_once()
            self.assertIn("NF_DESKTOP:TSHARK_OK",stdout.getvalue())
        with patch.object(wrapper,"os",fake_os),patch.object(wrapper,"native_tshark_path",return_value=candidate),patch.object(wrapper,"bounded_tool",return_value=b"TShark (Wireshark) 0.1\n"),patch.object(wrapper,"validate_windows_npcap",side_effect=AssertionError("driver probe not allowed in offline profile")),contextlib.redirect_stdout(io.StringIO()),self.assertRaises(SystemExit):
            wrapper.validate_tshark(Path("fictional-native"),profile="offline")

    def test_offline_runtime_policy_overrides_stale_inherited_flags(self):
        policy=runpy.run_path(str(SOURCE.with_name("launch_profile.py")))
        stale={key:"1" for key in policy["OFFLINE_OVERRIDES"]}
        stale["NETFUSION_LAUNCH_PROFILE"]="live"
        result=policy["apply_launch_profile"](stale,"offline")
        self.assertEqual(result["NETFUSION_LAUNCH_PROFILE"],"offline")
        self.assertTrue(all(result[key]==value for key,value in policy["OFFLINE_OVERRIDES"].items()))
        self.assertEqual(stale["NETFUSION_ENABLE_BOUNDED_CAPTURE"],"1")
        self.assertEqual(policy["apply_launch_profile"](stale,"live"),stale)
        with self.assertRaises(SystemExit):
            policy["apply_launch_profile"](stale,"unknown")

    def test_npcap_reviewed_stable_branch(self):
        for token, expected in (
            ("1.89", False), ("1.90", True), ("1.91", True), ("1.90.1", True),
            ("1.90rc1", False), ("1.90-dev", False), ("1.90.1rc2", False),
            ("1.90.1.2", False), ("1.90.", False), ("2.0", False),
        ):
            with self.subTest(token=token):
                old = f"with Npcap version {token}, based on libpcap".encode()
                modern = f"TShark (Wireshark) 4.6.11\r\nRuntime info:\r\n  +Npcap {token}, libpcap 1.10.7 (64-bit time_t)\r\n".encode()
                api = f"Npcap version {token}, based on libpcap".encode()
                self.assertEqual(wrapper.supported_npcap_banner(old), expected)
                self.assertEqual(wrapper.supported_npcap_banner(modern), expected)
                self.assertEqual(wrapper.supported_npcap_api_banner(api), expected)
                self.assertFalse(wrapper.supported_npcap_api_banner(modern))
                self.assertFalse(wrapper.supported_npcap_api_banner(old))
                self.assertFalse(wrapper.supported_npcap_banner(api))
        for invalid in (
            b"WinPcap version 4.1.3", b"without Npcap or WinPcap",
            b"Compile-time info:\n  +Npcap 1.90, libpcap 1.10.7\n",
            b"Runtime info:\n  -Npcap 1.90, libpcap 1.10.7\n",
            b"Runtime info:\n  +Npcap 1.90, libpcap 1.10.7\n  +Npcap 1.89, libpcap 1.10.7\n",
            b"notes with Npcap version 1.90",
        ):
            self.assertFalse(wrapper.supported_npcap_banner(invalid))
            self.assertFalse(wrapper.supported_npcap_api_banner(invalid))

    def test_loopback_tcp_flag_formats(self):
        fixture = runpy.run_path(str(Path(__file__).with_name("windows-npcap-loopback.py")))
        flag = fixture["tcp_flag"]
        for value in ("1", "True"):
            self.assertTrue(flag(value))
        for value in ("0", "False"):
            self.assertFalse(flag(value))
        for value in ("", "yes", "2", "true", "False,True"):
            with self.assertRaises(RuntimeError):
                flag(value)

    def test_interface_parser_native_only(self):
        self.assertTrue(wrapper.has_native_npcap_interface(rb"1. \Device\NPF_Loopback (Loopback)"))
        self.assertTrue(wrapper.has_native_npcap_interface(rb"1. \Device\NPF_{A3940B42-C4FC-408A-992A-4950283AFE0D} (Fixture)"))
        self.assertFalse(wrapper.has_native_npcap_interface(rb"1. \Device\NPF_{------------------------------------}"))
        self.assertFalse(wrapper.has_native_npcap_interface(rb"1. \Device\NPF_Loopback_fake"))
        self.assertFalse(wrapper.has_native_npcap_interface(b"1. sshdump (remote capture)"))
        self.assertFalse(wrapper.has_native_npcap_interface(b"1. etwdump"))

    def test_readiness_requires_actual_api_and_tshark_banner_and_native_interface(self):
        candidate = Path("synthetic-tshark")
        supported = b"TShark (Wireshark) 4.6.11\r\nRuntime info:\r\n  +Npcap 1.90, libpcap 1.10.7 (64-bit time_t)\r\n"
        cases = [
            (1, supported, rb"1. \Device\NPF_Loopback", False),
            (0, b"without Npcap", rb"1. \Device\NPF_Loopback", False),
            (0, supported, b"1. sshdump", False),
            (0, supported, rb"1. \Device\NPF_Loopback", True),
        ]
        for code, banner, interfaces, expected in cases:
            with self.subTest(api_exit=code, expected=expected):
                # Synthetic orchestration only: neither executable nor driver
                # runs here; the installed-driver positive is a separate gate.
                with patch.object(wrapper.subprocess, "run", return_value=subprocess.CompletedProcess([], code)) as api, \
                     patch.object(wrapper, "bounded_tool", return_value=interfaces) as tshark:
                    if expected:
                        wrapper.validate_windows_npcap(candidate, banner, {})
                        tshark.assert_called_once_with(candidate, ["-n", "-D"], {}, timeout=10, limit=65536)
                    else:
                        with self.assertRaises(RuntimeError):
                            wrapper.validate_windows_npcap(candidate, banner, {})
                        if code != 0 or not wrapper.supported_npcap_banner(banner):
                            tshark.assert_not_called()
                    args = api.call_args.args[0]
                    self.assertEqual(args[-1], "--npcap-api-check")
                    self.assertEqual(args[1:3], ["-I", "-B"], "Isolated Python ignores PYTHONDONTWRITEBYTECODE; -B is required")
                    self.assertEqual(api.call_args.kwargs["timeout"], 10)

    def test_isolated_python_bytecode_is_disabled(self):
        # An actual isolated interpreter ignores the environment variable.
        # Confirm the production flag combination prevents writes into a
        # private runtime-like library tree (no native driver is invoked).
        with tempfile.TemporaryDirectory(prefix="netfusion-bytecode-fixture-") as tmp:
            base = Path(tmp)
            (base / "nf_runtime_fixture.py").write_text("VALUE = 42\n", encoding="ascii")
            command = [sys.executable, "-I", "-B", "-c",
                       "import sys; sys.path.insert(0, sys.argv[1]); import nf_runtime_fixture; assert nf_runtime_fixture.VALUE == 42",
                       str(base)]
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="0")
            result = subprocess.run(command, env=env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((base / "__pycache__").exists())

    def test_native_subprocesses_never_inherit_desktop_control_stdin(self):
        native = SOURCE.with_name("start_native.py")
        for path in (SOURCE, native):
            calls = [node for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
                     if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                     and isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess"
                     and node.func.attr in ("run", "Popen", "check_output")]
            self.assertGreater(len(calls), 0)
            for call in calls:
                with self.subTest(file=path.name, line=call.lineno):
                    self.assertTrue(any(kw.arg == "stdin" and isinstance(kw.value, ast.Attribute)
                                        and isinstance(kw.value.value, ast.Name)
                                        and kw.value.value.id == "subprocess" and kw.value.attr == "DEVNULL"
                                        for kw in call.keywords))

    @unittest.skipUnless(os.name == "nt", "Windows synchronous control pipe regression")
    def test_first_run_setup_with_blocked_private_control_pipe(self):
        # Keep the private pipe open and blocked in a reader thread. The exact
        # production configuration helper must still execute its child with EOF
        # stdin. No real database or capture and no credentials are produced.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scripts = root / "scripts"
            scripts.mkdir()
            shutil.copyfile(SOURCE, scripts / SOURCE.name)
            (scripts / "setup.py").write_text(
                "import sys, pathlib\nassert sys.stdin.read() == ''\n"
                "pathlib.Path('.env').write_text('synthetic-test-only')\n", encoding="utf-8")
            code = (
                "import os, sys, runpy, threading, msvcrt, time\n"
                "msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)\n"
                "threading.Thread(target=lambda: os.read(sys.stdin.fileno(),4096), daemon=True).start()\n"
                "time.sleep(0.1)\n"
                "mod = runpy.run_path(sys.argv[1])\n"
                "mod['initialize_private_config']()\n"
            )
            with subprocess.Popen([sys.executable, "-I", "-c", code, str(scripts / SOURCE.name)],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  cwd=root) as child:
                try:
                    self.assertEqual(child.wait(timeout=40), 0)
                    self.assertEqual((root / ".env").read_text(encoding="utf-8"), "synthetic-test-only")
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=5)

    def test_missing_decoder_refuses_native_start_without_state_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scripts = root / "scripts"
            scripts.mkdir()
            shutil.copyfile(SOURCE, scripts / SOURCE.name)
            missing = root / ("tshark.exe" if os.name == "nt" else "tshark")
            (root / ".env.native").write_text(f"TSHARK_PATH={missing}\n")
            (scripts / "setup.py").write_text("raise AssertionError('setup must not run')")
            (scripts / "start_native.py").write_text("raise AssertionError('native must not run')")
            # Hold the private control pipe open, as the desktop does. EOF
            # deliberately cancels startup, not a failed decoder check.
            with subprocess.Popen([sys.executable, "-I", "-u", str(scripts / SOURCE.name)],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  cwd=root) as child:
                try:
                    child.stdin.write(b"START\r\n")
                    child.stdin.flush()
                    self.assertNotEqual(child.wait(timeout=5), 0)
                    self.assertEqual(child.stdout.read().splitlines(),
                                     [b"NF_DESKTOP:HANDSHAKE_OK", b"NF_DESKTOP:TSHARK_REQUIRED"])
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=2)
            self.assertFalse((root / ".env").exists())

    @unittest.skipIf(os.name == "nt", "Windows driver can be present; never simulate actual runtime result")
    def test_nonwindows_has_no_npcap_api_but_desktop_decoder_probe_remains_supported(self):
        self.assertFalse(wrapper.probe_npcap_api())
        # Exercise the control-flow branch without a Windows API call. This
        # confirms policy routing only, not a real TShark positive.
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / ".env.native"
            config.write_text("TSHARK_PATH=synthetic")
            with patch.object(wrapper, "native_tshark_path", return_value=Path("synthetic")), \
                 patch.object(wrapper, "bounded_tool", return_value=b"TShark (Wireshark) 4.6.11"), \
                 patch.object(wrapper, "validate_windows_npcap") as driver, contextlib.redirect_stdout(io.StringIO()):
                wrapper.validate_tshark(config)
                driver.assert_not_called()

if __name__ == "__main__":
    unittest.main()
