"""Desktop-owned native startup. Do not invoke directly; the desktop opens a private job first."""
import _thread
import os
from pathlib import Path
import runpy
import re
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parent.parent

def control():
    # EOF also means the desktop parent closed. Interrupt main so the existing
    # launcher runs its finally block; the Windows Job is the hard fallback.
    try:
        os.read(sys.stdin.fileno(), 4096)
    finally:
        _thread.interrupt_main()

def native_tshark_path(native_file):
    # Match start_native.py exactly. Explicit configuration is authoritative;
    # never silently use another decoder if the configured executable fails.
    config = dict(x.split("=", 1) for x in native_file.read_text(encoding="utf-8-sig").splitlines()
                  if x.strip() and not x.lstrip().startswith("#") and "=" in x)
    path = (config.get("TSHARK_PATH") or shutil.which("tshark") or
            ("C:/Program Files/Wireshark/tshark.exe" if os.name == "nt" else "tshark"))
    candidate = Path(path)
    # Do not allow network or relative paths, shell script wrappers, or a
    # differently named executable. The operator chooses a trusted vendor install.
    name = "tshark.exe" if os.name == "nt" else "tshark"
    if (not candidate.is_absolute() or str(candidate).startswith(("\\", "//")) or
            candidate.name.lower() != name or not candidate.is_file()):
        raise RuntimeError("A trusted, installed TShark decoder is required.")
    if os.name == "nt":
        import ctypes
        resolved = candidate.resolve(strict=True)
        # Fixed/removable drives only, including the actual reparse target.
        for local in (candidate, resolved):
            if ctypes.windll.kernel32.GetDriveTypeW(str(local.anchor)) not in (2, 3):
                raise RuntimeError("TShark must be on a local drive.")
        if resolved.name.lower() != name:
            raise RuntimeError("Unexpected TShark executable name.")
    return candidate

def supported_tshark_banner(banner):
    # Stable patched lines explicitly accepted in this release. Reject older,
    # prerelease and unknown release branches until reviewed against vendor advisories.
    match = re.match(rb"^TShark \(Wireshark\) (4\.6|5\.0)\.([0-9]{1,3})(?=\s|$)", banner)
    if not match:
        return False
    minimum = 11 if match.group(1) == b"4.6" else 1
    return int(match.group(2)) >= minimum

def validate_tshark(native_file):
    try:
        candidate = native_tshark_path(native_file)
        # The bounded probe reads version metadata only. No capture or
        # packet-driver installation; execute the exact binary, not a shell.
        with tempfile.TemporaryFile(mode="w+b") as output:
            result = subprocess.run([str(candidate), "--version"], cwd=ROOT, check=False,
                                    stdout=output, stderr=subprocess.DEVNULL,
                                    timeout=8, text=False)
            output.seek(0)
            banner = output.read(8193)
        if result.returncode != 0 or len(banner) > 8192 or not supported_tshark_banner(banner):
            raise RuntimeError("TShark version probe did not identify a supported patched release.")
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
        print("NF_DESKTOP:TSHARK_REQUIRED", flush=True)
        raise SystemExit("TShark 4.6.11+ (4.6 series) or 5.0.1+ (5.0 series) is required for offline evidence decoding. Obtain a current supported installer at https://www.wireshark.org/download.html and configure TSHARK_PATH in .env.native.")
    print("NF_DESKTOP:TSHARK_OK", flush=True)

def main():
    if sys.version_info[:2] != (3, 12):
        raise SystemExit("Desktop startup requires Python 3.12.")
    # No native startup or child processes until the parent has assigned the
    # process to its kill-on-close Job and sent this private stdin handshake.
    if os.name == "nt":
        # The private pipe protocol uses bytes, not the current console code
        # page or CRT CR/LF translation.
        import msvcrt
        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
    handshake = bytearray()
    while len(handshake) < 16:
        char = os.read(sys.stdin.fileno(), 1)
        if not char or char == b"\n":
            break
        handshake.extend(char)
    if handshake.strip() != b"START":
        raise SystemExit("Start from the NetFusion 2.0 desktop application.")
    print("NF_DESKTOP:HANDSHAKE_OK", flush=True)
    threading.Thread(target=control, daemon=True).start()
    if not (ROOT / ".env.native").is_file():
        raise SystemExit("Configure dedicated local MySQL and PostgreSQL databases first.")
    validate_tshark(ROOT / ".env.native")
    # Preserve existing configuration. The upstream setup helper displays the
    # generated password; suppress it in desktop startup output. The operator
    # reads their private credentials locally in .env when required.
    if not (ROOT / ".env").exists():
        subprocess.run([sys.executable, str(ROOT / "scripts/setup.py")],
                       cwd=ROOT, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.chdir(ROOT)
    # Same process, so its services inherit the desktop-owned Windows Job.
    print("NF_DESKTOP:RUN_NATIVE", flush=True)
    runpy.run_path(str(ROOT / "scripts/start_native.py"), run_name="__main__")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
