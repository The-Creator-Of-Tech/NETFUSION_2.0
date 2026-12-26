"""Desktop-owned native startup. Do not invoke directly; the desktop opens a private job first."""
import _thread
import os
from pathlib import Path
import runpy
import subprocess
import sys
import threading

ROOT = Path(__file__).resolve().parent.parent

def control():
    # EOF also means the desktop parent closed. Interrupt main so the existing
    # launcher runs its finally block; the Windows Job is the hard fallback.
    try:
        os.read(sys.stdin.fileno(), 4096)
    finally:
        _thread.interrupt_main()

def main():
    if sys.version_info[:2] != (3, 12):
        raise SystemExit("Desktop startup requires Python 3.12.")
    # No native startup or child processes until the parent has assigned the
    # process to its kill-on-close Job and sent this private stdin handshake.
    handshake = bytearray()
    while len(handshake) < 16:
        char = os.read(sys.stdin.fileno(), 1)
        if not char or char == b"\n":
            break
        handshake.extend(char)
    if handshake.strip() != b"START":
        raise SystemExit("Start from the NetFusion 2.0 desktop application.")
    threading.Thread(target=control, daemon=True).start()
    if not (ROOT / ".env.native").is_file():
        raise SystemExit("Configure dedicated local MySQL and PostgreSQL databases first.")
    # Preserve existing configuration. The upstream setup helper displays the
    # generated password; suppress it in desktop startup output. The operator
    # reads their private credentials locally in .env when required.
    if not (ROOT / ".env").exists():
        subprocess.run([sys.executable, str(ROOT / "scripts/setup.py")],
                       cwd=ROOT, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.chdir(ROOT)
    # Same process, so its services inherit the desktop-owned Windows Job.
    runpy.run_path(str(ROOT / "scripts/start_native.py"), run_name="__main__")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
