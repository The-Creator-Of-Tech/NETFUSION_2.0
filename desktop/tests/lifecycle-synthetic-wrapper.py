"""TEST ONLY: model just the private-pipe handshake and owned child lifetime.

Never called by application startup or included in the production executable. This exists so Windows
Job supervision can be tested on a hosted runner without licensing/installing
Npcap. Actual production wrapper readiness and mandatory driver gate are
separate; this file is not proof of prerequisite readiness or application E2E.
"""
from __future__ import annotations
import _thread
import os
from pathlib import Path
import runpy
import sys
import threading

ROOT = Path(__file__).resolve().parent.parent


def control():
    try:
        os.read(sys.stdin.fileno(), 4096)
    finally:
        _thread.interrupt_main()


def main():
    if os.name != "nt" or sys.version_info[:2] != (3, 12):
        raise SystemExit("Synthetic Windows fixture needs Python 3.12")
    import msvcrt
    msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
    start = bytearray()
    while len(start) < 16:
        char = os.read(sys.stdin.fileno(), 1)
        if not char or char == b"\n":
            break
        start.extend(char)
    if start.strip() != b"START":
        raise SystemExit("Synthetic fixture requires a private lifecycle handshake")
    threading.Thread(target=control, daemon=True).start()
    os.chdir(ROOT)
    # No real NetFusion native startup. Only the fictional local listener
    # fixture copied here by LifecycleSmoke is allowed in this test workspace.
    runpy.run_path(str(ROOT / "scripts/start_native.py"), run_name="__main__")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
