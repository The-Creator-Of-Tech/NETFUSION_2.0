"""Actual Npcap loopback fixture, exclusively on an authorized disposable Windows host.

Never installs, modifies or starts a driver. No scanning, external traffic,
third-party interface, privilege escalation or packet injection. Captures only
this process's ephemeral listener ports, with duration and packet bounds.
"""
from __future__ import annotations

import argparse
import os
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path


def checked(args: list[str], timeout: int = 15) -> str:
    ret = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=timeout)
    if ret.returncode:
        raise RuntimeError(f"Required command failed (exit {ret.returncode}): {Path(args[0]).name}")
    return ret.stdout


def decoder() -> tuple[str, str]:
    if os.name != "nt":
        raise SystemExit("Requires an authorized disposable Windows host.")
    tshark = shutil.which("tshark.exe")
    if not tshark:
        raise SystemExit("BLOCKED: official TShark is required.")
    version = checked([tshark, "--version"])
    if not re.search(r"(?im)^TShark[^\n]*\b4\.6\.11\b", version):
        raise SystemExit("BLOCKED: pinned, patched TShark 4.6.11 is required for this acceptance.")
    runtime = re.search(r"\bwith Npcap(?: version)?\s+(\d+)\.(\d+)\b", version, re.IGNORECASE)
    if not runtime:
        raise SystemExit(
            "BLOCKED: TShark does not report usable Npcap. Install Npcap "
            "manually on an authorized, licensed lab host; OEM is required for "
            "unattended installation. No free silent install attempted."
        )
    if int(runtime[1]) != 1 or int(runtime[2]) < 90:
        raise SystemExit("BLOCKED: Npcap 1.90 or later in the supported 1.x family is required.")
    devices = checked([tshark, "-D"])
    matching = re.findall(r"^\s*\d+\.\s+(\\Device\\NPF_Loopback)(?:\s|$)", devices, re.MULTILINE | re.IGNORECASE)
    if len(matching) != 1:
        raise SystemExit("BLOCKED: Npcap loopback interface unavailable; no physical NIC fallback.")
    return tshark, matching[0]


def receive_exact(peer: socket.socket, expected: bytes) -> None:
    peer.settimeout(2)
    data = bytearray()
    while len(data) < len(expected):
        chunk = peer.recv(len(expected) - len(data))
        if not chunk:
            raise RuntimeError("Fixture connection closed early.")
        data.extend(chunk)
    if bytes(data) != expected:
        raise RuntimeError("Local fixture transport failed.")


def record(out: Path, listeners: list[socket.socket], tshark: str, interface: str) -> None:
    ports = [item.getsockname()[1] for item in listeners]
    filter_expr = " or ".join(f"port {port}" for port in ports)
    cap = 64
    capture = [
        tshark, "-n", "-i", interface, "-f",
        f"tcp and src host 127.0.0.1 and dst host 127.0.0.1 and ({filter_expr})",
        "-a", "duration:5", "-c", str(cap), "-F", "pcap", "-w", str(out),
    ]
    # Each source port and payload is created only by this test. Never print
    # packet content or interface lists. Keep captured PCAPs in caller's temp.
    sent: dict[int, tuple[int, bytes]] = {}
    process = subprocess.Popen(capture, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(2)
        if process.poll() is not None:
            raise RuntimeError("Npcap loopback capture did not start.")
        for listener in listeners:
            port = listener.getsockname()[1]
            with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
                peer, _ = listener.accept()
                with peer:
                    source = client.getsockname()[1]
                    message = b"NetFusion isolated fixture " + secrets.token_bytes(32)
                    sent[port] = (source, message)
                    client.sendall(message)
                    receive_exact(peer, message)
        if process.wait(timeout=10) != 0:
            raise RuntimeError("Npcap loopback capture failed.")
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    if not out.is_file() or out.stat().st_size <= 24:
        raise RuntimeError("Npcap emitted no captured packet records.")
    rows = checked([
        tshark, "-n", "-r", str(out), "-T", "fields", "-E", "separator=,",
        "-E", "occurrence=f", "-e", "ip.src", "-e", "ip.dst", "-e", "tcp.srcport",
        "-e", "tcp.dstport", "-e", "tcp.flags.syn", "-e", "tcp.flags.ack",
        "-e", "tcp.seq", "-e", "tcp.payload",
    ]).splitlines()
    if not 1 <= len(rows) <= cap:
        raise RuntimeError("Missing packet data or packet count bound exceeded.")
    syn: set[int] = set()
    syn_ack: set[int] = set()
    reconstructed: dict[int, dict[int, int]] = {port: {} for port in sent}
    for row in rows:
        src, dst, sp, dp, synflag, ackflag, seq, payload = row.strip().split(",")
        sport, dport = int(sp), int(dp)
        if src != "127.0.0.1" or dst != "127.0.0.1":
            raise RuntimeError("Out-of-scope packet was unexpectedly captured.")
        if dport in sent and sent[dport][0] == sport:
            if synflag == "1" and ackflag == "0":
                syn.add(dport)
            if payload:
                for offset, byte in enumerate(bytes.fromhex(payload.replace(":", ""))):
                    key = int(seq) + offset
                    old = reconstructed[dport].setdefault(key, byte)
                    if old != byte:
                        raise RuntimeError("Conflicting TCP retransmission payload.")
        elif sport in sent and sent[sport][0] == dport:
            if synflag == "1" and ackflag == "1":
                syn_ack.add(sport)
            if payload:
                raise RuntimeError("Unexpected server payload.")
        else:
            raise RuntimeError("Unexpected TCP connection in loopback fixture.")
    if syn != set(sent) or syn_ack != set(sent):
        raise RuntimeError("Captured trace lacked the expected local TCP handshakes.")
    # Sequence-keyed reconstruction tolerates split segments and identical retransmits.
    for port, (_, expected) in sent.items():
        received = reconstructed[port]
        if (not received or sorted(received) != list(range(min(received), min(received) + len(expected)))
                or bytes(received[k] for k in sorted(received)) != expected):
            raise RuntimeError("Decoded payload differs from exact synthetic random marker.")
    print(f"PASS actual Npcap loopback, verified exact synthetic payload and handshake ({len(rows)} packets).")


def generate(folder: Path) -> tuple[int, ...]:
    """Create baseline/current captures for authenticated evidence comparison."""
    tshark, interface = decoder()
    listeners = []
    try:
        for _ in range(2):
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(2)
            listeners.append(listener)
        ports = tuple(listener.getsockname()[1] for listener in listeners)
        record(folder / "loopback-baseline.pcap", listeners[:1], tshark, interface)
        record(folder / "loopback-current.pcap", listeners, tshark, interface)
        return ports
    finally:
        for listener in listeners:
            listener.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorized-disposable-host", action="store_true", required=True)
    parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="nf-npcap-loopback-") as temp:
        generate(Path(temp))


if __name__ == "__main__":
    main()
