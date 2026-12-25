"""Generate an actual OS-generated benign TCP trace exclusively on an ephemeral test runner's loopback.
No external addresses, packet injection, scanning, DNS, malware or user traffic.
Run only in an authorized disposable environment with tshark and sudo access.
"""
from __future__ import annotations
import socket
import subprocess
import time
from pathlib import Path

def record(out:Path,listeners:list[socket.socket],ports:tuple[int,...]):
    filter_expr=" or ".join(f"tcp port {int(p)}" for p in ports)
    # Scope capture strictly to our two ephemeral loopback TCP listeners.
    with out.open("wb") as dest:
        p=subprocess.Popen(["sudo","-n","tshark","-n","-i","lo","-f",filter_expr,"-a","duration:5","-F","pcap","-w","-"],stdout=dest,stderr=subprocess.PIPE)
        try:
            time.sleep(1.6)
            if p.poll() is not None:
                raise RuntimeError("Loopback capture could not start")
            for listen in listeners:
                with socket.create_connection(("127.0.0.1",listen.getsockname()[1]),timeout=2) as client:
                    peer,_=listen.accept()
                    with peer:
                        client.sendall(b"NetFusion isolated acceptance")
                        assert peer.recv(1024)==b"NetFusion isolated acceptance"
            _,err=p.communicate(timeout=10)
            if p.returncode!=0: raise RuntimeError("Loopback capture failed")
        finally:
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
    if out.stat().st_size<=24: raise RuntimeError("No packets were captured")

def generate(folder:Path):
    listeners=[]
    try:
        for _ in range(2):
            s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.bind(("127.0.0.1",0));s.listen(4);s.settimeout(2);listeners.append(s)
        ports=tuple(s.getsockname()[1] for s in listeners)
        record(folder/"loopback-baseline.pcap",listeners[:1],ports)
        record(folder/"loopback-current.pcap",listeners,ports)
        return ports
    finally:
        for s in listeners:s.close()
