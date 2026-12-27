"""Disposable fixed synthetic classic-PCAP stdout stream; no network or child execution."""
import socket
import subprocess
import sys
import time
from unittest.mock import patch

from tests import golden_pcap as golden


def loopback_fixture(port=12345):
    ip="127.0.0.1"
    with patch.dict(golden.MAC,{ip:b"\x02\x00\x00\x00\x00\x01"}):
        packets=[golden.tcp(ip,ip,51000,port,1000,0,0x02,1),
                 golden.tcp(ip,ip,port,51000,3000,1001,0x12,2),
                 golden.tcp(ip,ip,51000,port,1001,3001,0x10,3)]
    return golden.pcap_bytes(packets,golden.CURRENT_TIME)


def main():
    if len(sys.argv)!=1:
        raise SystemExit("No arguments accepted")
    def blocked(*args,**kwargs):
        raise OSError("Network and external processes disabled in capture fixture")
    socket.socket.connect=blocked
    socket.socket.connect_ex=blocked
    socket.create_connection=blocked
    socket.getaddrinfo=blocked
    subprocess.Popen=blocked
    sys.stdout.buffer.write(loopback_fixture())
    sys.stdout.buffer.flush()
    # The actual worker must terminate the child on Stop/cancel/budget.
    # Hard exit after 60 seconds prevents an unattended fixture.
    time.sleep(60)


if __name__=="__main__":
    main()
