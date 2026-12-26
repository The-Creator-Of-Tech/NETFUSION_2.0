"""Offline unit checks of production Npcap/TShark banner and interface parsing.

No driver queries, device opening, network requests, or installation. The
Windows runtime readiness and real capture gates remain separate.
"""
from pathlib import Path
import runpy

root = Path(__file__).resolve().parents[2]
impl = runpy.run_path(str(root / "scripts" / "start_desktop_native.py"))
tshark = impl["supported_tshark_banner"]
npcap = impl["supported_npcap_banner"]
iface = impl["has_native_npcap_interface"]
for good in [b"TShark (Wireshark) 4.6.11 (official build)", b"TShark (Wireshark) 5.0.1\n"]:
    assert tshark(good), "supported TShark banner rejected"
for bad in [b"TShark (Wireshark) 4.6.10", b"TShark (Wireshark) 5.0.0", b"TShark (Wireshark) 4.6.11rc1", b"TShark (Wireshark) 4.7.10", b"fake 4.6.11"]:
    assert not tshark(bad), "unsupported TShark banner accepted"
for good in [b"Npcap version 1.90", b"with Npcap version 1.91, based on libpcap", b"Npcap version 1.90.0 (stable)"]:
    assert npcap(good), "supported Npcap banner rejected"
for bad in [b"Npcap version 1.89", b"Npcap version 1.90rc1", b"WinPcap version 4.1.3", b"Npcap version 2.0", b"Npcap version 1.90.1rc2"]:
    assert not npcap(bad), "unsupported or prerelease Npcap banner accepted"
for good in [rb"1. \Device\NPF_Loopback (Loopback)", rb"12. \Device\NPF_{01234567-89ab-cdef-0123-456789abcdef} (Ethernet)"]:
    assert iface(good), "native NPF interface rejected"
for bad in [rb"1. sshdump (extcap)", rb"1. \Device\NPF_LoopbackFake", rb"1. \Device\NPF_{------------------------------------}", rb"1. pipe", rb"1. \Device\NPF_{not-a-guid}"]:
    assert not iface(bad), "non-native or malformed interface accepted"
print("PASS production prerequisite parsers: supported patched versions, prerelease/legacy rejection, exact native interfaces. No driver or capture queried.")
