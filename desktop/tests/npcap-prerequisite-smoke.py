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
api = impl["supported_npcap_api_banner"]
iface = impl["has_native_npcap_interface"]
for good in [b"TShark (Wireshark) 4.6.11 (official build)", b"TShark (Wireshark) 5.0.1\n"]:
    assert tshark(good), "supported TShark banner rejected"
for bad in [b"TShark (Wireshark) 4.6.10", b"TShark (Wireshark) 5.0.0", b"TShark (Wireshark) 4.6.11rc1", b"TShark (Wireshark) 4.7.10", b"fake 4.6.11"]:
    assert not tshark(bad), "unsupported TShark banner accepted"
for good in [b"with Npcap version 1.91, based on libpcap", b"Runtime info:\r\n  +Npcap 1.90, libpcap 1.10.7 (64-bit time_t)\r\n"]:
    assert npcap(good), "supported TShark runtime rejected"
    assert not api(good), "TShark text accepted as API"
for good in [b"Npcap version 1.90", b"Npcap version 1.90.0 (stable)"]:
    assert api(good), "supported Npcap API banner rejected"
    assert not npcap(good), "API text accepted as TShark runtime"
for token in [b"1.89", b"1.90rc1", b"2.0", b"1.90.1rc2", b"1.90-dev"]:
    assert not api(b"Npcap version " + token)
    assert not npcap(b"with Npcap version " + token)
    assert not npcap(b"Runtime info:\n  +Npcap " + token + b", libpcap 1.10.7")
assert not npcap(b"Compile-time info:\n  +Npcap 1.90, libpcap 1.10.7")
assert not npcap(b"Runtime info:\n  -Npcap 1.90, libpcap 1.10.7")
assert not api(b"WinPcap version 4.1.3")
for good in [rb"1. \Device\NPF_Loopback (Loopback)", rb"12. \Device\NPF_{01234567-89ab-cdef-0123-456789abcdef} (Ethernet)"]:
    assert iface(good), "native NPF interface rejected"
for bad in [rb"1. sshdump (extcap)", rb"1. \Device\NPF_LoopbackFake", rb"1. \Device\NPF_{------------------------------------}", rb"1. pipe", rb"1. \Device\NPF_{not-a-guid}"]:
    assert not iface(bad), "non-native or malformed interface accepted"
print("PASS production prerequisite parsers: supported patched versions, prerelease/legacy rejection, exact native interfaces. No driver or capture queried.")
