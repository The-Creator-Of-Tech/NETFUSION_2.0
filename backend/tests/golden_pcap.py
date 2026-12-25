#!/usr/bin/env python3
"""Generate deterministic, valid offline analyst test PCAPs. No network I/O."""
import hashlib
import ipaddress
import json
import pathlib
import struct
import sys

CLIENT = "10.10.0.10"
SERVER = "10.10.0.20"
DNS = "10.10.0.53"
MAC = {
    CLIENT: bytes.fromhex("020000000010"),
    SERVER: bytes.fromhex("020000000020"),
    DNS: bytes.fromhex("020000000053"),
}
BASE_TIME = 1766664000
CURRENT_TIME = BASE_TIME + 120

def ipv4(value):
    return ipaddress.IPv4Address(value).packed

def checksum(data):
    """RFC 1071 one's-complement checksum."""
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!" + "H" * (len(data)//2), data))
    while s >> 16:
        s = (s & 65535) + (s >> 16)
    return (~s) & 65535

def pheader(src, dst, proto, size):
    return ipv4(src) + ipv4(dst) + struct.pack("!BBH", 0, proto, size)

def ethernet_ipv4(src, dst, protocol, payload, ident):
    ip0 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident,
                      0x4000, 64, protocol, 0, ipv4(src), ipv4(dst))
    ip = ip0[:10] + struct.pack("!H", checksum(ip0)) + ip0[12:]
    frame = MAC[dst] + MAC[src] + struct.pack("!H", 0x0800) + ip + payload
    # Ethernet capture omits FCS; pad short frames to minimum 60 bytes.
    return frame.ljust(60, b"\x00")

def tcp(src, dst, sport, dport, seq, ack, flags, ident):
    segment = struct.pack("!HHIIHHHH", sport, dport, seq, ack,
                          0x5000 | flags, 64240, 0, 0)
    c = checksum(pheader(src, dst, 6, len(segment)) + segment)
    segment = segment[:16] + struct.pack("!H", c) + segment[18:]
    assert checksum(pheader(src,dst,6,len(segment)) + segment) == 0
    return ethernet_ipv4(src,dst,6,segment,ident)

def dns_payload(txid, name, answer=None, nxdomain=False, response=False):
    labels = b"".join(bytes([len(x)]) + x.encode("ascii") for x in name.split(".")) + b"\x00"
    question = labels + struct.pack("!HH", 1, 1)
    if not response:
        return struct.pack("!HHHHHH", txid,0x0100,1,0,0,0) + question
    if nxdomain:
        return struct.pack("!HHHHHH", txid,0x8183,1,0,0,0) + question
    if answer is None:
        raise ValueError("response must include answer or NXDOMAIN")
    resource = b"\xc0\x0c" + struct.pack("!HHIH", 1,1,60,4) + ipv4(answer)
    return struct.pack("!HHHHHH",txid,0x8180,1,1,0,0) + question + resource

def udp(src,dst,sport,dport,payload,ident):
    header = struct.pack("!HHHH",sport,dport,8+len(payload),0)
    c = checksum(pheader(src,dst,17,len(header)+len(payload)) + header + payload)
    segment = header[:6] + struct.pack("!H", c or 65535) + payload
    assert checksum(pheader(src,dst,17,len(segment)) + segment) == 0
    return ethernet_ipv4(src,dst,17,segment,ident)

def frames(current=False):
    result = [
        tcp(CLIENT,SERVER,51000,443,1000,0,0x02,1),
        tcp(SERVER,CLIENT,443,51000,3000,1001,0x12,2),
        tcp(CLIENT,SERVER,51000,443,1001,3001,0x10,3),
        udp(CLIENT,DNS,53001,53,dns_payload(0x1111,"portal.example.test"),4),
        udp(DNS,CLIENT,53,53001,dns_payload(0x1111,"portal.example.test",SERVER,response=True),5),
    ]
    if current:
        result.extend([
            tcp(CLIENT,SERVER,51001,8443,2000,0,0x02,6),
            tcp(SERVER,CLIENT,8443,51001,5000,2001,0x12,7),
            tcp(CLIENT,SERVER,51001,8443,2001,5001,0x10,8),
            udp(CLIENT,DNS,53002,53,dns_payload(0x2222,"updates.example.test"),9),
            udp(DNS,CLIENT,53,53002,dns_payload(0x2222,"updates.example.test","192.0.2.44",response=True),10),
            tcp(CLIENT,SERVER,51002,9443,6000,0,0x02,11),
            udp(CLIENT,DNS,53003,53,dns_payload(0x3333,"missing.example.test"),12),
            udp(DNS,CLIENT,53,53003,dns_payload(0x3333,"missing.example.test",nxdomain=True,response=True),13),
        ])
    return result

def pcap_bytes(packets, start):
    buf = bytearray(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1))
    for i, pkt in enumerate(packets):
        # Capture timestamp in microseconds, increment at a realistic 20ms cadence.
        ts_us = start*1_000_000 + i * 20_000
        buf.extend(struct.pack("<IIII", ts_us//1_000_000,ts_us%1_000_000,len(pkt),len(pkt)))
        buf.extend(pkt)
    return bytes(buf)

def main(out):
    out = pathlib.Path(out); out.mkdir(parents=True,exist_ok=True)
    baseline = pcap_bytes(frames(),BASE_TIME)
    current = pcap_bytes(frames(True),CURRENT_TIME)
    # These are separate negative controls, not part of expected main observations.
    truncated = current[:-3]
    empty = pcap_bytes([],CURRENT_TIME)
    doc = {
        "fixture_version": 1, "synthetic": True, "network_io": False,
        "artifact": {},
        "baseline": {
            "frame_count": 5,
            "handshake_completed": [{"dst_ip":SERVER,"dst_port":443,"frames":[1,2,3]}],
            "dns_resolved": [{"qname":"portal.example.test","answers":[SERVER],"frames":[4,5]}],
        },
        "current": {
            "frame_count": 13,
            "handshake_completed": [{"dst_ip":SERVER,"dst_port":443,"frames":[1,2,3]},
                                   {"dst_ip":SERVER,"dst_port":8443,"frames":[6,7,8]}],
            "dns_resolved": [{"qname":"portal.example.test","answers":[SERVER],"frames":[4,5]},
                             {"qname":"updates.example.test","answers":["192.0.2.44"],"frames":[9,10]}],
            "tcp_attempt_only": [{"dst_ip":SERVER,"dst_port":9443,"frames":[11]}],
            "dns_nxdomain": [{"qname":"missing.example.test","rcode":3,"answers":[],"frames":[12,13]}],
        },
        "comparison_expected": {
            "new_completed_tcp_endpoints":[{"dst_ip":SERVER,"dst_port":8443,"frames":[6,7,8]}],
            "new_resolved_dns_names":[{"qname":"updates.example.test","answers":["192.0.2.44"],"frames":[9,10]}],
            "new_attempt_only":[{"dst_ip":SERVER,"dst_port":9443,"frames":[11]}],
            "new_nxdomain":[{"qname":"missing.example.test","rcode":3,"frames":[12,13]}],
            "unchanged_completed_tcp_endpoints":[{"dst_ip":SERVER,"dst_port":443}],
            "unchanged_resolved_dns_names":["portal.example.test"],
            "must_not_conclude":["remote service is malicious","9443 is an open/confirmed service","DNS NXDOMAIN is resolved","client ephemeral ports are listening services","network is safe or attack-free","443 or 8443 is HTTPS merely due to port"],
        },
        "negative_controls":{"truncated.pcap":"reject structurally truncated capture, not success",
                             "empty.pcap":"reject or explicit no frames (no observations); never silently infer safe"},
        "notes":["TCP handshake alone establishes transport acceptance, not application protocol or identity.",
                 "Every frame is artificial; no traffic transmitted and no third-party telemetry.",
                 "Duplicate baseline/current file import must be deduplicated by SHA-256 or explicitly identical."],
    }
    for name, data in [("baseline.pcap",baseline),("current.pcap",current),
                       ("truncated.pcap",truncated),("empty.pcap",empty)]:
        (out/name).write_bytes(data)
        doc["artifact"][name]={"sha256":hashlib.sha256(data).hexdigest(),"bytes":len(data)}
    (out/"manifest.json").write_text(json.dumps(doc,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(doc["artifact"],indent=2))

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv)>1 else pathlib.Path(__file__).parent)
