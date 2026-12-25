"""Bounded, deterministic capture comparison. Never opens network connections.

Classic PCAP and PCAPNG Ethernet packet records are validated before dpkt
decodes observed IPv4/IPv6, complete TCP handshakes and paired UDP DNS results.
All observations cite the absolute capture frame numbers; no inference of
vulnerabilities, attacker intent, compromise or service absence is made.
"""
from __future__ import annotations
from collections import Counter
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import dpkt

VERSION = "netfusion-offline-evidence-v1"
MAX_FRAMES = 100_000
MAX_OBSERVATIONS = 5_000
MAX_FINDINGS = 2_000

class EvidenceError(ValueError):
    pass

def _exact(f, count: int) -> bytes:
    value = f.read(count)
    if len(value) != count:
        raise EvidenceError("Truncated capture record")
    return value

def frames(path: Path):
    """Yield (absolute frame number, captured bytes, original length)."""
    with path.open("rb") as stream:
        magic = _exact(stream,4)
        if magic == b"\x0a\x0d\x0d\x0a":
            yield from _pcapng(stream,magic)
        else:
            endian = {b"\xd4\xc3\xb2\xa1":"<", b"\x4d\x3c\xb2\xa1":"<",
                      b"\xa1\xb2\xc3\xd4":">", b"\xa1\xb2\x3c\x4d":">"}.get(magic)
            if not endian:
                raise EvidenceError("Unsupported capture format")
            major,minor,_,_,snaplen,network=struct.unpack(endian+"HHIIII",_exact(stream,20))
            if (major,minor)!=(2,4) or snaplen==0 or (network & 0xffff)!=1:
                raise EvidenceError("Only classic PCAP v2.4 Ethernet captures are supported")
            number=0
            while header := stream.read(16):
                if len(header)!=16: raise EvidenceError("Truncated capture packet header")
                _,_,captured,original=struct.unpack(endian+"IIII",header)
                if captured>snaplen or captured>original or captured>24*1024*1024:
                    raise EvidenceError("Invalid packet record length")
                data=_exact(stream,captured)
                number+=1
                if number>MAX_FRAMES: raise EvidenceError("Capture has too many frames for this comparison")
                yield number,data,original

def _pcapng(stream, first_magic):
    block_type_bytes=first_magic
    interfaces=[]
    endian=None
    number=0
    while block_type_bytes:
        if len(block_type_bytes)!=4: raise EvidenceError("Truncated PCAPNG block type")
        length_bytes=_exact(stream,4)
        if block_type_bytes==b"\x0a\x0d\x0d\x0a":
            bom=_exact(stream,4)
            endian={b"\x4d\x3c\x2b\x1a":"<",b"\x1a\x2b\x3c\x4d":">"}.get(bom)
            if not endian: raise EvidenceError("Invalid PCAPNG byte-order marker")
            size=struct.unpack(endian+"I",length_bytes)[0]
            if size<28 or size%4 or size>24*1024*1024: raise EvidenceError("Invalid PCAPNG section length")
            payload=bom+_exact(stream,size-16)
            version=struct.unpack_from(endian+"HH",payload,4)
            if version[0]!=1: raise EvidenceError("Unsupported PCAPNG major version")
            interfaces=[]
            block_type=0x0a0d0d0a
        else:
            if endian is None: raise EvidenceError("PCAPNG lacks section header")
            block_type=struct.unpack(endian+"I",block_type_bytes)[0]
            size=struct.unpack(endian+"I",length_bytes)[0]
            if size<12 or size%4 or size>24*1024*1024: raise EvidenceError("Invalid PCAPNG block length")
            payload=_exact(stream,size-12)
        if struct.unpack(endian+"I",_exact(stream,4))[0]!=size:
            raise EvidenceError("PCAPNG block length mismatch")
        captured_data=None
        if block_type==1:
            if len(payload)<8: raise EvidenceError("Truncated interface description")
            linktype,_,snaplen=struct.unpack_from(endian+"HHI",payload)
            if linktype!=1: raise EvidenceError("Only Ethernet PCAPNG interfaces are supported")
            interfaces.append(snaplen)
        elif block_type==6:
            if len(payload)<20: raise EvidenceError("Truncated enhanced packet")
            interface,_,_,captured,original=struct.unpack_from(endian+"IIIII",payload)
            if interface>=len(interfaces) or captured>original or (interfaces[interface] and captured>interfaces[interface]) or (captured+3)//4*4>len(payload)-20:
                raise EvidenceError("Invalid enhanced packet length/interface")
            captured_data=payload[20:20+captured]
        elif block_type==3:
            if len(payload)<4 or not interfaces: raise EvidenceError("Invalid simple packet")
            original=struct.unpack_from(endian+"I",payload)[0]
            captured=min(original,interfaces[0]) if interfaces[0] else original
            if (captured+3)//4*4!=len(payload)-4:
                raise EvidenceError("Invalid simple packet length")
            captured_data=payload[4:4+captured]
        elif block_type==2:
            raise EvidenceError("Legacy PCAPNG packet blocks are not supported")
        if captured_data is not None:
            number+=1
            if number>MAX_FRAMES: raise EvidenceError("Capture has too many frames for this comparison")
            yield number,captured_data,original
        block_type_bytes=stream.read(4)

def sha256_file(path: Path) -> str:
    digest=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""): digest.update(chunk)
    return digest.hexdigest()

def _addr(raw): return str(ipaddress.ip_address(raw))
def _endpoint(src,sport,dst,dport): return src,int(sport),dst,int(dport)
def _reverse(key): return key[2],key[3],key[0],key[1]
def _service(key): return {"client_ip":key[0],"client_port":key[1],"server_ip":key[2],"server_port":key[3],"protocol":"TCP"}
def _service_key(row): return row["server_ip"],row["server_port"],row["protocol"]

def analyze(path: Path, filename: str):
    # Keep only metadata, not packet payloads.
    coverage=dict.fromkeys(["decoded_ip","non_ip","unsupported","malformed","truncated","fragments"],0)
    states={}
    services={}
    dns_requests={}
    dns_results=[]
    flows=Counter()
    flow_frames={}
    count=0
    for frame_no,buf,original in frames(path):
        count=frame_no
        if len(buf)<original:
            coverage["truncated"]+=1
            continue
        try:
            eth=dpkt.ethernet.Ethernet(buf)
            packet=eth.data
            if isinstance(packet,dpkt.ip.IP):
                if packet.mf or packet.offset:
                    coverage["fragments"]+=1;continue
            elif isinstance(packet,dpkt.ip6.IP6):
                if 44 in getattr(packet,"extension_hdrs",{}):
                    coverage["fragments"]+=1;continue
            else:
                coverage["non_ip"]+=1;continue
            src,dst=_addr(packet.src),_addr(packet.dst)
            coverage["decoded_ip"]+=1
            transport=packet.data
            if not isinstance(transport,(dpkt.tcp.TCP,dpkt.udp.UDP)):
                coverage["unsupported"]+=1;continue
            key=_endpoint(src,transport.sport,dst,transport.dport)
            flow=(src,dst,"TCP" if isinstance(transport,dpkt.tcp.TCP) else "UDP")
            flows[flow]+=1
            flow_frames.setdefault(flow,[frame_no,frame_no])[1]=frame_no
            if isinstance(transport,dpkt.tcp.TCP):
                flags=transport.flags
                syn,ack=bool(flags&dpkt.tcp.TH_SYN),bool(flags&dpkt.tcp.TH_ACK)
                rst=bool(flags&dpkt.tcp.TH_RST)
                reverse=_reverse(key)
                if rst:
                    states.pop(key,None);states.pop(reverse,None)
                    continue
                if syn and not ack:
                    previous=states.get(key)
                    if previous is None or previous["seq"]!=transport.seq:
                        states[key]={"seq":transport.seq,"refs":[frame_no],"server_seq":None}
                elif syn and ack:
                    previous=states.get(reverse)
                    if previous and previous["server_seq"] is None and transport.ack==(previous["seq"]+1)&0xffffffff:
                        previous["refs"].append(frame_no)
                        previous["server_seq"]=transport.seq
                elif ack and not syn:
                    previous=states.get(key)
                    if previous and previous["server_seq"] is not None and transport.ack==(previous["server_seq"]+1)&0xffffffff and transport.seq==(previous["seq"]+1)&0xffffffff:
                        refs=previous["refs"]+[frame_no]
                        record={**_service(key),"frame_numbers":refs}
                        services.setdefault(_service_key(record),record)
                        states.pop(key,None)
            elif transport.sport==53 or transport.dport==53:
                try:
                    dns=dpkt.dns.DNS(transport.data)
                    names=tuple(str(q.name).lower().rstrip(".") for q in dns.qd)
                    if len(names)!=1 or dns.tc:
                        coverage["unsupported"]+=1;continue
                    name=names[0]
                    if not dns.qr and transport.dport==53:
                        dns_requests.setdefault((key,dns.id,name),frame_no)
                    elif dns.qr and transport.sport==53:
                        first=dns_requests.pop((_reverse(key),dns.id,name),None)
                        if first is None: continue
                        # Include only address records whose owner matches the
                        # question or a CNAME chain from it, never unrelated
                        # additional answer-section addresses.
                        linked={name}
                        aliases={str(rr.name).lower().rstrip("."):str(rr.cname).lower().rstrip(".")
                                 for rr in dns.an if rr.type==dpkt.dns.DNS_CNAME}
                        for _ in range(16):
                            discovered={aliases[x] for x in linked if x in aliases}
                            if discovered<=linked: break
                            linked.update(discovered)
                        answers=[]
                        for rr in dns.an:
                            if str(rr.name).lower().rstrip(".") not in linked: continue
                            if rr.type==dpkt.dns.DNS_A: answers.append(_addr(rr.ip))
                            elif rr.type==dpkt.dns.DNS_AAAA: answers.append(_addr(rr.ip6))
                        answers=sorted(set(answers))
                        status="failure" if dns.rcode else ("resolved" if answers else "no_address_response")
                        dns_results.append({"name":name,"status":status,"answers":answers,"rcode":int(dns.rcode),"frame_numbers":[first,frame_no]})
                except (dpkt.UnpackError,ValueError,AttributeError,struct.error):
                    coverage["malformed"]+=1
        except (dpkt.UnpackError,ValueError,AttributeError,struct.error):
            coverage["malformed"]+=1
        if len(states)+len(services)+len(dns_requests)+len(dns_results)+len(flows)>MAX_OBSERVATIONS:
            raise EvidenceError("Capture has too many distinct observations for bounded comparison")
    if not count: raise EvidenceError("Empty capture has no observable evidence")
    pending=[{**_service(key),"frame_numbers":val["refs"]} for key,val in states.items() if val["server_seq"] is None]
    partial_handshakes=sum(1 for val in states.values() if val["server_seq"] is not None)
    coverage["partial_tcp_handshakes"]=partial_handshakes
    coverage["dns_queries_without_observed_response"]=len(dns_requests)
    return {"artifact":{"sha256":sha256_file(path),"filename":filename,"packet_count":count,"coverage":coverage},
            "observations":{"services":list(services.values()),"dns":dns_results,"pending_syn":pending,
                            "flows":[{"source_ip":src,"destination_ip":dst,"protocol":proto,"packets":n,"frame_numbers":list(dict.fromkeys(flow_frames[(src,dst,proto)]))}
                                     for (src,dst,proto),n in flows.most_common(100)]}}

LIMITATIONS=[
    "Observations describe only supplied capture windows; absence of evidence is not evidence of absence.",
    "A completed TCP handshake shows an observed responding endpoint, not a verified application identity, exposure to the internet, vulnerability or compromise.",
    "DNS results are paired observed UDP port 53 requests and responses (A/AAAA answers); encrypted DNS, TCP DNS and unpaired responses are not interpreted.",
    "Only Ethernet IPv4/IPv6 nonfragmented TCP/UDP metadata is considered. Truncated, unsupported and malformed frames are represented in coverage.",
    "Unanswered SYN means no matching SYN/ACK was observed in this capture; it does not prove a port is closed or a device is attacking.",
    "Protocol fields and chronology are untrusted capture evidence; clocks, capture point, packet loss and spoofing can affect interpretation."
]

def compare_results(baseline,current):
    ba,cu=baseline["artifact"],current["artifact"]
    bo,co=baseline["observations"],current["observations"]
    comparison_id=hashlib.sha256(f"{VERSION}:{ba['sha256']}:{cu['sha256']}".encode()).hexdigest()
    findings=[]
    def emit(kind,title,severity,explanation,row):
        payload=json.dumps([comparison_id,kind,row],sort_keys=True,separators=(",",":"))
        finding_id=hashlib.sha256(payload.encode()).hexdigest()
        findings.append({"id":finding_id,"kind":kind,"title":title,"severity":severity,"status":"observed",
                         "explanation":explanation,"details":row,
                         "evidence":[{"artifact_sha256":cu["sha256"],"frame_numbers":row["frame_numbers"],"source":"current"}]})
    old_services={_service_key(row) for row in bo["services"]}
    for row in co["services"]:
        if _service_key(row) not in old_services:
            emit("new_service",f"Newly observed TCP responder {row['server_ip']}:{row['server_port']}","review",
                 "A complete three-way handshake was observed in current capture, but not in the supplied baseline. Verify expected service changes.",row)
    old_dns={(r["name"],tuple(r["answers"])) for r in bo["dns"] if r["status"]=="resolved"}
    unique_dns=set()
    for row in co["dns"]:
        key=(row["name"],row["status"],tuple(row["answers"]),row["rcode"])
        if key in unique_dns: continue
        unique_dns.add(key)
        if row["status"]=="resolved" and (row["name"],tuple(row["answers"])) not in old_dns:
            emit("new_dns_resolution",f"New observed DNS answer: {row['name']}","info","A paired request and response returned address records not observed for this name in baseline.",row)
        elif row["status"]=="failure":
            emit("dns_failure",f"DNS response error: {row['name']}","review","A paired DNS response carried a non-zero response code. Check expected resolution or resolver configuration.",row)
    for row in co["pending_syn"]:
        emit("unanswered_syn",f"No matching SYN/ACK observed: {row['server_ip']}:{row['server_port']}","info","SYN observed without a matching responder in supplied window; this is not a confirmed service.",row)
    if len(findings)>MAX_FINDINGS: raise EvidenceError("Too many comparison findings; use a narrower capture")
    return {"comparison_id":comparison_id,"source":"offline-pcap","engine_version":VERSION,
            "baseline":ba,"current":cu,"findings":findings,
            "observations":{"baseline":bo,"current":co},"limitations":LIMITATIONS,"compromised":"unknown"}
