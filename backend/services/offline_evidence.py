"""Bounded, deterministic capture comparison. Never opens network connections.

Classic PCAP and PCAPNG Ethernet and Npcap DLT_NULL packet records are validated before dpkt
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

VERSION = "netfusion-offline-evidence-v4"
# Historical engine labels remain accepted on persisted, signed records. The
# new decoder uses one version for both reviewed link types.
HISTORICAL_VERSIONS = {"netfusion-offline-evidence-v2", "netfusion-offline-evidence-v3"}
LINK_NULL, LINK_ETHERNET = 0, 1
SUPPORTED_LINK_TYPES = {LINK_NULL, LINK_ETHERNET}
MAX_FRAMES = 100_000
MAX_PCAPNG_BLOCKS = 200_000
MAX_PCAPNG_INTERFACES = 256
MAX_PCAPNG_SECTIONS = 256
# Ordinary IPv6 payload + headers; unreviewed jumbo/large offload records
# must not reach dpkt recursive protocol/extension-header decoder.
MAX_REVIEWED_FRAME_BYTES = 65_535 + 256
MAX_OBSERVATIONS = 5_000
MAX_FINDINGS = 2_000
TCP_WINDOW_NS = 120 * 10**9
DNS_WINDOW_NS = 30 * 10**9

class EvidenceError(ValueError):
    pass

def _exact(f, count: int) -> bytes:
    value = f.read(count)
    if len(value) != count:
        raise EvidenceError("Truncated capture record")
    return value

def frames(path: Path):
    """Yield original frame, length, section/interface, timestamp, link type and file byte order."""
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
            linktype=network & 0xffff
            if (major,minor)!=(2,4) or snaplen==0 or linktype not in SUPPORTED_LINK_TYPES or (linktype==LINK_NULL and network>>16):
                raise EvidenceError("Only classic PCAP v2.4 Ethernet or Npcap DLT_NULL captures are supported")
            number=0
            while header := stream.read(16):
                if len(header)!=16: raise EvidenceError("Truncated capture packet header")
                sec,frac,captured,original=struct.unpack(endian+"IIII",header)
                resolution=10**9 if magic in {b"\x4d\x3c\xb2\xa1",b"\xa1\xb2\x3c\x4d"} else 10**6
                if frac>=resolution: raise EvidenceError("Invalid packet timestamp")
                if captured>snaplen or captured>original or captured>24*1024*1024:
                    raise EvidenceError("Invalid packet record length")
                data=_exact(stream,captured)
                number+=1
                if number>MAX_FRAMES: raise EvidenceError("Capture has too many frames for this comparison")
                yield number,data,original,(0,0),sec*10**9+frac*(10**9//resolution),linktype,endian

def _pcapng(stream, first_magic):
    block_type_bytes=first_magic
    interfaces=[]
    endian=None
    number=0
    section=-1
    block_count=0
    while block_type_bytes:
        block_count+=1
        if block_count>MAX_PCAPNG_BLOCKS: raise EvidenceError("PCAPNG block budget exceeded")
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
            section+=1
            if section>=MAX_PCAPNG_SECTIONS: raise EvidenceError("PCAPNG section budget exceeded")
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
        timestamp=None
        interface=0
        if block_type==1:
            if len(payload)<8: raise EvidenceError("Truncated interface description")
            linktype,_,snaplen=struct.unpack_from(endian+"HHI",payload)
            if linktype not in SUPPORTED_LINK_TYPES: raise EvidenceError("Only Ethernet or Npcap DLT_NULL PCAPNG interfaces are supported")
            # if_tsresol (9), if_tsoffset (14) are PCAPNG IDB options.
            resolution=10**6
            offset=0
            cursor=8
            while cursor+4<=len(payload):
                code,optlen=struct.unpack_from(endian+"HH",payload,cursor)
                cursor+=4
                if cursor+(optlen+3)//4*4>len(payload): raise EvidenceError("Invalid PCAPNG interface option")
                value=payload[cursor:cursor+optlen]
                cursor+=(optlen+3)//4*4
                if code==0: break
                if code==9:
                    if optlen!=1: raise EvidenceError("Invalid timestamp resolution")
                    resolution=(2**(value[0]&127)) if value[0]&128 else 10**value[0]
                elif code==14:
                    if optlen!=8: raise EvidenceError("Invalid timestamp offset")
                    offset=struct.unpack(endian+"q",value)[0]
            if len(interfaces)>=MAX_PCAPNG_INTERFACES: raise EvidenceError("PCAPNG interface budget exceeded")
            interfaces.append((snaplen,resolution,offset,linktype))
        elif block_type==6:
            if len(payload)<20: raise EvidenceError("Truncated enhanced packet")
            interface,hi,lo,captured,original=struct.unpack_from(endian+"IIIII",payload)
            if interface>=len(interfaces) or captured>original or (interfaces[interface][0] and captured>interfaces[interface][0]) or (captured+3)//4*4>len(payload)-20:
                raise EvidenceError("Invalid enhanced packet length/interface")
            captured_data=payload[20:20+captured]
            _,resolution,offset,_=interfaces[interface]
            timestamp=((hi<<32)|lo)*10**9//resolution+offset*10**9
        elif block_type==3:
            if len(payload)<4 or not interfaces: raise EvidenceError("Invalid simple packet")
            original=struct.unpack_from(endian+"I",payload)[0]
            captured=min(original,interfaces[0][0]) if interfaces[0][0] else original
            if (captured+3)//4*4!=len(payload)-4:
                raise EvidenceError("Invalid simple packet length")
            captured_data=payload[4:4+captured]
        elif block_type==2:
            raise EvidenceError("Legacy PCAPNG packet blocks are not supported")
        if captured_data is not None:
            number+=1
            if number>MAX_FRAMES: raise EvidenceError("Capture has too many frames for this comparison")
            yield number,captured_data,original,(section,interface),timestamp,interfaces[interface][3],endian
        block_type_bytes=stream.read(4)

def sha256_file(path: Path) -> str:
    digest=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""): digest.update(chunk)
    return digest.hexdigest()

def _addr(raw): return str(ipaddress.ip_address(raw))
def _endpoint(src,sport,dst,dport): return src,int(sport),dst,int(dport)
def _reverse(key): return key[2],key[3],key[0],key[1],key[4]
def _scope_dict(scope):
    result={"section":scope[0],"interface":scope[1],"vlan_ids":list(scope[2])}
    if scope[3] != LINK_ETHERNET: result["link_type"]=scope[3]
    return result
def _service(key): return {"client_ip":key[0],"client_port":key[1],"server_ip":key[2],"server_port":key[3],"protocol":"TCP","capture_scope":_scope_dict(key[4])}
def _row_scope(row):
    scope=row["capture_scope"]
    return scope["section"],scope["interface"],tuple(scope["vlan_ids"]),scope.get("link_type",LINK_ETHERNET)
def _within(start,end,window):
    return start is not None and end is not None and 0<=end-start<=window
def _service_key(row): return row["server_ip"],row["server_port"],row["protocol"],_row_scope(row)

def _validate_ip_packet(packet):
    """Require recorded IP bytes to agree with the declared protocol lengths.

    Capture-record completeness is not IP/transport completeness. In particular,
    dpkt permissively decodes some truncated options and UDP surplus bytes.
    Abstain on ambiguous/offload/jumbo representations rather than invent an
    observed handshake or DNS response from them.
    """
    if isinstance(packet,dpkt.ip.IP):
        header=packet.hl*4
        if packet.v!=4 or header<20 or len(packet.opts)!=header-20 or packet.len!=len(packet) or packet.len<header:
            raise ValueError("Invalid or ambiguous IPv4 length")
    elif isinstance(packet,dpkt.ip6.IP6):
        if packet.v!=6 or packet.plen!=len(packet)-40:
            raise ValueError("Invalid or ambiguous IPv6 length")
    else:
        raise ValueError("Invalid IP packet type")


def _validate_transport(transport):
    if isinstance(transport,dpkt.tcp.TCP):
        header=transport.off*4
        if header<20 or header>len(transport) or len(transport.opts)!=header-20:
            raise ValueError("Invalid TCP header length")
        if transport.flags & dpkt.tcp.TH_SYN and transport.flags & (dpkt.tcp.TH_FIN | dpkt.tcp.TH_RST):
            raise ValueError("Invalid TCP handshake flags")
    elif isinstance(transport,dpkt.udp.UDP):
        # dpkt's UDP unpack keeps all bytes from the enclosing IP payload,
        # even those beyond ulen. Never parse DNS from those surplus bytes.
        # Fail closed on both impossible and ambiguous declared lengths.
        if transport.ulen<8 or transport.ulen!=len(transport):
            raise ValueError("Invalid or ambiguous UDP length")
    else:
        raise ValueError("Truncated or malformed declared TCP/UDP header")

def _null_packet(buf, endian):
    """Decode only Npcap's documented 4-byte host-order AF header (2/24).
    The original frame bytes and absolute frame numbers remain unchanged.
    https://npcap.com/guide/npcap-devguide.html
    """
    if len(buf)<5:
        raise ValueError("Truncated DLT_NULL header")
    family=struct.unpack_from(endian+"I",buf)[0]
    ip=buf[4:]
    if family==2:
        if len(ip)<20 or ip[0]>>4!=4:
            raise ValueError("DLT_NULL IPv4 family/header mismatch")
        ihl=(ip[0]&15)*4
        total=struct.unpack_from("!H",ip,2)[0]
        if ihl<20 or total<ihl or total>len(ip):
            raise ValueError("Invalid DLT_NULL IPv4 length")
        packet=dpkt.ip.IP(ip[:total])
        return packet
    if family==24:
        if len(ip)<40 or ip[0]>>4!=6:
            raise ValueError("DLT_NULL IPv6 family/header mismatch")
        total=40+struct.unpack_from("!H",ip,4)[0]
        if total>len(ip):
            raise ValueError("Invalid DLT_NULL IPv6 length")
        if total==40 and len(ip)>40: return None  # IPv6 jumbograms are not reviewed.
        packet=dpkt.ip6.IP6(ip[:total])
        return packet
    return None  # Unreviewed address family: unsupported, never guessed.

def decode_frame(buf,linktype,endian):
    """Shared reviewed network/transport decode for observations and frame table.

    Returns (packet, vlan_ids, status). Malformed declared IP or TCP/UDP
    lengths raise ValueError, while non-IP, unreviewed encapsulation, fragments
    and unsupported protocols are explicit non-observations.
    """
    if len(buf)>MAX_REVIEWED_FRAME_BYTES:
        return None,(),"unsupported"
    if linktype==LINK_NULL:
        packet=_null_packet(buf,endian)
        if packet is None:
            return None,(),"unsupported"
        vlan_ids=()
    elif linktype==LINK_ETHERNET:
        eth=dpkt.ethernet.Ethernet(buf)
        vlan_ids=tuple(tag.id for tag in getattr(eth,"vlan_tags",[]))
        # dpkt heuristically guesses IP behind MPLS labels; their identities
        # are not represented in the reviewed observation scope. Abstain.
        if getattr(eth,"mpls_labels",[]):
            return None,vlan_ids,"unsupported"
        ether_type=getattr(eth,"_next_type",None) or eth.type
        if ether_type not in {dpkt.ethernet.ETH_TYPE_IP,dpkt.ethernet.ETH_TYPE_IP6}:
            return None,vlan_ids,"non_ip"
        packet=eth.data
        expected=dpkt.ip.IP if ether_type==dpkt.ethernet.ETH_TYPE_IP else dpkt.ip6.IP6
        if not isinstance(packet,expected):
            raise ValueError("Invalid packet for declared Ethernet IP type")
    else:
        return None,(),"unsupported"
    _validate_ip_packet(packet)
    if isinstance(packet,dpkt.ip.IP):
        if packet.mf or packet.offset:
            return packet,vlan_ids,"fragment"
    elif 44 in getattr(packet,"extension_hdrs",{}):
        return packet,vlan_ids,"fragment"
    protocol=getattr(packet,"p",None)
    expected={dpkt.ip.IP_PROTO_TCP:dpkt.tcp.TCP,dpkt.ip.IP_PROTO_UDP:dpkt.udp.UDP}.get(protocol)
    if expected is None:
        return packet,vlan_ids,"unsupported"
    if not isinstance(packet.data,expected):
        raise ValueError("Truncated or malformed declared TCP/UDP header")
    _validate_transport(packet.data)
    return packet,vlan_ids,"decoded"


def analyze(path: Path, filename: str):
    # Keep only metadata, not packet payloads.
    coverage=dict.fromkeys(["decoded_ip","non_ip","unsupported","malformed","truncated","fragments"],0)
    states={}
    services={}
    dns_requests={}
    dns_results=[]
    flows=Counter()
    flow_frames={}
    def check_observation_budget():
        if len(states)+len(services)+len(dns_requests)+len(dns_results)+len(flows)>MAX_OBSERVATIONS:
            raise EvidenceError("Capture has too many distinct observations for bounded comparison")
    count=0
    time_start=time_end=None
    scopes_seen=set()
    coverage["frames_without_timestamp"]=0
    coverage["unmatched_dns_responses"]=0
    for frame_no,buf,original,interface,timestamp,linktype,endian in frames(path):
        count=frame_no
        scopes_seen.add((*interface,linktype))
        if timestamp is None:
            coverage["frames_without_timestamp"]+=1
        else:
            time_start=timestamp if time_start is None else min(time_start,timestamp)
            time_end=timestamp if time_end is None else max(time_end,timestamp)
        if len(buf)<original:
            coverage["truncated"]+=1
            continue
        try:
            packet,vlan_ids,status=decode_frame(buf,linktype,endian)
            if status=="fragment":
                coverage["fragments"]+=1;continue
            if status=="non_ip":
                coverage["non_ip"]+=1;continue
            if packet is not None:
                coverage["decoded_ip"]+=1
            if status!="decoded":
                coverage["unsupported"]+=1;continue
            src,dst=_addr(packet.src),_addr(packet.dst)
            transport=packet.data
            scope=(*interface,vlan_ids,linktype)
            key=(*_endpoint(src,transport.sport,dst,transport.dport),scope)
            flow=(src,dst,"TCP" if isinstance(transport,dpkt.tcp.TCP) else "UDP",scope)
            flows[flow]+=1
            flow_frames.setdefault(flow,[frame_no,frame_no])[1]=frame_no
            # Enforce even when a later unsupported DNS or RST branch continues.
            check_observation_budget()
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
                    if previous is None or previous["seq"]!=transport.seq or not _within(previous["timestamp"],timestamp,TCP_WINDOW_NS):
                        states[key]={"seq":transport.seq,"refs":[frame_no],"server_seq":None,"timestamp":timestamp}
                elif syn and ack:
                    previous=states.get(reverse)
                    if previous and _within(previous["timestamp"],timestamp,TCP_WINDOW_NS) and previous["server_seq"] is None and transport.ack==(previous["seq"]+1)&0xffffffff:
                        previous["refs"].append(frame_no)
                        previous["server_seq"]=transport.seq
                        previous["server_timestamp"]=timestamp
                elif ack and not syn:
                    previous=states.get(key)
                    if previous and _within(previous["timestamp"],timestamp,TCP_WINDOW_NS) and _within(previous.get("server_timestamp"),timestamp,TCP_WINDOW_NS) and previous["server_seq"] is not None and transport.ack==(previous["server_seq"]+1)&0xffffffff and transport.seq==(previous["seq"]+1)&0xffffffff:
                        refs=previous["refs"]+[frame_no]
                        record={**_service(key),"frame_numbers":refs}
                        services.setdefault(_service_key(record),record)
                        states.pop(key,None)
            elif transport.sport==53 or transport.dport==53:
                try:
                    dns=dpkt.dns.DNS(transport.data)
                    if len(dns.qd)!=1 or dns.tc or dns.opcode!=dpkt.dns.DNS_QUERY:
                        coverage["unsupported"]+=1;continue
                    question=dns.qd[0]
                    name=str(question.name).lower().rstrip(".")
                    qtype,qclass=int(question.type),int(question.cls)
                    if qtype not in {dpkt.dns.DNS_A,dpkt.dns.DNS_AAAA} or qclass!=dpkt.dns.DNS_IN:
                        coverage["unsupported"]+=1;continue
                    query_key=(key,dns.id,name,qtype,qclass,int(dns.opcode))
                    if not dns.qr and transport.dport==53:
                        prior=dns_requests.get(query_key)
                        if prior is None or not _within(prior[1],timestamp,DNS_WINDOW_NS):
                            dns_requests[query_key]=(frame_no,timestamp)
                    elif dns.qr and transport.sport==53:
                        query_key=(_reverse(key),dns.id,name,qtype,qclass,int(dns.opcode))
                        prior=dns_requests.get(query_key)
                        if prior is None or not _within(prior[1],timestamp,DNS_WINDOW_NS):
                            coverage["unmatched_dns_responses"]+=1;continue
                        first,_=dns_requests.pop(query_key)
                        # Include only address records whose owner matches the
                        # question or a CNAME chain from it, never unrelated
                        # additional answer-section addresses.
                        linked={name}
                        aliases={str(rr.name).lower().rstrip("."):str(rr.cname).lower().rstrip(".")
                                 for rr in dns.an if rr.type==dpkt.dns.DNS_CNAME and rr.cls==qclass}
                        for _ in range(16):
                            discovered={aliases[x] for x in linked if x in aliases}
                            if discovered<=linked: break
                            linked.update(discovered)
                        answers=[]
                        for rr in dns.an:
                            if str(rr.name).lower().rstrip(".") not in linked or rr.cls!=qclass or rr.type!=qtype: continue
                            if rr.type==dpkt.dns.DNS_A: answers.append(_addr(rr.ip))
                            elif rr.type==dpkt.dns.DNS_AAAA: answers.append(_addr(rr.ip6))
                        answers=sorted(set(answers)) if not dns.rcode else []
                        status="failure" if dns.rcode else ("resolved" if answers else "no_address_response")
                        dns_results.append({"name":name,"qtype":qtype,"qclass":qclass,"capture_scope":_scope_dict(scope),"status":status,"answers":answers,"rcode":int(dns.rcode),"frame_numbers":[first,frame_no]})
                except (dpkt.UnpackError,ValueError,AttributeError,struct.error):
                    coverage["malformed"]+=1
        except EvidenceError:
            raise
        except (dpkt.UnpackError,ValueError,AttributeError,IndexError,TypeError,struct.error):
            coverage["malformed"]+=1
        check_observation_budget()
    if not count: raise EvidenceError("Empty capture has no observable evidence")
    pending=[{**_service(key),"frame_numbers":val["refs"]} for key,val in states.items() if val["server_seq"] is None]
    partial_handshakes=sum(1 for val in states.values() if val["server_seq"] is not None)
    coverage["partial_tcp_handshakes"]=partial_handshakes
    coverage["dns_queries_without_observed_response"]=len(dns_requests)
    return {"artifact":{"sha256":sha256_file(path),"filename":filename,"packet_count":count,"coverage":coverage,"time_range_ns":{"earliest":str(time_start) if time_start is not None else None,"latest":str(time_end) if time_end is not None else None},"interfaces":[{"section":i[0],"interface":i[1],**({"link_type":i[2]} if i[2]!=LINK_ETHERNET else {})} for i in sorted(scopes_seen)]},
            "observations":{"services":list(services.values()),"dns":dns_results,"pending_syn":pending,
                            "flows":[{"source_ip":src,"destination_ip":dst,"protocol":proto,"capture_scope":_scope_dict(scope),"packets":n,"frame_numbers":list(dict.fromkeys(flow_frames[(src,dst,proto,scope)]))}
                                     for (src,dst,proto,scope),n in flows.most_common(100)]}}

LIMITATIONS=[
    "Observations describe only supplied capture windows; absence of evidence is not evidence of absence.",
    "A completed TCP handshake shows an observed responding endpoint, not a verified application identity, exposure to the internet, vulnerability or compromise.",
    "DNS results are paired observed UDP port 53 requests and responses (A/AAAA answers); encrypted DNS, TCP DNS and unpaired responses are not interpreted.",
    "Only Ethernet IPv4/IPv6 nonfragmented TCP/UDP metadata is considered. Truncated, unsupported and malformed frames are represented in coverage.",
    "Unanswered SYN means no matching SYN/ACK was observed in this capture; it does not prove a port is closed or a device is attacking.",
    "TCP and DNS correlations require timestamps within 120/30 seconds respectively and the same section, interface, VLAN and transport endpoints. Capture-local interface IDs are not physical identity; compare equivalent observation points.",
    "Declared IP and TCP/UDP length mismatches, ambiguous UDP surplus bytes, and unreviewed encapsulations are excluded from observations.",
    "Protocol fields and chronology are untrusted capture evidence; clocks, capture point, packet loss and spoofing can affect interpretation."
]

def compare_results(baseline,current):
    ba,cu=baseline["artifact"],current["artifact"]
    bo,co=baseline["observations"],current["observations"]
    has_null=any(i.get("link_type",LINK_ETHERNET)==LINK_NULL for artifact in (ba,cu) for i in artifact["interfaces"])
    engine_version=VERSION
    comparison_id=hashlib.sha256(f"{engine_version}:{ba['sha256']}:{cu['sha256']}".encode()).hexdigest()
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
    old_dns={(r["name"],r["qtype"],r["qclass"],_row_scope(r),tuple(r["answers"])) for r in bo["dns"] if r["status"]=="resolved"}
    unique_dns=set()
    for row in co["dns"]:
        key=(row["name"],row["qtype"],row["qclass"],_row_scope(row),row["status"],tuple(row["answers"]),row["rcode"])
        if key in unique_dns: continue
        unique_dns.add(key)
        if row["status"]=="resolved" and (row["name"],row["qtype"],row["qclass"],_row_scope(row),tuple(row["answers"])) not in old_dns:
            emit("new_dns_resolution",f"New observed DNS answer: {row['name']}","info","A paired request and response returned address records not observed for this name in baseline.",row)
        elif row["status"]=="failure":
            emit("dns_failure",f"DNS response error: {row['name']}","review","A paired DNS response carried a non-zero response code. Check expected resolution or resolver configuration.",row)
    for row in co["pending_syn"]:
        emit("unanswered_syn",f"No matching SYN/ACK observed: {row['server_ip']}:{row['server_port']}","info","SYN observed without a matching responder in supplied window; this is not a confirmed service.",row)
    if len(findings)>MAX_FINDINGS: raise EvidenceError("Too many comparison findings; use a narrower capture")
    limitations=LIMITATIONS if not has_null else [
        line.replace("Only Ethernet IPv4/IPv6", "Only Ethernet or Npcap DLT_NULL IPv4/IPv6")
            .replace("interface, VLAN and transport", "interface, link type, VLAN and transport") for line in LIMITATIONS
    ]+["Npcap DLT_NULL frames use the recorded file byte order and reviewed address families 2 (IPv4) and 24 (IPv6); link type does not establish physical capture identity."]
    return {"comparison_id":comparison_id,"source":"offline-pcap","engine_version":engine_version,
            "baseline":ba,"current":cu,"findings":findings,
            "observations":{"baseline":bo,"current":co},"limitations":limitations,"compromised":"unknown"}
