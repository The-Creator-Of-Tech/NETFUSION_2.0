"""Actual synthetic packet bytes through the public offline evidence API."""
import hashlib
import json
import struct
from pathlib import Path
import pytest

from fastapi.testclient import TestClient
from services.offline_evidence import EvidenceError, analyze, compare_results
from tests.golden_pcap import main as build_fixture

OWNER="11111111-1111-4111-8111-111111111111"
PROJECT="22222222-2222-4222-8222-222222222222"
TOKEN="test-placeholder-token-offline-only-0123456789"
EXPECTED_SHA=("009b17552bd09854c32028b69d902db7286897f3f1ca91ff3c7792a74ce0d7a3",
              "84a49dca115811172ad4ff184798a28364091243cfa97ba73a0152854ee6ae6f")
EXPECTED_FRAMES={"new_service":[6,7,8],"new_dns_resolution":[9,10],"dns_failure":[12,13],"unanswered_syn":[11]}

@pytest.fixture
def fixture_files(tmp_path):
    out=tmp_path/"fixture"
    build_fixture(out)
    return out

@pytest.fixture
def api(monkeypatch,tmp_path):
    data=tmp_path/"private_state"
    for k,v in {"NETFUSION_DATA_DIR":str(data),"NETFUSION_OWNER_ID":OWNER,
                "NETFUSION_PROJECT_ID":PROJECT,"NETFUSION_SERVICE_TOKEN":TOKEN,
                "NETFUSION_ALLOW_EXTERNAL_AI":"0"}.items():
        monkeypatch.setenv(k,v)
    import main
    headers={"Authorization":"Bearer "+TOKEN,"X-NetFusion-User":OWNER,
             "X-NetFusion-Project":PROJECT,"X-NetFusion-Role":"OWNER"}
    return TestClient(main.app),headers,data

def test_actual_packet_decoder(fixture_files):
    baseline=analyze(fixture_files/"baseline.pcap","baseline.pcap")
    current=analyze(fixture_files/"current.pcap","current.pcap")
    result=compare_results(baseline,current)
    assert (result["baseline"]["sha256"],result["current"]["sha256"])==EXPECTED_SHA
    assert (result["baseline"]["packet_count"],result["current"]["packet_count"])==(5,13)
    assert {f["kind"]:f["evidence"][0]["frame_numbers"] for f in result["findings"]}==EXPECTED_FRAMES
    assert all(f["evidence"][0]["artifact_sha256"]==EXPECTED_SHA[1] for f in result["findings"])
    assert {x["server_port"] for x in result["observations"]["current"]["services"]}=={443,8443}
    assert [x["server_port"] for x in result["observations"]["current"]["pending_syn"]]==[9443]
    assert result["compromised"]=="unknown"
    assert result["current"]["coverage"]["decoded_ip"]==13
    assert result["current"]["coverage"]["malformed"]==0

def _upload(c,h,fixtures,baseline="baseline.pcap",current="current.pcap"):
    return c.post("/evidence/compare",headers=h,files={
        "baseline":(baseline,(fixtures/baseline).read_bytes(),"application/octet-stream"),
        "current":(current,(fixtures/current).read_bytes(),"application/octet-stream")})

def test_compare_api_persists_immutable_data_and_review(api,fixture_files):
    c,h,data=api
    result=_upload(c,h,fixture_files)
    assert result.status_code==200
    j=result.json()
    assert j["current"]["packet_count"]==13
    assert _upload(c,h,fixture_files).json()==j
    cid=j["comparison_id"];fid=j["findings"][0]["id"]
    assert c.get("/evidence/compare/"+cid,headers=h).json()==j
    assert len(c.get("/evidence/comparisons",headers=h).json()["comparisons"])==1
    endpoint=f"/evidence/compare/{cid}/dispositions/{fid}"
    assert c.put(endpoint,headers=h,json={"status":"needs_investigation","note":"review"}).json()["revision"]==1
    assert c.put(endpoint,headers=h,json={"status":"benign","note":"resolved"}).json()["revision"]==2
    review=c.get(f"/evidence/compare/{cid}/dispositions",headers=h).json()["dispositions"][0]
    assert review["status"]=="benign" and review["actor"]==OWNER
    assert c.get("/evidence/compare/"+cid,headers=h).json()==j
    assert len(list(data.glob("evidence/*/artifacts/*.pcap")))==2
    revision_log=next(data.glob("evidence/*/reviews/*.jsonl"))
    rows=[json.loads(line) for line in revision_log.read_text().splitlines()]
    assert [row["revision"] for row in rows]==[1,2]
    assert sha256_file(next(data.glob("evidence/*/artifacts/"+EXPECTED_SHA[0]+".pcap")))==EXPECTED_SHA[0]

def sha256_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def test_denied_scope_and_invalid_evidence(api,fixture_files):
    c,h,data=api
    assert c.get("/evidence/comparisons").status_code==401
    assert _upload(c,h|{"X-NetFusion-Project":"33333333-3333-4333-8333-333333333333"},fixture_files).status_code==403
    assert _upload(c,h|{"X-NetFusion-Role":"VIEWER"},fixture_files).status_code==403
    assert _upload(c,h,fixture_files,"truncated.pcap").status_code==422
    assert _upload(c,h,fixture_files,"empty.pcap").status_code==422
    assert not list(data.glob("evidence/*/artifacts/*.pcap"))
    assert not list(data.glob("evidence/*/staging/*"))

def test_pcapng_decoder_and_truncation(tmp_path,fixture_files):
    # Translate independently generated classic PCAP frames into PCAPNG.
    raw=(fixture_files/"baseline.pcap").read_bytes();offset=24
    def block(kind,payload):
        pad=b"\0"*((-len(payload))%4);size=12+len(payload)+len(pad)
        return struct.pack("<II",kind,size)+payload+pad+struct.pack("<I",size)
    result=block(0x0a0d0d0a,struct.pack("<IHHq",0x1a2b3c4d,1,0,-1))
    result+=block(1,struct.pack("<HHI",1,0,65535))
    while offset<len(raw):
        sec,usec,incl,orig=struct.unpack_from("<IIII",raw,offset);offset+=16
        data=raw[offset:offset+incl];offset+=incl
        tick=sec*1000000+usec
        result+=block(6,struct.pack("<IIIII",0,tick>>32,tick&0xffffffff,incl,orig)+data)
    path=tmp_path/"baseline.pcapng";path.write_bytes(result)
    parsed=analyze(path,path.name)
    assert parsed["artifact"]["packet_count"]==5
    assert parsed["observations"]["services"][0]["frame_numbers"]==[1,2,3]
    path.write_bytes(result[:-2])
    with pytest.raises(EvidenceError): analyze(path,path.name)


def test_artifact_integrity_is_checked_on_read(api,fixture_files):
    c,h,data=api
    j=_upload(c,h,fixture_files).json()
    storage=next(data.glob("evidence/*/artifacts/"+EXPECTED_SHA[0]+".pcap"))
    with storage.open("ab") as f:f.write(b"tamper")
    assert c.get("/evidence/compare/"+j["comparison_id"],headers=h).status_code==409


def test_metadata_and_review_tampering_fail_closed(api,fixture_files):
    c,h,data=api
    result=_upload(c,h,fixture_files).json()
    cid=result["comparison_id"]
    fid=result["findings"][0]["id"]
    compare="/evidence/compare/"+cid
    review=compare+"/dispositions"
    metadata=next(data.glob("evidence/*/comparisons/"+cid+".json"))
    original=metadata.read_bytes()
    edited=json.loads(original)
    edited["findings"][0]["title"]="Invented evidence"
    edited["findings"][0]["evidence"][0]["frame_numbers"]=[1,2,3]
    metadata.write_text(json.dumps(edited))
    assert c.get(compare,headers=h).status_code==409
    assert c.get("/evidence/comparisons",headers=h).status_code==409
    assert _upload(c,h,fixture_files).status_code==409
    metadata.write_bytes(original)
    assert c.get(compare,headers=h).json()==result
    assert c.put(review+"/"+fid,headers=h,json={"status":"needs_investigation","note":"actual review"}).status_code==200
    assert c.put(review+"/"+fid,headers=h,json={"status":"unreviewed","note":"reopen"}).status_code==200
    log=next(data.glob("evidence/*/reviews/"+cid+".jsonl"))
    saved_log=log.read_bytes()
    lines=saved_log.splitlines()
    row=json.loads(lines[0]);row["status"]="benign"
    log.write_bytes(json.dumps(row).encode()+b"\n"+lines[1]+b"\n")
    assert c.get(review,headers=h).status_code==409
    log.write_bytes(lines[0]+b"\n")
    assert c.get(review,headers=h).status_code==409
    assert c.put(review+"/"+fid,headers=h,json={"status":"benign"}).status_code==409
    log.unlink()
    assert c.get(review,headers=h).status_code==409
    log.write_bytes(saved_log)
    assert c.get(review,headers=h).json()["verified_revision_count"]==2
    assert c.get(review,headers=h).json()["dispositions"][0]["status"]=="unreviewed"
    cp=next(data.glob("evidence/*/reviews/"+cid+".checkpoint"))
    saved_cp=cp.read_bytes()
    cp.unlink()
    assert c.get(review,headers=h).status_code==409
    cp.write_bytes(saved_cp)
    assert c.get(review,headers=h).status_code==200


def _pcapng_frames(packets,interfaces,timestamps):
    def block(kind,payload):
        pad=b"\0"*((-len(payload))%4);size=12+len(payload)+len(pad)
        return struct.pack("<II",kind,size)+payload+pad+struct.pack("<I",size)
    result=block(0x0a0d0d0a,struct.pack("<IHHq",0x1a2b3c4d,1,0,-1))
    for _ in range(max(interfaces)+1):
        result+=block(1,struct.pack("<HHI",1,0,65535))
    for data,interface,seconds in zip(packets,interfaces,timestamps):
        tick=int(seconds*1000000)
        result+=block(6,struct.pack("<IIIII",interface,tick>>32,tick&0xffffffff,len(data),len(data))+data)
    return result


def test_pcapng_interface_and_time_scoped_transport(tmp_path):
    from tests.golden_pcap import frames
    packets=frames()
    path=tmp_path/"scope.pcapng"
    path.write_bytes(_pcapng_frames(packets,[0,1,0,0,1],[1,2,3,4,5]))
    result=analyze(path,path.name)
    assert result["observations"]["services"]==[]
    assert result["observations"]["dns"]==[]
    assert result["artifact"]["coverage"]["unmatched_dns_responses"]==1
    assert result["artifact"]["interfaces"]==[{"section":0,"interface":0},{"section":0,"interface":1}]
    path.write_bytes(_pcapng_frames(packets,[0]*5,[1,150,151,160,200]))
    result=analyze(path,path.name)
    assert result["observations"]["services"]==[]
    assert result["observations"]["dns"]==[]
    assert result["artifact"]["time_range_ns"]=={"earliest":"1000000000","latest":"200000000000"}
    path.write_bytes(_pcapng_frames(packets,[0]*5,[1,2,3,4,5]))
    result=analyze(path,path.name)
    assert result["observations"]["services"][0]["frame_numbers"]==[1,2,3]
    assert result["observations"]["dns"][0]["frame_numbers"]==[4,5]


def test_dns_qtype_matching_and_answer_types(tmp_path):
    import dpkt
    from tests.golden_pcap import frames,pcap_bytes,BASE_TIME
    packets=frames()[3:5]
    frame=dpkt.ethernet.Ethernet(packets[1])
    dns=dpkt.dns.DNS(frame.data.data.data)
    dns.qd[0].type=dpkt.dns.DNS_AAAA
    frame.data.data.data=bytes(dns)
    frame.data.data.sum=0
    frame.data.sum=0
    path=tmp_path/"mismatch.pcap"
    path.write_bytes(pcap_bytes([packets[0],bytes(frame)],BASE_TIME))
    result=analyze(path,path.name)
    assert result["observations"]["dns"]==[]
    assert result["artifact"]["coverage"]["unmatched_dns_responses"]==1
    # Make the query match AAAA, but an A record still is not an AAAA answer.
    q=dpkt.ethernet.Ethernet(packets[0])
    d=dpkt.dns.DNS(q.data.data.data)
    d.qd[0].type=dpkt.dns.DNS_AAAA
    q.data.data.data=bytes(d)
    q.data.data.sum=0
    q.data.sum=0
    path.write_bytes(pcap_bytes([bytes(q),bytes(frame)],BASE_TIME))
    result=analyze(path,path.name)
    assert result["observations"]["dns"][0]["status"]=="no_address_response"
    assert result["observations"]["dns"][0]["answers"]==[]

def test_non_object_metadata_returns_integrity_conflict_on_all_paths(api,fixture_files):
    c,h,data=api
    result=_upload(c,h,fixture_files).json()
    cid=result["comparison_id"]
    path=next(data.glob("evidence/*/comparisons/"+cid+".json"))
    original=path.read_bytes()
    try:
        for invalid in (b"[]",b"null",b"123",b'"not an object"'):
            path.write_bytes(invalid)
            for endpoint in ("/evidence/comparisons","/evidence/compare/"+cid):
                assert c.get(endpoint,headers=h).status_code==409
            assert _upload(c,h,fixture_files).status_code==409
    finally:
        path.write_bytes(original)
    assert c.get("/evidence/compare/"+cid,headers=h).json()==result


def _null_frame(ethernet, endian="<"):
    # Unit-only fixture, not a rewriting path in production.
    return struct.pack(endian+"I",2)+ethernet[14:]


def _classic_link_frames(packets, linktype, endian="<"):
    raw=struct.pack(endian+"IHHIIII",0xa1b2c3d4,2,4,0,0,65535,linktype)
    for i,packet in enumerate(packets):
        raw+=struct.pack(endian+"IIII",1700000000+i,0,len(packet),len(packet))+packet
    return raw


def _link_pcapng(packets, interfaces, links, endian="<"):
    def block(kind,payload):
        pad=b"\0"*((-len(payload))%4);size=12+len(payload)+len(pad)
        return struct.pack(endian+"II",kind,size)+payload+pad+struct.pack(endian+"I",size)
    raw=block(0x0a0d0d0a,struct.pack(endian+"IHHq",0x1a2b3c4d,1,0,-1))
    for link in links: raw+=block(1,struct.pack(endian+"HHI",link,0,65535))
    for i,(packet,interface) in enumerate(zip(packets,interfaces)):
        tick=(i+1)*1000000
        raw+=block(6,struct.pack(endian+"IIIII",interface,tick>>32,tick&0xffffffff,len(packet),len(packet))+packet)
    return raw


@pytest.mark.parametrize("endian",["<",">"])
@pytest.mark.parametrize("container",["pcap","pcapng"])
def test_npcap_null_ipv4_metadata_and_raw_hash(tmp_path, endian, container):
    from tests.golden_pcap import frames
    packets=[_null_frame(x,endian) for x in frames()]
    raw=_classic_link_frames(packets,0,endian) if container=="pcap" else _link_pcapng(packets,[0]*len(packets),[0],endian)
    path=tmp_path/("loopback."+container)
    path.write_bytes(raw)
    parsed=analyze(path,path.name)
    assert parsed["artifact"]["sha256"]==hashlib.sha256(raw).hexdigest()
    assert parsed["artifact"]["packet_count"]==5
    assert parsed["artifact"]["interfaces"]==[{"section":0,"interface":0,"link_type":0}]
    assert parsed["observations"]["services"][0]["frame_numbers"]==[1,2,3]
    assert parsed["observations"]["services"][0]["capture_scope"]=={"section":0,"interface":0,"vlan_ids":[],"link_type":0}
    assert parsed["observations"]["dns"][0]["frame_numbers"]==[4,5]
    assert compare_results(parsed,parsed)["engine_version"]=="netfusion-offline-evidence-v4"


def test_null_scope_does_not_merge_ethernet_and_null(tmp_path):
    from tests.golden_pcap import frames
    ep=frames()[:3]
    path=tmp_path/"mixed.pcapng"
    path.write_bytes(_link_pcapng([ep[0],_null_frame(ep[1]),ep[2]],[0,1,0],[1,0]))
    assert analyze(path,path.name)["observations"]["services"]==[]
    eth=tmp_path/"ethernet.pcap";null=tmp_path/"loopback.pcap"
    eth.write_bytes(_classic_link_frames(ep,1));null.write_bytes(_classic_link_frames([_null_frame(x) for x in ep],0))
    before=analyze(eth,eth.name);after=analyze(null,null.name)
    comparison=compare_results(before,after)
    assert comparison["engine_version"]=="netfusion-offline-evidence-v4"
    assert [x["kind"] for x in comparison["findings"]]==["new_service"]
    assert comparison["findings"][0]["details"]["capture_scope"]["link_type"]==0
    v2=compare_results(before,before)
    sha=before["artifact"]["sha256"]
    assert v2["engine_version"]=="netfusion-offline-evidence-v4"
    assert v2["comparison_id"]==hashlib.sha256(f"netfusion-offline-evidence-v4:{sha}:{sha}".encode()).hexdigest()
    assert v2["findings"]==[]


def test_null_unknown_family_mismatch_and_invalid_linktype(tmp_path):
    from tests.golden_pcap import frames
    pkt=frames()[0][14:]
    path=tmp_path/"invalid.pcap"
    path.write_bytes(_classic_link_frames([struct.pack("<I",99)+pkt,struct.pack("<I",24)+pkt,b"\x02\x00"],0))
    result=analyze(path,path.name)
    assert result["artifact"]["coverage"]["unsupported"]==1
    assert result["artifact"]["coverage"]["malformed"]==2
    assert not result["observations"]["services"] and not result["observations"]["pending_syn"]
    for link in (108,147,1<<16):
        path.write_bytes(_classic_link_frames([pkt],link))
        with pytest.raises(EvidenceError):analyze(path,path.name)


def test_npcap_null_ipv6_family_24(tmp_path):
    import dpkt, socket
    af=struct.pack("<I",24)
    ip6=socket.inet_pton(socket.AF_INET6,"::1")
    def pkt(src,dst,seq,ack,flags):
        transport=dpkt.tcp.TCP(sport=src,dport=dst,seq=seq,ack=ack,flags=flags,off=5)
        packet=dpkt.ip6.IP6(src=ip6,dst=ip6,nxt=6,hlim=64,plen=len(transport),data=transport)
        return af+bytes(packet)
    packets=[pkt(50123,12345,10,0,dpkt.tcp.TH_SYN),pkt(12345,50123,20,11,dpkt.tcp.TH_SYN|dpkt.tcp.TH_ACK),pkt(50123,12345,11,21,dpkt.tcp.TH_ACK)]
    path=tmp_path/"v6.pcap";path.write_bytes(_classic_link_frames(packets,0))
    result=analyze(path,path.name)
    assert result["artifact"]["coverage"]["decoded_ip"]==3
    assert result["observations"]["services"][0]["server_ip"]=="::1"
    assert result["observations"]["services"][0]["frame_numbers"]==[1,2,3]


def test_null_api_upload_idempotence_and_review(api,tmp_path):
    from tests.golden_pcap import frames
    c,h,data=api
    out=tmp_path/"null-fixture";out.mkdir()
    pkts=[_null_frame(x) for x in frames()]
    one=_classic_link_frames(pkts[:3],0);two=_classic_link_frames(pkts,0)
    (out/"baseline.pcap").write_bytes(one);(out/"current.pcap").write_bytes(two)
    result=_upload(c,h,out)
    assert result.status_code==200
    body=result.json();assert body["engine_version"]=="netfusion-offline-evidence-v4"
    assert body["integrity"]["scheme"]=="HMAC-SHA256-v1"
    assert body["current"]["sha256"]==hashlib.sha256(two).hexdigest()
    assert _upload(c,h,out).json()==body
    cid=body["comparison_id"];fid=body["findings"][0]["id"]
    assert c.put(f"/evidence/compare/{cid}/dispositions/{fid}",headers=h,json={"status":"needs_investigation","note":"Review Npcap fixture"}).status_code==200
    assert c.get(f"/evidence/compare/{cid}/dispositions",headers=h).json()["dispositions"][0]["status"]=="needs_investigation"
    assert c.get(f"/evidence/compare/{cid}",headers=h).json()==body


def test_historical_signed_comparison_retains_exact_id_and_content(api,fixture_files):
    from api.evidence.compare_router import _seal
    from services.offline_evidence import VERSION
    c,h,data=api
    fresh=_upload(c,h,fixture_files,"baseline.pcap","baseline.pcap").json()
    assert fresh["engine_version"]==VERSION and not fresh["findings"]
    sha=fresh["baseline"]["sha256"]
    old_rows=[]
    for version in ("netfusion-offline-evidence-v2","netfusion-offline-evidence-v3"):
        old_id=hashlib.sha256(f"{version}:{sha}:{sha}".encode()).hexdigest()
        old={k:v for k,v in fresh.items() if k!="integrity"}
        old.update(comparison_id=old_id,engine_version=version)
        old=_seal("comparison:"+old_id,old)
        directory=next(data.glob("evidence/*/comparisons"))
        file=directory/(old_id+".json")
        file.write_text(json.dumps(old,ensure_ascii=False),encoding="utf-8")
        prior=file.read_bytes()
        assert c.get("/evidence/compare/"+old_id,headers=h).json()==old
        old_rows.append((old_id,version,file,prior))
    assert _upload(c,h,fixture_files,"baseline.pcap","baseline.pcap").json()==fresh
    history={row["comparison_id"]:row["engine_version"] for row in c.get("/evidence/comparisons",headers=h).json()["comparisons"]}
    assert history[fresh["comparison_id"]]==VERSION
    for old_id,version,path,prior in old_rows:
        assert history[old_id]==version and path.read_bytes()==prior


def test_v4_does_not_promote_invalid_lengths_to_comparison_findings(tmp_path):
    from tests.test_capture_workbench_api import malformed_fixture
    from tests.golden_pcap import frames,pcap_bytes,BASE_TIME
    # Same valid baseline, followed by deliberately malformed synthetic TCP
    # offsets and UDP lengths. The new decoder must not promote those bytes.
    baseline=tmp_path/"base.pcap";baseline.write_bytes(pcap_bytes(frames(False),BASE_TIME))
    for kind in ("tcp-offset","udp-short","udp-long","ipv4-total"):
        current=tmp_path/"bad.pcap";current.write_bytes(malformed_fixture(kind)[0])
        result=compare_results(analyze(baseline,baseline.name),analyze(current,current.name))
        assert result["engine_version"]=="netfusion-offline-evidence-v4"
        assert not result["findings"]
        assert not any(result["observations"]["current"].values())


def test_unsupported_dns_cannot_skip_observation_budget(tmp_path,monkeypatch):
    from unittest.mock import patch
    from tests import golden_pcap as golden
    from services import offline_evidence as evidence
    monkeypatch.setattr(evidence,"MAX_OBSERVATIONS",2)
    packets=[]
    for index in range(3):
        target=f"10.10.0.{100+index}"
        with patch.dict(golden.MAC,{target:b"\x02\x00\x00\x00\x00\x64"}):
            payload=bytearray(golden.dns_payload(index+1,"example.test"))
            # qtype MX is outside reviewed A/AAAA DNS scope.
            struct.pack_into("!H",payload,len(payload)-4,15)
            packets.append(golden.udp(golden.CLIENT,target,53001,53,bytes(payload),index+1))
    path=tmp_path/"distinct-unsupported-dns.pcap"
    path.write_bytes(golden.pcap_bytes(packets,golden.BASE_TIME))
    with pytest.raises(EvidenceError,match="too many distinct observations"):
        analyze(path,path.name)


def test_pcapng_metadata_and_unreviewed_jumbo_budget(tmp_path):
    from services import offline_evidence as evidence
    from tests.golden_pcap import frames,pcap_bytes,BASE_TIME
    path=tmp_path/"many-interfaces.pcapng"
    path.write_bytes(_link_pcapng([frames()[0]],[0],[1]*(evidence.MAX_PCAPNG_INTERFACES+1)))
    with pytest.raises(EvidenceError,match="interface budget"):
        analyze(path,path.name)
    # Oversized frame never enters the IP extension/header decoder.
    packet=frames()[0].ljust(evidence.MAX_REVIEWED_FRAME_BYTES+1,b"\0")
    path=tmp_path/"jumbo.pcap"
    raw=bytearray(pcap_bytes([packet],BASE_TIME))
    struct.pack_into("<I",raw,16,len(packet)) # declared capture snaplen
    path.write_bytes(raw)
    data=analyze(path,path.name)
    assert data["artifact"]["coverage"]["unsupported"]==1
    assert not any(data["observations"].values())
