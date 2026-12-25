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
