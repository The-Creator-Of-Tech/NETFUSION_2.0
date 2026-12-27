"""Real single-PCAP bytes, scoped project API and bounded capture manager checks."""
from __future__ import annotations

import hashlib
import io
import subprocess
import sys
from types import SimpleNamespace
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import threading
import time

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from api.evidence.capture_workbench_router import router
from core.access import install_boundary
from services import bounded_live_capture as live
from services import capture_workbench as store
from services.offline_evidence import EvidenceError
from tests import golden_pcap as golden
from tests.capture_stream_probe import loopback_fixture

OWNER = "11111111-1111-4111-8111-111111111111"
PROJECT = "22222222-2222-4222-8222-222222222222"
OTHER = "33333333-3333-4333-8333-333333333333"
TOKEN = "synthetic-capture-workbench-token-0123456789"
PREFIX = "/capture-workbench"
REAL_POPEN=subprocess.Popen


def app():
    a = FastAPI()
    install_boundary(a)
    a.include_router(router)
    return a


@pytest.fixture
def setup(monkeypatch, tmp_path):
    root = tmp_path / "private_data"
    for k, v in {"NETFUSION_DATA_DIR": str(root), "NETFUSION_OWNER_ID": OWNER,
                 "NETFUSION_PROJECT_ID": PROJECT, "NETFUSION_SERVICE_TOKEN": TOKEN,
                 "NETFUSION_EVIDENCE_KEY": "synthetic-evidence-key-0123456789012345",
                 "NETFUSION_ENABLE_BOUNDED_CAPTURE": "0"}.items():
        monkeypatch.setenv(k, v)
    for k in ("NETFUSION_CAPTURE_INTERFACES", "NETFUSION_CAPTURE_CIDRS","NETFUSION_CAPTURE_SENSOR_INTERFACES"):
        monkeypatch.delenv(k, raising=False)
    h = {"Authorization": "Bearer " + TOKEN, "X-NetFusion-User": OWNER,
         "X-NetFusion-Project": PROJECT, "X-NetFusion-Role": "OWNER"}
    with TestClient(app()) as client:
        yield client, h, root
    live.shutdown_live()


def raw(current=True):
    return golden.pcap_bytes(golden.frames(current), golden.CURRENT_TIME)


def upload(client, headers, content=None, **fields):
    return client.post(PREFIX + "/import", headers=headers, files={
        "file": ("fixture.pcap", raw() if content is None else content, "application/octet-stream")
    }, data={"authorized": "true"} | fields)


def test_real_golden_capture_and_reopen(setup):
    c, h, root = setup
    body = raw()
    response = upload(c, h, body)
    assert response.status_code == 200, response.text
    record = response.json()
    digest = hashlib.sha256(body).hexdigest()
    assert record["capture_id"] == record["artifact"]["sha256"] == digest
    assert record["artifact"]["packet_count"] == 13
    assert record["artifact"]["byte_size"] == len(body)
    assert record["artifact"]["coverage"]["decoded_ip"] == 13
    assert record["source"] == "offline-upload"
    assert record["compromised"] == "unknown"
    assert sorted(row["server_port"] for row in record["observations"]["services"]) == [443, 8443]
    assert upload(c, h, body).json() == record
    assert c.get(PREFIX + "/captures", headers=h).json()["total"] == 1
    detail = PREFIX + "/captures/" + digest
    assert c.get(detail, headers=h).json() == record
    table = c.get(detail + "/frames?offset=5&limit=4", headers=h).json()
    assert table["total"] == 13
    assert [r["frame_number"] for r in table["frames"]] == [6,7,8,9]
    assert table["frames"][0]["destination_port"] == 8443
    assert table["frames"][-1]["protocol"] == "UDP"
    assert all(r["status"] == "decoded" and "payload" not in r for r in table["frames"])
    t = c.get(detail + "/traffic", headers=h).json()
    assert t["capture_id"] == digest and t["flow_packets_shown"] == 13
    assert t["compromised"] == "unknown"
    assert next(r for r in t["observations"]["services"] if r["server_port"] == 8443)["frame_numbers"] == [6,7,8]
    assert t["observations"]["pending_syn"][0]["server_port"] == 9443
    assert t["observations"]["pending_syn"][0]["frame_numbers"] == [11]
    assert next(r for r in t["observations"]["dns"] if r["status"] == "failure")["frame_numbers"] == [12,13]
    download = c.get(detail + "/download", headers=h)
    assert download.content == body and download.headers["content-disposition"].startswith("attachment;")
    # A new application/client sees the actual disk-backed record unchanged.
    with TestClient(app()) as reopened:
        assert reopened.get(detail, headers=h).json() == record
        assert reopened.get(detail + "/download", headers=h).content == body
    assert len(list(root.glob("capture_workbench/*/artifacts/*.pcap"))) == 1



def test_original_pcapng_and_npcap_null_formats(setup):
    c,h,_=setup
    classic=raw(False)
    def block(kind,payload):
        pad=b"\x00"*((-len(payload))%4);size=12+len(payload)+len(pad)
        return struct.pack("<II",kind,size)+payload+pad+struct.pack("<I",size)
    ng=block(0x0a0d0d0a,struct.pack("<IHHq",0x1a2b3c4d,1,0,-1))+block(1,struct.pack("<HHI",1,0,65535))
    cursor=24
    null=bytearray(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,0))
    while cursor<len(classic):
        sec,usec,captured,original=struct.unpack_from("<IIII",classic,cursor);cursor+=16
        pkt=classic[cursor:cursor+captured];cursor+=captured
        tick=sec*1000000+usec
        ng+=block(6,struct.pack("<IIIII",0,tick>>32,tick&0xffffffff,captured,original)+pkt)
        # Conversion of the independent synthetic Ethernet IP payload to
        # classic DLT_NULL, preserving actual network/transport bytes.
        size=struct.unpack_from("!H",pkt,16)[0]
        null_packet=struct.pack("<I",2)+pkt[14:14+size]
        null.extend(struct.pack("<IIII",sec,usec,len(null_packet),len(null_packet))+null_packet)
    for content,kind,link in ((ng,"pcapng",1),(bytes(null),"pcap",0)):
        response=upload(c,h,content)
        assert response.status_code==200,response.text
        record=response.json()
        assert record["artifact"]["packet_count"]==5 and record["artifact"]["format"]==kind
        assert record["artifact"]["sha256"]==hashlib.sha256(content).hexdigest()
        endpoint=PREFIX+"/captures/"+record["capture_id"]
        frame_set=c.get(endpoint+"/frames",headers=h).json()
        assert all(row["link_type"]==link and row["status"]=="decoded" for row in frame_set["frames"])
        assert c.get(endpoint+"/download",headers=h).content==content
        assert record["observations"]["services"][0]["frame_numbers"]==[1,2,3]


def test_scope_viewer_and_untrusted_input(setup, monkeypatch):
    c,h,root=setup
    assert c.get(PREFIX + "/captures").status_code == 401
    assert upload(c,h | {"X-NetFusion-Project":OTHER}).status_code == 403
    assert upload(c,h | {"X-NetFusion-Role":"VIEWER"}).status_code == 403
    assert upload(c,h,projectId=OTHER).status_code == 403
    assert upload(c,h,authorized="false").status_code == 403
    assert upload(c,h,raw()[:-3]).status_code == 422
    assert upload(c,h,golden.pcap_bytes([],golden.CURRENT_TIME)).status_code == 422
    assert upload(c,h,b"bad capture").status_code in (415,422)
    assert not list(root.glob("capture_workbench/*/artifacts/*.pcap"))
    assert not list(root.glob("capture_workbench/*/staging/*"))
    result = upload(c,h).json()
    endpoint = PREFIX + "/captures/" + result["capture_id"]
    assert c.get(endpoint,headers=h|{"X-NetFusion-Role":"VIEWER"}).status_code == 200
    assert c.get(endpoint+"/download",headers=h|{"X-NetFusion-Role":"VIEWER"}).content == raw()
    assert c.get(endpoint,headers=h|{"X-NetFusion-Project":OTHER}).status_code == 403
    monkeypatch.setenv("NETFUSION_PROJECT_ID",OTHER)
    other=h|{"X-NetFusion-Project":OTHER}
    assert c.get(PREFIX+"/captures",headers=other).json()["total"] == 0
    assert c.get(endpoint,headers=other).status_code == 404
    assert c.get(PREFIX+"/captures",headers=h).status_code == 403


def test_integrity_of_manifest_and_artifact(setup):
    c,h,root=setup
    record=upload(c,h).json(); digest=record["capture_id"]
    endpoint=PREFIX+"/captures/"+digest
    path=next(root.glob("capture_workbench/*/artifacts/"+digest+".pcap"))
    original=path.read_bytes()
    path.write_bytes(original[:-1]+bytes([original[-1]^1]))
    for suffix in ("","/frames","/traffic","/download"):
        assert c.get(endpoint+suffix,headers=h).status_code==409
    assert c.get(PREFIX+"/captures",headers=h).status_code==409
    assert upload(c,h).status_code==409
    path.write_bytes(original)
    manifest=next(root.glob("capture_workbench/*/records/"+digest+".json"))
    initial=manifest.read_bytes()
    tampered=json.loads(initial);tampered["observations"]["services"]=[]
    manifest.write_text(json.dumps(tampered))
    assert c.get(endpoint,headers=h).status_code==409
    assert c.get(PREFIX+"/captures",headers=h).status_code==409
    manifest.write_bytes(initial)
    assert c.get(endpoint,headers=h).json()==record


def test_intake_limits_and_strict_shape(setup, monkeypatch):
    c,h,root=setup
    assert c.post(PREFIX+"/import",headers=h|{"Content-Type":"application/json"},json={}).status_code==415
    assert upload(c,h,extra="unexpected").status_code in (400,422)
    assert c.post(PREFIX+"/import",headers=h|{"Content-Type":"multipart/form-data; boundary=x", "Content-Length":str(30*1024*1024)},content=b"x").status_code==413
    # Actual multipart exceeds the smaller test bound despite a forged length.
    import api.evidence.capture_workbench_router as api
    monkeypatch.setattr(api,"MULTIPART_LIMIT",1024)
    response=upload(c,h|{"Content-Length":"100"},raw())
    assert response.status_code==413, response.text
    assert not list(root.glob("capture_workbench/*/artifacts/*.pcap"))


def fake_device():
    return live.Device("a"*24, "lo", (ipaddress.IPv4Network("127.0.0.1/32"),), True)


def launch_fixture(args,**options):
    return REAL_POPEN([sys.executable,"-m","tests.capture_stream_probe"],
                      cwd=Path(__file__).resolve().parents[1],**options)


def start_body(**kwargs):
    return {"interface_id":"a"*24,"duration_seconds":5,"port":12345,"authorization_confirmed":True}|kwargs


def wait_for_terminal(c,h,sid,timeout=5):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        response=c.get(PREFIX+"/live/"+sid,headers=h)
        assert response.status_code==200,response.text
        row=response.json()
        if row["status"] not in live.ACTIVE_STATES and sid not in live._ACTIVE: return row
        time.sleep(0.05)
    pytest.fail("Capture did not reach terminal state")


def test_live_default_disabled_and_request_guards(setup,monkeypatch):
    c,h,_=setup
    assert c.get(PREFIX+"/interfaces",headers=h).json()["enabled"] is False
    assert c.post(PREFIX+"/live/start",headers=h,json=start_body()).status_code==403
    monkeypatch.setattr(live,"devices",lambda:(Path("/trusted/dumpcap"),[fake_device()]))
    assert c.post(PREFIX+"/live/start",headers=h|{"X-NetFusion-Role":"VIEWER"},json=start_body()).status_code==403
    assert c.post(PREFIX+"/live/start",headers=h,json=start_body(authorization_confirmed=False)).status_code==403
    assert c.post(PREFIX+"/live/start",headers=h,json=start_body(interface_id="b"*24)).status_code==403
    for bad in ({"duration_seconds":86401},{"port":0},{"port":"12345"},{"filter":"unsafe"},{"path":"/tmp/unsafe.pcap"},{"authorization_confirmed":"true"}):
        assert c.post(PREFIX+"/live/start",headers=h,json=start_body(**bad)).status_code==422
    assert live.capture_filter(fake_device(),12345)=="(ip or ip6) and ((src net 127.0.0.1/32) and (dst net 127.0.0.1/32)) and (tcp or udp) and port 12345"
    monkeypatch.setenv("NETFUSION_CAPTURE_CIDRS","0.0.0.0/0")
    with pytest.raises(Exception): live._scope_networks()



@pytest.mark.skipif(os.name=="nt",reason="Linux native-interface discovery fixture")
def test_host_and_explicit_sensor_interface_discovery(setup,monkeypatch):
    c,h,_=setup
    monkeypatch.setenv("NETFUSION_ENABLE_BOUNDED_CAPTURE","1")
    monkeypatch.setattr(live,"_dumpcap",lambda:Path("/trusted/dumpcap"))
    monkeypatch.setattr(live,"_probe",lambda _,arg:"Dumpcap (Wireshark) 4.6.11" if arg=="--version" else "1. eth0 (Ethernet)\n2. lo (loopback)\n3. any\n4. mirror0\n")
    monkeypatch.setattr(live.psutil,"net_if_addrs",lambda:{"eth0":[SimpleNamespace(family=socket.AF_INET,address="10.0.1.12")]})
    monkeypatch.setattr(live.psutil,"net_if_stats",lambda:{"eth0":SimpleNamespace(isup=True)})
    available=c.get(PREFIX+"/interfaces",headers=h).json()["interfaces"]
    assert [d["name"] for d in available]==["lo","eth0"]
    assert available[1]["scope"]==["10.0.1.12/32"] and available[1]["mode"]=="host"
    monkeypatch.setenv("NETFUSION_CAPTURE_SENSOR_INTERFACES","mirror0")
    assert not c.get(PREFIX+"/interfaces",headers=h).json()["enabled"]
    monkeypatch.setenv("NETFUSION_CAPTURE_CIDRS","10.0.1.0/24")
    result=c.get(PREFIX+"/interfaces",headers=h).json()["interfaces"]
    assert result[-1]["name"]=="mirror0" and result[-1]["mode"]=="sensor"
    monkeypatch.setenv("NETFUSION_CAPTURE_SENSOR_INTERFACES","any")
    assert not c.get(PREFIX+"/interfaces",headers=h).json()["enabled"]


def test_sensor_and_host_scope_on_real_ipv4_fixture(setup):
    source=ipaddress.ip_network(golden.CLIENT+"/32")
    sensor=live.Device("b"*24,"mirror0",(source,),False,"sensor")
    host=live.Device("c"*24,"eth0",(source,),False)
    assert " or " in live.capture_filter(sensor,None)
    path=setup[2]/"synthetic.pcap"
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(raw())
    from services.offline_evidence import frames
    packet=next(frames(path))
    assert live.verify_packet(packet,sensor,None,"any")["source_ip"]==golden.CLIENT
    assert live.verify_packet(packet,host,None,"tcp")["protocol"]=="TCP"
    other=live.Device("d"*24,"mirror0",(ipaddress.ip_network("10.255.255.1/32"),),False,"sensor")
    with pytest.raises(EvidenceError): live.verify_packet(packet,other,None,"any")
    with pytest.raises(EvidenceError): live.verify_packet(packet,host,None,"udp")
    with pytest.raises(EvidenceError): live.verify_packet(packet,host,65535,"any")


def test_bounded_worker_uses_real_packet_bytes_and_persists(setup,monkeypatch):
    """Deterministic subprocess test double; decoder/archive are real."""
    c,h,root=setup
    body=loopback_fixture()
    commands=[]
    monkeypatch.setattr(live,"devices",lambda:(Path("/trusted/dumpcap"),[fake_device()]))
    class Completed:
        returncode=0
        def __init__(self,args,**options):
            commands.append(args)
            self.stdout=io.BytesIO(body)
        def poll(self):return self.returncode
        def wait(self,timeout):return self.returncode
    monkeypatch.setattr(live.subprocess,"Popen",Completed)
    response=c.post(PREFIX+"/live/start",headers=h,json=start_body())
    assert response.status_code==202,response.text
    sid=response.json()["session_id"]
    row=wait_for_terminal(c,h,sid)
    assert row["status"]=="completed",row
    assert row["packet_count"]==3
    assert row["capture_id"]==hashlib.sha256(body).hexdigest()
    args=commands[0]
    assert args[:5]==["/trusted/dumpcap","-p","-i","lo","-f"]
    assert args[5]==live.capture_filter(fake_device(),12345)
    assert "-c" not in args and "-a" not in args and args[-2:]==["-w","-"]
    assert row["segments"]==[{"capture_id":row["capture_id"],"packet_count":3,"byte_size":len(body)}]
    assert c.get(PREFIX+"/live/"+sid+"/frames?offset=1&limit=1",headers=h).json()["frames"][0]["frame_number"]==2
    d=c.get(PREFIX+"/captures/"+row["capture_id"],headers=h).json()
    assert d["source"]=="authorized-live" and d["artifact"]["packet_count"]==3
    assert d["live_session"]["session_id"]==sid
    assert d["observations"]["services"][0]["frame_numbers"]==[1,2,3]
    assert c.get(PREFIX+"/live/"+sid,headers=h|{"X-NetFusion-Project":OTHER}).status_code==403
    with TestClient(app()) as reopened:
        assert reopened.get(PREFIX+"/live/"+sid,headers=h).json()==row
        assert reopened.get(PREFIX+"/captures/"+row["capture_id"],headers=h).json()==d
    assert not list(root.glob("capture_workbench/*/staging/*"))


def test_live_discards_out_of_scope_and_cancelled_bytes(setup,monkeypatch):
    c,h,root=setup
    monkeypatch.setattr(live,"devices",lambda:(Path("/trusted/dumpcap"),[fake_device()]))
    class Outside:
        returncode=0
        def __init__(self,args,**options):self.stdout=io.BytesIO(raw())
        def poll(self):return 0
        def wait(self,timeout):return 0
    monkeypatch.setattr(live.subprocess,"Popen",Outside)
    sid=c.post(PREFIX+"/live/start",headers=h,json=start_body()).json()["session_id"]
    row=wait_for_terminal(c,h,sid)
    assert row["status"]=="no_packets" and row["excluded_frames"]==13
    assert c.get(PREFIX+"/captures",headers=h).json()["total"]==0
    monkeypatch.setattr(live.subprocess,"Popen",launch_fixture)
    sid=c.post(PREFIX+"/live/start",headers=h,json=start_body(duration_seconds=None)).json()["session_id"]
    deadline=time.monotonic()+5
    while c.get(PREFIX+"/live/"+sid+"/frames",headers=h).json()["total"]<3:
        assert time.monotonic()<deadline;time.sleep(.05)
    assert c.get(PREFIX+"/live/"+sid+"/frames",headers=h|{"X-NetFusion-Project":OTHER}).status_code==403
    assert c.post(PREFIX+"/live/start",headers=h,json=start_body()).status_code==409
    assert c.post(PREFIX+"/live/"+sid+"/cancel",headers=h|{"X-NetFusion-Role":"VIEWER"}).status_code==403
    assert c.post(PREFIX+"/live/"+sid+"/stop",headers=h|{"X-NetFusion-Role":"VIEWER"}).status_code==403
    assert c.post(PREFIX+"/live/"+sid+"/cancel",headers=h).status_code==200
    assert wait_for_terminal(c,h,sid)["status"]=="cancelled"
    assert c.get(PREFIX+"/captures",headers=h).json()["total"]==0
    assert not list(root.glob("capture_workbench/*/staging/*"))


def test_legacy_signed_single_session_remains_readable(setup):
    from api.evidence.compare_router import _seal
    c,h,root=setup
    capture=upload(c,h,loopback_fixture()).json()
    sid="a"*32
    assert c.get(PREFIX+"/live",headers=h).status_code==200
    path=next(root.glob("capture_workbench/*/sessions"))/(sid+".json")
    legacy={"session_id":sid,"project_id":PROJECT,"actor":OWNER,"created_at":"2026-01-01T00:00:00+00:00",
            "updated_at":"2026-01-01T00:00:30+00:00","interface":{"id":"a"*24,"name":"lo","scope":["127.0.0.1/32"],"loopback":True},
            "duration_seconds":30,"port":12345,"status":"completed","capture_id":capture["capture_id"],"packet_count":3,"reason":None}
    path.write_text(json.dumps(_seal("live-session:"+sid,legacy)),encoding="utf-8")
    original=path.read_bytes()
    assert c.get(PREFIX+"/live/"+sid,headers=h).json()==legacy
    assert c.get(PREFIX+"/live/"+sid+"/frames",headers=h).json()["total"]==3
    assert path.read_bytes()==original


def test_continuous_stop_rotates_and_pages_real_stream(setup,monkeypatch):
    c,h,root=setup
    monkeypatch.setattr(live,"devices",lambda:(Path("/trusted/dumpcap"),[fake_device()]))
    monkeypatch.setattr(live,"MAX_FRAMES",2) # Force segment boundaries in a tiny fixture.
    monkeypatch.setattr(live.subprocess,"Popen",launch_fixture)
    sid=c.post(PREFIX+"/live/start",headers=h,json={"interface_id":"a"*24,"authorization_confirmed":True,"max_size_mib":2}).json()["session_id"]
    until=time.monotonic()+5
    while True:
        page=c.get(PREFIX+"/live/"+sid+"/frames?limit=2&offset=1",headers=h).json()
        if page["total"]==3:break
        assert time.monotonic()<until;time.sleep(.05)
    assert [x["frame_number"] for x in page["frames"]]==[2,3]
    assert c.get(PREFIX+"/live/"+sid,headers=h).json()["status"]=="running"
    assert c.post(PREFIX+"/live/"+sid+"/stop",headers=h).status_code==200
    row=wait_for_terminal(c,h,sid)
    assert row["status"]=="completed" and row["packet_count"]==3
    assert [x["packet_count"] for x in row["segments"]]==[2,1]
    assert len(row["capture_ids"])==2
    for seg in row["segments"]:
        body=c.get(PREFIX+"/captures/"+seg["capture_id"]+"/download",headers=h).content
        assert hashlib.sha256(body).hexdigest()==seg["capture_id"]
    assert [x["frame_number"] for x in c.get(PREFIX+"/live/"+sid+"/frames",headers=h).json()["frames"]]==[1,2,3]
    with TestClient(app()) as reopened:
        assert reopened.get(PREFIX+"/live/"+sid,headers=h).json()==row
    assert not list(root.glob("capture_workbench/*/staging/*"))


def test_segment_budget_stops_without_losing_published_chunks(setup,monkeypatch):
    c,h,_=setup
    monkeypatch.setattr(live,"devices",lambda:(Path("/trusted/dumpcap"),[fake_device()]))
    monkeypatch.setattr(live,"MAX_FRAMES",2)
    monkeypatch.setattr(live,"MAX_SEGMENTS",1)
    monkeypatch.setattr(live.subprocess,"Popen",launch_fixture)
    sid=c.post(PREFIX+"/live/start",headers=h,json={"interface_id":"a"*24,"authorization_confirmed":True,"max_size_mib":2}).json()["session_id"]
    row=wait_for_terminal(c,h,sid)
    assert row["status"]=="completed" and row["packet_count"]==2 and row["excluded_frames"]==1
    assert row["reason"]=="Evidence segment limit reached"
    assert len(row["capture_ids"])==1
    assert c.get(PREFIX+"/live/"+sid+"/frames",headers=h).json()["total"]==2


@pytest.mark.skipif(os.getenv("NF_TEST_LIVE_LOOPBACK")!="1",reason="Requires explicit authorized host with installed licensed capture driver")
def test_actual_local_loopback_capture(setup,monkeypatch):
    """Opt-in real capture tool/device, exclusively our localhost ephemeral port."""
    c,h,_=setup
    monkeypatch.setenv("NETFUSION_ENABLE_BOUNDED_CAPTURE","1")
    available=c.get(PREFIX+"/interfaces",headers=h).json()
    loop=next((d for d in available["interfaces"] if d["loopback"]),None)
    assert loop is not None,available["reason"]
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1",0));listener.listen(1);listener.settimeout(1)
        port=listener.getsockname()[1]
        started=c.post(PREFIX+"/live/start",headers=h,json=start_body(interface_id=loop["id"],port=port,duration_seconds=None))
        assert started.status_code==202,started.text
        sid=started.json()["session_id"]
        # Repeated synthetic exchanges make no assumption about capture engine startup latency.
        until=time.monotonic()+6
        while time.monotonic()<until:
            with socket.create_connection(("127.0.0.1",port),timeout=1) as peer:
                accepted,_=listener.accept()
                with accepted:
                    peer.sendall(b"NetFusion authorized synthetic local fixture")
                    assert accepted.recv(128)==b"NetFusion authorized synthetic local fixture"
            time.sleep(0.4)
        page=c.get(PREFIX+"/live/"+sid+"/frames",headers=h).json()
        assert page["total"]>0
        assert c.post(PREFIX+"/live/"+sid+"/stop",headers=h).status_code==200
        row=wait_for_terminal(c,h,sid,timeout=20)
        assert row["status"]=="completed",row
        assert 1<=row["packet_count"]<=live.MAX_PACKETS
        result=c.get(PREFIX+"/captures/"+row["capture_id"]+"/frames?limit=100",headers=h).json()
        assert all(f["source_ip"]==f["destination_ip"]=="127.0.0.1" and port in (f["source_port"],f["destination_port"]) for f in result["frames"])


def malformed_fixture(kind, null=False):
    packets=golden.frames(False)
    if kind in ("tcp-offset","ipv4-total","ip-zero","syn-fin"):
        packets=packets[:3]
    else:
        packets=packets[3:5]
    result=[]
    for packet in packets:
        p=bytearray(packet)
        if kind=="tcp-offset": p[46]=(15<<4)|(p[46]&15)
        elif kind=="ipv4-total":struct.pack_into("!H",p,16,65500)
        elif kind=="ip-zero":struct.pack_into("!H",p,16,0)
        elif kind=="syn-fin":p[47]|=0x03
        elif kind=="udp-short":struct.pack_into("!H",p,38,8)
        elif kind=="udp-long":struct.pack_into("!H",p,38,65500)
        if null:
            # For the invalid declared IP length preserve the actual IP
            # payload bytes; never pad to the impossible claimed length.
            total=struct.unpack_from("!H",packet,16)[0]
            p=bytearray(struct.pack("<I",2)+p[14:14+total])
        result.append(bytes(p))
    content=bytearray(golden.pcap_bytes(result,golden.BASE_TIME))
    if null:struct.pack_into("<I",content,20,0)
    return bytes(content),len(result)


@pytest.mark.parametrize("kind",["tcp-offset","ipv4-total","ip-zero","syn-fin","udp-short","udp-long"])
@pytest.mark.parametrize("null",[False,True])
def test_invalid_declared_headers_abstain_consistently(setup,kind,null):
    c,h,_=setup
    body,count=malformed_fixture(kind,null)
    response=upload(c,h,body)
    assert response.status_code==200,response.text
    record=response.json();a=record["artifact"]
    assert a["packet_count"]==count and a["coverage"]["malformed"]==count
    assert record["engine_version"]=="netfusion-offline-evidence-v4"
    assert not any(record["observations"].values())
    endpoint=PREFIX+"/captures/"+record["capture_id"]
    table=c.get(endpoint+"/frames",headers=h).json()
    assert table["frame_decoder_version"]==record["engine_version"]
    assert all(row["status"]=="malformed" for row in table["frames"])
    result=c.get(endpoint+"/traffic",headers=h).json()
    assert result["flow_packets_shown"]==0 and not any(result["observations"].values())
    assert result["historical"] is False
    assert c.get(endpoint+"/download",headers=h).content==body


def test_explicit_reanalysis_preserves_prior_manifest(setup):
    from api.evidence.compare_router import _seal
    from services.offline_evidence import VERSION
    c,h,root=setup
    body,_=malformed_fixture("tcp-offset")
    fresh=upload(c,h,body).json()
    capture_id=fresh["capture_id"]
    endpoint=PREFIX+"/captures/"+capture_id
    path=next(root.glob("capture_workbench/*/records/"+capture_id+".json"))
    # Simulate an authentic historical record produced by the previous
    # permissive decoder, with the exact false responder observed on fc710.
    legacy={k:v for k,v in fresh.items() if k!="integrity"}
    legacy["engine_version"]="netfusion-offline-evidence-v2"
    legacy["observations"]["services"]=[{
        "client_ip":golden.CLIENT,"client_port":51000,"server_ip":golden.SERVER,
        "server_port":443,"protocol":"TCP","capture_scope":{"section":0,"interface":0,"vlan_ids":[]},
        "frame_numbers":[1,2,3]}]
    legacy=_seal("single-capture:"+capture_id,legacy)
    path.write_text(json.dumps(legacy,ensure_ascii=False),encoding="utf-8")
    historical_bytes=path.read_bytes()
    assert c.get(endpoint,headers=h).json()==legacy
    traffic_result=c.get(endpoint+"/traffic",headers=h).json()
    assert traffic_result["historical"] is True and traffic_result["engine_version"]==legacy["engine_version"]
    assert any("Historical stored observations" in text for text in traffic_result["limitations"])
    assert c.get(endpoint+"/download",headers=h).content==body
    new=upload(c,h,body).json()
    assert new["capture_id"]==capture_id and new["engine_version"]==VERSION
    assert not new["observations"]["services"]
    assert new["previous_analysis"]=={"engine_version":legacy["engine_version"],"signature":legacy["integrity"]["signature"]}
    assert path.read_bytes()==historical_bytes
    assert upload(c,h,body).json()==new
    assert c.get(PREFIX+"/captures",headers=h).json()["total"]==1
    assert c.get(endpoint+"/history",headers=h).json()["analyses"]==[legacy,new]
    assert not c.get(endpoint+"/traffic",headers=h).json()["historical"]
    revision=path.with_name(capture_id+".v4.json")
    revision.write_bytes(revision.read_bytes().replace(b'"services":[]',b'"services":[{}]'))
    assert c.get(endpoint,headers=h).status_code==409
    assert path.read_bytes()==historical_bytes


def test_passive_identity_matching_source_and_mac(setup):
    import dpkt
    c,h,_=setup
    client,server=golden.CLIENT,golden.SERVER
    selected=golden.tcp(client,server,51001,443,1000,0,2,1)
    mdns=golden.udp(server,client,5353,5353,golden.dns_payload(0,"qa-server.local",server,response=True),2)
    wrong_ip=golden.udp(server,client,5353,5353,golden.dns_payload(0,"not-server.local",client,response=True),3)
    wrong_mac=bytearray(golden.udp(server,client,5353,5353,golden.dns_payload(0,"different-hop.local",server,response=True),4));wrong_mac[6:12]=golden.MAC[golden.DNS]
    dhcp=dpkt.dhcp.DHCP(ciaddr=int(ipaddress.IPv4Address(server)),chaddr=golden.MAC[server]+bytes(10),opts=[(53,b"\x03"),(12,b"qa-device")])
    renewal=golden.udp(server,client,68,67,bytes(dhcp),5)
    query=golden.udp(server,client,5353,5353,golden.dns_payload(0,"just-a-query.local"),6)
    response=upload(c,h,golden.pcap_bytes([selected,mdns,wrong_ip,bytes(wrong_mac),renewal,query],golden.CURRENT_TIME))
    assert response.status_code==200,response.text
    prefix=PREFIX+"/captures/"+response.json()["capture_id"]
    data=c.get(prefix+"/identity/1/destination",headers=h)
    assert data.status_code==200,data.text
    assert data.json()["observed_link_mac"]==golden.MAC[server].hex(":")
    assert data.json()["advertised_names"]==[{"source":"DHCP client hostname","name":"qa-device","frame_numbers":[5]},{"source":"mDNS address announcement","name":"qa-server.local","frame_numbers":[2]}]
    assert c.get(prefix+"/identity/1/source",headers=h).json()["advertised_names"]==[]
    assert c.get(prefix+"/identity/999/source",headers=h).status_code==404
    assert c.get(prefix+"/identity/1/source",headers={**h,"X-NetFusion-Project":OTHER}).status_code==403
