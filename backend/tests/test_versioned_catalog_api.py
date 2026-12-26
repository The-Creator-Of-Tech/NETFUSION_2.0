"""Synthetic fixtures only: exercise the real scoped catalog HTTP routes."""
import hashlib
import json
import os
import sqlite3
from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from api.catalog.router import router
from api.catalog import store
from core.access import install_boundary

OWNER="11111111-1111-4111-8111-111111111111"
PROJECT="22222222-2222-4222-8222-222222222222"
OTHER="33333333-3333-4333-8333-333333333333"
TOKEN="catalog-test-placeholder-token-not-a-real-secret"
ACQUIRED="2025-12-01T00:00:00Z"


def build_app():
    app=FastAPI()
    install_boundary(app)
    app.include_router(router)
    return app


@pytest.fixture
def client(monkeypatch,tmp_path):
    for k,v in {"NETFUSION_DATA_DIR":str(tmp_path),"NETFUSION_OWNER_ID":OWNER,
                "NETFUSION_PROJECT_ID":PROJECT,"NETFUSION_SERVICE_TOKEN":TOKEN,
                "NETFUSION_EVIDENCE_KEY":"catalog-test-key-not-a-real-credential"}.items():
        monkeypatch.setenv(k,v)
    return TestClient(build_app()), {
        "Authorization":"Bearer "+TOKEN,"X-NetFusion-User":OWNER,
        "X-NetFusion-Project":PROJECT,"X-NetFusion-Role":"OWNER"}, tmp_path


def nvd(timestamp="2025-01-02T00:00:00Z", suffix="9999"):
    return {"format":"NVD_CVE","version":"2.0","timestamp":timestamp,
      "startIndex":0,"totalResults":12345,
      "vulnerabilities":[{"cve":{"id":"CVE-2025-"+suffix,"sourceIdentifier":"synthetic.example.test",
      "published":"2025-01-01T00:00:00Z","lastModified":"2025-01-02T00:00:00Z",
      "vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Synthetic advisory fixture only."}],
      "metrics":{"cvssMetricV31":[{"source":"synthetic","cvssData":{"version":"3.1","baseScore":5.0,"baseSeverity":"MEDIUM"}}]},
      "references":[{"url":"https://example.test/synthetic-advisory","tags":["Vendor Advisory"]}]}}]}


def mitre():
    objects=[]
    for typ,ident,ext,name in [("attack-pattern",1,"T9999","Synthetic technique"),
      ("intrusion-set",2,"G9999","Synthetic actor"),("campaign",3,"C9999","Synthetic campaign"),
      ("attack-pattern",5,"T9998","Synthetic revoked technique")]:
        object_id=typ+f"--{ident:08d}-{ident:04d}-4{ident:03d}-8{ident:03d}-{ident:012d}"
        objects.append({"type":typ,"id":object_id,"name":name,"description":"Synthetic fixture; not real intelligence.",
                        "external_references":[{"source_name":"mitre-attack","external_id":ext}],
                        **({"revoked":True} if ident==5 else {})})
    objects.append({"type":"relationship","id":"relationship--44444444-4444-4444-8444-444444444444",
                    "source_ref":objects[1]["id"],"target_ref":objects[0]["id"],"relationship_type":"uses",
                    "description":"Synthetic relationship fixture."})
    objects.append({"type":"x-mitre-collection","id":"x-mitre-collection--66666666-6666-4666-8666-666666666666",
                    "name":"Enterprise ATT&CK","x_mitre_version":"1.0"})
    return {"type":"bundle","objects":objects}


def threatfox():
    return {"query_status":"ok","data":[{"id":"999999999","ioc":"synthetic.example.test","ioc_type":"domain",
        "first_seen":"2025-01-01 00:00:00 UTC","last_seen":None,"confidence_level":50,"threat_type":"synthetic",
        "threat_type_desc":"Synthetic only", "tags":["fixture"]}]}


def payload(obj):
    return json.dumps(obj,ensure_ascii=False).encode()


def upload(c,h,source,obj,release=None,acquired=ACQUIRED,raw=None,digest=None,reviewed="yes"):
    raw=payload(obj) if raw is None else raw
    q={"sha256":digest or hashlib.sha256(raw).hexdigest(),"acquired_at":acquired,"reviewed":reviewed}
    if release:q["release"]=release
    return c.post("/catalog/import/"+source,params=q,headers=h|{"Content-Type":"application/octet-stream"},content=raw)


def test_seven_capabilities_exact_sources_reopen(client):
    c,h,data=client
    assert c.get("/catalog/cve").status_code==401
    assert c.get("/catalog/search",headers=h).json()["status"]=="no_dataset"
    sources={}
    for source,obj,release in [("nvd-cve",nvd(),None),("mitre-enterprise",mitre(),"1.0"),("threatfox",threatfox(),None)]:
        r=upload(c,h,source,obj,release)
        assert r.status_code==200,r.text
        m=r.json()["dataset"]
        assert m["sha256"]==hashlib.sha256(payload(obj)).hexdigest()
        sources[source]=m
        assert c.get("/catalog/datasets/"+m["id"]+"/source",headers=h).content==payload(obj)
        assert upload(c,h,source,obj,release).json()["duplicate"] is True
    assert len(c.get("/catalog/datasets",headers=h).json()["datasets"])==3
    for category,kind,ident in [("cve","cve","CVE-2025-9999"),("mitre","technique","T9999"),
          ("actors","actor","G9999"),("campaigns","campaign","C9999"),("ioc","ioc","999999999")]:
        out=c.get("/catalog/"+category,headers=h)
        assert out.status_code==200,out.text
        assert all(r["kind"]==kind for r in out.json()["records"])
        detail=c.get("/catalog/"+category+"/"+ident,headers=h).json()["record"]
        ref=detail["source_ref"]
        assert ref["dataset_id"]==sources[ref["source"]]["id"]
        assert ref["dataset_sha256"]==sources[ref["source"]]["sha256"]
        assert ref["pointer"].startswith("/")
    assert c.get("/catalog/mitre/T9998",headers=h).json()["record"]["state"]=="revoked"
    typed=c.get("/catalog/search",params={"kind":"actor","q":"Synthetic"},headers=h).json()
    assert typed["total"]==1 and typed["records"][0]["id"]=="G9999"
    assert c.get("/catalog/search",params={"kind":"ioc","q":"missing"},headers=h).json()["status"]=="not_found"
    graph=c.get("/catalog/graph",headers=h).json()
    assert graph["total"]==2
    uses=next(e for e in graph["edges"] if e["relationship"]=="uses")
    assert uses["source"]=="actor:G9999" and uses["target"]=="technique:T9999"
    assert uses["source_ref"]["pointer"]=="/objects/4"
    assert not any(e["source"].startswith("ioc:") for e in graph["edges"])
    c.close()
    with TestClient(build_app()) as restarted:
        assert restarted.get("/catalog/search",headers=h).json()["total"]==6
        assert restarted.get("/catalog/graph",headers=h).json()["edges"]==graph["edges"]
        inv=restarted.get("/catalog/datasets",headers=h).json()
        assert {m["id"] for m in inv["datasets"]}=={m["id"] for m in sources.values()}
    assert (data/"knowledge"/PROJECT/"catalog.sqlite3").exists()


def test_scope_roles_versions_and_input_validation(client,monkeypatch):
    c,h,data=client
    wrong=h|{"X-NetFusion-Project":OTHER}
    viewer=h|{"X-NetFusion-Role":"VIEWER"}
    assert upload(c,wrong,"nvd-cve",nvd()).status_code==403
    assert upload(c,viewer,"nvd-cve",nvd()).status_code==403
    assert upload(c,h,"nvd-cve",nvd(),digest="a"*64).status_code==422
    assert upload(c,h,"nvd-cve",nvd(),reviewed="no").status_code==422
    assert upload(c,h,"nvd-cve",nvd(),raw=b'{"version":"2.0","version":"2.0"}').status_code==422
    assert upload(c,h,"mitre-enterprise",mitre(),"9.9").status_code==422
    assert upload(c,h,"arbitrary-url",nvd()).status_code==404
    assert upload(c,h,"nvd-cve",nvd(),acquired="2024-01-01T00:00:00Z").status_code==422
    assert upload(c,h,"nvd-cve",nvd()).status_code==200
    assert c.get("/catalog/cve",headers=viewer).status_code==200
    assert upload(c,h,"nvd-cve",nvd(suffix="9998")).status_code==409
    newer=upload(c,h,"nvd-cve",nvd("2025-02-02T00:00:00Z","9998"))
    assert newer.status_code==200,newer.text
    assert upload(c,h,"nvd-cve",nvd()).status_code==409
    assert [m["active"] for m in c.get("/catalog/datasets",headers=h).json()["datasets"]]==[True,False]
    assert c.get("/catalog/cve/CVE-2025-9999",headers=h).status_code==404
    assert c.get("/catalog/cve",headers=wrong).status_code==403
    monkeypatch.setenv("NETFUSION_PROJECT_ID",OTHER)
    assert c.get("/catalog/cve",headers=wrong).json()["status"]=="no_dataset"
    assert (data/"knowledge"/OTHER/"catalog.sqlite3").exists()


@pytest.mark.parametrize("column,value", [("raw",b"tamper"),("projection",b"tamper"),("manifest",b"tamper")])
def test_catalog_tampering_fails_closed(client,column,value):
    c,h,data=client
    assert upload(c,h,"nvd-cve",nvd()).status_code==200
    with sqlite3.connect(data/"knowledge"/PROJECT/"catalog.sqlite3") as db:
        original=db.execute(f"SELECT {column} FROM snapshots").fetchone()[0]
        # Same-length tamper prevents a size-only test passing accidentally.
        altered=bytes([original[0]^1])+original[1:]
        db.execute(f"UPDATE snapshots SET {column}=?",(altered,))
    assert c.get("/catalog/cve",headers=h).status_code==409
    assert c.get("/catalog/datasets",headers=h).status_code==409


def test_deleted_snapshot_fails_closed(client):
    c,h,data=client
    assert upload(c,h,"nvd-cve",nvd()).status_code==200
    with sqlite3.connect(data/"knowledge"/PROJECT/"catalog.sqlite3") as db:
        db.execute("DELETE FROM snapshots")
    assert c.get("/catalog/search",headers=h).status_code==409


def test_actual_bounded_body_counts_bytes(client,monkeypatch):
    c,h,_=client
    monkeypatch.setattr(store,"MAX_SOURCE_BYTES",100)
    q={"sha256":"a"*64,"acquired_at":ACQUIRED,"reviewed":"yes"}
    headers=h|{"Content-Type":"application/octet-stream","Content-Length":"50"}
    r=c.post("/catalog/import/nvd-cve",params=q,content=b"x"*102,headers=headers)
    assert r.status_code==413,r.text
    assert c.get("/catalog/datasets",headers=h).json()["datasets"]==[]


def test_json_complexity_rejected_before_object_materialization(monkeypatch):
    from api.catalog import normalize
    # Verify the scanner respects escaped quotes, backslashes and punctuation
    # in strings instead of miscounting text as nested structures.
    value={"x":['\\\"[[[,,,{}:',{"y":"safe"}]}
    assert normalize.load_json(json.dumps(value).encode()) == value
    monkeypatch.setattr(normalize,"MAX_JSON_CONTAINERS",5)
    malformed=b'{"items":['+b'{},'*6+b'{}]}'
    real_loads=normalize.json.loads
    called=[]
    def watch(*args,**kwargs):
        called.append(True)
        return real_loads(*args,**kwargs)
    monkeypatch.setattr(normalize.json,"loads",watch)
    with pytest.raises(normalize.CatalogError, match="container"):
        normalize.load_json(malformed)
    assert not called  # do not instantiate the huge object graph first
    with pytest.raises(normalize.CatalogError):
        normalize.load_json(b'{"unterminated":"xx}')
    with pytest.raises(normalize.CatalogError):
        normalize.load_json(b'{"items":[{]}')
    assert not called


def test_complexity_guard_full_http_intake_is_reusable(client,monkeypatch):
    from api.catalog import normalize
    c,h,_=client
    monkeypatch.setattr(normalize,"MAX_JSON_CONTAINERS",5)
    oversized_objects={"format":"NVD_CVE","version":"2.0","timestamp":"2025-01-02T00:00:00Z",
                       "vulnerabilities":[{} for _ in range(10)]}
    r=upload(c,h,"nvd-cve",oversized_objects)
    assert r.status_code==422,r.text
    assert c.get("/catalog/datasets",headers=h).json()["datasets"]==[]
    monkeypatch.setattr(normalize,"MAX_JSON_CONTAINERS",400_000)
    assert upload(c,h,"nvd-cve",nvd()).status_code==200


def test_threatfox_duplicate_does_not_fake_refresh(client):
    c,h,_=client
    first=upload(c,h,"threatfox",threatfox(),acquired="2025-12-01T00:00:00Z")
    assert first.status_code==200,first.text
    original=first.json()["dataset"]
    second=upload(c,h,"threatfox",threatfox(),acquired="2025-12-02T00:00:00Z")
    assert second.status_code==200,second.text
    assert second.json()["duplicate"] is True
    m=second.json()["dataset"]
    assert m["id"]==original["id"] and m["acquired_at"]==original["acquired_at"] and m["version"]==original["version"]
    assert len(c.get("/catalog/datasets",headers=h).json()["datasets"])==1


def test_nvd_record_chronology_cannot_exceed_snapshot(client):
    c,h,_=client
    fixture=nvd()
    fixture["vulnerabilities"][0]["cve"]["lastModified"]="2035-01-01T00:00:00Z"
    assert upload(c,h,"nvd-cve",fixture).status_code==422
    fixture=nvd()
    fixture["vulnerabilities"][0]["cve"]["published"]="2025-01-03T00:00:00Z"
    assert upload(c,h,"nvd-cve",fixture).status_code==422
    assert c.get("/catalog/datasets",headers=h).json()["datasets"]==[]


def test_graph_explicit_link_to_revoked_is_labeled_historical(client):
    c,h,_=client
    fixture=mitre()
    fixture["objects"][-2]["target_ref"]=fixture["objects"][3]["id"]
    assert upload(c,h,"mitre-enterprise",fixture,"1.0").status_code==200
    data=c.get("/catalog/graph",headers=h).json()
    edge=data["edges"][0]
    assert edge["source"]=="actor:G9999" and edge["target"]=="technique:T9998"
    assert edge["historical_endpoint"] is True
    assert edge["source_state"]=="published" and edge["target_state"]=="revoked"
    assert edge["source_ref"]["pointer"]=="/objects/4"


def test_import_query_is_deliberately_allowlisted_even_at_collector(client):
    c,h,_=client
    raw=payload(nvd())
    q={"sha256":hashlib.sha256(raw).hexdigest(),"acquired_at":ACQUIRED,"reviewed":"yes"}
    headers=h|{"Content-Type":"application/octet-stream"}
    assert c.post("/catalog/import/nvd-cve",params=q|{"url":"https://example.test"},headers=headers,content=raw).status_code==400
    assert c.post("/catalog/import/nvd-cve",params=list(q.items())+[("sha256",q["sha256"])],headers=headers,content=raw).status_code==400
    assert c.get("/catalog/datasets",headers=h).json()["datasets"]==[]


def test_search_graph_offsets_cover_multi_source_inventory_limits(client):
    c,h,_=client
    # Three source profiles have a per-source record ceiling of 150k;
    # two graph-bearing sources have a per-source edge ceiling of 200k.
    assert c.get("/catalog/search?offset=350000",headers=h).status_code==200
    assert c.get("/catalog/graph?offset=350000",headers=h).status_code==200
    assert c.get("/catalog/cve?offset=150001",headers=h).status_code==422
    assert c.get("/catalog/search?offset=450001",headers=h).status_code==422
    assert c.get("/catalog/graph?offset=400001",headers=h).status_code==422
