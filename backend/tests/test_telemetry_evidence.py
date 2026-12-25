"""Controlled evidence replay: generated JSON Lines, no external network or credentials."""
import hashlib
import json
import time
import unittest
from datetime import datetime, timezone
from services.telemetry_evidence import (
    normalize_telemetry, correlate_telemetry, TelemetryError, TelemetryLimitError,
    MAX_BYTES, MAX_LINES, MAX_LINE_BYTES,
)

TS=1766664000
CLIENT="10.10.0.10"
SERVER="10.10.0.20"
DNS="10.10.0.53"
COMM="1:mM85osTbbocDqDD+ySpvw/qWAkk="
# Community ID v1 seed 0 for TCP 10.10.0.10:51000 <-> 10.10.0.20:8443.


def jsonline(row):
    return json.dumps(row,separators=(",",":")).encode()


def conn(**kw):
    return {"ts":TS,"uid":"C001","id.orig_h":CLIENT,"id.orig_p":51000,
            "id.resp_h":SERVER,"id.resp_p":8443,"proto":"tcp","conn_state":"SF",
            "service":"ssl","community_id":COMM,"orig_bytes":64,"resp_bytes":128,
            "duration":0.25,**kw}


def dns(**kw):
    return {"ts":TS+1,"uid":"DNS001","id.orig_h":CLIENT,"id.orig_p":53001,
            "id.resp_h":DNS,"id.resp_p":53,"proto":"udp","query":"updates.example.test",
            "qtype_name":"A","rcode":0,"rcode_name":"NOERROR","trans_id":0x1111,
            "answers":["192.0.2.44"],**kw}


def eve(**kw):
    return {"timestamp":datetime.fromtimestamp(TS+2,timezone.utc).isoformat(),
            "event_type":"alert","flow_id":2**63+7,"src_ip":CLIENT,"src_port":51000,
            "dest_ip":SERVER,"dest_port":8443,"proto":"TCP","community_id":COMM,
            "alert":{"signature_id":1000001,"signature":"Controlled fixture: review observed service",
                     "severity":3,"category":"Test fixture","action":"allowed"},
            "payload":"DO_NOT_PROPAGATE_RAW_PAYLOAD","http":{"url":"/private/token-secret"},**kw}


def batch(source,rows,site="site-a",sensor="sensor-a"):
    return normalize_telemetry(b"\n".join(jsonline(row) for row in rows)+b"\n",
                source=source,site_id=site,sensor_id=sensor,artifact_name=source+".jsonl")


class TestTelemetryEvidence(unittest.TestCase):
    def test_record_provenance_exact_bytes_offsets_crlf_and_no_final_lf(self):
        data=jsonline(conn())+b"\r\n"+jsonline(conn(ts=TS+1))
        out=normalize_telemetry(data,source="zeek_conn",site_id="a",sensor_id="b")
        self.assertEqual(out["coverage"]["line_count"],2)
        self.assertEqual(out["artifact"]["sha256"],hashlib.sha256(data).hexdigest())
        for record in out["events"]:
            ref=record["source_refs"][0]
            raw=data[ref["byte_offset"]:ref["byte_offset"]+ref["byte_length"]]
            self.assertEqual(hashlib.sha256(raw).hexdigest(),ref["line_sha256"])
            self.assertRegex(record["id"],r"^[0-9a-f]{64}$")
        first=out["events"][0]["source_refs"][0]
        second=out["events"][1]["source_refs"][0]
        self.assertEqual((first["line_number"],first["byte_offset"],first["byte_length"]),(1,0,data.index(b"\n")+1))
        self.assertEqual(second["byte_offset"],first["byte_length"])
        self.assertEqual(second["byte_length"],len(data)-first["byte_length"])

    def test_golden_three_sources_exact_links_and_safe_projection(self):
        a=batch("zeek_conn",[conn(),conn(uid="DNS001",proto="udp",**{
                "id.orig_p":53001,"id.resp_h":DNS,"id.resp_p":53,"community_id":None,"service":"dns"})])
        b=batch("zeek_dns",[dns(),dns(uid="DNS002",query="missing.example.test",rcode=3,rcode_name="NXDOMAIN",answers=[])])
        c=batch("suricata_eve",[eve()])
        r=correlate_telemetry([a,b,c])
        self.assertEqual(len(r["events"]),5)
        self.assertEqual(len(r["alerts"]),1)
        alert=r["alerts"][0]
        self.assertEqual(alert["correlation_status"],"corroborated")
        self.assertEqual(alert["flow_id"],str(2**63+7))
        self.assertEqual(len(r["correlations"]),1)
        expected=a["events"] # identify using source UID
        linked=next(x for x in expected if x["uid"]=="C001")
        self.assertEqual(r["correlations"][0],{"alert_id":alert["id"],"related_event_id":linked["id"],"method":"community_id","delta_seconds":2.0})
        self.assertEqual(len(r["source_links"]),1)
        self.assertEqual(r["compromised"],"unknown")
        self.assertNotIn("DO_NOT_PROPAGATE_RAW_PAYLOAD",json.dumps(r))
        self.assertNotIn("token-secret",json.dumps(r))
        self.assertTrue(all(cov["coverage"]["complete"] is False for cov in r["coverage"]))

    def test_duplicate_semantic_events_with_all_distinct_refs(self):
        a=batch("zeek_conn",[conn(),conn(extra="ignored")])
        self.assertEqual(a["coverage"]["accepted_records"],2)
        self.assertEqual(a["coverage"]["unique_events"],1)
        self.assertEqual(a["coverage"]["duplicate_records"],1)
        self.assertEqual(len(a["events"][0]["source_refs"]),2)
        out=correlate_telemetry([a,a])
        self.assertEqual(len(out["events"]),1)
        self.assertEqual(len(out["events"][0]["source_refs"]),2)

    def test_same_event_cross_site_and_cross_sensor_distinct(self):
        a=batch("zeek_conn",[conn()])
        b=batch("zeek_conn",[conn()],site="site-b")
        c=batch("zeek_conn",[conn()],sensor="sensor-c")
        self.assertEqual(len({x["events"][0]["id"] for x in (a,b,c)}),3)
        r=correlate_telemetry([a,b])
        self.assertEqual(len(r["events"]),2)

    def test_malformed_community_id_rejected(self):
        r=batch("zeek_conn",[conn(community_id="1:bad"),conn(community_id="1:mM85osTbbocDqDD+ySpvw/qWAkz=")])
        self.assertEqual(r["coverage"]["malformed_records"],2)
        self.assertEqual(r["events"],[])

    def test_cross_site_correlation_disallowed(self):
        r=correlate_telemetry([batch("zeek_conn",[conn()],site="other-site"),batch("suricata_eve",[eve()])])
        self.assertEqual(r["correlations"],[])
        self.assertEqual(r["alerts"][0]["correlation_status"],"unmatched")

    def test_cross_sensor_same_site_community_exact_tuple_allowed(self):
        r=correlate_telemetry([batch("zeek_conn",[conn()],sensor="monitor-a"),batch("suricata_eve",[eve()],sensor="monitor-b")])
        self.assertEqual(len(r["correlations"]),1)

    def test_same_community_wrong_tuple_not_linked(self):
        r=correlate_telemetry([batch("zeek_conn",[conn(**{"id.resp_p":9999})]),batch("suricata_eve",[eve()])])
        self.assertEqual(r["correlations"],[])

    def test_time_window_and_timestamp_zone_validation(self):
        r=correlate_telemetry([batch("zeek_conn",[conn(ts=TS-301)]),batch("suricata_eve",[eve()])])
        self.assertEqual(r["alerts"][0]["correlation_status"],"unmatched")
        a=batch("suricata_eve",[eve(timestamp="2025-12-25T15:30:00+05:30"),eve(timestamp="2025-12-25T10:00:00")])
        self.assertEqual(a["coverage"]["accepted_records"],1)
        self.assertEqual(a["coverage"]["malformed_records"],1)
        self.assertTrue(a["events"][0]["event_time"].endswith("Z"))

    def test_ambiguous_candidate_not_guessed(self):
        r=correlate_telemetry([batch("zeek_conn",[conn(uid="C001"),conn(uid="C002",ts=TS+1)]),batch("suricata_eve",[eve()])])
        self.assertEqual(r["correlations"],[])
        self.assertEqual(r["alerts"][0]["correlation_status"],"ambiguous")

    def test_uid_correlation_within_site_sensor_and_tuple_only(self):
        # Zeek DNS and conn have exact UID and 5-tuple; same UID elsewhere is insufficient.
        c=conn(uid="DNS001",proto="udp",**{"id.orig_p":53001,"id.resp_h":DNS,"id.resp_p":53,"community_id":None})
        r=correlate_telemetry([batch("zeek_conn",[c],sensor="other-sensor"),batch("zeek_dns",[dns()])])
        self.assertEqual(r["source_links"],[])
        r=correlate_telemetry([batch("zeek_conn",[c]),batch("zeek_dns",[dns()])])
        self.assertEqual(len(r["source_links"]),1)
        self.assertEqual(r["source_links"][0]["method"],"zeek_uid")

    def test_dns_same_community_but_conflicting_uid_not_linked(self):
        c=conn(uid="DNS001",proto="udp",**{"id.orig_p":53001,"id.resp_h":DNS,"id.resp_p":53})
        r=correlate_telemetry([batch("zeek_conn",[c]),batch("zeek_dns",[dns(uid="DNS002",community_id=COMM)])])
        self.assertEqual(r["source_links"],[])

    def test_suricata_flow_id_64bit_exact_no_cross_sensor(self):
        f=eve(event_type="flow",community_id=None,flow={"pkts_toserver":2,"bytes_toserver":128})
        a=eve(community_id=None)
        r=correlate_telemetry([batch("suricata_eve",[f,a])])
        self.assertEqual(r["correlations"][0]["method"],"suricata_flow_id")
        r=correlate_telemetry([batch("suricata_eve",[f],sensor="sensor-2"),batch("suricata_eve",[a])])
        self.assertEqual(r["correlations"],[])

    def test_malformed_and_unsupported_coverage_not_silent(self):
        samples=[jsonline(eve()), b'{"event_type":"alert","event_type":"flow"}',
                 b'{invalid:SECRET_INVALID_RECORD}', b'[]', jsonline(eve(src_ip="bad.ip")),
                 jsonline(eve(src_port=-1)), jsonline(eve(timestamp="bad")), b'{"event_type":NaN}',
                 b'{"event_type":"stats"}', b'{}', b'', b'\xff']
        r=normalize_telemetry(b"\n".join(samples)+b"\n",source="suricata_eve",site_id="a",sensor_id="b")
        cov=r["coverage"]
        self.assertEqual(cov["line_count"],len(samples))
        self.assertEqual(cov["accepted_records"],1)
        self.assertEqual(cov["malformed_records"],9)
        self.assertEqual(cov["unsupported_records"],1)
        self.assertEqual(cov["blank_records"],1)
        self.assertNotIn("SECRET_INVALID_RECORD",json.dumps(r))

    def test_dns_opaque_answers_not_retained(self):
        r=batch("zeek_dns",[dns(qtype_name="TXT",answers=["SECRET_TOKEN_PASSWORD"])])
        p=r["events"][0]["attributes"]
        self.assertEqual(p["answer_count"],1)
        self.assertEqual(p["omitted_answer_count"],1)
        self.assertEqual(p["reported_answers"],[])
        self.assertNotIn("SECRET_TOKEN_PASSWORD",json.dumps(r))

    def test_zero_empty_and_limit_inputs(self):
        r=normalize_telemetry(b"",source="zeek_conn",site_id="a",sensor_id="b")
        self.assertEqual(r["events"],[])
        self.assertEqual(r["coverage"]["line_count"],0)
        self.assertFalse(r["coverage"]["complete"])
        for raw in (b"x"*(MAX_BYTES+1),b"\n"*(MAX_LINES+1),b"x"*(MAX_LINE_BYTES+1)):
            with self.assertRaises(TelemetryLimitError):
                normalize_telemetry(raw,source="zeek_conn",site_id="a",sensor_id="b")
        with self.assertRaises(TelemetryError):
            normalize_telemetry(b"",source="wrong",site_id="a",sensor_id="b")
        with self.assertRaises(TelemetryError):
            normalize_telemetry(b"",source="zeek_conn",site_id="../outside",sensor_id="b")
        with self.assertRaises(TelemetryError):
            normalize_telemetry(b"",source="zeek_conn",site_id="a",sensor_id="b",artifact_name="../secret")

    def test_tampered_normalized_event_rejected(self):
        a=batch("zeek_conn",[conn()])
        a["events"][0]["site_id"]="other-site"
        with self.assertRaises(TelemetryError):
            correlate_telemetry([a])

    def test_dense_index_does_not_emit_quadratic_links(self):
        # A deliberately dense shared identifier/time/tuple creates ambiguity.
        # 3000 x 3000 possible naive pairs; indexed correlation must not enumerate them.
        size=3000
        a=batch("zeek_conn",[conn(uid=f"C{i}",ts=TS+i/100000) for i in range(size)])
        b=batch("suricata_eve",[eve(flow_id=i,alert={"signature_id":i,"signature":"Controlled fixture","severity":3}) for i in range(size)])
        start=time.perf_counter()
        r=correlate_telemetry([a,b])
        elapsed=time.perf_counter()-start
        self.assertEqual(len(r["events"]),size*2)
        self.assertEqual(len(r["correlations"]),0)
        self.assertTrue(all(x["correlation_status"]=="ambiguous" for x in r["alerts"]))
        print(f"Controlled dense correlation {size*2} events took {elapsed:.3f}s")


if __name__=="__main__":
    unittest.main()
