#!/usr/bin/env python3
"""Create reproducible fictional, offline Zeek and Suricata JSONL + expected outcomes.

No sensor execution, packet transmission, customer data or external network access.
Use the file contents with NetFusion's authorized import flow.
"""
import argparse
import base64
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

def community_v1(src,dst,sport,dport,proto):
    sa,da=ipaddress.ip_address(src).packed,ipaddress.ip_address(dst).packed
    if (sa,sport)>(da,dport):
        sa,da,sport,dport=da,sa,dport,sport
    inp=struct.pack("!H",0)+sa+da+struct.pack("!BBHH",proto,0,sport,dport)
    return "1:"+base64.b64encode(hashlib.sha1(inp).digest()).decode("ascii")

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("output",type=Path)
    args=ap.parse_args()
    output=args.output;output.mkdir(parents=True,exist_ok=True)
    client,server,dns_srv="10.10.0.10","10.10.0.20","10.10.0.53"
    base=1766664000
    service_comm=community_v1(client,server,51000,8443,6)
    dns_comm=community_v1(client,dns_srv,53001,53,17)
    conn={"ts":base,"uid":"C001","id.orig_h":client,"id.orig_p":51000,
          "id.resp_h":server,"id.resp_p":8443,"proto":"tcp","conn_state":"SF",
          "community_id":service_comm,"service":"ssl","orig_bytes":64,"resp_bytes":128}
    dns_conn={"ts":base,"uid":"DNS001","id.orig_h":client,"id.orig_p":53001,
              "id.resp_h":dns_srv,"id.resp_p":53,"proto":"udp","conn_state":"SF",
              "community_id":dns_comm,"service":"dns"}
    dns={"ts":base+1,"uid":"DNS001","id.orig_h":client,"id.orig_p":53001,
         "id.resp_h":dns_srv,"id.resp_p":53,"proto":"udp","query":"updates.example.test",
         "community_id":dns_comm,"trans_id":4369,"qtype_name":"A","rcode":0,
         "rcode_name":"NOERROR","answers":["192.0.2.44"]}
    failure={**dns,"uid":"DNS002","trans_id":4370,"query":"missing.example.test",
             "rcode":3,"rcode_name":"NXDOMAIN","answers":[]}
    alert={"timestamp":"2025-12-25T09:20:02.000000+00:00","event_type":"alert",
           "flow_id":9007199254741001,"src_ip":client,"src_port":51000,"dest_ip":server,
           "dest_port":8443,"proto":"TCP","community_id":service_comm,
           "alert":{"signature_id":1000001,"signature":"Controlled example: review observed connection",
                "severity":3,"category":"Fictional QA fixture","action":"allowed"},
           "payload":"intentionally_excluded_demo_payload"}
    from datetime import datetime, timezone
    alert["timestamp"]=datetime.fromtimestamp(base+2,timezone.utc).isoformat()
    stats={"timestamp":alert["timestamp"],"event_type":"stats","stats":{}}
    items={"zeek-conn.jsonl":("zeek_conn",[conn,conn,dns_conn]),
           "zeek-dns.jsonl":("zeek_dns",[dns,failure]),
           "suricata-eve.jsonl":("suricata_eve",[alert,stats])}
    manifest={"synthetic":True,"site_id":"site-a","sensor_id":"sensor-a","artifacts":{},
              "expected":{"unique_events":5,"alerts":1,"alert_correlations":1,
                          "alert_correlation_method":"community_id","source_links":1,
                          "no_claim_of_compromise":True,
                          "duplicate_conn_records":1,"unsupported_eve_records":1},
              "limitations":["Fictional logs, not evidence of an actual sensor or customer environment.",
                             "Community ID seed zero computed according to the v1 spec."],
             }
    for name,(source,rows) in items.items():
        raw=b"".join(json.dumps(row,separators=(",",":"),sort_keys=True).encode()+b"\n" for row in rows)
        (output/name).write_bytes(raw)
        manifest["artifacts"][name]={"source":source,"sha256":hashlib.sha256(raw).hexdigest(),"line_count":len(rows)}
    (output/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n")
    print("Created synthetic telemetry fixture with manifest:",output)

if __name__=="__main__":
    main()
