"""Deterministic report builder. No simulated findings or default observations."""
def executive_report(data):
    analysis = data.get("analysis") if isinstance(data.get("analysis"), dict) else {}
    stats = analysis.get("total_packets", data.get("packetCount"))
    packets = str(stats) if isinstance(stats, int) and stats >= 0 else "Unknown"
    lines = ["# Executive Summary", "Evidence submitted for review; no independent verification of caller claims.",
             "# Overall Risk Rating & Confidence", "Risk: undetermined. Confidence: not measured.",
             "# Network Activity Observations", f"Total packets: {packets}"]
    protocols = analysis.get("protocols")
    if isinstance(protocols, dict) and protocols:
        lines.extend(f"- {str(k)[:80]}: {v}" for k,v in protocols.items() if isinstance(v,int) and v >= 0)
    else:
        lines.append("Protocol breakdown: unknown.")
    for header,key in [("Critical Findings","alerts"),("Indicators (unverified)","iocs"),("Host Risk Analysis & Evidence","riskHosts"),("MITRE ATT&CK Mapping","mitreMapping"),("Timeline Intelligence","timeline")]:
        lines.append("# "+header)
        records = data.get(key)
        if not isinstance(records,list) or not records:
            lines.append("Not supplied; no conclusion.")
            continue
        for idx,row in enumerate(records[:100],1):
            if not isinstance(row,dict): continue
            # Evidence labels are source assertions, not a finding of fact.
            import json
            lines.append(f"- Submitted item {idx}: {json.dumps(row,ensure_ascii=False,default=str)[:1000]}")
    lines.extend(["# Recommendations", "Validate evidence and provenance before drawing conclusions or taking action.",
                  "# Conclusion", "This is a deterministic summary, not a verified incident verdict."])
    return {"report":"\n\n".join(lines), "source":"submitted_evidence", "verified":False, "risk":"undetermined"}
