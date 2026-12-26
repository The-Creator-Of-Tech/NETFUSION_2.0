"""Bounded offline telemetry normalization and evidence linking.

Only processes explicit, authorized file bytes; no network calls, command execution,
DNS lookup, vulnerability inference, or detection claims. Source IDs are assertions
made by the importer and must be assigned by the caller's authorized project scope.
"""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import math
import re

SCHEMA_VERSION = "netfusion-telemetry-v1"
MAX_BYTES = 8 * 1024 * 1024
MAX_LINES = 25_000
MAX_LINE_BYTES = 64 * 1024
MAX_BATCHES = 8
MAX_BATCH_RECORDS = 50_000
MAX_ISSUES = 100
SOURCES = frozenset({"zeek_conn", "zeek_dns", "suricata_eve"})
SCOPE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
SAFE_HASH = re.compile(r"^[0-9a-f]{64}$")
COMMUNITY = re.compile(r"^1:[A-Za-z0-9+/]{26}[AEIMQUYcgkosw048]=$")
UID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
DNS_NAME = re.compile(r"^[A-Za-z0-9_*-]+(?:\.[A-Za-z0-9_*-]+)*\.?$")
TRANSPORT = frozenset({"tcp", "udp", "icmp", "icmpv6", "sctp"})
LIMITATIONS = [
    "Imported records are assertions from the supplied sensors; no independent authenticity or sensor coverage verification.",
    "Time bounds show recorded events only. Missing logs, clock drift, encrypted traffic and packet loss can limit visibility.",
    "Alert signatures and correlations are investigation leads, not proof of malicious activity, vulnerability or compromise.",
    "Source hashes establish imported byte identity only, not chain of custody before import.",
]


class TelemetryError(ValueError):
    """Safe rejection message without raw untrusted record contents."""


class TelemetryLimitError(TelemetryError):
    """Input exceeded a hard processing bound."""


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _scope(value):
    if not isinstance(value, str) or not SCOPE.fullmatch(value):
        raise TelemetryError("invalid_scope")
    return value


def _filename(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 180 or any(ch in value for ch in ("/", "\\", ":", "\x00")) or not value.isprintable() or value in {".", ".."}:
        raise TelemetryError("invalid_artifact_name")
    return value


def _obj_unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise TelemetryError("duplicate_json_key")
        out[key] = value
    return out


def _invalid_constant(_):
    raise TelemetryError("non_finite_json_number")


def _txt(value, *, maximum=128, optional=False):
    if value is None and optional:
        return None
    if not isinstance(value, str) or not 1 <= len(value) <= maximum or not value.isprintable():
        raise TelemetryError("invalid_text_field")
    return value


def _int(value, minimum=0, maximum=2**53-1, optional=False):
    if value is None and optional:
        return None
    if type(value) is not int or not minimum <= value <= maximum:
        raise TelemetryError("invalid_integer_field")
    return value


def _number(value, minimum=0, maximum=2**53-1, optional=False):
    if value is None and optional:
        return None
    if type(value) not in (int, float) or not (minimum <= value <= maximum):
        raise TelemetryError("invalid_numeric_field")
    return value


def _ip(value):
    if not isinstance(value, str) or len(value) > 45 or "%" in value:
        raise TelemetryError("invalid_ip")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise TelemetryError("invalid_ip") from None


def _time(value, *, iso=False):
    try:
        if iso:
            if not isinstance(value, str) or len(value) > 40:
                raise ValueError
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                raise ValueError
            dt = dt.astimezone(timezone.utc)
        else:
            ts = _number(value, maximum=4_102_444_800)
            dt = datetime.fromtimestamp(ts, timezone.utc)
        if not 1970 <= dt.year <= 2099:
            raise ValueError
        return dt.isoformat(timespec="microseconds").replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError, TypeError):
        raise TelemetryError("invalid_timestamp") from None


def _identifier(value, regex, code, *, required=False):
    if value is None and not required:
        return None
    if not isinstance(value, str) or not regex.fullmatch(value):
        raise TelemetryError(code)
    return value


def _transport(value):
    val = _txt(value, maximum=20).lower()
    if val not in TRANSPORT:
        raise TelemetryError("unsupported_transport")
    return val


def _domain(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 254 or not DNS_NAME.fullmatch(value):
        raise TelemetryError("invalid_dns_name")
    name = value.rstrip(".").lower()
    if not name or len(name) > 253 or any(len(label) > 63 for label in name.split(".")):
        raise TelemetryError("invalid_dns_name")
    return name



PIVOT_TIMESTAMP = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$"
)


def normalize_pivot_query(site_id, kind, value, start, end):
    """Normalize a single exact entity and explicit UTC/offset time window.

    No regular expressions from the caller, substring matching, wildcard
    expansion, implicit local timezone, DNS resolution or network request.
    Only the imported normalized observation vocabulary can be queried.
    """
    site_id = _scope(site_id)
    if kind == "ip":
        value = _ip(value)
    elif kind == "domain":
        value = _domain(value)
        if "*" in value:
            raise TelemetryError("wildcard_not_supported")
        try:
            ipaddress.ip_address(value)
        except ValueError:
            pass
        else:
            raise TelemetryError("use_ip_kind_for_ip_literal")
    else:
        raise TelemetryError("invalid_pivot_kind")

    times = []
    for timestamp in (start, end):
        if (not isinstance(timestamp, str) or not PIVOT_TIMESTAMP.fullmatch(timestamp)
                or timestamp.endswith("-00:00")):
            raise TelemetryError("explicit_timestamp_required")
        normalized = _time(timestamp, iso=True)
        times.append(datetime.fromisoformat(normalized.replace("Z", "+00:00")))
    if not timedelta(0) < times[1] - times[0] <= timedelta(days=7):
        raise TelemetryError("invalid_pivot_window")
    start, end = [t.isoformat(timespec="microseconds").replace("+00:00", "Z") for t in times]
    return {"site_id":site_id, "kind":kind, "value":value, "start":start, "end":end}


def pivot_matched_fields(event, query):
    """Report the exact observation fields containing the normalized value."""
    value, kind = query["value"], query["kind"]
    fields = []
    if kind == "ip":
        for key in ("src_ip", "dst_ip"):
            if event[key] == value:
                fields.append(key)
    # Only selected normalized DNS answer values are retained by the parser.
    # A reported answer is not an inferred connection to that answer.
    if event["kind"] == "dns":
        attrs = event["attributes"]
        if not isinstance(attrs, dict) or not isinstance(attrs.get("query"),str):
            raise TelemetryError("invalid_normalized_dns_fields")
        answers = attrs.get("reported_answers")
        if not isinstance(answers,list) or len(answers)>128 or not all(isinstance(answer,str) for answer in answers):
            raise TelemetryError("invalid_normalized_dns_answers")
        if kind == "domain" and attrs["query"] == value:
            fields.append("dns_query")
        if value in answers:
            fields.append("dns_answer")
    return fields

def _flow_id(value):
    # Suricata flow IDs may be 64-bit. Encode as strings to preserve JS precision.
    if value is None:
        return None
    return str(_int(value, maximum=2**64-1))


def _projection(source, row):
    """Closed output schema from required/validated known input fields."""
    if not isinstance(row, dict):
        raise TelemetryError("expected_json_object")
    if source.startswith("zeek"):
        t = _time(row.get("ts"))
        transport = _transport(row.get("proto"))
        src_ip, dst_ip = _ip(row.get("id.orig_h")), _ip(row.get("id.resp_h"))
        src_port, dst_port = _int(row.get("id.orig_p"), maximum=65535), _int(row.get("id.resp_p"), maximum=65535)
        uid = _identifier(row.get("uid"), UID, "invalid_uid", required=True)
        comm = _identifier(row.get("community_id"), COMMUNITY, "invalid_community_id")
        flow_id = None
        if source == "zeek_conn":
            kind = "connection"
            attributes = {"connection_state": _txt(row.get("conn_state"), maximum=12)}
            for incoming, outgoing in (
                ("orig_bytes", "source_bytes"), ("resp_bytes", "destination_bytes"),
                ("orig_pkts", "source_packets"), ("resp_pkts", "destination_packets"),
                ("missed_bytes", "missed_bytes"),
            ):
                if row.get(incoming) is not None:
                    attributes[outgoing] = _int(row[incoming])
            if row.get("duration") is not None:
                attributes["duration_seconds"] = _number(row["duration"], maximum=31_536_000)
            if row.get("service") is not None:
                # Source identification, not an inferred application version.
                attributes["reported_service"] = _txt(row["service"], maximum=120)
        else:
            kind = "dns"
            if transport not in {"tcp", "udp"}:
                raise TelemetryError("invalid_dns_transport")
            query = _domain(row.get("query"))
            qtype = _txt(row.get("qtype_name"), maximum=16).upper()
            attributes = {"query": query, "query_type": qtype,
                          "rcode": _int(row.get("rcode"), maximum=65535, optional=True),
                          "rcode_name": _txt(row.get("rcode_name"), maximum=24, optional=True),
                          "transaction_id": _int(row.get("trans_id"), maximum=65535)}
            answers = row.get("answers", [])
            if not isinstance(answers, list) or len(answers) > 128:
                raise TelemetryError("invalid_dns_answers")
            # DNS TXT and other opaque answer content can hold sensitive data.
            # Retain only address/name values for selected types; never pass arbitrary answer blobs.
            projected = []
            if qtype in {"A", "AAAA", "CNAME", "PTR", "NS", "MX"}:
                for answer in answers:
                    if not isinstance(answer, str):
                        raise TelemetryError("invalid_dns_answer")
                    try:
                        projected.append(_ip(answer))
                    except TelemetryError:
                        try:
                            projected.append(_domain(answer))
                        except TelemetryError:
                            pass
            attributes.update({"reported_answers": projected,
                               "answer_count": len(answers),
                               "omitted_answer_count": len(answers)-len(projected)})
    else:
        kind = row.get("event_type")
        if not isinstance(kind, str) or not 1 <= len(kind) <= 64:
            raise TelemetryError("invalid_event_type")
        if kind not in ("alert", "flow"):
            return None  # supported EVE subset only; counted visibly
        t = _time(row.get("timestamp"), iso=True)
        transport = _transport(row.get("proto"))
        src_ip, dst_ip = _ip(row.get("src_ip")), _ip(row.get("dest_ip"))
        src_port = _int(row.get("src_port"), maximum=65535, optional=transport in {"icmp","icmpv6"})
        dst_port = _int(row.get("dest_port"), maximum=65535, optional=transport in {"icmp","icmpv6"})
        uid = None
        comm = _identifier(row.get("community_id"), COMMUNITY, "invalid_community_id")
        flow_id = _flow_id(row.get("flow_id"))
        if kind == "alert":
            alert = row.get("alert")
            if not isinstance(alert, dict):
                raise TelemetryError("invalid_alert")
            attributes = {
                "signature_id": _int(alert.get("signature_id"), maximum=2**32-1),
                "signature": _txt(alert.get("signature"), maximum=256),
                "reported_severity": _int(alert.get("severity"), minimum=0, maximum=255),
                "category": _txt(alert.get("category"), maximum=128, optional=True),
                "sensor_action": _txt(alert.get("action"), maximum=24, optional=True),
            }
            for field in ("gid", "rev"):
                if alert.get(field) is not None:
                    attributes[field] = _int(alert[field], maximum=2**32-1)
        else:
            flow = row.get("flow")
            if not isinstance(flow, dict):
                raise TelemetryError("invalid_flow")
            attributes = {}
            for field in ("pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient"):
                if flow.get(field) is not None:
                    attributes[field] = _int(flow[field])
            for field in ("state", "reason"):
                if flow.get(field) is not None:
                    attributes[field] = _txt(flow[field], maximum=32)
        if row.get("app_proto") is not None:
            attributes["reported_app_protocol"] = _txt(row["app_proto"], maximum=64)
    return {"kind":kind, "event_time":t, "src_ip":src_ip, "src_port":src_port,
            "dst_ip":dst_ip, "dst_port":dst_port, "transport":transport,
            "uid":uid, "community_id":comm, "flow_id":flow_id,
            "attributes":{k:v for k,v in attributes.items() if v is not None}}


def normalize_telemetry(data: bytes, *, source: str, site_id: str, sensor_id: str,
                        artifact_name: str = "telemetry.jsonl") -> dict:
    """Validate a bounded JSON Lines artifact and produce compact observations.

    Each record reference includes the SHA-256 of exact source bytes including the
    original line ending, with offset and length. Invalid input lines are counted,
    never copied into output. Hard limits reject the whole upload.
    """
    if not isinstance(data, bytes):
        raise TelemetryError("expected_bytes")
    if len(data) > MAX_BYTES:
        raise TelemetryLimitError("artifact_byte_limit")
    if not isinstance(source, str) or source not in SOURCES:
        raise TelemetryError("unsupported_source")
    site_id, sensor_id, artifact_name = _scope(site_id), _scope(sensor_id), _filename(artifact_name)
    artifact_sha = _sha(data)
    # Bound records before full split; only LF is a JSONL line separator.
    count = data.count(b"\n") + bool(data and not data.endswith(b"\n"))
    if count > MAX_LINES:
        raise TelemetryLimitError("artifact_record_limit")
    lines = data.split(b"\n")
    if not data or data.endswith(b"\n"):
        lines.pop()
    events, issues = {}, []
    offset = malformed = blanks = unsupported = accepted = 0
    for i, content in enumerate(lines, 1):
        raw = content + (b"\n" if offset + len(content) < len(data) else b"")
        start = offset
        offset += len(raw)
        if len(raw) > MAX_LINE_BYTES:
            raise TelemetryLimitError("record_byte_limit")
        if not raw.strip():
            blanks += 1
            continue
        try:
            row = json.loads(content.decode("utf-8", errors="strict"), object_pairs_hook=_obj_unique, parse_constant=_invalid_constant)
            event = _projection(source, row)
        except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError) as exc:
            malformed += 1
            if len(issues) < MAX_ISSUES:
                code = str(exc) if isinstance(exc, TelemetryError) else "invalid_json_or_schema"
                issues.append({"line": i, "code": code})
            continue
        if event is None:
            unsupported += 1
            continue
        event.update({"site_id":site_id,"sensor_id":sensor_id, "source":source})
        event_id = _sha(_canonical(event))
        ref = {"artifact_sha256":artifact_sha,"line_number":i,"line_sha256":_sha(raw),
               "byte_offset":start,"byte_length":len(raw),"source":source,
               "site_id":site_id,"sensor_id":sensor_id}
        accepted += 1
        if event_id in events:
            events[event_id]["source_refs"].append(ref)
        else:
            event.update({"id":event_id, "source_refs":[ref]})
            events[event_id] = event
    sorted_events = sorted(events.values(), key=lambda e: (e["event_time"], e["id"]))
    return {
        "schema_version":SCHEMA_VERSION,
        "artifact":{"sha256":artifact_sha,"filename":artifact_name,"site_id":site_id,
                    "sensor_id":sensor_id,"source":source,"bytes":len(data)},
        "coverage":{"line_count":count,"accepted_records":accepted,"unique_events":len(events),
                    "duplicate_records":accepted-len(events),"malformed_records":malformed,
                    "unsupported_records":unsupported,"blank_records":blanks,
                    "first_seen":sorted_events[0]["event_time"] if sorted_events else None,
                    "last_seen":sorted_events[-1]["event_time"] if sorted_events else None,
                    "complete":False, "issues":issues,
                    "issues_truncated":malformed>len(issues)},
        "events":sorted_events,
        "limitations":LIMITATIONS + ["Sensor-clock synchronization has not been verified; incomplete imports must remain visible."],
    }


def _tuple(event):
    # Direction-independent, port-conscious tuple; ID alone is insufficient.
    if event["transport"] in {"icmp","icmpv6"}:
        # ICMP type/code in Zeek ports differs from EVE null ports; do not guess.
        return None
    return (event["transport"],) + tuple(sorted(((event["src_ip"],event["src_port"]), (event["dst_ip"],event["dst_port"]))))


def _keys(event):
    t = _tuple(event)
    if not t:
        return []
    site, sensor = event["site_id"], event["sensor_id"]
    keys = []
    if event.get("community_id"):
        keys.append(("community_id", site, event["community_id"], t))
    if event.get("uid"):
        keys.append(("zeek_uid", site, sensor, event["uid"], t))
    if event.get("flow_id"):
        keys.append(("suricata_flow_id", site, sensor, event["flow_id"], t))
    return keys


def _validate_event(event, artifact):
    # Batches come from normalize_telemetry. Verify scope/projection ID at the boundary
    # before indexing; never accept caller-supplied cross-site event identities.
    try:
        if any(event[k] != artifact[k] for k in ("site_id","sensor_id","source")):
            raise ValueError
        projection = {k:v for k,v in event.items() if k not in ("id","source_refs")}
        if not SAFE_HASH.fullmatch(event["id"]) or event["id"] != _sha(_canonical(projection)):
            raise ValueError
        if event["kind"] not in {"connection","dns","alert","flow"}:
            raise ValueError
        _scope(event["site_id"])
        _scope(event["sensor_id"])
        _ip(event["src_ip"]); _ip(event["dst_ip"])
        transport=_transport(event["transport"])
        _int(event["src_port"],maximum=65535,optional=transport in {"icmp","icmpv6"})
        _int(event["dst_port"],maximum=65535,optional=transport in {"icmp","icmpv6"})
        _identifier(event.get("uid"),UID,"invalid_uid")
        _identifier(event.get("community_id"),COMMUNITY,"invalid_community_id")
        if event.get("flow_id") is not None:
            val=event["flow_id"]
            if not isinstance(val,str) or not re.fullmatch(r"[0-9]{1,20}",val) or int(val)>2**64-1:
                raise ValueError
        _time(event["event_time"],iso=True)
        if not isinstance(event["source_refs"],list) or not 1<=len(event["source_refs"])<=MAX_LINES:
            raise ValueError
        for ref in event["source_refs"]:
            if any(ref[k] != artifact[k] for k in ("site_id","sensor_id","source")) or ref["artifact_sha256"] != artifact["sha256"]:
                raise ValueError
            if not SAFE_HASH.fullmatch(ref["line_sha256"]):
                raise ValueError
            _int(ref["line_number"], minimum=1,maximum=MAX_LINES)
            _int(ref["byte_offset"],maximum=MAX_BYTES)
            _int(ref["byte_length"],minimum=1,maximum=MAX_LINE_BYTES)
            if ref["byte_offset"]+ref["byte_length"]>artifact["bytes"]:
                raise ValueError
        return datetime.fromisoformat(event["event_time"].replace("Z","+00:00")).timestamp()
    except (KeyError,TypeError,ValueError,OverflowError):
        raise TelemetryError("invalid_normalized_event") from None


def correlate_telemetry(batches: list[dict], max_delta_seconds: int = 300) -> dict:
    """Corroborate exact identifiers and canonical tuples inside bounded time windows.

    The index / bisect design is O(n log n) and returns at most two findings per
    alert (connection and flow). Multiple candidates in a class are explicitly
    ambiguous, never selected heuristically. UID scope is site+sensor; Community
    ID may span sensors only in the same site and time window. Dedup preserves all
    distinct provenance references. Caller must use a single authorized project.
    """
    if not isinstance(batches,list) or len(batches)>MAX_BATCHES:
        raise TelemetryLimitError("batch_limit")
    if type(max_delta_seconds) is not int or not 1<=max_delta_seconds<=300:
        raise TelemetryError("invalid_time_window")
    total_records = total_refs = 0
    merged, times, ref_sets, coverage = {}, {}, {}, []
    for batch in batches:
        try:
            if batch["schema_version"]!=SCHEMA_VERSION or not isinstance(batch["events"],list):
                raise ValueError
            artifact=batch["artifact"]
            for field in ("site_id","sensor_id"):
                _scope(artifact[field])
            if artifact["source"] not in SOURCES or not SAFE_HASH.fullmatch(artifact["sha256"]):
                raise ValueError
            _int(artifact["bytes"],maximum=MAX_BYTES)
            coverage.append({"artifact":artifact,"coverage":batch["coverage"]})
            total_records += _int(batch["coverage"]["line_count"],maximum=MAX_LINES)
            if total_records>MAX_BATCH_RECORDS or len(batch["events"])>MAX_LINES:
                raise TelemetryLimitError("batch_record_limit")
        except TelemetryLimitError:
            raise
        except (KeyError,TypeError,ValueError):
            raise TelemetryError("invalid_normalized_batch") from None
        for event in batch["events"]:
            ts = _validate_event(event, artifact)
            total_refs += len(event["source_refs"])
            if total_refs>MAX_BATCH_RECORDS:
                raise TelemetryLimitError("batch_reference_limit")
            eid=event["id"]
            # One bound per distinct physical record across all submitted batches.
            if eid not in merged:
                merged[eid]={k:v for k,v in event.items() if k!="source_refs"}
                merged[eid]["source_refs"]=[]
                ref_sets[eid]=set()
                times[eid]=ts
            for ref in event["source_refs"]:
                key=(ref["artifact_sha256"],ref["line_number"],ref["source"],ref["site_id"],ref["sensor_id"])
                if key not in ref_sets[eid]:
                    ref_sets[eid].add(key)
                    merged[eid]["source_refs"].append(ref)
    indexes=defaultdict(list)
    for eid,event in merged.items():
        if event["kind"] in {"connection","flow","dns"}:
            for key in _keys(event):
                indexes[(key,event["kind"])].append((times[eid],eid))
    for values in indexes.values():
        values.sort()
    correlations, alerts, source_links = [], [], []

    def candidate(event, target_kind, allowed_methods=None):
        found, methods, ambiguous = set(), {}, False
        ts=times[event["id"]]
        for key in _keys(event):
            if allowed_methods is not None and key[0] not in allowed_methods:
                continue
            values=indexes.get((key,target_kind),[])
            lo=bisect_left(values,(ts-max_delta_seconds,""))
            hi=bisect_right(values,(ts+max_delta_seconds,"~"))
            # Do not expand dense candidate sets. Never guess among candidates.
            if hi-lo>1:
                ambiguous=True
            elif hi-lo==1:
                eid=values[lo][1]
                related=merged[eid]
                # Contradictory identifiers are not corroboration, even if a secondary
                # source identifier happens to coincide.
                if event.get("community_id") and related.get("community_id") and event["community_id"]!=related["community_id"]:
                    ambiguous=True
                    continue
                found.add(eid)
                methods[eid]=key[0]
        if ambiguous or len(found)>1:
            return None, None, "ambiguous"
        if not found:
            return None,None,"unmatched"
        target=next(iter(found))
        return target,methods[target],"corroborated"

    ordered=sorted(merged.values(),key=lambda e:(e["event_time"],e["id"]))
    for event in ordered:
        eid=event["id"]
        if event["kind"]=="alert":
            related=[]
            ambiguous=False
            for target_kind in ("connection","flow"):
                match,method,status=candidate(event,target_kind)
                ambiguous |= status=="ambiguous"
                if match:
                    correlations.append({"alert_id":eid,"related_event_id":match,"method":method,
                                         "delta_seconds":round(abs(times[eid]-times[match]),6)})
                    related.append(match)
            alerts.append({**event,"related_event_ids":related,
                           "correlation_status":"ambiguous" if ambiguous else "corroborated" if related else "unmatched"})
        elif event["kind"]=="dns":
            match,method,status=candidate(event,"connection",{"zeek_uid"})
            if match:
                source_links.append({"event_id":eid,"related_event_id":match,"method":method,
                                     "delta_seconds":round(abs(times[eid]-times[match]),6)})
    return {"schema_version":SCHEMA_VERSION,"events":ordered,"alerts":alerts,
            "correlations":correlations,"source_links":source_links,"coverage":coverage,
            "compromised":"unknown","limitations":LIMITATIONS+[
                "Correlation uses source-provided identifiers and observed tuple/time, not proof of causality.",
                "Ambiguous or missing candidates remain unresolved; no completeness or intrusion verdict is inferred.",
            ]}
