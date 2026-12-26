"""Deliberate, local imports of published dataset formats; no network I/O."""
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
from urllib.parse import urlsplit

SOURCES = {
    "nvd-cve": {"name": "NIST National Vulnerability Database", "url": "https://nvd.nist.gov/developers/vulnerabilities", "kinds": ["cve"]},
    "mitre-enterprise": {"name": "MITRE Enterprise ATT&CK", "url": "https://attack.mitre.org/resources/attack-data-and-tools/", "kinds": ["technique", "actor", "campaign", "software", "mitigation", "tactic"]},
    "threatfox": {"name": "abuse.ch ThreatFox", "url": "https://threatfox.abuse.ch/api/", "kinds": ["ioc"]},
}
KINDS = frozenset(kind for source in SOURCES.values() for kind in source["kinds"])
MAX_RECORDS = 150_000
MAX_EDGES = 200_000
# Limit object materialization before json.loads. A 64 MiB text file can
# otherwise expand into millions of small Python objects. The official full
# Enterprise ATT&CK v19.1 bundle (53 MiB) uses ~1.54M structural tokens,
# 166,880 containers, 1.15M strings and depth five.
MAX_JSON_STRUCTURAL = 3_000_000
MAX_JSON_CONTAINERS = 400_000
MAX_JSON_STRINGS = 2_500_000
MAX_JSON_DEPTH = 64
MAX_JSON_STRING_BYTES = 256 * 1024
_JSON_PUNCTUATION = re.compile(rb'["\\\[\]{},:]')
_HEX = re.compile(r"^[a-fA-F0-9]+$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_STIX = re.compile(r"^[a-z][a-z0-9-]{0,63}--" + _UUID + "$")


class CatalogError(ValueError):
    pass


def require(condition, message="Invalid published dataset format"):
    if not condition:
        raise CatalogError(message)


def integer(v):
    return isinstance(v, int) and not isinstance(v, bool)


def utc(value):
    require(isinstance(value, str) and len(value) <= 40, "A UTC timestamp is required")
    try:
        # ThreatFox's documented API date form ends with a literal " UTC".
        # Accept this published format without assuming arbitrary timezone names.
        if value.endswith(" UTC"):
            value = value[:-4] + "+00:00"
        d = datetime.fromisoformat(value.replace("Z", "+00:00"))
        # NVD timestamps and ThreatFox publisher observations are UTC even when no suffix.
        d = d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d.astimezone(timezone.utc)
        return d.isoformat(timespec="microseconds").replace("+00:00", "Z")
    except (ValueError, OverflowError):
        raise CatalogError("Invalid publisher timestamp") from None


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sha(value):
    return hashlib.sha256(value).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON object key")
        result[key] = value
    return result


def _guard_json_complexity(raw):
    """Bound JSON object/string creation before decoding/parsing.

    A scanner only counts unescaped punctuation outside strings. JSON's
    actual parser still validates full syntax, escape sequences and values.
    """
    quoted = False
    escape_until = -1
    string_start = 0
    tokens = containers = strings = 0
    stack = []
    for match in _JSON_PUNCTUATION.finditer(raw):
        i = match.start()
        ch = raw[i]
        if quoted:
            require(i - string_start <= MAX_JSON_STRING_BYTES,
                    "Dataset JSON string exceeds complexity limit")
            if i <= escape_until:
                continue
            if ch == 92:  # escape skips precisely the next byte
                escape_until = i + 1
            elif ch == 34:
                quoted = False
            continue
        if ch == 34:
            strings += 1
            require(strings <= MAX_JSON_STRINGS, "Dataset JSON has too many strings")
            quoted = True
            string_start = i + 1
            escape_until = -1
        elif ch in (123, 91):  # { [
            containers += 1
            tokens += 1
            require(containers <= MAX_JSON_CONTAINERS and len(stack) < MAX_JSON_DEPTH,
                    "Dataset JSON exceeds container or nesting limit")
            stack.append(ch)
        elif ch in (125, 93):  # } ]
            tokens += 1
            require(stack and stack[-1] == (123 if ch == 125 else 91),
                    "Malformed dataset JSON containers")
            stack.pop()
        elif ch in (58, 44):  # : ,
            tokens += 1
        require(tokens <= MAX_JSON_STRUCTURAL, "Dataset JSON exceeds structural limit")
    require(not quoted and not stack, "Unterminated dataset JSON")


def load_json(raw):
    _guard_json_complexity(raw)
    try:
        return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object,
                          parse_constant=lambda _: (_ for _ in ()).throw(CatalogError("Non-finite JSON number")))
    except (ValueError, UnicodeError, RecursionError, OverflowError):
        raise CatalogError("Dataset must be finite, valid UTF-8 JSON with unique keys") from None


def obj(value):
    require(isinstance(value, dict))
    return value


def arr(value, maximum=MAX_EDGES):
    require(isinstance(value, list) and len(value) <= maximum, "Invalid or too many dataset records")
    return value


def s(value, limit=4000, *, optional=False):
    if value is None and optional:
        return ""
    require(isinstance(value, str) and len(value) <= limit and "\x00" not in value, "Invalid or oversized record text")
    return value


def labels(value):
    return [s(x, 300) for x in arr(value or [], 100)]


def safe_https(value):
    """Retain citations as text only; never fetch or render arbitrary links."""
    value = s(value, 2000)
    try:
        u = urlsplit(value)
        require(u.scheme in {"http", "https"} and bool(u.hostname) and not u.username and not u.password)
    except ValueError:
        raise CatalogError("Invalid advisory reference") from None
    return value


def record(kind, ident, name, description, state, source_pointer, citation, **fields):
    require(kind in KINDS and 0 < len(ident) <= 200 and bool(name), "Missing catalog identity")
    return {"key": kind + ":" + ident, "kind": kind, "id": ident, "name": name,
            "description": description, "state": state,
            "source_ref": {"pointer": source_pointer, "citation": citation}, "fields": fields}


def edge(source, target, relation, ident, pointer, citation, description="", target_name=None, target_kind=None):
    return {"source": source, "target": target, "relationship": relation, "id": ident,
            "source_ref": {"pointer": pointer, "citation": citation}, "description": description,
            "target_name": target_name, "target_kind": target_kind}


def nvd(data):
    require(data.get("version") == "2.0" and data.get("format") == "NVD_CVE", "Use NVD CVE API or JSON feed 2.0")
    published = utc(data.get("timestamp"))
    entries = arr(data.get("vulnerabilities"), MAX_RECORDS)
    require(bool(entries), "NVD snapshot is empty")
    records, edges = [], []
    for i, item in enumerate(entries):
        cve = obj(obj(item).get("cve"))
        ident = s(cve.get("id"), 40)
        require(_CVE.fullmatch(ident) is not None, "Invalid CVE ID")
        desc = next((s(obj(x).get("value"), 8000) for x in arr(cve.get("descriptions", []), 100)
                     if x.get("lang") == "en"), "")
        state = s(cve.get("vulnStatus"), 100)
        ref = f"/vulnerabilities/{i}/cve"
        citation = "https://nvd.nist.gov/vuln/detail/" + ident
        scores = []
        metric_obj = obj(cve.get("metrics", {}))
        for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            for score in arr(metric_obj.get(metric_key, []), 30):
                score = obj(score)
                cvss = obj(score.get("cvssData"))
                base = cvss.get("baseScore")
                require(isinstance(base, (float, int)) and not isinstance(base, bool) and 0 <= base <= 10, "Invalid CVSS score")
                scores.append({"version": s(cvss.get("version"), 12), "score": base,
                               "severity": s(cvss.get("baseSeverity") or score.get("baseSeverity"), 30, optional=True),
                               "source": s(score.get("source"), 300, optional=True)})
        refs = []
        for j, r in enumerate(arr(cve.get("references", []), 1000)):
            r = obj(r)
            url = safe_https(r.get("url"))
            refs.append({"url": url, "tags": labels(r.get("tags"))})
            # Only the explicit publisher-listed reference, not an inferred association.
            edges.append(edge("cve:" + ident, "reference:" + sha(url.encode()), "lists reference",
                              f"{ident}:reference:{j}", f"{ref}/references/{j}", citation,
                              target_name=url, target_kind="reference"))
            require(len(edges) <= MAX_EDGES, "Too many references; select a smaller NVD snapshot")
        record_published = utc(cve.get("published"))
        record_modified = utc(cve.get("lastModified"))
        require(record_published <= record_modified <= published,
                "CVE publication/modification dates disagree with publisher snapshot")
        records.append(record("cve", ident, ident, desc, state, ref, citation,
                              published=record_published, modified=record_modified,
                              source_identifier=s(cve.get("sourceIdentifier"), 300, optional=True),
                              cvss=scores, references=refs))
    # A saved API page is not the full NVD. Never imply missing records are safe.
    coverage = {"received_records": len(entries), "total_reported": data.get("totalResults"),
                "start_index": data.get("startIndex"), "complete_catalog": False}
    for key in ("total_reported", "start_index"):
        require(coverage[key] is None or (integer(coverage[key]) and coverage[key] >= 0))
    return records, edges, published, "NVD JSON 2.0 / " + published, coverage


MITRE_TYPES = {
    "attack-pattern": ("technique", re.compile(r"^T\d{4}(?:\.\d{3})?$"), "techniques"),
    "intrusion-set": ("actor", re.compile(r"^G\d{4}$"), "groups"),
    "campaign": ("campaign", re.compile(r"^C\d{4}$"), "campaigns"),
    "malware": ("software", re.compile(r"^S\d{4}$"), "software"),
    "tool": ("software", re.compile(r"^S\d{4}$"), "software"),
    "course-of-action": ("mitigation", re.compile(r"^M\d{4}$"), "mitigations"),
    "x-mitre-tactic": ("tactic", re.compile(r"^TA\d{4}$"), "tactics"),
}


def mitre(data, requested_version):
    require(data.get("type") == "bundle", "Use a MITRE Enterprise ATT&CK STIX bundle")
    require(re.fullmatch(r"\d{1,3}\.\d{1,3}(?:\.\d{1,3})?", requested_version or "") is not None,
            "MITRE release version is required (for example 19.1)")
    entries = arr(data.get("objects"))
    require(bool(entries), "STIX snapshot is empty")
    records, edges, mapping = [], [], {}
    collected_version = None
    unsupported = 0
    seen_ids = set()
    for i, item in enumerate(entries):
        item = obj(item)
        typ = s(item.get("type"), 70)
        stix_id = s(item.get("id"), 120)
        require(_STIX.fullmatch(stix_id) and stix_id.startswith(typ + "--"), "Invalid STIX object ID")
        require(stix_id not in seen_ids, "Duplicate STIX object identity")
        seen_ids.add(stix_id)
        if typ == "x-mitre-collection":
            require(item.get("name") == "Enterprise ATT&CK", "Only Enterprise ATT&CK releases are supported")
            version = s(item.get("x_mitre_version"), 20)
            require(not collected_version or collected_version == version, "Conflicting MITRE release metadata")
            collected_version = version
        if typ not in MITRE_TYPES:
            if typ != "relationship":
                unsupported += 1
            continue
        kind, validator, section = MITRE_TYPES[typ]
        refs = arr(item.get("external_references", []), 250)
        ids = [obj(x).get("external_id", "") for x in refs
               if obj(x).get("source_name") == "mitre-attack" and validator.fullmatch(s(x.get("external_id", ""), 40))]
        require(len(set(ids)) <= 1, "Ambiguous ATT&CK external identity")
        if not ids: # Non-Enterprise/custom object; not silently treated as MITRE.
            unsupported += 1
            continue
        ident = ids[0]
        domains = item.get("x_mitre_domains")
        if domains is not None and "enterprise-attack" not in labels(domains):
            unsupported += 1
            continue
        require(all(k not in item or isinstance(item[k], bool) for k in ("revoked", "x_mitre_deprecated")),
                "Invalid STIX lifecycle flags")
        state = "revoked" if item.get("revoked") else "deprecated" if item.get("x_mitre_deprecated") else "published"
        citation = "https://attack.mitre.org/" + section + "/" + ident.replace(".", "/") + "/"
        r = record(kind, ident, s(item.get("name"), 400), s(item.get("description"), 16000, optional=True),
                   state, f"/objects/{i}", citation,
                   stix_id=stix_id, object_version=s(item.get("x_mitre_version"), 20, optional=True),
                   aliases=labels(item.get("aliases") or item.get("x_mitre_aliases")),
                   platforms=labels(item.get("x_mitre_platforms")),
                   modified=utc(item["modified"]) if item.get("modified") else None)
        records.append(r)
        mapping[stix_id] = r["key"]
    if collected_version:
        require(collected_version == requested_version, "Claimed version disagrees with MITRE collection metadata")
    require(any(r["kind"] == "technique" for r in records), "Bundle has no Enterprise ATT&CK techniques")
    skipped_edges = 0
    for i, item in enumerate(entries):
        if item["type"] != "relationship":
            continue
        source, target = s(item.get("source_ref"), 120), s(item.get("target_ref"), 120)
        if item.get("revoked") or item.get("x_mitre_deprecated") or source not in mapping or target not in mapping:
            skipped_edges += 1
            continue
        relation = s(item.get("relationship_type"), 100)
        require(re.fullmatch(r"[a-z][a-z0-9-]*", relation) is not None, "Invalid STIX relationship type")
        edges.append(edge(mapping[source], mapping[target], relation, item["id"], f"/objects/{i}",
                          SOURCES["mitre-enterprise"]["url"], s(item.get("description"), 16000, optional=True)))
        require(len(edges) <= MAX_EDGES, "Too many STIX relationships")
    return records, edges, requested_version, "ATT&CK Enterprise " + requested_version, {
        "received_objects": len(entries), "unsupported_objects": unsupported,
        "relationships_omitted": skipped_edges, "collection_version_confirmed": bool(collected_version),
        "complete_catalog": False}


def ioc_value(typ, value):
    if typ in {"md5_hash", "sha1_hash", "sha256_hash"}:
        require(len(value) == {"md5_hash": 32, "sha1_hash": 40, "sha256_hash": 64}[typ] and _HEX.fullmatch(value))
    elif typ == "domain":
        require(len(value) <= 253 and re.fullmatch(r"[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+\.?", value), "Invalid domain")
    elif typ == "ip:port":
        try:
            host, port = value.rsplit(":", 1)
            ipaddress.ip_address(host.strip("[]"))
            require(port.isascii() and port.isdigit() and 1 <= int(port) <= 65535)
        except ValueError:
            raise CatalogError("Invalid IP:port") from None
    elif typ == "url":
        safe_https(value)
    else:
        return False
    return True


def threatfox(data, acquired):
    require(data.get("query_status") == "ok", "Use a successful ThreatFox public API get_iocs response")
    entries = arr(data.get("data"), MAX_RECORDS)
    require(bool(entries), "ThreatFox snapshot is empty")
    records, unsupported = [], 0
    for i, item in enumerate(entries):
        item = obj(item)
        ident = str(item.get("id", ""))
        require(re.fullmatch(r"[0-9]{1,20}", ident) is not None, "Invalid ThreatFox indicator ID")
        typ, value = s(item.get("ioc_type"), 50), s(item.get("ioc"), 2000)
        if not ioc_value(typ, value):
            unsupported += 1
            continue
        confidence = item.get("confidence_level")
        require(confidence is None or (integer(confidence) and 0 <= confidence <= 100), "Invalid publisher confidence")
        first = utc(item.get("first_seen"))
        last = utc(item["last_seen"]) if item.get("last_seen") else None
        require(first <= acquired and (last is None or first <= last <= acquired), "IOC observations are later than snapshot acquisition")
        records.append(record("ioc", ident, value, s(item.get("threat_type_desc"), 1500, optional=True),
                              "publisher-reported", f"/data/{i}", "https://threatfox.abuse.ch/ioc/" + ident + "/",
                              indicator_type=typ, confidence_level=confidence, first_seen=first, last_seen=last,
                              threat_type=s(item.get("threat_type"), 100, optional=True),
                              malware=s(item.get("malware_printable") or item.get("malware"), 500, optional=True),
                              tags=labels(item.get("tags")), publisher_reference=s(item.get("reference"), 2000, optional=True)))
    require(bool(records), "No supported IOC records in snapshot")
    # Malware labels are not graph edges or confirmation of a compromise.
    return records, [], acquired, "ThreatFox reviewed export / " + acquired, {
        "received_records": len(entries), "unsupported_records": unsupported, "complete_catalog": False}


def normalize(source, raw, acquired, release=None):
    require(source in SOURCES, "Unsupported catalog source")
    data = obj(load_json(raw))
    if source == "nvd-cve":
        records, edges, version, label, coverage = nvd(data)
        require(version <= acquired, "Publisher timestamp is later than acquisition")
    elif source == "mitre-enterprise":
        records, edges, version, label, coverage = mitre(data, release)
    else:
        records, edges, version, label, coverage = threatfox(data, acquired)
    require(bool(records) and len(records) <= MAX_RECORDS, "Empty or oversized catalog")
    keys = [r["key"] for r in records]
    require(len(keys) == len(set(keys)), "Duplicate normalized record identity")
    return {"records": sorted(records, key=lambda r: r["key"]),
            "edges": sorted(edges, key=lambda e: e["id"]),
            "version": version, "label": label, "coverage": coverage}
