#!/usr/bin/env python3
"""Check a NetFusion v1 case handoff against explicitly provided local artifacts.

Only exact manifest bytes, artifact hashes and referenced line bytes are checked.
The source of an artifact, the meaning of a claim, the analyst's judgment and
the authenticity of the handoff remain unknown. Nothing comes from a network,
a path in the manifest, a server key, or a remote service.
"""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Sequence

FORMAT = "netfusion-case-handoff-v1"
SCOPE = "hash consistency against separately supplied original artifacts; no source authentication"
NARRATIVE_LABEL = "analyst judgment; not verified truth"
TELEMETRY_SCHEMA = "netfusion-telemetry-v1"
WINDOWS_SCHEMA = "netfusion-windows-evt-v1"
MAX_MANIFEST = 1024 * 1024
MAX_ENVELOPE = 2 * MAX_MANIFEST + 4096
MAX_ATTACHMENTS = 25
MAX_REFS = 12
MAX_EXPORT_REFS = 100
MAX_SOURCE = 8 * 1024 * 1024
MAX_SOURCE_FILES = 100
MAX_TOTAL_SOURCE = 128 * 1024 * 1024
MAX_LINES = 25000
MAX_LINE_BYTES = 65536

HEX = re.compile(r"[a-f0-9]{64}", re.ASCII)
CASE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}", re.ASCII)
ATTACHMENT_ID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", re.ASCII)
SCOPE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", re.ASCII)
UTC_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|\+00:00)", re.ASCII)


class Rejected(ValueError):
    """Controlled diagnostic code; never contains raw data or file names."""


def _reject(code: str) -> None:
    raise Rejected(code)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            _reject("duplicate_json_key")
        obj[key] = value
    return obj


def _bad_constant(_value):
    _reject("invalid_json_constant")


def _load(data: bytes, limit: int) -> object:
    if not isinstance(data, bytes) or len(data) > limit:
        _reject("json_size_limit")
    try:
        return json.loads(
            data.decode("utf-8", errors="strict"),
            object_pairs_hook=_unique,
            parse_constant=_bad_constant,
        )
    except Rejected:
        raise
    except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
        _reject("malformed_json")


def _object(value, keys: set[str], code: str) -> dict:
    if type(value) is not dict or set(value) != keys:
        _reject(code)
    return value


def _matches(value, pattern: re.Pattern) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


def _integer(value, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _bounded_text(value, maximum: int, *, empty: bool = False) -> bool:
    if type(value) is not str or len(value) > maximum or (not empty and not value.strip()):
        return False
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeError:
        return False
    return True


def _utc_time(value) -> bool:
    if not _matches(value, UTC_TIME):
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.utcoffset() is not None and parsed.utcoffset().total_seconds() == 0


def _validate_manifest(value) -> dict:
    m = _object(value, {
        "schemaVersion", "caseId", "generatedAt", "originAuthenticity", "rawIncluded",
        "verificationScope", "narrative", "attachments",
    }, "manifest_shape")
    if type(m["schemaVersion"]) is not int or m["schemaVersion"] != 1:
        _reject("unsupported_manifest_version")
    if not _matches(m["caseId"], CASE_ID) or not _utc_time(m["generatedAt"]):
        _reject("manifest_metadata")
    if (m["originAuthenticity"] != "unknown" or m["rawIncluded"] is not False
            or m["verificationScope"] != SCOPE):
        _reject("unsupported_verification_scope")
    if m["narrative"] is not None:
        n = _object(m["narrative"], {"title", "description", "label"}, "narrative_shape")
        if (n["label"] != NARRATIVE_LABEL or not _bounded_text(n["title"], 191)
                or not _bounded_text(n["description"], 10000, empty=True)):
            _reject("invalid_narrative")
    attachments = m["attachments"]
    if type(attachments) is not list or not 1 <= len(attachments) <= MAX_ATTACHMENTS:
        _reject("attachment_capacity_or_empty")
    ids, observations, locations = set(), set(), {}
    total = 0
    for a in attachments:
        a = _object(a, {
            "id", "sourceType", "archiveId", "observationId", "offset", "createdAt",
            "observationLabel", "sourceRefs", "sourceFormat", "sourceScope",
            "observedTime", "sourceSchema", "ruleVersion", "verification",
        }, "attachment_shape")
        if (not _matches(a["id"], ATTACHMENT_ID)
                or a["sourceType"] not in ("sensor_alert", "windows_rule")
                or not _matches(a["archiveId"], HEX) or not _matches(a["observationId"], HEX)
                or not _integer(a["offset"], 0, MAX_LINES) or a["offset"] % 50
                or not _utc_time(a["createdAt"]) or not _bounded_text(a["observationLabel"], 512)
                or a["verification"] != "source_reverified"):
            _reject("attachment_metadata")
        windows = a["sourceType"] == "windows_rule"
        if windows:
            if (a["offset"] != 0 or a["sourceFormat"] != "windows_xml"
                    or a["sourceSchema"] != WINDOWS_SCHEMA
                    or not _integer(a["ruleVersion"], 1, 2**31 - 1)):
                _reject("unsupported_windows_shape")
        elif (a["sourceFormat"] not in ("zeek_conn", "zeek_dns", "suricata_eve")
              or a["sourceSchema"] != TELEMETRY_SCHEMA or a["ruleVersion"] is not None):
            _reject("unsupported_telemetry_shape")
        scope = _object(a["sourceScope"], {"siteId", "sensorId"}, "source_scope_shape")
        if not _matches(scope["siteId"], SCOPE_ID) or not _matches(scope["sensorId"], SCOPE_ID):
            _reject("source_scope_metadata")
        if a["observedTime"] is not None and not _utc_time(a["observedTime"]):
            _reject("source_time_metadata")
        obs = (a["sourceType"], a["archiveId"], a["observationId"])
        if a["id"] in ids or obs in observations:
            _reject("duplicate_attachment")
        ids.add(a["id"])
        observations.add(obs)

        refs = a["sourceRefs"]
        if type(refs) is not list or not 1 <= len(refs) <= MAX_REFS:
            _reject("source_reference_capacity_or_empty")
        total += len(refs)
        if total > MAX_EXPORT_REFS:
            _reject("total_reference_limit")
        seen = set()
        for ref in refs:
            ref = _object(ref, {"artifactSha256", "lineNumber", "lineSha256"}, "reference_shape")
            if (not _matches(ref["artifactSha256"], HEX)
                    or not _integer(ref["lineNumber"], 1, MAX_LINES)
                    or not _matches(ref["lineSha256"], HEX)):
                _reject("reference_metadata")
            key = ref["artifactSha256"], ref["lineNumber"]
            if key in seen:
                _reject("duplicate_reference")
            seen.add(key)
            # Reusing a line in different observations is legitimate. A
            # contradictory digest for that same byte/line convention is not.
            location = (windows, *key)
            if location in locations and locations[location] != ref["lineSha256"]:
                _reject("conflicting_reference")
            locations[location] = ref["lineSha256"]
    return m


def _read_explicit(path: str | Path, limit: int) -> bytes:
    """Open only caller-supplied paths, never a path from untrusted JSON."""
    descriptor = None
    try:
        # Nonblocking protects against accidental FIFO paths, nofollow rejects
        # final-component symlinks where the platform supports it.
        if Path(path).is_symlink():
            _reject("symbolic_link_not_supported")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            _reject("not_regular_file")
        if before.st_size > limit:
            _reject("file_size_limit")
        handle = os.fdopen(descriptor, "rb")
        descriptor = None
        with handle:
            data = handle.read(limit + 1)
            after = os.fstat(handle.fileno())
        if len(data) > limit:
            _reject("file_size_limit")
        if (len(data) != before.st_size or before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns):
            _reject("file_changed_during_read")
        return data
    except Rejected:
        raise
    except (OSError, ValueError, TypeError):
        _reject("file_unavailable")
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _line_hashes(data: bytes, wanted: set[int], windows: bool) -> dict[int, str]:
    """Implement the candidate importers' exact, different line conventions."""
    found = {}
    if windows:
        # bytes.splitlines recognizes only CR, LF, and CRLF. Bound the
        # allocation first; no arbitrary text decoding/normalization.
        count = data.count(b"\r") + data.count(b"\n") - data.count(b"\r\n")
        count += bool(data and not data.endswith((b"\r", b"\n")))
        if count > MAX_LINES:
            _reject("source_line_count_limit")
        rows = data.splitlines(keepends=True)
        for number in wanted:
            if number <= len(rows) and len(rows[number - 1]) <= MAX_LINE_BYTES:
                found[number] = _sha(rows[number - 1])
        return found

    count = data.count(b"\n") + bool(data and not data.endswith(b"\n"))
    if count > MAX_LINES:
        _reject("source_line_count_limit")
    # Keep exact LF where present (also preserve CR in CRLF), with no
    # phantom final empty record.
    pos = 0
    for number in range(1, count + 1):
        next_lf = data.find(b"\n", pos)
        end = next_lf + 1 if next_lf >= 0 else len(data)
        if number in wanted and end - pos <= MAX_LINE_BYTES:
            found[number] = _sha(data[pos:end])
        pos = end
    return found


def _base_result() -> dict:
    return {
        "status": "rejected",
        "manifestDigest": "not_checked",
        "independentlySuppliedDigest": "not_supplied",
        "originAuthenticity": "unknown",
        "claimSemantics": "not_verified",
        "narrativeSemantics": "not_verified",
        "verificationScope": "exact bytes and referenced lines only; not semantic truth or origin authentication",
    }


def verify_handoff(envelope_bytes: bytes, sources: Sequence[str | Path] = (),
                   expected_digest: str | None = None) -> tuple[dict, int]:
    """Return a sanitized result and deterministic CLI exit status.

    0: manifest and references byte-consistent. 1: digest/line mismatch.
    2: invalid, unsupported, over-limit or unreadable explicit input.
    3: one or more required original artifacts not supplied.
    """
    result = _base_result()
    if expected_digest is not None:
        result["independentlySuppliedDigest"] = "not_checked"
    try:
        if expected_digest is not None and not _matches(expected_digest, HEX):
            _reject("invalid_expected_digest")
        e = _object(_load(envelope_bytes, MAX_ENVELOPE),
                    {"format", "manifestJson", "manifestSha256"}, "envelope_shape")
        if e["format"] != FORMAT:
            _reject("unsupported_envelope_format")
        if type(e["manifestJson"]) is not str or not _matches(e["manifestSha256"], HEX):
            _reject("envelope_metadata")
        try:
            manifest_bytes = e["manifestJson"].encode("utf-8", errors="strict")
        except UnicodeError:
            _reject("manifest_encoding")
        if len(manifest_bytes) > MAX_MANIFEST:
            _reject("manifest_size_limit")
        digest = _sha(manifest_bytes)
        result["manifestSha256"] = digest
        result["manifestDigest"] = "matches" if hmac.compare_digest(digest, e["manifestSha256"]) else "mismatch"
        if expected_digest is not None:
            result["independentlySuppliedDigest"] = (
                "matches" if hmac.compare_digest(digest, expected_digest) else "mismatch"
            )
        if result["manifestDigest"] == "mismatch" or result["independentlySuppliedDigest"] == "mismatch":
            result["status"] = "mismatch"
            return result, 1
        m = _validate_manifest(_load(manifest_bytes, MAX_MANIFEST))

        if len(sources) > MAX_SOURCE_FILES:
            _reject("source_file_count_limit")
        needed = {}
        for a in m["attachments"]:
            windows = a["sourceType"] == "windows_rule"
            for ref in a["sourceRefs"]:
                needed.setdefault(ref["artifactSha256"], {}).setdefault(windows, set()).add(ref["lineNumber"])
        checked, distinct, unmatched = {}, set(), 0
        total = 0
        for source in sources:
            # Bound the sum of bytes actually read, including unrelated and
            # duplicate supplied files. No implicit parent-directory search.
            data = _read_explicit(source, min(MAX_SOURCE, MAX_TOTAL_SOURCE - total))
            total += len(data)
            artifact = _sha(data)
            if artifact not in needed:
                unmatched += 1
            if artifact not in distinct:
                distinct.add(artifact)
                if artifact in needed:
                    checked[artifact] = {
                        windows: _line_hashes(data, wanted, windows)
                        for windows, wanted in needed[artifact].items()
                    }

        findings = []
        totals = {"consistent": 0, "missing_source": 0, "line_mismatch": 0}
        for idx, a in enumerate(m["attachments"], 1):
            rows = []
            windows = a["sourceType"] == "windows_rule"
            for ref in a["sourceRefs"]:
                artifact, number = ref["artifactSha256"], ref["lineNumber"]
                if artifact not in checked:
                    status = "missing_source"
                else:
                    actual = checked[artifact][windows].get(number)
                    status = (
                        "consistent" if actual and hmac.compare_digest(actual, ref["lineSha256"])
                        else "line_mismatch"
                    )
                totals[status] += 1
                # Never copy narrative, observation label, raw bytes, paths,
                # case titles, IDs, or sensitive fields into the result.
                rows.append({"artifactSha256": artifact, "lineNumber": number, "status": status})
            findings.append({
                "attachmentIndex": idx,
                "referenceChecks": rows,
                "claimSemantics": "not_verified",
            })
        result.update({
            "attachments": findings, "referenceCounts": totals,
            "requiredSourceCount": len(needed), "suppliedFileCount": len(sources),
            "distinctSuppliedHashes": len(distinct), "unmatchedFileCount": unmatched,
        })
        if totals["line_mismatch"]:
            result["status"] = "mismatch"
            return result, 1
        if totals["missing_source"]:
            result["status"] = "missing_source"
            return result, 3
        result["status"] = "consistent"
        return result, 0
    except Rejected as exc:
        # Diagnostics are fixed codes, never the offending payload.
        result["error"] = str(exc)
        return result, 2


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("handoff", help="case handoff JSON file")
    parser.add_argument("--source", action="append", default=[],
                        help="explicit original local artifact; repeat as needed")
    parser.add_argument("--expected-digest",
                        help="optional independently obtained manifest SHA-256; equality is not identity")
    args = parser.parse_args(argv)
    try:
        data = _read_explicit(args.handoff, MAX_ENVELOPE)
        result, code = verify_handoff(data, args.source, args.expected_digest)
    except Rejected as exc:
        result, code = _base_result(), 2
        result["error"] = str(exc)
    print(json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
