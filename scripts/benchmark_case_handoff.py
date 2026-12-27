#!/usr/bin/env python3
"""Compare offline recipient-side byte checks on the same fictional handoffs.

The baseline is a straightforward, independently written SHA/file/line checker
for the fixed trusted benchmark fixtures, NOT a production-safe verifier or
an alternative commercial product. The benchmark does not assess human
investigation time, semantic correctness, incident detection or authenticity.
Run without network access. No original customer evidence is required.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import io
import json
import math
import os
from pathlib import Path
import platform
import statistics
import sys
import tempfile
import time
from typing import Callable

from verify_case_handoff import verify_handoff

WARMUPS = 3
REPEATS = 10
MANIFEST_FORMAT = "netfusion-case-handoff-v1"
MANIFEST_SCOPE = "hash consistency against separately supplied original artifacts; no source authentication"
NARRATIVE_LABEL = "analyst judgment; not verified truth"
COUNTS = ("consistent", "missing_source", "line_mismatch")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class Artifact:
    path: Path
    lines: list[bytes]
    byte_size: int
    digest: str
    windows: bool


@dataclass
class Case:
    name: str
    envelope: bytes
    paths: tuple[Path, ...]
    expected_digest: str | None
    expected_status: str
    expected_counts: tuple[int, int, int] | None
    supplied_bytes: int
    reference_count: int


def write_artifact(folder: Path, filename: str, lines: list[bytes], windows: bool = False) -> Artifact:
    payload = b"".join(lines)
    assert len(payload) <= 8 * 1024 * 1024 and len(lines) <= 25000
    path = folder / filename
    path.write_bytes(payload)
    return Artifact(path, lines, len(payload), sha(payload), windows)


def reference(a: Artifact, line_no: int) -> dict:
    # Construction oracle: expected line bytes come directly from the
    # independently retained, explicit row list, not the product parser.
    return {"artifactSha256": a.digest, "lineNumber": line_no,
            "lineSha256": sha(a.lines[line_no - 1])}


def attachment(a: Artifact, nums: list[int], index: int) -> dict:
    return {
        "id": f"00000000-0000-4000-8000-{index:012d}",
        "sourceType": "windows_rule" if a.windows else "sensor_alert",
        "archiveId": f"{index:064x}",
        "observationId": f"{index + 1000:064x}",
        "offset": 0,
        "createdAt": "2026-12-01T11:00:00.123Z",
        "observationLabel": "Fictional benchmark observation, not an incident",
        "sourceRefs": [reference(a, number) for number in nums],
        "sourceFormat": "windows_xml" if a.windows else "suricata_eve",
        "sourceScope": {"siteId": "bench-lab", "sensorId": "offline-fixture"},
        "observedTime": "2026-12-01T09:00:00Z",
        "sourceSchema": "netfusion-windows-evt-v1" if a.windows else "netfusion-telemetry-v1",
        "ruleVersion": 1 if a.windows else None,
        "verification": "source_reverified",
    }


def manifest(*attachments: dict, description: str = "Fictional analyst note; no conclusion") -> dict:
    return {
        "schemaVersion": 1,
        "caseId": "fictional-benchmark",
        "generatedAt": "2026-12-01T12:00:00.123Z",
        "originAuthenticity": "unknown",
        "rawIncluded": False,
        "verificationScope": MANIFEST_SCOPE,
        "narrative": {"title": "Controlled synthetic benchmark café",
                      "description": description, "label": NARRATIVE_LABEL},
        "attachments": list(attachments),
    }


def encode(m: dict, *, override_digest: str | None = None) -> tuple[bytes, str]:
    # The sender's envelope is constructed before timing; neither measured
    # recipient can see the construction oracle's list of exact lines.
    manifest_text = json.dumps(m, ensure_ascii=False, separators=(",", ":"))
    digest = sha(manifest_text.encode("utf8"))
    envelope = {"format": MANIFEST_FORMAT, "manifestJson": manifest_text,
                "manifestSha256": override_digest if override_digest is not None else digest}
    return json.dumps(envelope, ensure_ascii=True, separators=(",", ":")).encode(), digest


def telemetry_rows(n: int) -> list[bytes]:
    rows = []
    for i in range(n):
        event = {"event_type": "flow", "flow_id": i + 1, "src_ip": "192.0.2.10",
                 "dest_ip": "198.51.100.20", "proto": "TCP", "source": "fictional benign replay",
                 "timestamp": "2026-12-01T09:00:00Z"}
        end = b"\r\n" if i % 11 == 0 else b"\n"
        if i == n - 1:
            end = b""
        rows.append(json.dumps(event, separators=(",", ":")).encode() + end)
    return rows


def windows_rows(n: int) -> list[bytes]:
    # These are only line/hash fixtures; not a Windows parser or detection test.
    # Mixed CR/LF/CRLF and final unterminated line exercise exact conventions.
    rows = []
    for i in range(n):
        event = {"event_xml": f"<Event><System><EventID>4624</EventID><EventRecordID>{i+1}</EventRecordID></System></Event>",
                 "fixture": "fictional"}
        end = (b"\r", b"\n", b"\r\n")[i % 3]
        if i == n - 1:
            end = b""
        rows.append(json.dumps(event, separators=(",", ":")).encode() + end)
    return rows


def build_cases(folder: Path) -> tuple[list[Case], dict]:
    t = write_artifact(folder, "renamed-telemetry.jsonl",
                       [b'{"record":1}\r\n', b'{"record":\r2}\n', '{"record":"café"}'.encode()])
    w = write_artifact(folder, "renamed-windows.dat", windows_rows(3), True)
    medium = write_artifact(folder, "medium.jsonl", telemetry_rows(5000))
    dense = write_artifact(folder, "dense-telemetry.jsonl", telemetry_rows(25000))
    wdense = write_artifact(folder, "dense-windows.jsonl", windows_rows(25000), True)
    unrelated = write_artifact(folder, "unrelated.jsonl", [b'{"unrelated":true}\n'])
    rewritten = write_artifact(folder, "different-line-ending.jsonl",
                               [line.replace(b"\r\n", b"\n") for line in t.lines])
    duplicate = write_artifact(folder, "also-renamed.dat", list(t.lines))
    cases = []

    def add(name, m, artifacts, status, counts, *, anchor=False, override_digest=None, expected=None):
        envelope, digest = encode(m, override_digest=override_digest)
        paths = tuple(a.path for a in artifacts)
        source_bytes = sum(a.byte_size for a in artifacts)
        references = sum(len(a["sourceRefs"]) for a in m["attachments"])
        cases.append(Case(name, envelope, paths,
                          digest if anchor else expected, status, counts, source_bytes, references))

    def sm():
        return manifest(attachment(t, [1, 2, 3], 1))

    def mix():
        return manifest(attachment(t, [1, 2, 3], 1), attachment(w, [1, 2, 3], 2))

    add("telemetry_small_exact", sm(), [t], "consistent", (3, 0, 0), anchor=True)
    add("windows_small_exact", manifest(attachment(w, [1, 2, 3], 1)), [w], "consistent", (3, 0, 0))
    add("mixed_formats_exact", mix(), [t, w], "consistent", (6, 0, 0), anchor=True)
    add("duplicate_supplied_bytes_renamed", sm(), [duplicate, t], "consistent", (3, 0, 0))
    add("same_evidence_distinct_observations",
        manifest(attachment(t, [1, 2, 3], 1), attachment(t, [1, 3], 2)), [t], "consistent", (5, 0, 0))
    add("medium_5k_exact", manifest(attachment(medium, [1, 90, 369, 1001, 2500, 4999, 5000], 1)),
        [medium], "consistent", (7, 0, 0))
    selected = [1, 2, 19, 100, 1000, 5000, 10000, 12000, 14999, 20000, 24999, 25000]
    add("dense_25k_telemetry", manifest(attachment(dense, selected, 1)), [dense], "consistent", (12, 0, 0))
    add("dense_25k_windows", manifest(attachment(wdense, selected, 1)), [wdense], "consistent", (12, 0, 0))
    add("multiple_archive_handoff",
        manifest(attachment(t, [1, 2, 3], 1), attachment(w, [1, 2, 3], 2),
                 attachment(dense, selected, 3), attachment(wdense, selected, 4)),
        [wdense, t, dense, w], "consistent", (30, 0, 0), anchor=True)
    add("large_with_unrelated_file",
        manifest(attachment(dense, selected, 1), attachment(wdense, selected, 2)),
        [unrelated, wdense, dense], "consistent", (24, 0, 0))
    add("missing_all", mix(), [], "missing_source", (0, 6, 0))
    add("missing_one", mix(), [w], "missing_source", (3, 3, 0))
    add("same_records_changed_line_endings", sm(), [rewritten], "missing_source", (0, 3, 0))
    add("wrong_artifact_supplied", sm(), [unrelated], "missing_source", (0, 3, 0))
    add("manifest_digest_mismatch", sm(), [t], "mismatch", None, override_digest="0"*64)
    add("independent_digest_mismatch", sm(), [t], "mismatch", None, expected="1"*64)
    m = sm()
    m["attachments"][0]["sourceRefs"][0]["lineSha256"] = sha(t.lines[1])
    add("wrong_line_hash_manifest_recomputed", m, [t], "mismatch", (2, 0, 1))
    m = sm()
    m["attachments"][0]["sourceRefs"][0]["lineNumber"] = 4
    add("nonexistent_line_manifest_recomputed", m, [t], "mismatch", (2, 0, 1))
    m = sm()
    m["narrative"]["description"] = "Changed unanchored judgment; this remains semantically unverified."
    add("changed_unanchored_narrative", m, [t], "consistent", (3, 0, 0))
    m = mix()
    m["attachments"][1]["sourceRefs"][0]["lineSha256"] = sha(w.lines[1])
    add("source_missing_and_other_line_wrong", m, [w], "mismatch", (2, 3, 1))
    assert len(cases) == 20
    data = {name: {"bytes": a.byte_size, "lines": len(a.lines)}
            for name, a in (("small_telemetry", t), ("small_windows", w),
                            ("medium_telemetry", medium), ("dense_telemetry", dense),
                            ("dense_windows", wdense), ("unrelated", unrelated),
                            ("rewritten", rewritten), ("duplicate_renamed", duplicate))}
    return cases, data


def baseline_byte_checks(case: Case) -> tuple[str, tuple[int, int, int] | None, str, str]:
    """Independent concise oracle-style checker for this fixed fixture suite.

    No NetFusion production parsing/validation helpers are used here. The
    deliberately simple trusted-fixture baseline has no bounded or strict
    schema/input admission guarantees for arbitrary files. It does the same
    exact-byte and source-line checks, so the timing comparison can highlight
    overhead without claiming equivalent robustness or security.
    """
    outer = json.loads(case.envelope)
    manifest_bytes = outer["manifestJson"].encode("utf8")
    actual_digest = hashlib.sha256(manifest_bytes).hexdigest()
    if (actual_digest != outer["manifestSha256"]
            or (case.expected_digest is not None and actual_digest != case.expected_digest)):
        return "mismatch", None, "unknown", "not_verified"
    doc = json.loads(manifest_bytes)
    needed = {}
    for entry in doc["attachments"]:
        mode = entry["sourceType"] == "windows_rule"
        for r in entry["sourceRefs"]:
            needed.setdefault((r["artifactSha256"], mode), set()).add(r["lineNumber"])

    obtained = {}
    for path in case.paths:  # only trusted generated regular fixture files
        data = path.read_bytes()
        key = hashlib.sha256(data).hexdigest()
        for windows in (False, True):
            k = key, windows
            if k not in needed or k in obtained:
                continue
            # BytesIO iteration independently preserves exact LF, while
            # bytes.splitlines(keepends=True) is the Windows import convention.
            rows = data.splitlines(keepends=True) if windows else io.BytesIO(data).readlines()
            obtained[k] = {}
            for n in needed[k]:
                if n <= len(rows):
                    obtained[k][n] = hashlib.sha256(rows[n-1]).hexdigest()

    counts = {v: 0 for v in COUNTS}
    for entry in doc["attachments"]:
        mode = entry["sourceType"] == "windows_rule"
        for r in entry["sourceRefs"]:
            k = r["artifactSha256"], mode
            if k not in obtained:
                counts["missing_source"] += 1
            elif obtained[k].get(r["lineNumber"]) != r["lineSha256"]:
                counts["line_mismatch"] += 1
            else:
                counts["consistent"] += 1
    result = "mismatch" if counts["line_mismatch"] else "missing_source" if counts["missing_source"] else "consistent"
    return result, tuple(counts[v] for v in COUNTS), "unknown", "not_verified"


def product_byte_checks(case: Case) -> tuple[str, tuple[int, int, int] | None, str, str]:
    result, exit_code = verify_handoff(case.envelope, case.paths, case.expected_digest)
    expected_exit = {"consistent": 0, "mismatch": 1, "missing_source": 3, "rejected": 2}
    if exit_code != expected_exit.get(result["status"]):
        raise AssertionError("unexpected CLI exit status")
    counts = result.get("referenceCounts")
    return (result["status"], tuple(counts[v] for v in COUNTS) if counts else None,
            result["originAuthenticity"], result["claimSemantics"])


def metrics(values: list[int]) -> dict:
    """Nearest-rank empirical p95 (with ten repeats, p95 equals the max)."""
    if not values:
        return {"samples": 0}
    return {"samples": len(values), "median_ms": round(statistics.median(values) / 1e6, 6),
            "p95_ms": round(sorted(values)[math.ceil(.95 * len(values)) - 1] / 1e6, 6),
            "min_ms": round(min(values) / 1e6, 6), "max_ms": round(max(values) / 1e6, 6)}


def run() -> dict:
    methods: dict[str, Callable] = {
        "straightforward_sha_baseline": baseline_byte_checks,
        "netfusion_offline_verifier": product_byte_checks,
    }
    samples = defaultdict(lambda: defaultdict(list))
    suite_samples = defaultdict(list)
    failures = []
    raw = []
    with tempfile.TemporaryDirectory(prefix="nf-handoff-bench-") as tmp:
        cases, data = build_cases(Path(tmp))
        ordered = tuple(methods)
        for repetition in range(WARMUPS + REPEATS):
            warmup = repetition < WARMUPS
            suite_ns = {n: 0 for n in ordered}
            for position in range(len(cases)):
                case = cases[(position + 7 * repetition) % len(cases)]
                # Rotate case order and alternate method order, so one method
                # does not consistently benefit from reading a warmed file.
                order = ordered if (repetition + position) % 2 == 0 else ordered[::-1]
                expected = (case.expected_status, case.expected_counts, "unknown", "not_verified")
                for name in order:
                    start = time.perf_counter_ns()
                    exception = None
                    try:
                        actual = methods[name](case)
                    except Exception as exc:
                        exception = type(exc).__name__  # sanitized, no raw data
                        actual = None
                    elapsed = time.perf_counter_ns() - start
                    ok = actual == expected and exception is None
                    if not ok:
                        failures.append({"warmup": warmup, "trial": repetition,
                                         "case": case.name, "method": name,
                                         "exception_type": exception, "actual": actual,
                                         "expected": expected})
                    if not warmup:
                        suite_ns[name] += elapsed
                        samples[name][case.name].append(elapsed)
                        raw.append({"trial": repetition - WARMUPS + 1, "case": case.name,
                                    "method": name, "elapsed_ns": elapsed, "oracle_match": ok})
            if not warmup:
                for name in ordered:
                    suite_samples[name].append(suite_ns[name])
        case_metadata = [{"name": c.name, "manifest_envelope_bytes": len(c.envelope),
                          "supplied_file_count": len(c.paths), "supplied_bytes": c.supplied_bytes,
                          "reference_count": c.reference_count,
                          "independent_expected_digest": c.expected_digest is not None,
                          "expected_status": c.expected_status,
                          "expected_counts_consistent_missing_mismatch": c.expected_counts}
                         for c in cases]

    return {
        "schema": "netfusion-handoff-machine-benchmark-v1",
        "recorded_utc": datetime.now(timezone.utc).isoformat(),
        "implementation_files_sha256": {
            "benchmark_case_handoff.py": sha(Path(__file__).read_bytes()),
            "verify_case_handoff.py": sha(Path(__file__).with_name("verify_case_handoff.py").read_bytes()),
        },
        "environment": {"python": platform.python_version(), "platform": platform.platform(),
                        "machine": platform.machine(), "logical_cpu_count_os_reported": os.cpu_count()},
        "method": {
            "scope": "machine recipient byte/reference consistency checks only",
            "baseline": "independent straightforward SHA-256, JSON parsing and exact-line lookup for trusted generated fixtures; not a hardened or security-equivalent implementation",
            "netfusion": "actual standalone verifier with bounded strict schema/admission and local file checks",
            "oracle": "predefined expected outcomes and counts; hashes derived from separately retained generated row bytes before timing, not the production parser",
            "timing": "perf_counter_ns around function call incl. manifest parse/hash, explicit file reads/hash, referenced line digest checks; excludes fixture generation, sender packaging, printing and result comparison",
            "warmups": WARMUPS, "timed_repeats": REPEATS, "case_count": len(case_metadata),
            "method_order": "alternated per case and repetition; case order rotated by 7 each pass; same fixtures",
            "cache_condition": "warm filesystem cache after three entire suite passes; cold IO not measured",
            "p95": "nearest-rank empirical p95; ten per-case samples imply p95=max",
            "resources": "memory, energy and sustained throughput not measured",
            "sender": "not measured; both methods use identical pre-generated envelopes",
            "human": "not measured; no analyst trial, product competitor installation or workflow timing",
            "origin": "unknown for both methods, including where an independently supplied digest matches",
            "semantic_truth": "not verified; changed unanchored narrative may be byte-consistent",
            "case_scope": "synthetic local byte fixtures; source/site labels and event content are not authenticated; no real incidents, no customer data, no live collection",
            "limitations": "single execution on one environment; mixed-suite summary is descriptive, not a performance SLO or professional productivity claim",
        },
        "dataset": data, "cases": case_metadata,
        "oracle_evaluations": (WARMUPS + REPEATS) * len(case_metadata) * len(methods),
        "oracle_failures": failures,
        "summary": {
            name: {"suite_total_compute_ms": metrics(suite_samples[name]),
                   "suite_raw_ns": suite_samples[name],
                   "per_case": {case: metrics(values) for case, values in samples[name].items()}}
            for name in methods
        },
        "raw_trials": raw,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="optional JSON results path; stdout otherwise")
    args = parser.parse_args()
    result = run()
    payload = json.dumps(result, ensure_ascii=True, sort_keys=True, indent=2) + "\n"
    if args.output:
        args.output.write_text(payload, encoding="utf8")
    else:
        sys.stdout.write(payload)
    return 1 if result["oracle_failures"] else 0


if __name__ == "__main__":
    sys.exit(main())
