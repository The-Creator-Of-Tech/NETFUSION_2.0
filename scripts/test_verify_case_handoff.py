"""Standalone standard-library tests; all evidence is fictional local bytes."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import verify_case_handoff as verifier


def hash_bytes(b):
    # Independent standard-library oracle; never reuse the production importer.
    return hashlib.sha256(b).hexdigest()


def pack(manifest):
    encoded = json.dumps(manifest, ensure_ascii=False, separators=(",", ":"))
    return json.dumps({
        "format": verifier.FORMAT,
        "manifestJson": encoded,
        "manifestSha256": hash_bytes(encoded.encode("utf8")),
    }, ensure_ascii=True).encode("utf8")


def ref(data, line, number):
    return {
        "artifactSha256": hash_bytes(data),
        "lineNumber": number,
        "lineSha256": hash_bytes(line),
    }


def attachment(refs, *, windows=False, index=1):
    return {
        "id": f"00000000-0000-4000-8000-{index:012d}",
        "sourceType": "windows_rule" if windows else "sensor_alert",
        "archiveId": f"{index:064x}",
        "observationId": f"{index + 200:064x}",
        "offset": 0 if windows else 50,
        "createdAt": "2026-12-01T11:00:00.123Z",
        "observationLabel": "Fictional recorded event; no compromise verdict",
        "sourceRefs": refs,
        "sourceFormat": "windows_xml" if windows else "suricata_eve",
        "sourceScope": {"siteId": "lab-a", "sensorId": "offline-1"},
        "observedTime": "2026-12-01T09:00:00+00:00",
        "sourceSchema": verifier.WINDOWS_SCHEMA if windows else verifier.TELEMETRY_SCHEMA,
        "ruleVersion": 1 if windows else None,
        "verification": "source_reverified",
    }


def manifest(*attachments):
    return {
        "schemaVersion": 1,
        "caseId": "fictional-case",
        "generatedAt": "2026-12-01T12:00:00.123Z",
        "originAuthenticity": "unknown",
        "rawIncluded": False,
        "verificationScope": verifier.SCOPE,
        "narrative": {"title": "Synthetic handoff 🗒", "description": "A reviewer note\nnot a verdict",
                      "label": verifier.NARRATIVE_LABEL},
        "attachments": list(attachments),
    }


class PortableVerificationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        # Telemetry line counting is LF-only. A bare CR within a line is
        # intentionally retained. The third line has no final newline.
        self.row_a = b'{"label":"record A"}\r\n'
        self.row_b = b'{"label":\r"record B"}\n'
        self.row_c = '{"label":"record C café"}'.encode()
        self.telemetry = self.row_a + self.row_b + self.row_c
        self.telemetry_path = self.write("not-the-original-name.txt", self.telemetry)
        # Windows bytes.splitlines(keepends=True) treats CR, LF and CRLF
        # differently from telemetry. This is an offline format fixture.
        self.win_a = b'{"event_xml":"fictional-a"}\r'
        self.win_b = b'{"event_xml":"fictional-b"}\r\n'
        self.win_c = b'{"event_xml":"fictional-c"}'
        self.windows = self.win_a + self.win_b + self.win_c
        self.windows_path = self.write("renamed-host-evidence.bin", self.windows)
        self.m = manifest(
            attachment([ref(self.telemetry, self.row_a, 1), ref(self.telemetry, self.row_b, 2),
                        ref(self.telemetry, self.row_c, 3)]),
            attachment([ref(self.windows, self.win_a, 1), ref(self.windows, self.win_b, 2),
                        ref(self.windows, self.win_c, 3)], windows=True, index=2),
        )

    def write(self, name, data):
        file = self.root / name
        file.write_bytes(data)
        return file

    def check(self, value=None, sources=None, expected=None):
        return verifier.verify_handoff(
            pack(self.m if value is None else value),
            [self.telemetry_path, self.windows_path] if sources is None else sources,
            expected,
        )

    def rejected(self, value, code):
        result, status = self.check(value)
        self.assertEqual(status, 2, result)
        self.assertEqual(result["error"], code, result)

    def test_01_exact_files_arbitrary_names_and_both_line_conventions(self):
        result, code = self.check(sources=[self.windows_path, self.telemetry_path])
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "consistent")
        self.assertEqual(result["referenceCounts"], {"consistent": 6, "missing_source": 0, "line_mismatch": 0})
        self.assertEqual(result["originAuthenticity"], "unknown")
        self.assertEqual(result["claimSemantics"], "not_verified")
        self.assertEqual(result["narrativeSemantics"], "not_verified")
        self.assertEqual(result["independentlySuppliedDigest"], "not_supplied")
        # Results must not reproduce data, arbitrary labels or narrative.
        printed = json.dumps(result)
        for content in ("not-the-original-name", "record A", "record B", "fictional-case",
                        "reviewer note", "Fictional recorded event", "lab-a", "offline-1"):
            self.assertNotIn(content, printed)

    def test_02_expected_digest_matches_but_not_identity_or_authenticity(self):
        expected = json.loads(pack(self.m))["manifestSha256"]
        result, status = self.check(expected=expected)
        self.assertEqual(status, 0)
        self.assertEqual(result["independentlySuppliedDigest"], "matches")
        self.assertEqual(result["originAuthenticity"], "unknown")

    def test_03_wrong_expected_digest_fails_before_source_open(self):
        result, code = verifier.verify_handoff(pack(self.m), [self.root / "nonexistent"], "0" * 64)
        self.assertEqual(code, 1)
        self.assertEqual(result["independentlySuppliedDigest"], "mismatch")

    def test_04_wrong_bundled_digest_fails_before_source_open(self):
        envelope = json.loads(pack(self.m))
        envelope["manifestSha256"] = "0" * 64
        result, code = verifier.verify_handoff(json.dumps(envelope).encode(), [self.root / "not-opened"])
        self.assertEqual(code, 1)
        self.assertEqual(result["manifestDigest"], "mismatch")

    def test_05_narrative_change_preserving_recomputed_digest_never_claims_truth(self):
        changed = copy.deepcopy(self.m)
        changed["narrative"]["description"] = "Unsubstantiated conclusion; should not be treated as truth."
        changed["attachments"][0]["observationLabel"] = "Another unverified assertion."
        result, code = self.check(changed)
        self.assertEqual(code, 0)  # exact byte consistency is all this proves
        self.assertEqual(result["manifestDigest"], "matches")
        self.assertEqual(result["independentlySuppliedDigest"], "not_supplied")
        self.assertEqual(result["originAuthenticity"], "unknown")
        self.assertEqual(result["claimSemantics"], "not_verified")
        self.assertEqual(result["narrativeSemantics"], "not_verified")
        self.assertNotIn("Unsubstantiated", json.dumps(result))
        original_digest = json.loads(pack(self.m))["manifestSha256"]
        result, code = self.check(changed, expected=original_digest)
        self.assertEqual(code, 1)
        self.assertEqual(result["independentlySuppliedDigest"], "mismatch")

    def test_06_absent_source_is_not_accepted(self):
        result, code = self.check(sources=[self.telemetry_path])
        self.assertEqual(code, 3)
        self.assertEqual(result["status"], "missing_source")
        self.assertEqual(result["referenceCounts"]["missing_source"], 3)

    def test_07_supplied_wrong_bytes_are_unmatched_not_assumed_tampering_of_a_named_file(self):
        wrong = self.write("replacement.txt", self.telemetry + b" ")
        result, code = self.check(sources=[self.windows_path, wrong])
        self.assertEqual(code, 3)
        self.assertEqual(result["unmatchedFileCount"], 1)
        self.assertEqual(result["referenceCounts"]["missing_source"], 3)

    def test_08_same_logical_json_different_endings_do_not_match(self):
        copy_path = self.write("rewritten.jsonl", self.telemetry.replace(b"\r\n", b"\n"))
        result, code = self.check(sources=[copy_path, self.windows_path])
        self.assertEqual(code, 3)
        self.assertEqual(result["unmatchedFileCount"], 1)

    def test_09_recomputed_manifest_with_wrong_line_digest_fails(self):
        changed = copy.deepcopy(self.m)
        changed["attachments"][0]["sourceRefs"][0]["lineSha256"] = hash_bytes(self.row_b)
        result, code = self.check(changed)
        self.assertEqual(code, 1)
        self.assertEqual(result["manifestDigest"], "matches")
        self.assertEqual(result["referenceCounts"]["line_mismatch"], 1)
        self.assertEqual(result["originAuthenticity"], "unknown")

    def test_10_recomputed_manifest_out_of_range_reference_fails(self):
        changed = copy.deepcopy(self.m)
        changed["attachments"][0]["sourceRefs"][0]["lineNumber"] = 4
        result, code = self.check(changed)
        self.assertEqual(code, 1)
        self.assertEqual(result["referenceCounts"]["line_mismatch"], 1)

    def test_11_no_phantom_final_blank_record(self):
        one = b"{}\n"
        p = self.write("single.jsonl", one)
        bad = manifest(attachment([ref(one, b"", 2)]))
        result, code = self.check(bad, [p])
        self.assertEqual(code, 1)
        self.assertEqual(result["referenceCounts"]["line_mismatch"], 1)

    def test_12_duplicate_attachment_id_and_duplicate_observation_rejected(self):
        duplicate = copy.deepcopy(self.m)
        duplicate["attachments"].append(copy.deepcopy(duplicate["attachments"][0]))
        self.rejected(duplicate, "duplicate_attachment")
        duplicate["attachments"][-1]["id"] = "10000000-0000-4000-8000-000000000003"
        self.rejected(duplicate, "duplicate_attachment")

    def test_13_duplicate_and_conflicting_reference_rejected(self):
        bad = copy.deepcopy(self.m)
        bad["attachments"][0]["sourceRefs"].append(copy.deepcopy(bad["attachments"][0]["sourceRefs"][0]))
        self.rejected(bad, "duplicate_reference")
        bad = copy.deepcopy(self.m)
        other = attachment([ref(self.telemetry, self.row_b, 1)], index=3)
        bad["attachments"].append(other)
        self.rejected(bad, "conflicting_reference")

    def test_14_reuse_same_evidence_in_distinct_observations_allowed(self):
        allowed = copy.deepcopy(self.m)
        allowed["attachments"].append(attachment([ref(self.telemetry, self.row_a, 1)], index=3))
        result, status = self.check(allowed)
        self.assertEqual(status, 0)
        self.assertEqual(result["referenceCounts"]["consistent"], 7)

    def test_15_invalid_versions_and_format_semantics_rejected(self):
        invalid = copy.deepcopy(self.m)
        invalid["schemaVersion"] = 2
        self.rejected(invalid, "unsupported_manifest_version")
        invalid["schemaVersion"] = True
        self.rejected(invalid, "unsupported_manifest_version")
        bad = copy.deepcopy(self.m)
        bad["attachments"][0]["sourceSchema"] = "unknown-v9"
        self.rejected(bad, "unsupported_telemetry_shape")
        bad = copy.deepcopy(self.m)
        bad["attachments"][1]["sourceFormat"] = "zeek_conn"
        self.rejected(bad, "unsupported_windows_shape")
        envelope = json.loads(pack(self.m))
        envelope["format"] = "new-unknown-format"
        result, status = verifier.verify_handoff(json.dumps(envelope).encode())
        self.assertEqual(status, 2)
        self.assertEqual(result["error"], "unsupported_envelope_format")

    def test_16_invalid_scope_authenticity_path_and_metadata_rejected(self):
        for field, value, code in (
            ("originAuthenticity", "verified", "unsupported_verification_scope"),
            ("rawIncluded", True, "unsupported_verification_scope"),
            ("caseId", "../../forbidden", "manifest_metadata"),
            ("generatedAt", "2026-12-99T24:60:60Z", "manifest_metadata"),
        ):
            bad = copy.deepcopy(self.m)
            bad[field] = value
            self.rejected(bad, code)
        bad = copy.deepcopy(self.m)
        bad["attachments"][0]["sourceRefs"][0]["path"] = "../secret"
        self.rejected(bad, "reference_shape")
        bad = copy.deepcopy(self.m)
        bad["attachments"][0]["sourceScope"]["siteId"] = "../other"
        self.rejected(bad, "source_scope_metadata")
        bad = copy.deepcopy(self.m)
        bad["attachments"][0]["sourceRefs"][0]["lineNumber"] = True
        self.rejected(bad, "reference_metadata")
        bad = copy.deepcopy(self.m)
        bad["attachments"][1]["offset"] = 50
        self.rejected(bad, "unsupported_windows_shape")

    def test_17_bad_json_duplicate_keys_invalid_unicode_rejected_safely(self):
        for data, expected in [
            (b'{"format":"a","format":"b"}', "duplicate_json_key"),
            (b'{"x":NaN}', "invalid_json_constant"),
            (b'\xff', "malformed_json"),
            (b'[', "malformed_json"),
        ]:
            result, code = verifier.verify_handoff(data)
            self.assertEqual(code, 2)
            self.assertEqual(result["error"], expected)
        manifest_json = '{"schemaVersion":1,"schemaVersion":1}'
        digest = hash_bytes(manifest_json.encode())
        envelope = json.dumps({"format": verifier.FORMAT, "manifestJson": manifest_json,
                               "manifestSha256": digest}).encode()
        result, code = verifier.verify_handoff(envelope)
        self.assertEqual(code, 2)
        self.assertEqual(result["error"], "duplicate_json_key")

    def test_18_caps_empty_refs_and_boolean_number_rejected(self):
        bad = copy.deepcopy(self.m)
        bad["attachments"] = []
        self.rejected(bad, "attachment_capacity_or_empty")
        bad = copy.deepcopy(self.m)
        bad["attachments"][0]["sourceRefs"] = []
        self.rejected(bad, "source_reference_capacity_or_empty")
        bad = copy.deepcopy(self.m)
        bad["attachments"][0]["sourceRefs"] = [ref(self.telemetry, self.row_a, n)
                                                 for n in range(1, 14)]
        self.rejected(bad, "source_reference_capacity_or_empty")
        bad = manifest(*(attachment([ref(self.telemetry, self.row_a, 1)], index=n)
                         for n in range(1, 27)))
        self.rejected(bad, "attachment_capacity_or_empty")
        bad = manifest(*(attachment([ref(self.telemetry, self.row_a, n) for n in range(1, 13)],
                                    index=i) for i in range(1, 10)))
        self.rejected(bad, "total_reference_limit")

    def test_19_size_limits_and_no_non_regular_file_read(self):
        result, code = verifier.verify_handoff(b"x" * (verifier.MAX_ENVELOPE + 1))
        self.assertEqual(code, 2)
        self.assertEqual(result["error"], "json_size_limit")
        s = "x" * (verifier.MAX_MANIFEST + 1)
        data = json.dumps({"format": verifier.FORMAT, "manifestJson": s,
                           "manifestSha256": hash_bytes(s.encode())}).encode()
        result, code = verifier.verify_handoff(data)
        self.assertEqual(code, 2)
        self.assertEqual(result["error"], "manifest_size_limit")
        result, code = self.check(sources=[self.root])
        self.assertEqual(code, 2)
        self.assertEqual(result["error"], "not_regular_file")
        big = self.write("big.dat", b"x" * (verifier.MAX_SOURCE + 1))
        result, code = self.check(sources=[big])
        self.assertEqual(code, 2)
        self.assertEqual(result["error"], "file_size_limit")
        with patch.object(verifier, "MAX_TOTAL_SOURCE", len(self.telemetry)):
            result, code = self.check()
            self.assertEqual(code, 2)
            self.assertEqual(result["error"], "file_size_limit")
        result, code = self.check(sources=[self.telemetry_path] * (verifier.MAX_SOURCE_FILES + 1))
        self.assertEqual(code, 2)
        self.assertEqual(result["error"], "source_file_count_limit")
        if hasattr(os, "mkfifo"):
            fifo = self.root / "fifo"
            os.mkfifo(fifo)
            result, code = self.check(sources=[fifo])
            self.assertEqual(code, 2)
            self.assertEqual(result["error"], "not_regular_file")

    def test_20_cli_outputs_only_sanitized_json_and_distinct_exit_statuses(self):
        path = self.write("handoff.json", pack(self.m))
        cli = Path(verifier.__file__).resolve()
        command = [sys.executable, str(cli), str(path)]
        result = subprocess.run(command + ["--source", str(self.telemetry_path),
                                           "--source", str(self.windows_path)],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "consistent")
        self.assertFalse(result.stderr)
        result = subprocess.run(command, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 3)
        self.assertEqual(json.loads(result.stdout)["status"], "missing_source")
        result = subprocess.run(command + ["--expected-digest", "0"*64],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["status"], "mismatch")
        result = subprocess.run(command + ["--source", str(self.root/"missingsensitivefile")],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("missingsensitivefile", result.stdout)
        self.assertFalse(result.stderr)


if __name__ == "__main__":
    unittest.main()
