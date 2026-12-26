"""Offline synthetic release promotion checks. No network, no publication."""
import hashlib
import io
from pathlib import Path
import runpy
import tempfile
import unittest
import zipfile

release = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/publish-source-bootstrap.py"))
functions = release["verify_artifact"].__globals__
sha = "a" * 40


def zipped(entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, content in entries.items():
            z.writestr(name, content)
    return out.getvalue()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def evidence_fixture(*, prebuilt=False, wrong_sha=False, private_source=False, bad_inner=False):
    source = {"NetFusion-2.0/" + name: b"synthetic source" for name in (
        "README.md", "backend/LICENSE", "frontend/package-lock.json",
        "frontend/src/app/fonts/IBMPlexMono-LICENSE.txt", "frontend/src/app/fonts/Manrope-LICENSE.txt",
        "frontend/vendor/netfusion-local-hsl.tgz", "frontend/vendor/netfusion-report-runtime.tgz")}
    if private_source:
        source["NetFusion-2.0/.env"] = b"synthetic private path"
    raw_source = zipped(source)
    portable = {
        "NetFusion.Desktop.exe": b"MZsynthetic fixture",
        "resources/Source-Revision.txt": (("b" * 40 if wrong_sha else sha) + "\n").encode(),
        "resources/Workspace-SHA256.txt": (digest(raw_source) + "  " + release["WORKSPACE"] + "\n").encode(),
        "resources/" + release["WORKSPACE"]: raw_source,
    }
    for component in ("microsoft.netcore.app.runtime.win-x64-10.0.16",
                      "microsoft.windowsdesktop.app.runtime.win-x64-10.0.16",
                      "microsoft.web.webview2-1.0.4443.33"):
        for file in ("LICENSE.txt", "THIRD-PARTY-NOTICES.txt", component + ".nuspec"):
            portable["resources/notices/" + component + "/" + file] = b"synthetic attribution"
    if prebuilt:
        portable["resources/NetFusion-Frontend-win-x64.zip"] = b"synthetic forbidden payload"
    payload = zipped(portable)
    setup = b"MZsynthetic setup"
    checksums = f"{digest(payload)}  {release['PORTABLE']}\n{digest(setup) if not bad_inner else '0'*64}  {release['SETUP']}\n".encode()
    return zipped({release["SETUP"]: setup, release["PORTABLE"]: payload, release["CHECKSUMS"]: checksums})


class ArtifactVerification(unittest.TestCase):
    def run_fixture(self, raw, *, outer_digest=None):
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)
            archive = folder / "artifact.zip"
            archive.write_bytes(raw)
            assets = folder / "assets"
            assets.mkdir()
            return release["verify_artifact"](archive, {
                "size_in_bytes": len(raw), "digest": "sha256:" + (outer_digest or digest(raw))}, sha, assets)

    def test_passes_exact_synthetic_source_bootstrap(self):
        result = self.run_fixture(evidence_fixture())
        self.assertEqual(set(result), {release["SETUP"], release["PORTABLE"], release["CHECKSUMS"]})

    def test_rejects_outer_digest_mismatch_before_extraction(self):
        with self.assertRaisesRegex(ValueError, "Outer artifact"):
            self.run_fixture(evidence_fixture(), outer_digest="0"*64)

    def test_rejects_bad_inner_checksum(self):
        with self.assertRaisesRegex(ValueError, "Inner release asset"):
            self.run_fixture(evidence_fixture(bad_inner=True))

    def test_rejects_prebuilt_frontend(self):
        with self.assertRaisesRegex(ValueError, "prebuilt npm frontend"):
            self.run_fixture(evidence_fixture(prebuilt=True))

    def test_rejects_wrong_source_revision(self):
        with self.assertRaisesRegex(ValueError, "source revision"):
            self.run_fixture(evidence_fixture(wrong_sha=True))

    def test_rejects_private_env_in_source(self):
        with self.assertRaisesRegex(ValueError, "private configuration"):
            self.run_fixture(evidence_fixture(private_source=True))

    def test_rejects_unsafe_or_duplicate_paths(self):
        for name in ("../unsafe", "C:drive", "CON.txt", "resources/../unsafe"):
            with zipfile.ZipFile(io.BytesIO(zipped({name: b"synthetic"}))) as archive:
                with self.assertRaises(ValueError):
                    release["checked_entries"](archive, 3, 100)

    def test_rejects_uploaded_asset_hash_mismatch(self):
        fake = {
            "tag_name": release["TAG"], "target_commitish": sha, "draft": True,
            "prerelease": True, "assets": [{"name": "x", "state": "uploaded", "digest": "sha256:" + "0"*64}],
        }
        with self.assertRaisesRegex(ValueError, "digest"):
            release["verify_release"](fake, sha, {"x": "1"*64}, True)


class GateVerification(unittest.TestCase):
    def test_native_exception_requires_exact_failed_step_and_missing_driver_log(self):
        job = {"conclusion": "failure", "steps": [{"name": release["NPCAP_STEP"], "conclusion": "failure"}]}
        release["verify_native_exception"](job, release["NPCAP_BLOCK"] + " test")
        with self.assertRaisesRegex(ValueError, "licensed-host"):
            release["verify_native_exception"](job, "A real capture regression failed")
        job["steps"].append({"name": "Other failed test", "conclusion": "failure"})
        with self.assertRaisesRegex(ValueError, "licensed-host"):
            release["verify_native_exception"](job, release["NPCAP_BLOCK"])

    def test_latest_exact_run_cannot_hide_newer_failure(self):
        base = {
            "head_sha": sha, "event": "pull_request", "head_branch": release["PR_BRANCH"],
            "head_repository": {"id": release["REPO_ID"]}, "repository": {"id": release["REPO_ID"]},
            "path": ".github/workflows/desktop.yml", "status": "completed",
        }
        old = {**base, "id": 1, "run_number": 1, "conclusion": "success"}
        new = {**base, "id": 2, "run_number": 2, "conclusion": "failure"}
        original = functions["api"]
        try:
            functions["api"] = lambda *_args, **query: {"total_count": 2, "workflow_runs": [old, new]}
            self.assertEqual(release["latest_run"]("desktop.yml", sha)["id"], 2)
        finally:
            functions["api"] = original


if __name__ == "__main__":
    unittest.main(verbosity=2)
