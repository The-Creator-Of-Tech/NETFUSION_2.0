#!/usr/bin/env python3
"""One-time owner-authorized public prerelease. Do not call for arbitrary releases.

Only the exact source-bootstrap CI artifact is promoted. No checkout, build,
artifact executables, prebuilt npm payload or credentials other than the job's
repository-scoped GITHUB_TOKEN are used.
"""
from __future__ import annotations
import hashlib
import http.client
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tempfile
import urllib.parse
import zipfile

REPO = "The-Creator-Of-Tech/NETFUSION_2.0"
REPO_ID = 1511356774
OWNER_ID = 179605414
BRANCH = "release/windows-continuous-2026-12-27"
SOURCE_SHA = "27fb447e82bc69b0249377ad8269c8694c9e9664"
SOURCE_TREE = "bf6dee32711b4969ad0246bae4943a313f321499"
PUBLISHER_FILES = {
    ".github/workflows/publish-source-bootstrap.yml",
    "desktop/scripts/publish-source-bootstrap.py",
    "desktop/tests/test_publish_source_bootstrap.py",
}
PR_BRANCH = "continuous-authorized-capture"
TAG = "v2.0.2-windows-continuous-capture-pilot"
ARTIFACT = "netfusion2-desktop-source-bootstrap-windows-x64"
SETUP = "NetFusion-2.0-Desktop-Setup-x64.exe"
PORTABLE = "NetFusion-2.0-Desktop-Portable-x64.zip"
CHECKSUMS = "SHA256SUMS.txt"
WORKSPACE = "NetFusion-2.0-Workspace.zip"
# Explicit audited gate names. If the candidate adds a gate, update its exact
# workflow filename and required job names here, then rerun all gates for the
# new exact SHA before requesting publication.
REQUIRED_JOBS = {
    "ci.yml": {"frontend", "backend", "native-stack", "local-stack", "node-advisories"},
    "desktop.yml": {"desktop-windows", "windows-bundled-frontend"},
    "managed-postgres-profile.yml": {"managed-postgres-profile"},
    "managed-database-lifecycle.yml": {"actual-managed-db"},
    "windows-native.yml": {"windows-service-offline", "windows-service-profile-path", "windows-native"},
}
NPCAP_STEP = "Require existing licensed Npcap and prove isolated loopback capture"
NPCAP_BLOCK = "BLOCKED: TShark does not report supported Npcap 1.90+. Install Npcap manually on an authorized, licensed lab host"
SHA256 = re.compile(r"^[0-9a-f]{64}$")
SHA1 = re.compile(r"^[0-9a-f]{40}$")
MAX_ARTIFACT = 250 * 1024 * 1024
MAX_LOG = 16 * 1024 * 1024


def require(value, message):
    if not value:
        raise ValueError(message)


def gh(*args, output=None):
    command = ["gh", *args]
    # Never print command environment, job logs, artifact redirects or tokens.
    result = subprocess.run(command, stdout=output or subprocess.PIPE,
                            stderr=subprocess.PIPE, check=False, timeout=300)
    if result.returncode:
        raise RuntimeError("GitHub command failed: " + " ".join(args[:2]))
    return result.stdout


def api(endpoint, **query):
    params = ["--method", "GET"]
    for key, value in query.items():
        params.extend(["-f", f"{key}={value}"])
    return json.loads(gh("api", endpoint, *params))


def endpoint(path):
    return f"repos/{REPO}/{path}"


def valid_sha(sha):
    return isinstance(sha, str) and bool(SHA1.fullmatch(sha))


def digest_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_request():
    require(os.environ.get("GITHUB_REPOSITORY") == REPO, "Wrong repository")
    require(os.environ.get("GITHUB_EVENT_NAME") == "create", "Wrong publication event")
    require(os.environ.get("GITHUB_REF") == "refs/heads/" + BRANCH, "Wrong release ref")
    require(os.environ.get("GITHUB_ACTOR") == "The-Creator-Of-Tech", "Wrong publication actor")
    sha = os.environ.get("GITHUB_SHA", "")
    require(valid_sha(sha), "Invalid publication SHA")
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    require(event.get("ref_type") == "branch" and event.get("ref") == BRANCH and
            event.get("repository", {}).get("id") == REPO_ID and
            event.get("sender", {}).get("id") == OWNER_ID, "Wrong publication branch or sender")
    return sha


def verify_main_tree(sha):
    require(sha == SOURCE_SHA, "Wrong immutable tested source SHA")
    publisher_sha = os.environ.get("GITHUB_SHA", "")
    require(valid_sha(publisher_sha) and publisher_sha != sha, "Wrong retry publisher SHA")
    main = api(endpoint("git/ref/heads/main"))["object"]["sha"]
    release = api(endpoint("git/ref/heads/" + BRANCH))["object"]["sha"]
    require(release == publisher_sha and valid_sha(main), "Publication branch changed")
    require(api(endpoint(f"git/commits/{main}"))["tree"]["sha"] == SOURCE_TREE ==
            api(endpoint(f"git/commits/{sha}"))["tree"]["sha"],
            "Reviewed main tree differs from exact release artifact SHA")
    candidate = api(endpoint(f"git/commits/{publisher_sha}"))
    require(candidate.get("sha") == publisher_sha and
            [p["sha"] for p in candidate.get("parents", [])] == [sha],
            "Retry publisher must be a single direct child of the tested source")
    changes = api(endpoint(f"compare/{sha}...{publisher_sha}"))
    files = changes.get("files", [])
    require(changes.get("ahead_by") == 1 and changes.get("behind_by") == 0 and
            len(files) == len(PUBLISHER_FILES) and
            {f["filename"] for f in files} == PUBLISHER_FILES and
            all(f["status"] == "modified" for f in files),
            "Retry publisher changed files outside the reviewed publisher-only delta")


def latest_run(workflow, sha):
    data = api(endpoint(f"actions/workflows/{workflow}/runs"), head_sha=sha,
               event="pull_request", per_page=100)
    # Do not use status=success; never ignore a newer failed/pending exact run.
    require(data["total_count"] <= 100, f"Ambiguous workflow history: {workflow}")
    matches = [r for r in data["workflow_runs"] if
               r.get("head_sha") == sha and r.get("event") == "pull_request" and
               r.get("head_branch") == PR_BRANCH and
               r.get("head_repository", {}).get("id") == REPO_ID and
               r.get("repository", {}).get("id") == REPO_ID and
               r.get("path", "").split("@")[0] == ".github/workflows/" + workflow]
    require(matches, f"No exact first-party PR run: {workflow}")
    return max(matches, key=lambda r: (r["run_number"], r["id"]))


def signed_destination(location):
    # The authenticated GitHub API supplies a temporary signed blob URL.
    # No token is ever forwarded to the blob host, and no next hop is allowed.
    try:
        url = urllib.parse.urlsplit(location)
        host = url.hostname or ""
        require(url.scheme == "https" and url.port in (None, 443) and
                url.username is None and url.password is None and not url.fragment and
                url.path.startswith("/") and url.query and
                any(host.endswith(suffix) for suffix in (
                    ".blob.core.windows.net", ".actions.githubusercontent.com",
                    ".githubusercontent.com")),
                "Refusing unexpected GitHub download destination")
        return host, url.path + "?" + url.query
    except ValueError:
        raise ValueError("Refusing unexpected GitHub download destination") from None


def download_action_file(path, destination, limit):
    require(re.fullmatch(r"actions/(?:jobs/[0-9]+/logs|artifacts/[0-9]+/zip)", path),
            "Unexpected Actions download endpoint")
    token = os.environ.get("GH_TOKEN", "")
    require(bool(token), "Missing repository job token")
    api_conn = http.client.HTTPSConnection("api.github.com", timeout=60)
    try:
        try:
            api_conn.request("GET", "/" + endpoint(path), headers={
                "Authorization": "Bearer " + token,
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "netfusion-release-verifier",
            })
            response = api_conn.getresponse()
            require(response.status == 302,
                    f"GitHub Actions download did not return its expected redirect (HTTP {response.status})")
            host, target = signed_destination(response.getheader("Location", ""))
        except (OSError, http.client.HTTPException):
            raise RuntimeError("GitHub Actions authentication/redirect transport failed") from None
    finally:
        api_conn.close()
    blob_conn = http.client.HTTPSConnection(host, timeout=120)
    try:
        try:
            # This request deliberately has no Authorization header, nor
            # does http.client automatically follow additional redirects.
            blob_conn.request("GET", target, headers={
                "Accept": "application/octet-stream",
                "User-Agent": "netfusion-release-verifier",
            })
            response = blob_conn.getresponse()
            require(response.status == 200,
                    f"Signed GitHub Actions download failed (HTTP {response.status})")
            total = 0
            while chunk := response.read(min(1024 * 1024, limit - total + 1)):
                total += len(chunk)
                require(total <= limit, "GitHub Actions download exceeds allowed size")
                destination.write(chunk)
            require(total > 0, "GitHub Actions download was empty")
            return total
        except (OSError, http.client.HTTPException):
            raise RuntimeError("Signed GitHub Actions download transport failed") from None
    finally:
        blob_conn.close()


def verify_native_exception(native_job, log):
    failed = [s["name"] for s in native_job.get("steps", []) if s.get("conclusion") == "failure"]
    require(native_job.get("conclusion") == "failure" and failed == [NPCAP_STEP] and
            any(re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z " +
                             re.escape(NPCAP_BLOCK + "; OEM is required for unattended installation. No free silent install attempted."), line)
                for line in log.splitlines()),
            "Native failure is not the explicit licensed-host prerequisite blocker")


def verify_gates(sha):
    runs = {}
    native_note = "Hosted licensed Npcap/native-stack job passed."
    for workflow, names in REQUIRED_JOBS.items():
        run = latest_run(workflow, sha)
        require(run.get("status") == "completed", f"Latest exact {workflow} run is not completed")
        data = api(endpoint(f"actions/runs/{run['id']}/jobs"), filter="latest", per_page=100)
        require(data["total_count"] <= 100, f"Ambiguous job history: {workflow}")
        jobs = {j["name"]: j for j in data["jobs"]}
        require(len(jobs) == len(data["jobs"]) and names == set(jobs), f"Unexpected/missing jobs: {workflow}")
        require(all(j.get("status") == "completed" for j in jobs.values()), f"Incomplete jobs: {workflow}")
        for name, job in jobs.items():
            if workflow == "windows-native.yml" and name == "windows-native" and job.get("conclusion") == "failure":
                log_bytes = io.BytesIO()
                download_action_file(f"actions/jobs/{job['id']}/logs", log_bytes, MAX_LOG)
                log = log_bytes.getvalue().decode("utf-8-sig", "replace")
                verify_native_exception(job, log)
                native_note = "Hosted native driver-backed capture was explicitly blocked by missing supported/licensed Npcap; both real offline Windows service gates passed."
            else:
                require(job.get("conclusion") == "success", f"Required job did not pass: {workflow}/{name}")
        expected = "failure" if workflow == "windows-native.yml" and jobs["windows-native"]["conclusion"] == "failure" else "success"
        require(run.get("conclusion") == expected, f"Unexpected workflow conclusion: {workflow}")
        runs[workflow] = run
    return runs, native_note


def select_artifact(run, sha):
    data = api(endpoint(f"actions/runs/{run['id']}/artifacts"), per_page=100)
    require(data["total_count"] <= 100, "Ambiguous artifact history")
    artifacts = data["artifacts"]
    require(len(artifacts) == 1 and artifacts[0].get("name") == ARTIFACT,
            "Unexpected desktop artifact inventory")
    artifact = artifacts[0]
    identity = artifact.get("workflow_run", {})
    require(not artifact.get("expired") and identity.get("id") == run["id"] and
            identity.get("head_sha") == sha and identity.get("head_branch") == PR_BRANCH and
            identity.get("repository_id") == REPO_ID and identity.get("head_repository_id") == REPO_ID,
            "Artifact identity differs from the exact verified run")
    require(isinstance(artifact.get("id"), int) and
            0 < artifact.get("size_in_bytes", 0) <= MAX_ARTIFACT and
            re.fullmatch(r"sha256:[0-9a-f]{64}", artifact.get("digest", "")),
            "Artifact lacks an exact allowed size and digest")
    return artifact


def checked_entries(archive, max_entries, max_total):
    entries = {}
    folded = set()
    total = 0
    for info in archive.infolist():
        name = info.filename.rstrip("/")
        parts = name.split("/")
        require(name and len(parts) == len(PurePosixPath(name).parts) and
                all(part not in ("", ".", "..") and not part.endswith((".", " ")) for part in parts) and
                "\\" not in name and ":" not in name and not name.startswith("/") and
                not any(ord(c) < 32 for c in name),
                "Unsafe artifact entry path")
        mode = stat.S_IFMT(info.external_attr >> 16)
        require(name.casefold() not in folded and mode in (0, stat.S_IFREG, stat.S_IFDIR) and
                not (info.flag_bits & 1), "Duplicate, special or encrypted artifact entry")
        require(all(part.split(".", 1)[0].rstrip(" ").upper() not in
                    {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
                    for part in parts), "Windows device path refused")
        folded.add(name.casefold())
        entries[name] = info
        total += info.file_size
        require(len(entries) <= max_entries and total <= max_total, "Artifact extraction limits exceeded")
    return entries


def verify_source_zip(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as source:
        entries = checked_entries(source, 30000, 512 * 1024 * 1024)
        require(all(p == "NetFusion-2.0" or p.startswith("NetFusion-2.0/") for p in entries),
                "Unexpected source archive root")
        names = {p.removeprefix("NetFusion-2.0/") for p in entries if p != "NetFusion-2.0"}
        for must in ("README.md", "backend/LICENSE", "frontend/package-lock.json",
                     "frontend/src/app/fonts/IBMPlexMono-LICENSE.txt", "frontend/src/app/fonts/Manrope-LICENSE.txt",
                     "frontend/vendor/netfusion-local-hsl.tgz", "frontend/vendor/netfusion-report-runtime.tgz"):
            require(must in names, "Missing required source/license file: " + must)
        for name in names:
            lower = name.lower()
            pathparts = lower.split("/")
            require(pathparts[0] not in {"runtime", "captures", "logs"} and
                    not any(p in {".git", ".next", "node_modules", ".venv"} for p in pathparts) and
                    not re.search(r"\.(?:sqlite\d*|db|pcapng?|pem|key)$", lower),
                    "Prohibited generated data in source archive")
            require(not any(p.startswith(".env") and p not in {".env.example", ".env.native.example"} for p in pathparts),
                    "Unexpected private configuration in source archive")
            require(not re.search(r"^(?:npcap[^/]*\.(?:exe|msi|dll|sys|zip|cab)|wpcap\.dll|packet\.dll|npfinstall\.exe)$", pathparts[-1]),
                    "Prohibited Npcap payload")


def verify_portable(path, sha):
    with zipfile.ZipFile(path) as portable:
        entries = checked_entries(portable, 30000, 1024 * 1024 * 1024)
        for must in ("NetFusion.Desktop.exe", "resources/Source-Revision.txt",
                     "resources/Workspace-SHA256.txt", "resources/" + WORKSPACE):
            require(must in entries, "Missing required portable file: " + must)
        forbidden = {"frontend-prebuilt-manifest.json", "netfusion-frontend-win-x64.zip"}
        require(not any(p.rsplit("/", 1)[-1].lower() in forbidden for p in entries),
                "Public source-bootstrap contains a prebuilt npm frontend")
        require(not any(re.search(r"(?i)(?:^|/)(?:node_modules|\.next|\.venv)(?:/|$)", p) for p in entries),
                "Public portable contains bundled application runtime dependencies")
        require(entries["resources/Source-Revision.txt"].file_size <= 128 and
                entries["resources/Workspace-SHA256.txt"].file_size <= 4096 and
                entries["resources/" + WORKSPACE].file_size <= 512 * 1024 * 1024,
                "Unexpected source archive or manifest size")
        require(portable.read("resources/Source-Revision.txt").decode("ascii").strip() == sha,
                "Portable source revision differs from verified SHA")
        manifest = portable.read("resources/Workspace-SHA256.txt").decode("ascii").strip().split()
        require(len(manifest) == 2 and SHA256.fullmatch(manifest[0]) and manifest[1] == WORKSPACE,
                "Invalid source workspace checksum")
        workspace = portable.read("resources/" + WORKSPACE)
        require(hashlib.sha256(workspace).hexdigest() == manifest[0],
                "Nested workspace archive checksum mismatch")
        verify_source_zip(workspace)
        lowered = [p.lower() for p in entries]
        for component in ("microsoft.netcore.app.runtime.win-x64-", "microsoft.windowsdesktop.app.runtime.win-x64-",
                          "microsoft.web.webview2-"):
            files = [p for p in lowered if p.startswith("resources/notices/" + component)]
            require(any("/license" in p for p in files) and any(p.endswith(".nuspec") for p in files),
                    "Missing .NET/WebView2 license and package metadata")
            if component != "microsoft.windowsdesktop.app.runtime.win-x64-":
                require(any("notice" in p.rsplit("/", 1)[-1] for p in files), "Missing Microsoft third-party notice")


def verify_artifact(path, artifact, sha, output):
    require(path.stat().st_size == artifact["size_in_bytes"] and
            "sha256:" + digest_file(path) == artifact["digest"], "Outer artifact checksum/size mismatch")
    with zipfile.ZipFile(path) as archive:
        entries = checked_entries(archive, 3, 512 * 1024 * 1024)
        require(set(entries) == {SETUP, PORTABLE, CHECKSUMS} and all(not x.is_dir() for x in entries.values()),
                "Unexpected outer artifact members")
        for name in (SETUP, PORTABLE, CHECKSUMS):
            with archive.open(name) as original, (output / name).open("xb") as copied:
                while block := original.read(1024 * 1024):
                    copied.write(block)
    lines = (output / CHECKSUMS).read_text(encoding="ascii").splitlines()
    expected = {}
    for line in lines:
        fields = line.split()
        require(len(fields) == 2 and SHA256.fullmatch(fields[0]) and
                fields[1] in (SETUP, PORTABLE) and fields[1] not in expected,
                "Unexpected release checksum manifest")
        expected[fields[1]] = fields[0]
    require(set(expected) == {SETUP, PORTABLE}, "Missing asset checksum")
    for name, hash_value in expected.items():
        require(digest_file(output / name) == hash_value, "Inner release asset checksum mismatch")
    with (output / SETUP).open("rb") as executable:
        require(executable.read(2) == b"MZ", "Setup asset is not a Windows executable")
    verify_portable(output / PORTABLE, sha)
    return {name: digest_file(output / name) for name in (SETUP, PORTABLE, CHECKSUMS)}


def releases_for_tag():
    # The repo is small; reject ambiguity rather than accidentally overwriting.
    data = api(endpoint("releases"), per_page=100)
    require(len(data) < 100, "Release listing requires pagination review")
    return [r for r in data if r.get("tag_name") == TAG]


def tag_ref():
    result = subprocess.run(["gh", "api", endpoint("git/ref/tags/" + TAG)], capture_output=True, timeout=30)
    if result.returncode:
        require(b"HTTP 404" in result.stderr, "Could not verify target tag availability")
        return None
    ref = json.loads(result.stdout)
    obj = ref["object"]
    require(obj.get("type") == "commit", "Unexpected annotated/noncommit tag; manual review required")
    return obj["sha"]


def verify_release(release, sha, hashes, draft):
    require(release.get("tag_name") == TAG and release.get("target_commitish") == sha and
            release.get("draft") is draft and release.get("prerelease") is True,
            "Unexpected release identity, target or publication state")
    assets = release.get("assets", [])
    require(len(assets) == len(hashes) and {a["name"] for a in assets} == set(hashes),
            "Uploaded release asset names differ")
    for asset in assets:
        require(asset.get("state") == "uploaded" and asset.get("digest") == "sha256:" + hashes[asset["name"]],
                "Uploaded release asset digest/state verification failed")


def main():
    verify_request()
    sha = SOURCE_SHA
    verify_main_tree(sha)
    require(not releases_for_tag() and tag_ref() is None, "Release or tag already exists; no overwrite allowed")
    runs, native_note = verify_gates(sha)
    artifact = select_artifact(runs["desktop.yml"], sha)
    with tempfile.TemporaryDirectory(prefix="netfusion-release-") as td:
        root = Path(td)
        raw = root / "artifact.zip"
        assets = root / "assets"
        assets.mkdir()
        with raw.open("xb") as stream:
            download_action_file(f"actions/artifacts/{artifact['id']}/zip", stream,
                                 artifact["size_in_bytes"])
        hashes = verify_artifact(raw, artifact, sha, assets)
        verify_main_tree(sha)
        require(not releases_for_tag() and tag_ref() is None, "Publication target changed; no overwrite allowed")
        notes = root / "notes.md"
        lines = [
            "# NetFusion 2.0 continuous capture Windows pilot (v2.0.2)",
            "",
            f"Exact source revision: `{sha}`.",
            "This controlled local, single-owner Windows x64 prerelease is unsigned; verify SHA256SUMS.txt before running Setup and do not disable Windows protections.",
            "The guided desktop obtains approved private runtimes, dedicated local databases and locked application dependencies on the user's machine. No prebuilt third-party npm frontend or Npcap driver/installer is bundled. Initial preparation needs internet, free disk and time; no fixed duration is promised. Normal unchanged restart verifies and reuses the prepared build.",
            "Complete official vendor installation and license prompts (including separately licensed Npcap) yourself. Capture is explicitly started/stopped; use only your host interfaces and authorized sensor interfaces. Continuous segmented IP capture supports optional filters, real live rows, and configured storage limits. Do not capture networks without authorization.",
            "",
            "Exact hosted gates:",
        ]
        for workflow, run in runs.items():
            lines.append(f"- {workflow}: https://github.com/{REPO}/actions/runs/{run['id']}")
        lines.extend([
            native_note,
            "A physical Windows candidate with licensed Npcap demonstrated synthetic localhost capture (171 packets, four host adapters), Stop, and signed persisted evidence. Dedicated physical sensor/SPAN hardware has not been validated. Exact final clean-account installation and timing have not been demonstrated.",
            "No enterprise certification, production detection efficacy, customer-data compliance or universal Windows compatibility is claimed.",
            "",
            "See the guided managed Windows installation documentation. Previous v2.0.1 remains separate and was not overwritten; its existing user workspace has not been migrated or modified by these release checks.",
        ])
        notes.write_text("\n\n".join(lines) + "\n", encoding="utf-8")
        print("Verified exact source-bootstrap artifact, inner checksums, source revision and no prebuilt npm frontend.")
        # Use a unique draft; no --clobber, no old tag reuse and no publishing
        # before GitHub independently reports all uploaded digest values.
        gh("release", "create", TAG, *(str(assets / name) for name in (SETUP, PORTABLE, CHECKSUMS)),
           "--repo", REPO, "--target", sha, "--draft", "--prerelease", "--latest=false",
           "--title", "NetFusion 2.0 Windows continuous capture pilot v2.0.2", "--notes-file", str(notes))
        releases = releases_for_tag()
        require(len(releases) == 1, "Draft release lookup is ambiguous")
        verify_release(releases[0], sha, hashes, True)
        require(tag_ref() in (None, sha), "Tag points elsewhere; refusing publication")
        verify_main_tree(sha)
        gh("release", "edit", TAG, "--repo", REPO, "--draft=false", "--prerelease", "--latest=false")
        releases = releases_for_tag()
        require(len(releases) == 1, "Published release lookup is ambiguous")
        verify_release(releases[0], sha, hashes, False)
        require(tag_ref() == sha, "Published tag does not match exact source SHA")
        print(f"Verified public prerelease: https://github.com/{REPO}/releases/tag/{TAG}")


if __name__ == "__main__":
    main()
