#!/usr/bin/env python3
"""Generate or verify the exact local, source-bound React 18 report runtime archive."""
import argparse
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile

vendor = Path(__file__).resolve().parent
source = vendor / "netfusion-report-runtime"
target = vendor / "netfusion-report-runtime.tgz"
names = sorted(("README.md", "LICENSE", "index.cjs", "index.d.ts", "package.json", "reportTemplate.cjs"))

def make_archive():
    plain = io.BytesIO()
    with tarfile.open(fileobj=plain, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name in names:
            data = (source / name).read_bytes().replace(b"\r\n", b"\n")
            data.decode("utf-8", errors="strict")
            if b"\r" in data:
                raise SystemExit("Unexpected lone carriage return in report runtime source.")
            info = tarfile.TarInfo("package/" + name)
            info.size = len(data)
            info.mode = 0o644
            info.uid = info.gid = info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    packed = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=packed, mode="wb", compresslevel=9, mtime=0) as stream:
        stream.write(plain.getvalue())
    return packed.getvalue()

def check_archive():
    actual = target.read_bytes()
    if gzip.decompress(actual) != gzip.decompress(make_archive()):
        raise SystemExit("Report runtime archive differs from normalized tracked source.")
    if actual[:10] != bytes.fromhex("1f8b08000000000002ff"):
        raise SystemExit("Report runtime archive header is not deterministic.")
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(actual).digest()).decode()
    lock = json.loads((vendor.parent / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    expected = lock.get("node_modules/netfusion-report-runtime", {})
    manifest = json.loads((source / "package.json").read_text(encoding="utf-8"))
    if expected.get("resolved") != "file:vendor/netfusion-report-runtime.tgz" or expected.get("integrity") != integrity or expected.get("version") != manifest["version"] or expected.get("peerDependencies") != manifest["peerDependencies"]:
        raise SystemExit("Locked report runtime source or checksum differs.")
    for name, version in manifest["peerDependencies"].items():
        if lock.get("node_modules/" + name, {}).get("version") != version:
            raise SystemExit("Report runtime peer lock differs: " + name)
    print("Verified source-bound NetFusion external report archive:", integrity)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="Regenerate archive; update package-lock before verifying.")
    args = parser.parse_args()
    if args.write:
        target.write_bytes(make_archive())
        print("Archive regenerated from tracked source. Update the local package-lock entry.")
    else:
        check_archive()
