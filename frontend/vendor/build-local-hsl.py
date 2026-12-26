#!/usr/bin/env python3
"""Generate or verify the deterministic, source-bound NetFusion HSL npm archive."""
import argparse
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile

vendor = Path(__file__).resolve().parent
source = vendor / "netfusion-local-hsl"
target = vendor / "netfusion-local-hsl.tgz"
names = sorted(("README.md", "index.js", "package.json", "LICENSE"))

def make_archive():
    plain = io.BytesIO()
    with tarfile.open(fileobj=plain, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name in names:
            # Git for Windows may apply CRLF checkout conversion (also when
            # creating a source archive). These four known UTF-8 text files
            # have canonical LF bytes; normalize only platform line endings.
            # Any other byte change must still fail the exact archive check.
            raw = (source / name).read_bytes()
            data = raw.replace(b"\r\n", b"\n")
            data.decode("utf-8", errors="strict")
            if b"\r" in data:
                raise SystemExit("Unexpected lone carriage return in vendor source.")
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
        raise SystemExit("Vendor archive does not exactly match normalized tracked source.")
    if actual[:10] != bytes.fromhex("1f8b08000000000002ff"):
        raise SystemExit("Vendor archive header is not deterministic.")
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(actual).digest()).decode()
    lock = json.loads((vendor.parent / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    entries = {name: data for name, data in lock.items() if name.endswith("/hsl-to-hex")}
    expected = lock.get("node_modules/hsl-to-hex", {})
    if set(entries) != {"node_modules/hsl-to-hex"} or expected.get("name") != "netfusion-local-hsl" or expected.get("resolved") != "file:vendor/netfusion-local-hsl.tgz" or expected.get("integrity") != integrity or expected.get("dependencies"):
        raise SystemExit("Locked HSL adapter source or checksum differs.")
    if any("hsl-to-rgb-for-reals" in key or "registry.npmjs.org/hsl-to-hex/" in data.get("resolved", "") for key, data in lock.items()):
        raise SystemExit("Original hsl-to-hex or its transitive dependency remains locked.")
    print("Verified source-bound NetFusion HSL archive:", integrity)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="Regenerate archive; update package-lock before verifying.")
    args = parser.parse_args()
    if args.write:
        target.write_bytes(make_archive())
        print("Archive regenerated from tracked source. Regenerate lock with npm install --package-lock-only.")
    else:
        check_archive()
