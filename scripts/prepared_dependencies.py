"""Verified build receipt for managed desktop; package tools receive no live secrets."""
import hashlib
import json
import os
from pathlib import Path
import stat
import uuid

BUILD_ALLOW = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP",
               "USERPROFILE", "LOCALAPPDATA", "APPDATA", "HOMEDRIVE", "HOMEPATH",
               "SYSTEMDRIVE", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMDATA",
               "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "LANG", "LC_ALL"}


def build_environment(source, cache, backend=False):
    env = {k: v for k, v in source.items() if k.upper() in BUILD_ALLOW}
    env.update({
        "PIP_CONFIG_FILE": os.devnull,
        "PIP_INDEX_URL": "https://pypi.org/simple",
        "PIP_CACHE_DIR": str(cache / "pip"),
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "npm_config_userconfig": str(cache / "empty-user.npmrc"),
        "npm_config_globalconfig": str(cache / "empty-global.npmrc"),
        "npm_config_registry": "https://registry.npmjs.org/",
        "npm_config_cache": str(cache / "npm"),
        "npm_config_audit": "false", "npm_config_fund": "false",
        "NEXT_TELEMETRY_DISABLED": "1", "PYTHONDONTWRITEBYTECODE": "1",
        "DATABASE_URL": ("postgresql://compile_only:invalid@127.0.0.1:1/netfusion2_backend?schema=public"
                         if backend else "mysql://compile_only:invalid@127.0.0.1:1/netfusion2_frontend"),
        "NETFUSION_SQLITE_URL": "file:./compile-only-placeholder.db",
        "AUTH_SECRET": "netfusion-build-placeholder-not-a-runtime-secret",
        "NEXTAUTH_SECRET": "netfusion-build-placeholder-not-a-runtime-secret",
        "NETFUSION_BACKEND_URL": "http://127.0.0.1:1",
        "PRISMA_API_BASE_URL": "http://127.0.0.1:1",
        "NETFUSION_ALLOW_EXTERNAL_AI": "0", "NETFUSION_ALLOW_EXTERNAL_LOOKUPS": "0",
        "NETFUSION_ENABLE_LIVE_CAPTURE": "0", "NETFUSION_ALLOWED_CIDRS": "",
    })
    return env


def _entry_digest(path, digest, rel, skip):
    info = path.lstat()
    if path.is_symlink() or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
        raise ValueError("A prepared dependency path is redirected.")
    digest.update(rel.encode("utf-8")); digest.update(b"\0")
    if stat.S_ISDIR(info.st_mode):
        digest.update(b"D")
        for child in sorted(path.iterdir(), key=lambda p: p.name):
            childrel = rel + "/" + child.name
            if childrel not in skip:
                _entry_digest(child, digest, childrel, skip)
    elif stat.S_ISREG(info.st_mode):
        digest.update(b"F")
        with path.open("rb") as stream:
            digest.update(hashlib.file_digest(stream, "sha256").digest())
    else:
        raise ValueError("Special dependency path refused.")


def input_fingerprint(root, runtime_version):
    digest = hashlib.sha256()
    digest.update(runtime_version.encode())
    digest.update(str(root.resolve()).encode())
    for relative in (
        ".managed-workspace", "scripts/start_native.py", "scripts/prepared_dependencies.py",
        "frontend/package.json", "frontend/package-lock.json", "frontend/next.config.mjs",
        "frontend/tsconfig.json", "frontend/src", "frontend/prisma",
        "backend/package.json", "backend/package-lock.json", "backend/requirements.txt",
        "backend/requirements.lock.txt", "backend/tsconfig.json", "backend/src",
        "backend/prisma", "backend/schema.sqlite.backup.prisma",
    ):
        _entry_digest(root / relative, digest, relative, set())
    return digest.hexdigest()


def prepared_fingerprint(root):
    digest = hashlib.sha256()
    skip = {"frontend/.next/cache", "frontend/.next/trace", "frontend/.next/diagnostics"}
    for relative in ("runtime/venv", "backend/node_modules", "backend/dist",
                     "frontend/node_modules", "frontend/.next"):
        _entry_digest(root / relative, digest, relative, skip)
    return digest.hexdigest()


def valid_receipt(root, receipt, runtime_version):
    try:
        if receipt.stat().st_size > 4096:
            return False
        recorded = json.loads(receipt.read_text(encoding="utf-8"))
        return recorded == {"v": 1, "inputs": input_fingerprint(root, runtime_version),
                            "prepared": prepared_fingerprint(root)}
    except (OSError, ValueError, TypeError):
        return False


def write_receipt(root, receipt, runtime_version):
    value = {"v": 1, "inputs": input_fingerprint(root, runtime_version),
             "prepared": prepared_fingerprint(root)}
    tmp = receipt.with_name(receipt.name + "." + uuid.uuid4().hex)
    with tmp.open("x", encoding="utf-8") as stream:
        json.dump(value, stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(tmp, receipt)
