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


def _fs_path(path):
    path = Path(path)
    if os.name != "nt":
        return path
    value = os.path.abspath(os.fspath(path))
    slash = chr(92)
    prefix = slash * 2 + "?" + slash
    if value.startswith(prefix):
        return Path(value)
    if value.startswith(slash * 2):
        return Path(prefix + "UNC" + slash + value[2:])
    return Path(prefix + value)


def _entry_digest(path, digest, rel, skip, buffer=None, progress=None, info=None, inventory=None):
    # DirEntry.stat(follow_symlinks=False) reuses Windows directory enumeration
    # metadata without a separate lstat/is_symlink call per file. Metadata is
    # used ONLY to identify the path type; every regular file is still read and
    # SHA-256 hashed in full, including files with unchanged size/timestamps.
    path = os.fspath(_fs_path(path))
    if buffer is None:
        buffer = bytearray(256 * 1024)
    if info is None:
        info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
        raise ValueError("A prepared dependency path is redirected.")
    digest.update(rel.encode("utf-8")); digest.update(b"\0")
    if stat.S_ISDIR(info.st_mode):
        digest.update(b"D")
        if inventory is not None: inventory[rel] = "directory"
        with os.scandir(path) as entries:
            children = sorted(entries, key=lambda child: child.name)
        for child in children:
            childrel = rel + "/" + child.name
            if childrel not in skip:
                _entry_digest(child.path, digest, childrel, skip, buffer, progress,
                              child.stat(follow_symlinks=False), inventory)
    elif stat.S_ISREG(info.st_mode):
        digest.update(b"F")
        # Reuse one fixed-size buffer for this traversal instead of allocating
        # hashlib.file_digest's per-file buffer tens of thousands of times.
        # Read until EOF, never shortcut based on cached file size or mtime.
        data = hashlib.sha256()
        view = memoryview(buffer)
        with open(path, "rb", buffering=0) as stream:
            count = stream.readinto(buffer)
            while count:
                data.update(view[:count])
                count = stream.readinto(buffer)
        digest.update(data.digest())
        if inventory is not None: inventory[rel] = data.hexdigest()
        if progress:
            progress()
    else:
        raise ValueError("Special dependency path refused.")


def input_fingerprint(root, runtime_version, inventory=None):
    digest = hashlib.sha256()
    digest.update(runtime_version.encode())
    digest.update(str(root.resolve()).encode())
    for relative in (
        ".managed-workspace", "scripts/start_native.py", "scripts/prepared_dependencies.py", "scripts/frontend_deployment.py",
        "frontend/package.json", "frontend/package-lock.json", "frontend/next.config.mjs",
        "frontend/tsconfig.json", "frontend/postcss.config.mjs", "frontend/tailwind.config.ts",
        "frontend/.eslintrc.json", "frontend/src", "frontend/prisma", "frontend/third-party-notices", "frontend/vendor",
        # These exact tracked root TS files are included in Next's type-check scope.
        # Do not walk all of frontend: next-env.d.ts, .next, caches and other generated
        # build outputs are not source inputs. Keep this explicit list in sync with
        # tracked root build/type-check sources when the managed source layout changes.
        "frontend/check_cs.ts", "frontend/describe_cs.ts", "frontend/scratch_inspect.ts",
        "frontend/verify_dashboard_integration.ts", "frontend/verify_investigation_integration.ts",
        "frontend/vitest.config.ts",
        "backend/package.json", "backend/package-lock.json", "backend/requirements.txt",
        "backend/requirements.lock.txt", "backend/tsconfig.json", "backend/src",
        "backend/prisma", "backend/schema.sqlite.backup.prisma",
    ):
        _entry_digest(root / relative, digest, relative, set(), inventory=inventory)
    # Public assets are copied into the managed standalone deployment when present.
    # Distinguish absence from an empty directory, and never follow a redirect.
    relative = "frontend/public"
    try:
        info = os.lstat(root / relative)
    except FileNotFoundError:
        digest.update(relative.encode("utf-8")); digest.update(b"\0A")
        if inventory is not None: inventory[relative] = "absent"
    else:
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("Frontend public input must be a normal directory.")
        _entry_digest(root / relative, digest, relative, set(), info=info, inventory=inventory)
    return digest.hexdigest()


def prepared_fingerprint(root, progress=None, inventory=None):
    digest = hashlib.sha256()
    skip = {"runtime/frontend-prepared/app/.next/cache", "runtime/frontend-prepared/app/.next/trace", "runtime/frontend-prepared/app/.next/diagnostics"}
    buffer = bytearray(256 * 1024)
    for relative in ("runtime/venv", "backend/node_modules", "backend/dist",
                     "runtime/frontend-prepared"):
        _entry_digest(root / relative, digest, relative, skip, buffer, progress, inventory=inventory)
    return digest.hexdigest()


def valid_receipt(root, receipt, runtime_version, progress=None):
    try:
        if receipt.stat().st_size > 4096:
            return False
        recorded = json.loads(receipt.read_text(encoding="utf-8"))
        return recorded == {"v": 2, "inputs": input_fingerprint(root, runtime_version),
                            "prepared": prepared_fingerprint(root, progress)}
    except (OSError, ValueError, TypeError):
        return False


def write_receipt(root, receipt, runtime_version, progress=None):
    # Extra exact-file diagnostic only on disposable hosted acceptance runners.
    # The production receipt stays identical and the full hash remains mandatory.
    diagnostic = os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    inventory = {} if diagnostic else None
    value = {"v": 2, "inputs": input_fingerprint(root, runtime_version, inventory),
             "prepared": prepared_fingerprint(root, progress, inventory)}
    if inventory is not None:
        (root/"runtime"/"ci-receipt-inventory.json").write_text(json.dumps(inventory),encoding="utf-8")
    tmp = receipt.with_name(receipt.name + "." + uuid.uuid4().hex)
    with tmp.open("x", encoding="utf-8") as stream:
        json.dump(value, stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(tmp, receipt)
