"""Assemble a verified managed-only Next standalone frontend from a locked build.

This is a build-time operation, not an installer dependency resolver. It copies
the exact already-installed package-lock closure needed by the local Prisma CLI,
compiled owner bootstrap, and Next's official traced production deployment.
No package downloads, real credentials, or mutable workspace state are used.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import uuid
import zipfile

LAYOUT = "frontend-standalone-v1"
PRISMA = "node_modules/prisma/build/index.js"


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


def _ordinary(path):
    info = _fs_path(path).lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
        raise ValueError("Frontend deployment path is redirected.")
    if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
        raise ValueError("Frontend deployment special path refused.")
    return info


def _copy_tree(source, target, *, skip_nested_modules=False, exclude=None, relative="", preserve_exec=False):
    source, target = _fs_path(source), _fs_path(target)
    info = _ordinary(source)
    if stat.S_ISDIR(info.st_mode):
        if target.exists():
            if not stat.S_ISDIR(_ordinary(target).st_mode):
                raise ValueError("Frontend deployment path collision.")
        else:
            target.mkdir(parents=True, exist_ok=False)
        with os.scandir(source) as entries:
            children = sorted(entries, key=lambda item: item.name)
        for item in children:
            childrel = relative + "/" + item.name if relative else item.name
            if (skip_nested_modules and item.name == "node_modules") or (exclude and exclude(childrel)):
                continue
            _copy_tree(Path(item.path), target/item.name, skip_nested_modules=skip_nested_modules,
                       exclude=exclude, relative=childrel, preserve_exec=preserve_exec)
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() and not stat.S_ISREG(_ordinary(target).st_mode):
            raise ValueError("Frontend deployment file collision.")
        shutil.copyfile(source, target)
        if preserve_exec and os.name != "nt":
            # A copied POSIX Prisma schema engine must remain executable.
            # Preserve only execute bits; never propagate setuid/setgid/sticky.
            os.chmod(target, stat.S_IMODE(target.stat().st_mode) | (info.st_mode & 0o111))


def _closure(front, direct):
    # Follow npm's installed nested resolution using exact package-lock paths,
    # including optional/peer dependencies actually present for this platform.
    # Never resolve fresh semver or install a different package at runtime.
    front = _fs_path(front)
    _ordinary(front)
    _ordinary(front/"node_modules")
    _ordinary(front/"package-lock.json")
    lock = json.loads((front/"package-lock.json").read_text(encoding="utf-8"))["packages"]
    root = _fs_path(front.resolve())
    seen = set()

    def resolve(parent, name):
        current = root/parent
        # Dependency names originate in the reviewed lock, but validate path
        # shapes so an unexpected name cannot traverse out of node_modules.
        parts = name.split("/")
        if len(parts) not in (1,2) or (len(parts)==2 and not parts[0].startswith("@")) or any(
            not part or part in (".","..") or "\\" in part or ":" in part for part in parts):
            raise ValueError("Unsafe package-lock dependency name.")
        while current.is_relative_to(root):
            if current.name != "node_modules":
                relative = (current/"node_modules"/name).relative_to(root).as_posix()
                pkg = root/relative/"package.json"
                if relative in lock and pkg.is_file():
                    return relative
            if current == root:
                break
            current = current.parent
        return None

    def collect(path):
        if path in seen:
            return
        if path not in lock or lock[path].get("link"):
            raise ValueError("Unpinned or linked deployment dependency.")
        current=root
        for part in Path(path).parts:
            current=current/part
            _ordinary(current)
        info_path = root/path/"package.json"
        _ordinary(info_path)
        metadata = json.loads(info_path.read_text(encoding="utf-8"))
        data = lock[path]
        if not data.get("version") or metadata.get("version") != data["version"]:
            raise ValueError("Installed package does not match the exact lock version.")
        seen.add(path)
        optional = data.get("optionalDependencies", {})
        peers = data.get("peerDependencies", {})
        peer_meta = data.get("peerDependenciesMeta", {})
        direct_names = set(data.get("dependencies", {})) | set(optional) | set(peers)
        for name in sorted(direct_names):
            match = resolve(path, name)
            if match:
                collect(match)
            elif name not in optional and not peer_meta.get(name,{}).get("optional"):
                raise ValueError("Required locked deployment dependency is missing.")

    for name in direct:
        path = resolve("", name)
        if not path:
            raise ValueError("Required direct deployment package missing.")
        collect(path)
    return sorted(seen)


def _copy_closure(front, target, names, *, preserve_exec=False):
    for relative in _closure(front, names):
        _copy_tree(front/relative, target/relative, skip_nested_modules=True, preserve_exec=preserve_exec)



def compact_backend(root):
    """Stage only the locked backend runtime/Prisma closure for managed launch.

    Keep generated clients and complete retained packages. Dev build files are
    moved out of Node module lookup, not exempted from the receipt's live tree.
    No second npm install, fresh semver resolution, or lifecycle command.
    """
    back, runtime = root / "backend", root / "runtime"
    _ordinary(back); _ordinary(runtime)
    manifest = back / "package.json"
    _ordinary(manifest)
    metadata = json.loads(_fs_path(manifest).read_text(encoding="utf-8"))
    direct = set(metadata.get("dependencies", {}))
    if not direct or "prisma" not in direct | set(metadata.get("devDependencies", {})):
        raise ValueError("Backend runtime dependencies or Prisma CLI are not declared.")
    # The launcher explicitly invokes the schema CLI, even when package.json
    # labels it a dev dependency. Runtime root dependencies are lock-driven.
    direct.add("prisma")
    target = back / "node_modules"
    _ordinary(target)
    stage = runtime / ("backend-stage-" + uuid.uuid4().hex)
    retained = runtime / ("backend-build-cache-" + uuid.uuid4().hex)
    _fs_path(stage).mkdir()
    old_moved = False
    try:
        _copy_closure(back, stage, sorted(direct), preserve_exec=True)
        compact = stage / "node_modules"
        # The generated PostgreSQL client lives outside npm's package graph.
        _ordinary(target / ".prisma")
        _copy_tree(target / ".prisma" / "client", compact / ".prisma" / "client", preserve_exec=True)
        # The custom SQLite client remains in backend/src, where dist's imports
        # expect it. Verify both clients and compiled entry points before swap.
        clients = (compact / ".prisma" / "client", back / "src" / "generated" / "sqlite-client")
        expected = [stage / PRISMA, compact / "@prisma" / "client" / "package.json",
                    back / "dist" / "index.js", back / "dist" / "pilot-provision.js"]
        for client in clients:
            expected.extend((client / "index.js", client / "schema.prisma", client / "package.json"))
            engines = list(_fs_path(client).glob("*query_engine*"))
            if not any(stat.S_ISREG(_ordinary(p).st_mode) and p.name.lower().endswith(".node")
                       and (os.name != "nt" or "windows" in p.name.lower()) for p in engines):
                raise ValueError("Prepared backend Prisma client query engine missing.")
        for path in expected:
            if not stat.S_ISREG(_ordinary(path).st_mode):
                raise ValueError("Prepared backend runtime is incomplete.")
        # Stage is complete before moving the old tree. Keep its bytes outside
        # Node lookup and the live tree; repair can still rebuild from the lock.
        _fs_path(retained).mkdir()
        _fs_path(target).rename(_fs_path(retained / "node_modules")); old_moved = True
        try:
            _fs_path(compact).rename(_fs_path(target))
        except OSError:
            if not _fs_path(target).exists():
                _fs_path(retained / "node_modules").rename(_fs_path(target)); old_moved = False
            raise
        print("Prepared exact compact backend runtime; compiler-only dependencies retained separately.",flush=True)
    finally:
        # Only our newly created staging directory; no evidence or DB path.
        if _fs_path(stage).exists():
            shutil.rmtree(_fs_path(stage))
        if not old_moved and _fs_path(retained).is_dir():
            _fs_path(retained).rmdir()


def _directory(path):
    if not stat.S_ISDIR(_ordinary(path).st_mode):
        raise ValueError("Managed Prisma directory is not an ordinary directory.")


def _prisma_engine_pair(engines, platform_name=None):
    # Windows managed launch uses the exact pinned x64 package names. The
    # POSIX fixture accepts exactly one matching installed native engine pair.
    # No discovery from the mutable engine cache; fail closed on missing files.
    _directory(engines)
    if (platform_name if platform_name is not None else os.name) == "nt":
        schema = engines / "schema-engine-windows.exe"
        query = engines / "query_engine-windows.dll.node"
    else:
        pairs = []
        for binary in _fs_path(engines).glob("schema-engine-*"):
            target = binary.name[len("schema-engine-"):]
            for suffix in (".so.node", ".dylib.node"):
                library = engines / ("libquery_engine-" + target + suffix)
                if _fs_path(library).exists() or _fs_path(library).is_symlink():
                    pairs.append((engines / binary.name, library))
        if len(pairs) != 1:
            raise ValueError("Prepared Prisma CLI requires exactly one installed native engine pair.")
        schema, query = pairs[0]
    for engine in (schema, query):
        if not stat.S_ISREG(_ordinary(engine).st_mode):
            raise ValueError("Prepared Prisma engine must be an ordinary file.")
    return schema, query


def managed_prisma_cli_environment(workspace, package_cache, env, scope):
    """Use only verified installed native engines for managed schema commands.

    Prisma 5/6's own cache-directory finder can create node_modules/.cache even
    when no engine download is needed. Route that mutable cache to ordinary
    app-private build state, and explicitly select installed engine bytes inside
    the full-hash receipt. Never modify the gateway/frontend process environment.
    """
    if scope not in ("backend", "frontend"):
        raise ValueError("Unknown managed Prisma CLI scope.")
    workspace = Path(workspace).absolute()
    package_cache = Path(package_cache).absolute()
    engines = workspace / "node_modules" / "@prisma" / "engines"
    for directory in (workspace, workspace / "node_modules", workspace / "node_modules" / "@prisma",
                      package_cache.parent, package_cache):
        _directory(directory)
    schema, query = _prisma_engine_pair(engines)
    mutable = package_cache / ("prisma-cli-" + scope)
    _fs_path(mutable).mkdir(exist_ok=True)
    _directory(mutable)

    # Reject prior substituted links/junctions beneath the scoped cache before
    # handing it to the CLI; normal schema calls leave only a tiny hierarchy.
    def check_cache(directory):
        with os.scandir(_fs_path(directory)) as entries:
            for entry in entries:
                info = _ordinary(Path(entry.path))
                if stat.S_ISDIR(info.st_mode):
                    check_cache(Path(entry.path))
    check_cache(mutable)

    # Runtime CLI engine choice is fixed independently of inherited developer
    # overrides; the base env object and non-CLI service settings stay intact.
    conflicts = {
        "CACHE_DIR", "JITI_FS_CACHE", "PRISMA_SCHEMA_ENGINE_BINARY",
        "PRISMA_MIGRATION_ENGINE_BINARY", "PRISMA_QUERY_ENGINE_BINARY",
        "PRISMA_QUERY_ENGINE_LIBRARY", "PRISMA_CLIENT_ENGINE_TYPE",
        "PRISMA_CLI_QUERY_ENGINE_TYPE", "PRISMA_QUERY_ENGINE_TYPE",
        "PRISMA_CLI_BINARY_TARGETS", "PRISMA_ENGINES_MIRROR",
        "PRISMA_ENGINES_CHECKSUM_IGNORE_MISSING",
    }
    isolated = {key: value for key, value in env.items() if key.upper() not in conflicts}
    isolated.update({
        "CACHE_DIR": str(mutable),
        "JITI_FS_CACHE": "false",
        "PRISMA_CLI_QUERY_ENGINE_TYPE": "library",
        "PRISMA_SCHEMA_ENGINE_BINARY": str(schema),
        "PRISMA_QUERY_ENGINE_LIBRARY": str(query),
    })
    return isolated


def _omit_image_optimizer(rel):
    # Only these independent optional packages on the desktop's positively
    # verified unoptimized-image build. All ordinary static assets retained.
    path = rel.replace("\\","/")
    return path == "node_modules/sharp" or (
        path.startswith("node_modules/@img/sharp-") and path.count("/") == 2)


def _verified_unoptimized(standalone):
    standalone = _fs_path(standalone)
    settings = json.loads((standalone/".next/required-server-files.json").read_text(encoding="utf-8"))["config"]
    return settings.get("images",{}).get("unoptimized") is True


def _git_blob_sha(content):
    return hashlib.sha1(f"blob {len(content)}\0".encode("ascii") + content, usedforsecurity=False).hexdigest()


def _notice_source_file(root, relative):
    # Verify each ordinary path component before reading the installed source.
    parts = relative.split("/")
    if any(not part or part in (".","..") or "\\" in part or ":" in part for part in parts):
        raise ValueError("Unsafe supplemental notice source path.")
    path = root
    for part in parts:
        path = path / part
        _ordinary(path)
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Supplemental notice source is not a regular file.")
    return path.read_bytes()


def _supplemental_package_notices(z, original, relative, locked, record, names):
    # Supplemental notices preserve exact source evidence, not a claim that
    # a missing package-level copyright/permission notice has been resolved.
    if record["integrity"] != locked.get("integrity"):
        raise ValueError("Supplemental notice does not match locked source integrity.")
    summaries = []
    for notice in record["notices"]:
        filename = notice["filename"]
        source = notice["source"]
        if filename != Path(filename).name or filename in (".", "..") or any(c in filename for c in ("/","\\",":")):
            raise ValueError("Unsafe supplemental notice archive path.")
        if not source.startswith(("https://github.com/", "https://www.apache.org/licenses/", "https://registry.npmjs.org/")):
            raise ValueError("Unverified supplemental notice source locator.")
        target = relative + "/" + filename
        kind = notice["kind"]
        if kind == "text":
            content = notice["content"].encode("utf-8")
            if hashlib.sha256(content).hexdigest() != notice["sha256"] or (
                notice.get("blob_sha") and _git_blob_sha(content) != notice["blob_sha"]):
                raise ValueError("Supplemental notice source text differs from its verified hash.")
        elif kind == "headers":
            blocks = []
            for file in notice["files"]:
                data = _notice_source_file(original, file["path"])
                if _git_blob_sha(data) != file["blob_sha"] or not data.startswith(b"/*") or b"*/" not in data:
                    raise ValueError("Supplemental notice source file differs from the exact original.")
                header = data[:data.index(b"*/")+2]
                if hashlib.sha256(header).hexdigest() != file["header_sha256"]:
                    raise ValueError("Original source attribution header changed.")
                blocks.append(file["path"].encode("utf-8") + b"\n" + header)
            content = b"\n\n".join(blocks) + b"\n"
        elif kind == "installed-document":
            content = _notice_source_file(original, filename)
            if hashlib.sha256(content).hexdigest() != notice["sha256"] or _git_blob_sha(content) != notice["blob_sha"]:
                raise ValueError("Installed original attribution document differs from its verified hash.")
        else:
            raise ValueError("Unsupported supplemental notice type.")
        if target not in names:
            z.writestr(target, content)
        elif kind != "installed-document":
            raise ValueError("Duplicate supplemental notice archive path.")
        summaries.append({key: value for key, value in notice.items() if key != "content"} | {"archive_path": target})
    return summaries


def _package_notices(front, deployment):
    # Preserve original license/copyright/notice files of the redistributed
    # packages and the exact upstream source locator from npm's lock. Compress
    # the non-executable notice inventory to one file to avoid hashing thousands
    # of tiny notices at startup. A missing conventional notice is explicitly
    # flagged for review rather than claimed to be full legal certification.
    front, deployment = _fs_path(front), _fs_path(deployment)
    packages=json.loads((front/"package-lock.json").read_text(encoding="utf-8"))["packages"]
    records=[]
    source_path=front/"third-party-notices"/"upstream-licenses.json"
    _ordinary(source_path)
    sources={}
    for entry in json.loads(source_path.read_text(encoding="utf-8")):
        text=entry["content"].encode("utf-8")
        digest=hashlib.sha1(f"blob {len(text)}\0".encode("ascii")+text,usedforsecurity=False).hexdigest()
        key=(entry["package"],entry["version"])
        if digest != entry["blob_sha"] or key in sources or not entry["source"].startswith("https://github.com/"):
            raise ValueError("Exact upstream notice source record refused.")
        sources[key]=entry
    supplemental_path=front/"third-party-notices"/"supplemental-notices.json"
    _ordinary(supplemental_path)
    supplemental={}
    for entry in json.loads(supplemental_path.read_text(encoding="utf-8")):
        key=(entry["package"],entry["version"])
        if key in supplemental:
            raise ValueError("Duplicate supplemental source notice package.")
        supplemental[key]=entry
    app,migration=deployment/"app",deployment/"migrations"
    def notice(name):
        lower=name.lower()
        return lower.startswith(("license","licence","copying","copyright","notice","third-party","third_party"))
    with zipfile.ZipFile(deployment/"third-party-notices.zip","x",compression=zipfile.ZIP_DEFLATED) as z:
        for relative, locked in sorted(packages.items()):
            if not relative or not ((app/relative).is_dir() or (migration/relative).is_dir()):
                continue
            original=front/relative
            meta=original/"package.json"
            _ordinary(meta)
            data=json.loads(meta.read_text(encoding="utf-8"))
            if locked.get("version") != data.get("version"):
                raise ValueError("Deployment notice package differs from its locked version.")
            names=[]
            # Preserve package metadata (author, declared license and original source)
            # even when upstream does not publish a standalone notice.
            z.write(meta, relative+"/package.json")
            for current, directories, files in os.walk(original, followlinks=False):
                directories[:]=[name for name in directories if name != "node_modules"]
                for name in directories:
                    _ordinary(Path(current)/name)
                for name in files:
                    # Conventional per-package and nested vendored notice files,
                    # plus root README for packages with only attribution there.
                    if not notice(name) and not (Path(current)==original and name.lower().startswith("readme")):
                        continue
                    file=Path(current)/name
                    if not stat.S_ISREG(_ordinary(file).st_mode):
                        raise ValueError("Notice is not a regular file.")
                    destination=relative+"/"+file.relative_to(original).as_posix()
                    z.write(file,destination)
                    names.append(destination)
            upstream=sources.get((data.get("name"),data.get("version")))
            if upstream:
                destination=relative+"/LICENSE.upstream.txt"
                z.writestr(destination,upstream["content"])
                names.append(destination)
            supplement=supplemental.get((data.get("name"),data.get("version")))
            supplement_summary=_supplemental_package_notices(z, original, relative, locked, supplement, names) if supplement else []
            records.append({"supplemental_notices":supplement_summary,
                            "upstream_license_source":upstream["source"] if upstream else None,
                            "upstream_license_blob":upstream["blob_sha"] if upstream else None,
                            "package":data.get("name"),"path":relative,"version":data.get("version"),
                            "license":data.get("license"),"author":data.get("author"),"repository":data.get("repository"),
                            "homepage":data.get("homepage"),"locked_source":locked.get("resolved"),
                            "locked_integrity":locked.get("integrity"),"notice_files":names,
                            "conventional_notice_present":any(notice(Path(n).name) for n in names)})
        # The resolved source distribution and notice files above preserve
        # original attributions; do not assert unresolved legal obligations.
        z.writestr("PACKAGE-NOTICE-INVENTORY.json",json.dumps(records,ensure_ascii=False,indent=2))
    missing=[r["package"]+"@"+r["version"] for r in records if not r["conventional_notice_present"]]
    if missing:
        print("Redistribution notice review still required: "+", ".join(missing),flush=True)
    return records


def prepared_layout(root):
    return root/"runtime"/"frontend-prepared"


def check_layout(deployment):
    original = deployment
    deployment = _fs_path(deployment)
    app = deployment/"app"
    migration = deployment/"migrations"
    expected = [
        deployment/"layout.txt", deployment/"third-party-notices.zip", app/"server.js", app/"bootstrap.cjs",
        app/".next"/"BUILD_ID", app/"node_modules"/"bcryptjs"/"package.json",
        app/"node_modules"/"netfusion-report-runtime"/"index.cjs",
        app/"node_modules"/"netfusion-report-runtime"/"reportTemplate.cjs",
        app/"node_modules"/"netfusion-report-runtime"/"package.json",
        app/"node_modules"/"@prisma"/"client"/"package.json", migration/PRISMA,
    ]
    for path in expected:
        if not path.is_file() or not stat.S_ISREG(_ordinary(path).st_mode):
            raise ValueError("Prepared standalone frontend is incomplete.")
    if (deployment/"layout.txt").read_text(encoding="ascii") != LAYOUT:
        raise ValueError("Unexpected frontend deployment layout.")
    if (app/".env").exists() or (app/".env.native").exists():
        raise ValueError("Generated private configuration in frontend deployment refused.")
    if not (app/".next"/"static").is_dir():
        raise ValueError("Prepared frontend static assets are missing.")
    if not _verified_unoptimized(app) or (app/"node_modules"/"sharp").exists() or any((app/"node_modules"/"@img").glob("sharp-*")):
        raise ValueError("Unexpected image optimization dependency in compact desktop deployment.")
    engines = list((app/"node_modules"/".prisma"/"client").glob("*query_engine*"))
    if os.name=="nt":
        if not any("windows" in p.name.lower() and p.name.lower().endswith(".node") for p in engines):
            raise ValueError("Prepared Windows Prisma client query engine missing.")
    elif not any(p.is_file() for p in engines):
        raise ValueError("Prepared Prisma client query engine missing.")
    return original/"app", original/"migrations"


def prepare(root, node, build_env, *, quarantine_build=True):
    front=root/"frontend"
    runtime=root/"runtime"
    runtime.mkdir(exist_ok=True)
    _ordinary(runtime)
    _ordinary(front)
    stage=runtime/("frontend-stage-"+uuid.uuid4().hex)
    stage.mkdir()
    target=prepared_layout(root)
    moved=False
    try:
        app, migration=stage/"app", stage/"migrations"
        # Next's pinned output tracing yields a production server + closure;
        # the official format requires copying static and public separately.
        traced=front/".next"/"standalone"
        if not _verified_unoptimized(traced):
            raise ValueError("Managed production frontend must explicitly disable unused image optimization.")
        _copy_tree(traced,app,exclude=_omit_image_optimizer)
        _copy_tree(front/".next"/"static",app/".next"/"static")
        if (front/"public").is_dir():
            _copy_tree(front/"public",app/"public")
        # bcrypt is normally bundled by webpack in the traced server. The
        # standalone bootstrap also needs the real package explicitly.
        _copy_closure(front,app,["bcryptjs"])
        # Dedicated Prisma CLI/migration closure. Preserve every installed
        # file in each exact locked dependency, including native engines.
        _copy_closure(front,migration,["prisma"])
        subprocess.run([str(node),str(front/"node_modules/typescript/bin/tsc"),
                        "--module","commonjs","--target","ES2022","--esModuleInterop",
                        "--skipLibCheck","--outDir",str(app),str(front/"prisma/bootstrap.ts")],
                       cwd=front,env=build_env,stdin=subprocess.DEVNULL,check=True)
        (app/"bootstrap.js").rename(app/"bootstrap.cjs")
        (stage/"layout.txt").write_text(LAYOUT,encoding="ascii")
        _package_notices(front,stage)
        check_layout(stage)
        if target.exists():
            _ordinary(target)
            target.rename(runtime/("frontend-rejected-"+uuid.uuid4().hex))
        stage.rename(target); moved=True
        if quarantine_build:
            # Do not execute or hash full dev dependencies on later launches.
            # Keep old/generated build trees separately, outside Node's module
            # resolution ancestry for the prepared app and migration tools.
            retained=runtime/("frontend-build-cache-"+uuid.uuid4().hex)
            retained.mkdir()
            for name in ("node_modules",".next"):
                path=front/name
                _ordinary(path)
                path.rename(retained/name)
        return check_layout(target)
    finally:
        if not moved and stage.exists():
            shutil.rmtree(_fs_path(stage))
