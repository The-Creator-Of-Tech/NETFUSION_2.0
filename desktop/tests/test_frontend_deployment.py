"""Synthetic exact lock closure tests; real Windows service gate runs the app."""
import json
import hashlib
import zipfile
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest

deploy=runpy.run_path(str(Path(__file__).resolve().parents[2]/"scripts/frontend_deployment.py"))

class LockedClosure(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.front=Path(self.tmp.name)/"frontend";self.front.mkdir()
        self.entries={}
        self.package("node_modules/prisma","6.0",dependencies={"lib":"1.0"},optionalDependencies={"absent":"1.0"},peerDependencies={"peer":"2.0"})
        self.package("node_modules/prisma/node_modules/lib","1.0",dependencies={"sub":"1.0"})
        self.package("node_modules/lib","2.0")
        self.package("node_modules/sub","1.0")
        self.package("node_modules/peer","2.0")
        self.package("node_modules/dev-only","1.0")
        self.write_lock()
    def package(self,rel,version,**metadata):
        dst=self.front/rel;dst.mkdir(parents=True,exist_ok=True)
        (dst/"package.json").write_text(json.dumps({"version":version,**metadata}))
        (dst/"fixture.js").write_text("synthetic")
        self.entries[rel]={"version":version,**metadata}
    def write_lock(self):
        (self.front/"package-lock.json").write_text(json.dumps({"packages":self.entries}))
    def test_copies_only_exact_nested_closure(self):
        output=Path(self.tmp.name)/"migration"
        deploy["_copy_closure"](self.front,output,["prisma"])
        expected=["node_modules/prisma","node_modules/prisma/node_modules/lib","node_modules/sub","node_modules/peer"]
        for path in expected:
            self.assertTrue((output/path/"fixture.js").is_file())
        for path in ["node_modules/lib","node_modules/dev-only","node_modules/absent"]:
            self.assertFalse((output/path).exists())
    def test_supplemental_source_notices_verify_exact_installed_bytes(self):
        root=self.front/"node_modules/prisma"
        header=b"/* Copyright attribution fixture */"
        binary=header+b"\nunchanged source"
        (root/"fixture.js").write_bytes(binary)
        document=b"Original attribution document"
        (root/"README.md").write_bytes(document)
        record={"integrity":"fixture-integrity","notices":[
            {"kind":"text","filename":"LICENSE.extra.txt","source":"https://github.com/fixture/source","content":"License text","sha256":hashlib.sha256(b"License text").hexdigest(),"blob_sha":deploy["_git_blob_sha"](b"License text")},
            {"kind":"headers","filename":"NOTICE.headers.txt","source":"https://registry.npmjs.org/fixture","files":[{"path":"fixture.js","blob_sha":deploy["_git_blob_sha"](binary),"header_sha256":hashlib.sha256(header).hexdigest()}]},
            {"kind":"installed-document","filename":"README.md","source":"https://github.com/fixture/source","blob_sha":deploy["_git_blob_sha"](document),"sha256":hashlib.sha256(document).hexdigest()}]}
        archive=Path(self.tmp.name)/"notices.zip"
        with zipfile.ZipFile(archive,"x") as z:
            readme="node_modules/prisma/README.md"
            z.write(root/"README.md",readme)
            summary=deploy["_supplemental_package_notices"](z,root,"node_modules/prisma",{"integrity":"fixture-integrity"},record,[readme])
            self.assertEqual(len(summary),3)
        with zipfile.ZipFile(archive) as z:
            self.assertEqual(z.namelist().count(readme),1)
            self.assertIn(header,z.read("node_modules/prisma/NOTICE.headers.txt"))
            self.assertEqual(z.read("node_modules/prisma/LICENSE.extra.txt"),b"License text")
        (root/"fixture.js").write_bytes(binary+b" altered")
        with zipfile.ZipFile(Path(self.tmp.name)/"tampered.zip","x") as z:
            with self.assertRaises(ValueError):
                deploy["_supplemental_package_notices"](z,root,"node_modules/prisma",{"integrity":"fixture-integrity"},record,[])
    def test_missing_required_dependency_fails(self):
        self.entries["node_modules/prisma"]["dependencies"]["missing"]="1.0"
        self.write_lock()
        with self.assertRaises(ValueError): deploy["_closure"](self.front,["prisma"])
    def test_installed_version_conflict_fails(self):
        (self.front/"node_modules/peer/package.json").write_text('{"version":"3.0"}')
        with self.assertRaises(ValueError): deploy["_closure"](self.front,["prisma"])
    def test_redirected_package_file_fails(self):
        link=self.front/"node_modules/peer/redirected"
        try:link.symlink_to(self.front/"node_modules/sub/fixture.js")
        except (OSError,NotImplementedError): self.skipTest("symlink unavailable")
        with self.assertRaises(ValueError):
            deploy["_copy_closure"](self.front,Path(self.tmp.name)/"migration",["prisma"])
class CompactBackend(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name); self.back = self.root/"backend"
        (self.root/"runtime").mkdir(); self.back.mkdir()
        packages = {"node_modules/express":{"version":"4.0","dependencies":{"dep":"1.0"}},
                    "node_modules/dep":{"version":"1.0"},
                    "node_modules/@prisma/client":{"version":"5.0"},
                    "node_modules/prisma":{"version":"5.0","dependencies":{"engine":"1.0"}},
                    "node_modules/engine":{"version":"1.0"},
                    "node_modules/typescript":{"version":"5.0"}}
        for relative, data in packages.items():
            self.file(relative+"/package.json",json.dumps(data))
            self.file(relative+"/fixture.js")
        self.file("package.json",json.dumps({"dependencies":{"express":"4.0","@prisma/client":"5.0"},"devDependencies":{"prisma":"5.0","typescript":"5.0"}}))
        self.file("package-lock.json",json.dumps({"packages":packages}))
        self.file("node_modules/prisma/build/index.js")
        executable=self.file("node_modules/engine/native-fixture")
        if sys.platform!="win32": executable.chmod(0o4700)
        self.file("dist/index.js"); self.file("dist/pilot-provision.js")
        self.engine = "query_engine-windows.dll.node" if sys.platform=="win32" else "libquery_engine-linux.so.node"
        for client in ("node_modules/.prisma/client","src/generated/sqlite-client"):
            for name in ("index.js","schema.prisma","package.json",self.engine): self.file(client+"/"+name)
    def file(self,relative,contents="fixture"):
        p=self.back/relative;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(contents);return p
    def test_compact_keeps_locked_runtime_cli_and_both_generated_clients(self):
        deploy["compact_backend"](self.root)
        for rel in ("node_modules/express/fixture.js","node_modules/dep/fixture.js","node_modules/prisma/build/index.js",
                    "node_modules/engine/fixture.js","node_modules/@prisma/client/package.json",
                    "node_modules/.prisma/client/"+self.engine,"src/generated/sqlite-client/"+self.engine):
            self.assertTrue((self.back/rel).is_file(),rel)
        self.assertFalse((self.back/"node_modules/typescript").exists())
        if sys.platform!="win32":
            mode=(self.back/"node_modules/engine/native-fixture").stat().st_mode
            self.assertTrue(mode & 0o100)
            self.assertFalse(mode & 0o4000)
        kept=list((self.root/"runtime").glob("backend-build-cache-*"))
        self.assertEqual(len(kept),1)
        self.assertTrue((kept[0]/"node_modules/typescript/fixture.js").is_file())
        self.assertEqual(list((self.root/"runtime").glob("backend-stage-*")),[])
    def test_missing_engine_aborts_before_moving_original(self):
        (self.back/"src/generated/sqlite-client"/self.engine).unlink()
        with self.assertRaises(ValueError):deploy["compact_backend"](self.root)
        self.assertTrue((self.back/"node_modules/typescript/fixture.js").is_file())
        self.assertEqual(list((self.root/"runtime").glob("backend-stage-*")),[])
        self.assertEqual(list((self.root/"runtime").glob("backend-build-cache-*")),[])
    def test_redirected_generated_parent_refused(self):
        generated=self.back/"node_modules/.prisma"; other=self.back/"outside-generated"
        generated.rename(other)
        try: generated.symlink_to(other,target_is_directory=True)
        except (OSError,NotImplementedError): self.skipTest("symlink unavailable")
        with self.assertRaises(ValueError):deploy["compact_backend"](self.root)
        self.assertTrue((self.back/"node_modules/typescript/fixture.js").is_file())

class ManagedPrismaCliEnvironment(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.cache=self.root/"runtime"/"package-cache";self.cache.mkdir(parents=True)
        self.work=self.root/"backend"
        self.engines=self.work/"node_modules"/"@prisma"/"engines";self.engines.mkdir(parents=True)
        if sys.platform=="win32":
            self.schema=self.engines/"schema-engine-windows.exe"
            self.query=self.engines/"query_engine-windows.dll.node"
        else:
            self.schema=self.engines/"schema-engine-fixture"
            self.query=self.engines/"libquery_engine-fixture.so.node"
        self.schema.write_bytes(b"schema engine fixture");self.query.write_bytes(b"query engine fixture")
    def test_cli_overrides_use_verified_engine_paths_and_scoped_cache(self):
        original={"DATABASE_URL":"synthetic-only","PRISMA_QUERY_ENGINE_BINARY":"elsewhere",
                  "prisma_schema_engine_binary":"elsewhere","PRISMA_CLI_BINARY_TARGETS":"other",
                  "PRISMA_ENGINES_MIRROR":"unsafe","CACHE_DIR":"elsewhere","JITI_FS_CACHE":"true"}
        before=dict(original)
        env=deploy["managed_prisma_cli_environment"](self.work,self.cache,original,"backend")
        self.assertEqual(original,before)
        self.assertEqual(env["DATABASE_URL"],"synthetic-only")
        self.assertEqual(Path(env["PRISMA_SCHEMA_ENGINE_BINARY"]),self.schema)
        self.assertEqual(Path(env["PRISMA_QUERY_ENGINE_LIBRARY"]),self.query)
        self.assertEqual(env["PRISMA_CLI_QUERY_ENGINE_TYPE"],"library")
        self.assertEqual(env["JITI_FS_CACHE"],"false")
        for key in ("PRISMA_QUERY_ENGINE_BINARY","prisma_schema_engine_binary",
                    "PRISMA_CLI_BINARY_TARGETS","PRISMA_ENGINES_MIRROR"):
            self.assertNotIn(key,env)
        self.assertEqual(Path(env["CACHE_DIR"]),self.cache/"prisma-cli-backend")
        self.assertTrue(Path(env["CACHE_DIR"]).is_dir())
        other=deploy["managed_prisma_cli_environment"](self.work,self.cache,original,"frontend")
        self.assertNotEqual(env["CACHE_DIR"],other["CACHE_DIR"])
        self.assertFalse((self.work/"node_modules/.cache").exists())
    def test_windows_exact_names_not_an_arbitrary_glob(self):
        exact_schema=self.engines/"schema-engine-windows.exe"
        exact_query=self.engines/"query_engine-windows.dll.node"
        exact_schema.write_bytes(b"windows schema");exact_query.write_bytes(b"windows query")
        (self.engines/"schema-engine-other.exe").write_bytes(b"not selected")
        self.assertEqual(deploy["_prisma_engine_pair"](self.engines,"nt"),(exact_schema,exact_query))
        exact_query.unlink()
        with self.assertRaises((ValueError,OSError)):
            deploy["_prisma_engine_pair"](self.engines,"nt")
    def test_missing_native_engine_refused(self):
        self.query.unlink()
        with self.assertRaises((ValueError,OSError)):
            deploy["managed_prisma_cli_environment"](self.work,self.cache,{},"backend")
    def test_redirected_cache_or_engine_refused(self):
        mutable=self.cache/"prisma-cli-backend"
        outside=self.root/"outside";outside.mkdir()
        try:mutable.symlink_to(outside,target_is_directory=True)
        except (OSError,NotImplementedError):self.skipTest("symlink unavailable")
        with self.assertRaises((ValueError,OSError)):
            deploy["managed_prisma_cli_environment"](self.work,self.cache,{},"backend")
        mutable.unlink()
        mutable.mkdir()
        (mutable/"redirected-child").symlink_to(outside,target_is_directory=True)
        with self.assertRaises((ValueError,OSError)):
            deploy["managed_prisma_cli_environment"](self.work,self.cache,{},"backend")
        (mutable/"redirected-child").unlink()
        self.query.unlink();self.query.symlink_to(self.schema)
        with self.assertRaises((ValueError,OSError)):
            deploy["managed_prisma_cli_environment"](self.work,self.cache,{},"backend")

class VendorArchive(unittest.TestCase):
    def test_locked_vendor_verifies_windows_checkout_line_endings(self):
        original = Path(__file__).resolve().parents[2]/"frontend"
        with tempfile.TemporaryDirectory() as td:
            front = Path(td)/"frontend"; front.mkdir()
            shutil.copy2(original/"package-lock.json",front/"package-lock.json")
            shutil.copytree(original/"vendor",front/"vendor")
            for source in (front/"vendor/netfusion-local-hsl").iterdir():
                data=source.read_bytes().replace(b"\r\n", b"\n")
                source.write_bytes(data.replace(b"\n", b"\r\n"))
            script=front/"vendor/build-local-hsl.py"
            good=subprocess.run([sys.executable,str(script)],capture_output=True)
            self.assertEqual(good.returncode,0,good.stderr.decode(errors="replace"))
            source=front/"vendor/netfusion-local-hsl/index.js"
            source.write_bytes(source.read_bytes()+b"// modified content\r\n")
            bad=subprocess.run([sys.executable,str(script)],capture_output=True)
            self.assertNotEqual(bad.returncode,0)

    def test_report_archive_verifies_windows_checkout_and_rejects_tamper(self):
        original = Path(__file__).resolve().parents[2]/"frontend"
        with tempfile.TemporaryDirectory() as td:
            front = Path(td)/"frontend"; front.mkdir()
            shutil.copy2(original/"package-lock.json",front/"package-lock.json")
            shutil.copytree(original/"vendor",front/"vendor")
            for source in (front/"vendor/netfusion-report-runtime").iterdir():
                data=source.read_bytes().replace(b"\r\n", b"\n")
                source.write_bytes(data.replace(b"\n", b"\r\n"))
            script=front/"vendor/build-report-runtime.py"
            good=subprocess.run([sys.executable,str(script)],capture_output=True)
            self.assertEqual(good.returncode,0,good.stderr.decode(errors="replace"))
            source=front/"vendor/netfusion-report-runtime/reportTemplate.cjs"
            source.write_bytes(source.read_bytes()+b"// modified generated content\r\n")
            bad=subprocess.run([sys.executable,str(script)],capture_output=True)
            self.assertNotEqual(bad.returncode,0)

class WindowsLongPathRegression(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "Windows extended paths")
    def test_long_path_copy_and_integrity_tamper_detection(self):
        import os
        cache = runpy.run_path(str(Path(__file__).resolve().parents[2]/"scripts/prepared_dependencies.py"))
        root = Path(tempfile.mkdtemp(prefix="nf-long-"))
        native = deploy["_fs_path"]
        try:
            source = root/"source"
            destination = root/"frontend-stage-" / "app"
            relative = Path(*(["nested_"+"a"*55]*4))/"route_client-reference-manifest.js"
            long_source = source/relative
            long_target = destination/relative
            self.assertGreater(len(str(long_target)), 260)
            self.assertTrue(str(native(long_target)).startswith(chr(92)*2+"?"+chr(92)))
            native(long_source.parent).mkdir(parents=True)
            native(long_source).write_bytes(b"original")
            deploy["_copy_tree"](source,destination)
            self.assertEqual(native(long_target).read_bytes(),b"original")
            def digest():
                value=hashlib.sha256()
                cache["_entry_digest"](destination,value,"runtime/frontend-prepared/app",set())
                return value.hexdigest()
            original=digest()
            info=native(long_target).stat()
            native(long_target).write_bytes(b"tampered")
            os.utime(native(long_target),ns=(info.st_atime_ns,info.st_mtime_ns))
            self.assertNotEqual(digest(),original)
        finally:
            shutil.rmtree(native(root))


if __name__=="__main__": unittest.main(verbosity=2)
