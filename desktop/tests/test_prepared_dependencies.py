import importlib.util
import hashlib
import stat
import os
from pathlib import Path
import tempfile
import unittest
path = Path(__file__).resolve().parents[2] / "scripts/prepared_dependencies.py"
spec = importlib.util.spec_from_file_location("prepared_dependencies", path)
cache = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cache)

class PreparedDependencies(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for rel in (".managed-workspace", "scripts/start_native.py", "scripts/prepared_dependencies.py", "scripts/frontend_deployment.py",
                    "frontend/package.json", "frontend/package-lock.json", "frontend/next.config.mjs",
                    "frontend/tsconfig.json", "frontend/postcss.config.mjs", "frontend/tailwind.config.ts",
                    "frontend/.eslintrc.json", "frontend/check_cs.ts", "frontend/describe_cs.ts",
                    "frontend/scratch_inspect.ts", "frontend/verify_dashboard_integration.ts",
                    "frontend/verify_investigation_integration.ts", "frontend/vitest.config.ts",
                    "backend/package.json", "backend/package-lock.json",
                    "backend/requirements.txt", "backend/requirements.lock.txt", "backend/tsconfig.json",
                    "backend/schema.sqlite.backup.prisma"):
            self.file(rel)
        for rel in ("frontend/src", "frontend/prisma", "frontend/third-party-notices", "frontend/vendor", "backend/src", "backend/prisma",
                    "runtime/venv", "backend/node_modules", "backend/dist", "runtime/frontend-prepared/app/node_modules",
                    "runtime/frontend-prepared/app/.next", "runtime/frontend-prepared/migrations/node_modules"):
            self.file(rel+"/fixture")
        self.receipt = self.root/"runtime/prepared-dependencies.json"
        self.version = "Python 3.12 + Node 24"
    def file(self, rel, contents="verified"):
        f=self.root/rel;f.parent.mkdir(parents=True,exist_ok=True);f.write_text(contents)
        return f
    def test_receipt_missing_or_bad_refused(self):
        self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
        self.receipt.write_text("bad")
        self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
    def test_stable_reopen_and_mutable_next_cache(self):
        cache.write_receipt(self.root,self.receipt,self.version)
        self.assertTrue(cache.valid_receipt(self.root,self.receipt,self.version))
        self.file("runtime/frontend-prepared/app/.next/cache/runtime-data")
        self.assertTrue(cache.valid_receipt(self.root,self.receipt,self.version))
    def test_tampered_dependency_refused_even_same_length_and_timestamp(self):
        cache.write_receipt(self.root,self.receipt,self.version)
        f=self.root/"runtime/frontend-prepared/app/node_modules/fixture"
        m=f.stat();f.write_text("altered!")
        os.utime(f,ns=(m.st_atime_ns,m.st_mtime_ns))
        self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
    def test_source_lock_runtime_and_missing_artifact_changes(self):
        cache.write_receipt(self.root,self.receipt,self.version)
        self.assertFalse(cache.valid_receipt(self.root,self.receipt,"Python changed"))
        self.file("frontend/package-lock.json","changed")
        self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
        cache.write_receipt(self.root,self.receipt,self.version)
        (self.root/"backend/dist/fixture").unlink()
        self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
    def test_frontend_build_and_typecheck_input_changes_invalidate_receipt(self):
        for rel in ("frontend/postcss.config.mjs", "frontend/tailwind.config.ts", "frontend/.eslintrc.json",
                    "frontend/check_cs.ts", "frontend/describe_cs.ts", "frontend/scratch_inspect.ts",
                    "frontend/verify_dashboard_integration.ts", "frontend/verify_investigation_integration.ts",
                    "frontend/vitest.config.ts"):
            with self.subTest(path=rel):
                cache.write_receipt(self.root,self.receipt,self.version)
                self.assertTrue(cache.valid_receipt(self.root,self.receipt,self.version))
                self.file(rel,"altered!")
                self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
                cache.write_receipt(self.root,self.receipt,self.version)
                (self.root/rel).unlink()
                self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
                self.file(rel)
    def test_optional_public_presence_and_content_invalidate_receipt(self):
        public = self.root/"frontend/public"
        inventory = {}
        absent = cache.input_fingerprint(self.root,self.version,inventory)
        self.assertEqual(inventory["frontend/public"],"absent")
        cache.write_receipt(self.root,self.receipt,self.version)
        self.assertTrue(cache.valid_receipt(self.root,self.receipt,self.version))
        public.mkdir()
        inventory = {}
        empty = cache.input_fingerprint(self.root,self.version,inventory)
        self.assertNotEqual(absent,empty)
        self.assertEqual(inventory["frontend/public"],"directory")
        self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
        cache.write_receipt(self.root,self.receipt,self.version)
        asset = self.file("frontend/public/static/asset.txt")
        self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
        cache.write_receipt(self.root,self.receipt,self.version)
        self.file("frontend/public/static/asset.txt","altered!")
        self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
        cache.write_receipt(self.root,self.receipt,self.version)
        asset.unlink()
        asset.parent.rmdir()
        self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
        cache.write_receipt(self.root,self.receipt,self.version)
        public.rmdir()
        self.assertEqual(absent,cache.input_fingerprint(self.root,self.version))
        self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
    def test_public_redirect_or_nondirectory_refused(self):
        self.file("frontend/public")
        with self.assertRaises(ValueError): cache.input_fingerprint(self.root,self.version)
        public = self.root/"frontend/public"
        public.unlink()
        try: public.symlink_to(self.root/"frontend/src",target_is_directory=True)
        except (OSError,NotImplementedError): self.skipTest("symlink creation unavailable")
        with self.assertRaises(ValueError): cache.input_fingerprint(self.root,self.version)
    def test_generated_frontend_build_files_are_not_source_inputs(self):
        cache.write_receipt(self.root,self.receipt,self.version)
        for rel in ("frontend/next-env.d.ts", "frontend/.next/types/generated.ts", "frontend/tsconfig.tsbuildinfo"):
            self.file(rel,"generated")
        self.assertTrue(cache.valid_receipt(self.root,self.receipt,self.version))
    def test_original_ordered_full_content_digest_is_unchanged(self):
        # Independent original implementation, including directory names and
        # full file hashes; not another call to the optimized implementation.
        def legacy(path, digest, rel, skip):
            info=path.lstat()
            if path.is_symlink() or getattr(info,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400):
                raise ValueError("redirected")
            digest.update(rel.encode("utf-8")); digest.update(b"\0")
            if stat.S_ISDIR(info.st_mode):
                digest.update(b"D")
                for child in sorted(path.iterdir(),key=lambda x:x.name):
                    childrel=rel+"/"+child.name
                    if childrel not in skip: legacy(child,digest,childrel,skip)
            elif stat.S_ISREG(info.st_mode):
                digest.update(b"F")
                with path.open("rb") as stream: digest.update(hashlib.file_digest(stream,"sha256").digest())
            else: raise ValueError("special")
        self.file("runtime/frontend-prepared/app/.next/中文/first.txt","text")
        self.file("runtime/frontend-prepared/app/.next/Z/empty","")
        self.file("runtime/frontend-prepared/app/.next/cache/ignored","mutable")
        self.file("runtime/venv/large.bin","x" * (1024*1024+19))
        skip={"runtime/frontend-prepared/app/.next/cache","runtime/frontend-prepared/app/.next/trace","runtime/frontend-prepared/app/.next/diagnostics"}
        expected=hashlib.sha256()
        for rel in ("runtime/venv","backend/node_modules","backend/dist","runtime/frontend-prepared"):
            legacy(self.root/rel,expected,rel,skip)
        self.assertEqual(expected.hexdigest(),cache.prepared_fingerprint(self.root))
        self.assertTrue(cache.prepared_fingerprint(self.root, lambda: None))
    def test_route_cache_and_migration_binary_are_immutable(self):
        cache.write_receipt(self.root,self.receipt,self.version)
        self.file("runtime/frontend-prepared/app/.next/server/route-cache/unexpected.html","unsafe")
        self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
        cache.write_receipt(self.root,self.receipt,self.version)
        self.file("runtime/frontend-prepared/migrations/node_modules/fixture","modified")
        self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
    def test_migration_cache_and_notice_changes_invalidate_receipt(self):
        cache.write_receipt(self.root,self.receipt,self.version)
        self.file("runtime/frontend-prepared/migrations/node_modules/.cache/jiti/generated.js")
        self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
        cache.write_receipt(self.root,self.receipt,self.version)
        self.file("frontend/third-party-notices/fixture", "modified notice")
        self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
    def test_local_vendor_source_changes_invalidate_receipt(self):
        cache.write_receipt(self.root,self.receipt,self.version)
        self.file("frontend/vendor/fixture", "modified local package")
        self.assertFalse(cache.valid_receipt(self.root,self.receipt,self.version))
    def test_redirected_artifact_refused(self):
        link=self.root/"runtime/frontend-prepared/app/node_modules/redirected"
        try: link.symlink_to(self.root/"runtime/venv/fixture")
        except (OSError, NotImplementedError): self.skipTest("symlink creation unavailable")
        with self.assertRaises(ValueError): cache.prepared_fingerprint(self.root)
    def test_no_actual_secrets_in_build(self):
        secret="test-secret-should-never-be-in-build"
        env=cache.build_environment({**{k:secret for k in
            ("DATABASE_URL","NETFUSION_SERVICE_TOKEN","AUTH_SECRET","NETFUSION_EVIDENCE_KEY",
             "NETFUSION_OWNER_PASSWORD","OPENAI_API_KEY","NPM_TOKEN","PIP_INDEX_URL",
             "AWS_SECRET_ACCESS_KEY","HTTPS_PROXY","PGPASSWORD")},"PATH":"private-bin"},self.root/"cache")
        self.assertNotIn(secret,repr(env)); self.assertEqual(env["PATH"],"private-bin")
        self.assertIn("compile_only",env["DATABASE_URL"])
        self.assertNotEqual(env["npm_config_userconfig"],env["npm_config_globalconfig"])
if __name__ == "__main__": unittest.main(verbosity=2)
