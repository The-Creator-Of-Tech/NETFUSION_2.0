import importlib.util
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
        for rel in (".managed-workspace", "scripts/start_native.py", "scripts/prepared_dependencies.py",
                    "frontend/package.json", "frontend/package-lock.json", "frontend/next.config.mjs",
                    "frontend/tsconfig.json", "backend/package.json", "backend/package-lock.json",
                    "backend/requirements.txt", "backend/requirements.lock.txt", "backend/tsconfig.json",
                    "backend/schema.sqlite.backup.prisma"):
            self.file(rel)
        for rel in ("frontend/src", "frontend/prisma", "backend/src", "backend/prisma",
                    "runtime/venv", "backend/node_modules", "backend/dist", "frontend/node_modules",
                    "frontend/.next"):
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
        self.file("frontend/.next/cache/runtime-data")
        self.assertTrue(cache.valid_receipt(self.root,self.receipt,self.version))
    def test_tampered_dependency_refused_even_same_length_and_timestamp(self):
        cache.write_receipt(self.root,self.receipt,self.version)
        f=self.root/"frontend/node_modules/fixture"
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
