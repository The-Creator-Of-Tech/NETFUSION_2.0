"""Synthetic exact lock closure tests; real Windows service gate runs the app."""
import json
from pathlib import Path
import runpy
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
if __name__=="__main__": unittest.main(verbosity=2)
