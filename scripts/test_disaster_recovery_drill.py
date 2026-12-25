"""Pure offline safety and snapshot validation; does not require Docker."""
import io
import subprocess
import tempfile
import tarfile
import unittest
from pathlib import Path
from disaster_recovery_drill import MOUNTS, MYSQL_BACKUP_TAR, archive_command, config_with_port, sha, validate_tar, validate_snapshot, secure_write
from release_gate import GateFailure,safe_project_name

def make(path,member="payload",kind=tarfile.REGTYPE,mode=0o600):
    with tarfile.open(path,"w") as t:
        item=tarfile.TarInfo(member);item.type=kind;item.mode=mode
        if kind==tarfile.REGTYPE:
            item.size=3;t.addfile(item,io.BytesIO(b"abc"))
        else:
            item.linkname="/outside";t.addfile(item)

class TestRecoveryValidation(unittest.TestCase):
    def test_path_escape_and_special_files(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"bad.tar"
            for member,kind,mode in [("../escape",tarfile.REGTYPE,0o600),("/absolute",tarfile.REGTYPE,0o600),
                                     ("link",tarfile.SYMTYPE,0o600),("hard",tarfile.LNKTYPE,0o600),
                                     ("device",tarfile.CHRTYPE,0o600),("setuid",tarfile.REGTYPE,0o4600),
                                     ("a\\b",tarfile.REGTYPE,0o600)]:
                with self.subTest(member=member):
                    make(p,member,kind,mode)
                    with self.assertRaises(GateFailure):validate_tar(p)
    def test_mysql_runtime_socket_exact_exclusion(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            source=root/"volume";source.mkdir()
            archive=root/"frontend_db.tar"
            (source/"data").write_bytes(b"fictional test")
            link=source/"mysql.sock"
            link.symlink_to("/var/run/mysqld/mysqld.sock")
            def snapshot():
                with archive.open("wb") as f:
                    subprocess.run(["/bin/sh","-c",MYSQL_BACKUP_TAR],cwd=source,stdout=f,check=True)
            snapshot()
            self.assertTrue(validate_tar(archive))
            with tarfile.open(archive) as t:
                self.assertEqual(set(t.getnames()),{".","./data"})
            self.assertTrue(link.is_symlink(),"Source link must remain untouched")
            self.assertNotIn("exclude",archive_command("evidence"))
            # Same filename, wrong target must fail; a nested matching link
            # must also fail because the exclusion is anchored to the root.
            link.unlink();link.symlink_to("/untrusted/socket")
            snapshot()
            with self.assertRaisesRegex(GateFailure,"frontend_db: member=.*mysql.sock.*type=32"):
                validate_tar(archive)
            link.unlink();link.symlink_to("/var/run/mysqld/mysqld.sock")
            nested=source/"nested";nested.mkdir()
            (nested/"mysql.sock").symlink_to("/var/run/mysqld/mysqld.sock")
            snapshot()
            with self.assertRaisesRegex(GateFailure,"nested/mysql.sock"):validate_tar(archive)
            (nested/"mysql.sock").unlink();link.unlink()
            # A regular file coincidentally named mysql.sock is real data.
            link.write_bytes(b"not a runtime socket")
            snapshot();self.assertTrue(validate_tar(archive))
            with tarfile.open(archive) as t:self.assertIn("./mysql.sock",t.getnames())
    def test_manifest_tamper_missing_volume_and_changed_config(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);secure_write(root/"source.env",b"SECRET=test-only\nNETFUSION_PORT=3000\n")
            manifest={"volumes":{},"config_sha256":sha(root/"source.env")}
            for n in MOUNTS:
                p=root/(n+".tar");make(p);manifest["volumes"][n]=validate_tar(p)
            self.assertTrue(validate_snapshot(root,manifest))
            with self.assertRaises(GateFailure):validate_snapshot(root,{**manifest,"volumes":{}})
            archive=root/"evidence.tar"
            with archive.open("ab") as f:f.write(b"changed")
            with self.assertRaises(GateFailure):validate_snapshot(root,manifest)
            make(archive)
            (root/"source.env").write_bytes(b"changed")
            with self.assertRaises(GateFailure):validate_snapshot(root,manifest)
    def test_secret_write_and_port_rebind(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"config"
            raw=b"SECRET=fictional\nNETFUSION_PORT=3000\n"
            secure_write(p,raw)
            self.assertEqual(p.stat().st_mode&0o777,0o600)
            self.assertEqual(config_with_port(raw,3039),b"SECRET=fictional\nNETFUSION_PORT=3039\n")
            with self.assertRaises(FileExistsError):secure_write(p,b"overwrite")
    def test_project_guard(self):
        for bad in ["netfusion2","production","../other","nf-release-qa-;shell"]:
            with self.assertRaises(GateFailure):safe_project_name(bad,{})
        self.assertEqual(safe_project_name("nf-release-qa-unique",{}),"nf-release-qa-unique")

if __name__=="__main__":unittest.main()
