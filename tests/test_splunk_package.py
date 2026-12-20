"""Check that tools/package_splunk_ta.py builds a correct add-on package."""

import configparser
import pathlib
import sys
import tarfile
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import package_splunk_ta as pkg  # noqa: E402


class PackageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = pkg.build(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_name_has_version(self):
        self.assertEqual(self.out.name, "TA-bpftpserver-%s.tgz" % pkg.app_version())

    def test_single_top_level_folder(self):
        with tarfile.open(self.out) as tar:
            tops = {m.name.split("/")[0] for m in tar.getmembers()}
        self.assertEqual(tops, {"TA-bpftpserver"})

    def test_contents_match_source_exactly(self):
        with tarfile.open(self.out) as tar:
            packed = {m.name for m in tar.getmembers() if m.isfile()}
        want = {"TA-bpftpserver/" + rel for rel, _ in pkg.collect()}
        self.assertEqual(packed, want)
        for need in ("default/app.conf", "default/props.conf", "metadata/default.meta", "app.manifest"):
            self.assertIn("TA-bpftpserver/" + need, packed)

    def test_no_stray_files_or_executables(self):
        with tarfile.open(self.out) as tar:
            for m in tar.getmembers():
                self.assertNotIn("local", m.name.split("/")[1:2])
                self.assertFalse(m.name.endswith(pkg.SKIP_SUFFIXES), m.name)
                self.assertNotIn(m.name.rsplit("/", 1)[-1], pkg.SKIP_NAMES)
                self.assertFalse(m.issym() or m.islnk(), m.name)
                self.assertFalse(m.mode & 0o111 and m.isfile(), m.name)

    def test_lf_line_endings(self):
        with tarfile.open(self.out) as tar:
            for m in tar.getmembers():
                if m.isfile():
                    self.assertNotIn(b"\r", tar.extractfile(m).read(), m.name)

    def test_deterministic(self):
        with tempfile.TemporaryDirectory() as other:
            again = pkg.build(other)
            self.assertEqual(self.out.read_bytes(), again.read_bytes())

    def test_symlink_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = pathlib.Path(tmp) / "TA-bpftpserver"
            (app / "default").mkdir(parents=True)
            (app / "default" / "app.conf").write_text(
                "[id]\nversion = 1\n[launcher]\nversion = 1\n", encoding="utf-8")
            secret = pathlib.Path(tmp) / "outside.txt"
            secret.write_text("x", encoding="utf-8")
            try:
                (app / "default" / "link.conf").symlink_to(secret)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks not available")
            with self.assertRaises(SystemExit):
                pkg.build(pathlib.Path(tmp) / "out", app)

    def test_app_conf_ids_agree(self):
        cp = configparser.ConfigParser(interpolation=None)
        cp.read(pkg.APP_DIR / "default" / "app.conf", encoding="utf-8")
        self.assertEqual(cp["package"]["id"], "TA-bpftpserver")
        self.assertEqual(cp["id"]["name"], "TA-bpftpserver")


if __name__ == "__main__":
    unittest.main()
