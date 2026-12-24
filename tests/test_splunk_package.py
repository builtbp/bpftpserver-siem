"""Check that tools/package_splunk_ta.py builds a correct add-on package."""

import configparser
import json
import pathlib
import re
import struct
import sys
import tarfile
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import package_splunk_ta as pkg  # noqa: E402


def app_conf():
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(pkg.APP_DIR / "default" / "app.conf", encoding="utf-8")
    return cp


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
        for need in ("default/app.conf", "default/props.conf", "metadata/default.meta", "app.manifest",
                     "README.txt", "LICENSE", "NOTICE"):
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
                if m.isfile() and not m.name.endswith(".png"):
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
        cp = app_conf()
        self.assertEqual(cp["package"]["id"], "TA-bpftpserver")
        self.assertEqual(cp["id"]["name"], "TA-bpftpserver")

    def test_names_and_versions_agree(self):
        cp, version = app_conf(), pkg.app_version()
        info = json.loads((pkg.APP_DIR / "app.manifest").read_text(encoding="utf-8"))["info"]
        readme = (pkg.APP_DIR / "README.txt").read_text(encoding="utf-8").splitlines()
        label = cp["ui"]["label"]
        self.assertTrue(5 <= len(label) <= 80, "Splunkbase takes 5 to 80 characters")
        self.assertEqual([info["title"], readme[0]], [label, label])
        self.assertEqual([info["id"]["version"], readme[1]], [version, "Version " + version])
        self.assertIn(version, readme[readme.index("Release notes"):])

    def test_icons_have_the_sizes_splunk_asks_for(self):
        for name, size in (("appIcon.png", 36), ("appIconAlt.png", 36), ("appIcon_2x.png", 72), ("appIconAlt_2x.png", 72)):
            data = (pkg.APP_DIR / "static" / name).read_bytes()
            self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n", name)
            self.assertEqual(struct.unpack(">II", data[16:24]), (size, size), name)

    def test_readme_has_the_tested_forwarder_input(self):
        def settings(text):
            return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]
        tested = settings((ROOT / "splunk" / "forwarder" / "inputs.conf").read_text(encoding="utf-8"))
        readme = settings((pkg.APP_DIR / "README.txt").read_text(encoding="utf-8"))
        start = readme.index(tested[0])
        self.assertEqual(readme[start:start + len(tested)], tested)

    def test_listing_summary_fits_splunkbase(self):
        listing = (ROOT / "splunk" / "SPLUNKBASE.md").read_text(encoding="utf-8")
        summary = re.search(r"^### Summary\n\n(.+?)\n\n## ", listing, re.M | re.S).group(1)
        self.assertTrue(80 <= len(summary) <= 3000, len(summary))


if __name__ == "__main__":
    unittest.main()
