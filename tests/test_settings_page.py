"""Check that tests/recipe/settings_page.py can do the steps of the READMEs in the window of the server.

It reads from the README which page to open and what to enter there. So a README with a new field, or with other words
for the page, fails here, and not only on the machine that has a server. This test needs no server.

Run: python3 -m unittest discover -s tests
"""

import contextlib
import io
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests" / "recipe"))
import settings_page  # noqa: E402

JSON_LOG, SYSLOG, SHIPPING = settings_page.SWITCHES
PAGES = {"json-log": (JSON_LOG, ["Logging", "Settings"]), "syslog": (SYSLOG, ["Logging", "Settings"]), "https": (SHIPPING, ["Logging", "Log Shipping"])}
WAYS = "a click", "the space bar", "BM_CLICK", "WM_COMMAND"
READMES = {"%s/%s/README.md" % (folder, way): page for folder in ("elastic", "splunk") for way, page in PAGES.items()}


class Window:
    """A stand-in for the window with the page of the JSON log. The box takes only these ways to press it. With "slow" the settings
    file has a Save only when the page is opened again."""

    def __init__(self, settings, takes, slow=False, checked=False):
        self.settings, self.takes, self.slow, self.checked, self.presses = settings, takes, slow, checked, []
        self.write()

    def write(self):
        self.settings.write_text("[LogOptions]\nJsonLogging=%d\n" % self.checked, encoding="utf-8")

    def open(self, page):
        self.write()

    def shown(self, *_):
        return ["the box"]

    def one(self, *_):
        return "the box"

    def ways(self, _):
        def press(way):
            self.presses.append(way)
            self.checked ^= way in self.takes
        return [(way, lambda way=way: press(way)) for way in WAYS]

    def press(self, name, done):
        if not self.slow:
            self.write()
        return "a click" if done() else None


class SettingsPage(unittest.TestCase):
    maxDiff = None

    def test_every_readme_names_the_page_and_turns_its_own_log_on(self):
        for readme, (switch, page) in READMES.items():
            with self.subTest(readme):
                found, fields = settings_page.steps(readme)
                self.assertEqual(found, page)
                self.assertEqual([name for name, value in fields.items() if value.startswith("Checked")], [switch])

    def test_every_field_is_known(self):
        known = {name for layouts in settings_page.GROUPS.values() for layout in layouts for name in layout}
        for readme, (_, page) in READMES.items():
            fields = settings_page.steps(readme)[1]
            with self.subTest(readme):
                self.assertLessEqual({name for name, value in fields.items() if not value.startswith(("Checked", "Not checked"))}, known)
                self.assertEqual(len(fields) > 1, "json-log" not in readme)

    def test_what_is_entered_has_the_name_of_the_real_collector_and_no_words_about_other_steps(self):
        entered = {}
        for readme in READMES:
            for name, value in settings_page.steps(readme)[1].items():
                if not value.startswith(("Checked", "Not checked")):
                    text = settings_page.entry(value, "127.0.0.1", "AB:CD", "secret")
                    self.assertNotRegex(text, r"`|example\.com|\bstep\b|\bname\b(?! and password)", (readme, name))
                    entered.setdefault(name, set()).add(text)
        self.assertEqual(entered["Host"], {"127.0.0.1"})
        self.assertEqual(entered["Trust certificate"] | entered["SHA-256 fingerprint"], {"AB:CD"})
        self.assertEqual(entered["Token"] | entered["Password"], {"secret"})
        self.assertEqual(entered["Address"], {"https://127.0.0.1:8088", "https://127.0.0.1:8443/bpftpserver?wait_for_completion_timeout=20s"})
        self.assertEqual(entered["Transport"], {"TLS"})

    def test_the_settings_file_says_which_log_is_on(self):
        with tempfile.TemporaryDirectory() as folder:
            settings = pathlib.Path(folder) / "bpftpserver.ini"
            settings.write_bytes(b"[LogShip]\r\nHost=[::1]\r\nEnabled=1\r\n[LogOptions]\r\nJsonLogPath=\r\nJsonLogging=0\r\n"
                                 b"[LogSyslog]\r\nHost=caf\xe9\r\n[Other]\r\nEnabled=1\r\nJsonLogging=1\r\n")
            self.assertEqual({switch: settings_page.is_on(settings, switch) for switch in settings_page.SWITCHES},
                             {JSON_LOG: False, SYSLOG: False, SHIPPING: True})

    def test_the_box_is_pressed_until_the_settings_file_says_that_the_log_is_on(self):
        for takes, slow, checked, presses in ((WAYS, False, False, 1), (WAYS[1:], False, False, 2), (WAYS[3:], False, False, 4),
                                              (WAYS, True, False, 1), ((), False, False, None), (WAYS, False, True, None)):
            with self.subTest(takes=takes, slow=slow, checked=checked), tempfile.TemporaryDirectory() as folder, \
                    contextlib.redirect_stdout(io.StringIO()):
                window = Window(pathlib.Path(folder) / "bpftpserver.ini", takes, slow, checked)
                if presses:
                    settings_page.follow(window, window.settings, "elastic/json-log/README.md")
                    self.assertEqual((len(window.presses), settings_page.is_on(window.settings, JSON_LOG), window.checked), (presses, True, True))
                else:
                    with self.assertRaises(SystemExit):
                        settings_page.follow(window, window.settings, "elastic/json-log/README.md")
                    self.assertEqual(len(window.presses), 0 if checked else 4)


if __name__ == "__main__":
    unittest.main()
