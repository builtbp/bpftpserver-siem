"""Check that tests/recipe/settings_page.py can do the steps of the READMEs in the window of the server.

It reads from the README which page to open and what to enter there. So a README with a new field, or with other words
for the page, fails here, and not only on the machine that has a server. This test needs no server.

Run: python3 -m unittest discover -s tests
"""

import contextlib
import functools
import io
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests" / "recipe"))
import settings_page  # noqa: E402

JSON_LOG, SYSLOG, SHIPPING = settings_page.SWITCHES
PAGES = {"json-log": (JSON_LOG, ["Logging", "Settings"]), "syslog": (SYSLOG, ["Logging", "Settings"]), "https": (SHIPPING, ["Logging", "Log Shipping"])}
WAYS = "a click", "the space bar", "BM_CLICK", "WM_COMMAND"
READMES = {"%s/%s/README.md" % (folder, way): page for folder in ("elastic", "splunk") for way, page in PAGES.items()}


class Window(settings_page.Window):
    """A stand-in for the window with the page of the JSON log. The box takes only these ways to press it."""

    def __init__(self, checked=False, takes=WAYS, saves=None):
        self.checked, self.takes, self.saves, self.presses = checked, takes, saves, 0

    def open(self, page):
        pass

    def shown(self, *_):
        return ["the box"]

    def send(self, _, message):
        assert message == settings_page.BM_GETCHECK
        return int(self.checked)

    def ways(self, _):
        return [(way, functools.partial(self.click, way)) for way in WAYS]

    def click(self, way):
        self.presses += 1
        self.checked ^= way in self.takes

    def press(self, name, done):
        if self.saves:
            self.saves.write_text("[LogOptions]\nJsonLogging=%d\n" % self.checked, encoding="utf-8")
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

    def test_a_box_is_pressed_until_it_says_that_it_is_as_wanted(self):
        for was, wanted, takes, presses in ((False, True, WAYS, 1), (False, True, WAYS[1:], 2), (False, True, WAYS[3:], 4), (True, False, WAYS, 1),
                                            (True, True, WAYS, 0), (False, False, WAYS, 0), (False, True, (), None)):
            window = Window(was, takes)
            with self.subTest(was=was, wanted=wanted, takes=takes), mock.patch.object(settings_page, "wait", lambda check, _: check()):
                if presses is None:
                    with self.assertRaises(SystemExit):
                        window.tick("the box", wanted)
                else:
                    window.tick("the box", wanted)
                    self.assertEqual((window.checked, window.presses), (wanted, presses))

    def test_the_settings_file_must_say_that_the_log_is_on_after_the_save_and_not_before(self):
        for before, saves, problem in ((0, True, None), (0, False, "not on after"), (1, True, "on before")):
            with self.subTest(before=before, saves=saves), tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
                settings = pathlib.Path(folder) / "bpftpserver.ini"
                settings.write_text("[LogOptions]\nJsonLogging=%d\n" % before, encoding="utf-8")
                window = Window(saves=settings if saves else None)
                if problem:
                    with self.assertRaisesRegex(SystemExit, problem):
                        settings_page.follow(window, settings, "elastic/json-log/README.md")
                else:
                    settings_page.follow(window, settings, "elastic/json-log/README.md")
                self.assertEqual(window.presses, 0 if before else 1)


if __name__ == "__main__":
    unittest.main()
