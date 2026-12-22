"""Check the Splunk add-on's EXTRACT patterns against the synthetic samples of Windows events.

This runs the regular expressions from splunk/TA-bpftpserver/default/props.conf
with Python's re module (Splunk uses PCRE; the patterns avoid features where
the two differ). test_splunk_fields.py works out the EVAL lines, and test_splunk_json.py
does both for the JSON Lines log. None of them runs Splunk: splunk/README.md says what ran there.

Run: python3 -m unittest discover -s tests
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROPS = ROOT / "splunk" / "TA-bpftpserver" / "default" / "props.conf"
SAMPLES = ROOT / "samples" / "eventlog"
DIRECT = {"0", "1000", "5002", "6010", "6011"}
WINDOWS, JSON_LOG = "source::*WinEventLog:Application", "bpftpserver:json"


def settings(kind, stanza=WINDOWS):
    """{name: value} of the EXTRACT or EVAL lines in a stanza of props.conf."""
    text = re.search(r"^\[%s\]$(.*?)(?=^\[|\Z)" % re.escape(stanza), PROPS.read_text(encoding="utf-8"), re.M | re.S).group(1)
    return dict(re.findall(r"^%s-(\S+)\s*=\s*(.+)$" % kind, text, re.M))


def load_extracts(stanza=WINDOWS):
    # PCRE named groups (?<name>...) -> Python (?P<name>...)
    return {name: re.compile(re.sub(r"\(\?<([A-Za-z_]\w*)>", r"(?P<\1>", text)) for name, text in settings("EXTRACT", stanza).items()}


def fields(pats, event):
    out = {}
    for pat in pats.values():
        m = pat.search(event)
        if m:
            out.update({k: v for k, v in m.groupdict().items() if v is not None})
    return out


def events(name):
    return [l for l in (SAMPLES / name).read_text(encoding="utf-8").splitlines() if l]


class SplunkExtractions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pats = load_extracts()

    def test_three_extracts_present(self):
        self.assertEqual(set(self.pats), {"bpftp_event_id", "bpftp_computer", "bpftp_params"})

    def test_every_sample_gets_id_computer_and_params(self):
        for name in ("basic-events.xml", "basic-events-without-names.xml", "detection-traffic.xml"):
            for ev in events(name):
                f = fields(self.pats, ev)
                self.assertIn("bpftp_event_id", f, ev[:120])
                self.assertEqual(f.get("bpftp_computer"), "ftp01.example.com")
                expected = 1 if f["bpftp_event_id"] in DIRECT else {"2003": 8, "8001": 9, "8002": 10, "8003": 10, "8004": 10}.get(f["bpftp_event_id"], 7)
                self.assertEqual(ev.count("<Data"), expected, ev[:120])
                # Every value is captured, empty ones as "", and nothing after the last one.
                captured = [i for i in range(1, 12) if "bpftp_p%d" % i in f]
                self.assertEqual(captured, list(range(1, expected + 1)), f["bpftp_event_id"])

    def test_events_with_and_without_names_give_the_same_values(self):
        named = [fields(self.pats, e) for e in events("basic-events.xml")]
        self.assertEqual([fields(self.pats, e) for e in events("basic-events-without-names.xml")][:len(named)], named)

    def one(self, event_id):
        return fields(self.pats, next(e for e in events("basic-events.xml") if ">%s</EventID>" % event_id in e))

    def values(self, f):
        return [f["bpftp_p%d" % i] for i in range(1, 12) if "bpftp_p%d" % i in f]

    def test_login_failed_positions(self):
        self.assertEqual(self.values(self.one(2003)), [
            "bob", "203.0.113.77", "[000007]", "", "User:[bob] was DENIED: unknown account or wrong password.",
            "FTPS", "password", "failure"])

    def test_activity_positions_and_rename(self):
        self.assertEqual(self.values(self.one(3012))[5:], ["90412", "success"])
        self.assertEqual(self.one(3022)["bpftp_p4"],
                         r"C:\ftp\alice\inbound\orders &amp; prices.xml -&gt; C:\ftp\alice\inbound\archive\orders.xml")

    def test_admin_change_positions(self):
        self.assertEqual(self.values(self.one(8001)), [
            r"EXAMPLE\administrator", "FTP01", "local console", "console", "Connections", "FtpServer/Port", "changed", '"21"', '"2121"'])

    def test_log_output_positions(self):
        self.assertEqual(self.values(self.one(8004))[1:], ["eventlog", "working", "1234", "0", "0", "", "", "", "2027.0.0.1"])

    def test_message_has_one_value(self):
        self.assertEqual(self.values(self.one(5002)), [
            "BulletProof FTP Server is running in limited mode because the license subscription has expired. Logins are refused."])

    def test_ignores_other_providers(self):
        self.assertEqual(fields(self.pats, events("basic-events.xml")[0].replace("BulletProof FTP Server", "Some Other App")), {})

    def test_provider_without_a_guid(self):
        # Windows writes it so when the server's events are not registered on the machine.
        ev = events("basic-events-without-names.xml")[2]
        plain = re.sub(r"(<Provider Name='BulletProof FTP Server')[^>]*/>", r"\1/>", ev)
        self.assertNotEqual(plain, ev)
        self.assertEqual(fields(self.pats, plain), fields(self.pats, ev))

    def test_double_quotes_and_line_breaks(self):
        # Other programs that render the XML put attributes in " and each value on its own line.
        ev = events("basic-events.xml")[2]
        other = ev.replace("'", '"').replace("</Data><Data", "</Data>\n  <Data")
        self.assertEqual(fields(self.pats, other), fields(self.pats, ev))

    def test_forwarder_whitelist_matches_both_quote_styles(self):
        conf = (ROOT / "splunk" / "forwarder" / "inputs.conf").read_text(encoding="utf-8")
        rx = re.search(r'^whitelist1\s*=\s*\$XmlRegex="(.*)"\s*$', conf, re.M).group(1)
        ev = events("basic-events.xml")[0]
        self.assertRegex(ev, rx)
        self.assertRegex(ev.replace("'", '"'), rx)
        self.assertNotRegex(ev.replace("BulletProof FTP Server", "Some Other App"), rx)
        self.assertNotRegex(ev.replace("'BulletProof FTP Server'", "'xBulletProof FTP Serverx'"), rx)

    def test_self_closing_empty_data(self):
        ev = events("basic-events.xml")[1].replace("<Data Name='User'></Data>", "<Data Name='User'/>")
        f = fields(self.pats, ev)
        self.assertEqual(f["bpftp_p2"], "198.51.100.23")
        self.assertNotIn("bpftp_p1", f)  # captures nothing; the EVALs treat it as empty


class SplunkEvalRules(unittest.TestCase):
    """Splunk computes props.conf EVALs independently: one can't read another's result."""

    def test_no_eval_reads_another_evals_field(self):
        for stanza in WINDOWS, JSON_LOG:
            evals = settings("EVAL", stanza)
            self.assertGreater(len(evals), 20)
            for name, expr in evals.items():
                code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', expr)  # drop string literals
                for other in evals:
                    if other == name:
                        continue  # a CIM EVAL may fall back to its own field's existing value
                    self.assertIsNone(re.search(r"\b%s\b" % re.escape(other), code),
                                      "EVAL-%s reads EVAL-%s in %s" % (name, other, stanza))

    def test_filesystem_cim_fields(self):
        """Endpoint.Filesystem wants the operation in action, and file_path/file_name."""
        text = PROPS.read_text(encoding="utf-8")
        action = re.search(r"^EVAL-action\s*=\s*(.+)$", text, re.M).group(1)
        for event_id, value in (("3021", "deleted"), ("3022", "modified")):
            self.assertIn('bpftp_event_id=="%s", "%s"' % (event_id, value), action)
        self.assertIn('in(bpftp_event_id, "3002", "3023"), "created"', action)
        for name in ("file_path", "file_name", "status"):
            self.assertRegex(text, r"(?m)^EVAL-%s\s*=" % name)


class SplunkConfFiles(unittest.TestCase):
    def test_base_eventtype_requires_the_provider_extraction(self):
        conf = (ROOT / "splunk" / "TA-bpftpserver" / "default" / "eventtypes.conf").read_text(encoding="utf-8")
        base = re.search(r"^\[bpftp_events\]\n(?:#.*\n)*search = (.+)$", conf, re.M).group(1)
        self.assertIn("bpftp_event_id=*", base)
        # An event from another provider that mentions the name gets no event ID.
        limited = next(e for e in events("basic-events.xml") if ">5002</EventID>" in e)
        other = limited.replace("<Provider Name='BulletProof FTP Server'", "<Provider Name='Some Other App'")
        self.assertIn("BulletProof FTP Server", other)
        self.assertNotIn("bpftp_event_id", fields(load_extracts(), other))

    def test_markdown_code_fences_do_not_close_early(self):
        # Splunk comments use ``` so an SPL block must be fenced with four backticks.
        for md in ROOT.rglob("*.md"):
            fence = None
            for line in md.read_text(encoding="utf-8").splitlines():
                m = re.match(r"^(`{3,})(\S*)\s*$", line)
                if fence is None and m:
                    fence = m.group(1)
                    if m.group(2) == "spl":
                        self.assertGreaterEqual(len(fence), 4, "%s: fence an spl block with ````" % md.name)
                elif fence is not None and line.strip() == fence:
                    fence = None
            self.assertIsNone(fence, "%s: unclosed code fence" % md.name)


class SourceNameTest(unittest.TestCase):
    """The stanza and event type must select events whatever Splunk calls the source.

    Splunk 10.6 labels XML Application log events source WinEventLog:Application
    (sourcetype XmlWinEventLog:Application); older text calls the source
    XmlWinEventLog:Application. Both must be selected.
    """

    NAMES = ("WinEventLog:Application", "XmlWinEventLog:Application")

    def test_props_stanza_matches_both_names(self):
        import fnmatch
        text = PROPS.read_text(encoding="utf-8")
        stanzas = re.findall(r"^\[source::([^\]]+)\]", text, re.M)
        self.assertTrue(stanzas, "no [source::...] stanza in props.conf")
        for name in self.NAMES:
            self.assertTrue(any(fnmatch.fnmatchcase(name, s) for s in stanzas), name)

    def test_base_eventtype_names_the_index(self):
        # Without it, a saved search on this event type finds nothing unless the index is a default one.
        conf = (ROOT / "splunk" / "TA-bpftpserver" / "default" / "eventtypes.conf").read_text(encoding="utf-8")
        base = re.search(r"^\[bpftp_events\]\s*\n(?:#.*\n)*search = (.+)$", conf, re.M).group(1)
        self.assertRegex(base, r"^index=bpftpserver\s")
        forwarder = (ROOT / "splunk" / "forwarder" / "inputs.conf").read_text(encoding="utf-8")
        self.assertRegex(forwarder, r"(?m)^index\s*=\s*bpftpserver\s*$")

    def test_eventtype_matches_both_names(self):
        import fnmatch
        text = (PROPS.parent / "eventtypes.conf").read_text(encoding="utf-8")
        m = re.search(r"^\[bpftp_events\]\s*\n(?:#.*\n)*search = (.+)$", text, re.M)
        self.assertIsNotNone(m, "no bpftp_events event type")
        pat = re.search(r'source="([^"]+)"', m.group(1))
        self.assertIsNotNone(pat, "bpftp_events does not filter on source")
        for name in self.NAMES:
            self.assertTrue(fnmatch.fnmatchcase(name, pat.group(1)), name)


if __name__ == "__main__":
    unittest.main()
