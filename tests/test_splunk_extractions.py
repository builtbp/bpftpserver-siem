"""Check the Splunk add-on's EXTRACT patterns against the synthetic samples.

This runs the regular expressions from splunk/TA-bpftpserver/default/props.conf
with Python's re module (Splunk uses PCRE; the patterns avoid features where
the two differ). It does not run Splunk itself, so it cannot check what the
EVAL lines or the CIM mapping return. The header of props.conf says which of
those have run on a live Splunk.

Run: python3 -m unittest discover -s tests
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROPS = ROOT / "splunk" / "TA-bpftpserver" / "default" / "props.conf"
SAMPLES = ROOT / "samples" / "eventlog"
DIRECT = {"0", "1000", "5002", "6010", "6011"}


def load_extracts():
    pats = {}
    for line in PROPS.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^EXTRACT-(\S+)\s*=\s*(.+)$", line)
        if m:
            # PCRE named groups (?<name>...) -> Python (?P<name>...)
            pats[m.group(1)] = re.compile(re.sub(r"\(\?<([A-Za-z_]\w*)>", r"(?P<\1>", m.group(2)))
    return pats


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
        for name in ("basic-events.xml", "detection-traffic.xml"):
            for ev in events(name):
                f = fields(self.pats, ev)
                self.assertIn("bpftp_event_id", f, ev[:120])
                self.assertEqual(f.get("bpftp_computer"), "ftp01.example.com")
                expected = 1 if f["bpftp_event_id"] in DIRECT else (7 if f["bpftp_event_id"] == "2003" else 5)
                data_count = ev.count("<Data")
                self.assertEqual(data_count, expected, ev[:120])
                # Every Data element is captured, empty ones as "".
                captured = [f.get("bpftp_p%d" % i) for i in range(1, expected + 1)]
                self.assertTrue(all(c is not None for c in captured), (f["bpftp_event_id"], captured))

    def test_login_failed_positions(self):
        ev = [e for e in events("basic-events.xml") if ">2003<" in e][0]
        f = fields(self.pats, ev)
        self.assertEqual(f["bpftp_p1"], "bob")
        self.assertEqual(f["bpftp_p2"], "203.0.113.77")
        self.assertEqual(f["bpftp_p4"], "")
        self.assertEqual(f["bpftp_p5"], "Wrong password")
        self.assertEqual(f["bpftp_p6"], "SFTP")
        self.assertEqual(f["bpftp_p7"], "password")

    def test_activity_positions_and_rename(self):
        ev = [e for e in events("basic-events.xml") if ">3022<" in e][0]
        f = fields(self.pats, ev)
        self.assertEqual(f["bpftp_p1"], "alice")
        self.assertEqual(f["bpftp_p4"], "/inbound/orders.xml -&gt; /inbound/archive/orders.xml")
        self.assertNotIn("bpftp_p6", f)

    def test_direct_write_has_only_message(self):
        ev = [e for e in events("basic-events.xml") if ">5002<" in e][0]
        f = fields(self.pats, ev)
        self.assertTrue(f["bpftp_p1"].startswith("The license has expired"))
        self.assertNotIn("bpftp_p2", f)

    def test_ignores_other_providers(self):
        other = (events("basic-events.xml")[0]
                 .replace("BulletProof FTP Server", "Some Other App"))
        self.assertEqual(fields(self.pats, other), {})

    def test_manifest_provider_with_guid_still_matches(self):
        # When named fields ship, the provider element gains a Guid attribute.
        ev = events("basic-events.xml")[1].replace(
            "<Provider Name='BulletProof FTP Server'/>",
            "<Provider Name='BulletProof FTP Server' Guid='{E71C4E37-E0CD-40F1-8725-EA358D116367}'/>")
        f = fields(self.pats, ev)
        self.assertEqual(f["bpftp_event_id"], "2002")
        self.assertEqual(f["bpftp_p1"], "alice")

    def test_double_quotes_and_data_attributes(self):
        # Other renderers quote attributes with " and named fields add Name='...'.
        ev = events("basic-events.xml")[1].replace("'", '"')
        ev = re.sub(r"<Data>", lambda m, n=iter(range(1, 9)): "<Data Name='param%d'>" % next(n), ev)
        ev = ev.replace("</Data><Data", "</Data>\n  <Data")
        f = fields(self.pats, ev)
        self.assertEqual(f["bpftp_event_id"], "2002")
        self.assertEqual(f["bpftp_p1"], "alice")
        self.assertEqual(f["bpftp_p2"], "198.51.100.23")
        self.assertEqual(f["bpftp_computer"], "ftp01.example.com")

    def test_forwarder_whitelist_matches_both_quote_styles(self):
        conf = (ROOT / "splunk" / "forwarder" / "inputs.conf").read_text(encoding="utf-8")
        rx = re.search(r'^whitelist1\s*=\s*\$XmlRegex="(.*)"\s*$', conf, re.M).group(1)
        ev = events("basic-events.xml")[0]
        self.assertRegex(ev, rx)
        self.assertRegex(ev.replace("'", '"'), rx)
        self.assertNotRegex(ev.replace("BulletProof FTP Server", "Some Other App"), rx)
        self.assertNotRegex(ev.replace("'BulletProof FTP Server'", "'xBulletProof FTP Serverx'"), rx)

    def test_self_closing_empty_data(self):
        ev = events("basic-events.xml")[0].replace("<Data></Data>", "<Data/>")
        f = fields(self.pats, ev)
        self.assertEqual(f["bpftp_p2"], "198.51.100.23")
        self.assertNotIn("bpftp_p1", f)  # <Data/> captures nothing; the EVALs treat it as empty


class SplunkEvalRules(unittest.TestCase):
    """Splunk computes props.conf EVALs independently: one can't read another's result."""

    def test_no_eval_reads_another_evals_field(self):
        evals = {}
        for line in PROPS.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^EVAL-(\S+)\s*=\s*(.+)$", line)
            if m:
                evals[m.group(1)] = m.group(2)
        self.assertGreater(len(evals), 20)
        for name, expr in evals.items():
            code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', expr)  # drop string literals
            for other in evals:
                if other == name:
                    continue  # a CIM EVAL may fall back to its own field's existing value
                self.assertIsNone(re.search(r"\b%s\b" % re.escape(other), code),
                                  "EVAL-%s reads EVAL-%s" % (name, other))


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
        other = events("basic-events.xml")[0].replace(
            "<Provider Name='BulletProof FTP Server'/>", "<Provider Name='Some Other App'/>").replace(
            "Connected", "BulletProof FTP Server is installed")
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
