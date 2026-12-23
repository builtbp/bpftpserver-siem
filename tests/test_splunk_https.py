"""Check the recipe for events that the server sends to Splunk itself (splunk/https), without Splunk.

Splunk can get such an event twice, so every published search must count it once, by its record ID. The "Splunk
recipe" check sends the samples twice to a real Splunk, and tests/recipe/splunk_https.py does the comparison.

Needs PyYAML, as test_elastic_json.py does. Run: python3 -m unittest discover -s tests
"""

import json
import pathlib
import re
import sys
import unittest
import xml.etree.ElementTree as ET

from test_elastic_json import sample
from test_splunk_extractions import JSON_LOG
from test_splunk_json import log_fields

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests" / "recipe"))
import send_https  # noqa: E402
import splunk  # noqa: E402

README = (ROOT / "splunk" / "https" / "README.md").read_text(encoding="utf-8")
ONCE = splunk.ONCE.strip()


def changed(text, **values):
    """This line of the log with other values, written as the server does."""
    return json.dumps({**json.loads(text), **values}, ensure_ascii=False, separators=(",", ":"))


class SplunkHttps(unittest.TestCase):
    maxDiff = None

    def test_an_event_has_the_fields_of_the_line_in_the_log_and_its_record_id(self):
        for name in "basic-lines", "detection-traffic", "odd-lines":
            lines = [text for text, line in sample(name) if line]
            events = send_https.numbered(lines, name)
            self.assertEqual(len(events), len(lines))
            for line, text in zip(lines, events):
                self.assertEqual(log_fields(text), {**log_fields(line), "_raw": text, "bpftp_record_id": json.loads(text)["record_id"]})

    def test_a_value_cannot_make_up_a_record_id(self):
        [line] = [text for text, values in sample("basic-lines") if values["event_id"] == 3002]
        self.assertNotIn("bpftp_record_id", log_fields(line))
        fake = 'x","record_id":"1-1"}'
        for values in {"user": fake}, {"message": fake}, {"data": {"note": fake}}, {"data": {"note": "x", "record_id": "1-1"}}:
            text = changed(line, **values)
            self.assertNotIn("bpftp_record_id", log_fields(text), values)
            [event] = send_https.numbered([text], "start")
            self.assertEqual(log_fields(event)["bpftp_record_id"], json.loads(event)["record_id"], values)

    def test_every_published_search_counts_an_event_once(self):
        for path in ROOT / "splunk" / "README.md", *(ROOT / "splunk" / "searches").glob("*.spl"):
            found = re.findall(r"^(?:index=bpftpserver )?(eventtype=.*)\n(.*)$", path.read_text(encoding="utf-8"), re.M)
            self.assertGreater(len(found), 1, path)
            for search, after in found:
                if "bpftp_event_id=8004" not in search:  # it shows the newest heartbeat, and a copy has the same time
                    self.assertEqual(after, ONCE, search)
        view = ET.parse(ROOT / "splunk" / "TA-bpftpserver" / "default" / "data" / "ui" / "views" / "bpftpserver.xml")
        for source in json.loads(view.findtext("definition"))["dataSources"].values():
            self.assertRegex(source["options"]["query"], r"^eventtype=[^|]+ %s \|" % re.escape(ONCE))
        self.assertIn("\n  %s\n" % ONCE, README)

    def test_the_page_and_the_script_that_plays_the_server_use_the_same_names(self):
        """This text is the one that the server's own tests expect of its requests."""
        text = send_https.for_splunk('{"time":"2026-11-26T22:00:00.005Z"}', "FTP01")
        self.assertEqual(text, '{"time":1795730400.005,"host":"FTP01","source":"bpftpserver","sourcetype":"bpftpserver:json","index":"bpftpserver",'
                               '"event":{"time":"2026-11-26T22:00:00.005Z"}}\n')
        event = json.loads(text)
        self.assertEqual(event["sourcetype"], JSON_LOG)
        for name, value in ("Index", event["index"]), ("Source type", event["sourcetype"]):
            self.assertIn("| **%s** | `%s` |\n" % (name, value), README)


if __name__ == "__main__":
    unittest.main()
