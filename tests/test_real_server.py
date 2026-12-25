"""Check tests/recipe/real_server.py, which compares what a collector got from the installed server with the server's own log.

It must see a line that is lost and a value that has changed, and it must not ask for more than the READMEs promise.
The samples are the log here, and nothing is sent.

Run: python3 -m unittest discover -s tests
"""

import contextlib
import datetime
import io
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "tests" / "recipe"), str(ROOT / "tools")]
import elastic_json  # noqa: E402
import make_samples  # noqa: E402
import real_server  # noqa: E402
import splunk  # noqa: E402
import splunk_json  # noqa: E402

# The lines that every collector must have.
LINES = [text for text in elastic_json.lines_of(ROOT / "samples" / "json-log", "basic-lines.jsonl")
         if real_server.COMMAND not in text and '"LOG_HEARTBEAT"' not in text]
KINDS = elastic_json.event_kinds()


def line(second, action, event_id=0, message="", **data):
    return make_samples.json_line(datetime.datetime(2026, 11, 29, 15, 0, second), action=action, event_id=event_id, message=message, data=data)


def nested(flat):
    """A document as Elasticsearch gives it."""
    found = {}
    for name, value in flat.items():
        *path, last = name.split(".")
        place = found
        for part in path:
            place = place.setdefault(part, {})
        place[last] = value
    return found


class RealServer(unittest.TestCase):
    maxDiff = None

    def failed(self, compare, where, get, way, arrived):
        """How many checks fail when this has arrived."""
        with mock.patch.object(where, get, lambda *_: arrived), mock.patch.object(real_server.time, "sleep"), \
                mock.patch.object(real_server.time, "monotonic", side_effect=range(0, 10000, 100)), contextlib.redirect_stdout(io.StringIO()):
            return compare(way, LINES, "").failed

    def test_a_collector_needs_everything_after_the_change_that_turned_it_on(self):
        texts = [line(1, "FTPClient_LoggedIn", 2002), line(2, "ADMIN_AUDIT", 8001, setting="LogSyslog/Enabled", new_value='"1"'),
                 line(3, "FTPClient_LoggedIn", 2002), line(4, "INFO"), line(5, "LOG_HEARTBEAT", 8004), line(6, "FTPClient_Protocol_Input"),
                 line(7, "ADMIN_AUDIT", 8001, setting="LogShip/Enabled", new_value='"1"'), line(8, "INFO"), line(9, "UL_Done", 3002)]
        self.assertEqual(real_server.wanted_lines(texts, "json-log")[0], texts[:5] + texts[6:])
        self.assertEqual(real_server.wanted_lines(texts, "syslog")[0], texts[2:4] + texts[6:])
        self.assertEqual(real_server.wanted_lines(texts, "https")[0], texts[8:])

    def test_the_files_of_the_log_are_read_in_the_order_of_the_server(self):
        """The only line of each file is its name."""
        def log(way, *names):
            with tempfile.TemporaryDirectory() as folder:
                for name in names + ("bpftpserver-admin-audit.jsonl", "bpftpserver.log"):
                    (pathlib.Path(folder) / name).write_text(name + "\n", encoding="utf-8")
                return real_server.log_of(folder, way)

        first, second, current = "bpftpserver.001.jsonl", "bpftpserver.002.jsonl", "bpftpserver.jsonl"
        self.assertEqual(log("json-log", current, second, first), ([first, second, current],) * 2)
        # One file does not show that a collector finds the next one. The other two ways do not read files.
        with self.assertRaisesRegex(SystemExit, "did not start a new file"):
            log("json-log", current)
        for way in "syslog", "https":
            self.assertEqual(log(way, current), ([current],) * 2)

    def test_the_last_lines_of_a_server_are_only_in_its_files(self):
        texts = [line(1, "ADMIN_AUDIT", 8001, setting="LogSyslog/Enabled", new_value='"1"'), line(2, "INFO"),
                 line(3, "LOG_INFO", message="INFO: LOG: File-Logging is OFF."), line(3, "INFO_LICENSE", message="LICENSE-INFO: stopped.")]
        self.assertEqual(real_server.wanted_lines(texts, "json-log")[0], texts)
        self.assertEqual(real_server.wanted_lines(texts, "syslog")[0], texts[1:2])

    def test_elasticsearch_with_a_lost_or_a_changed_line_fails(self):
        for way in "json-log", "syslog", "https":
            with self.subTest(way):
                made = [{"host.name": "ftp01", **real_server.document(way, text, KINDS, "ftp01")} for text in LINES]
                if way == "https":
                    made = [{**item, "bpftpserver.record_id": "start-%d" % number} for number, item in enumerate(made)]
                same, lost, changed = [nested(item) for item in made], [nested(item) for item in made[1:]], [nested(item) for item in made]
                changed[3]["message"] += "?"
                self.assertEqual([self.failed(real_server.in_elastic, elastic_json, "documents", way, some) for some in (same, lost, changed, [])],
                                 [0, 1, 1, 2])
                if way == "https":
                    made[1]["bpftpserver.record_id"] = made[0]["bpftpserver.record_id"]
                    self.assertEqual(self.failed(real_server.in_elastic, elastic_json, "documents", way, [nested(item) for item in made]), 1)

    def test_splunk_with_a_lost_or_a_changed_line_fails(self):
        for way in "json-log", "https":
            rows = []
            for number, text in enumerate(LINES):
                event, fields = splunk_json.event(text, "FTP01")
                record = "start-%d" % number
                rows.append({**fields, "_time": event.time.isoformat(), "host": "FTP01", "_raw": text})
                if way == "https":
                    rows[-1].update(_raw='%s,"record_id":"%s"}' % (text[:-1], record), bpftp_record_id=record)
            changed = [dict(row) for row in rows]
            changed[3]["bpftp_log_action"] = "?"
            with self.subTest(way):
                self.assertEqual([self.failed(real_server.in_splunk, splunk, "run", way, ([], some)) for some in (rows, rows[1:], changed, [])],
                                 [0, 1, 1, 2])
                if way == "https":
                    same_id = dict(rows[1], _raw=rows[1]["_raw"].replace("start-1", "start-0"), bpftp_record_id="start-0")
                    self.assertEqual(self.failed(real_server.in_splunk, splunk, "run", way, ([], [rows[0], same_id, *rows[2:]])), 1)


if __name__ == "__main__":
    unittest.main()
