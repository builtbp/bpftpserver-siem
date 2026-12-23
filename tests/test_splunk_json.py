"""Check how the Splunk add-on reads the JSON Lines log, without Splunk.

The same event must get the same fields from the Windows log and from the JSON log, because the
searches, the event types and the dashboard are the same for both. tests/recipe/splunk_json.py does
the comparison in Splunk.

Needs PyYAML, as test_elastic_json.py does. Run: python3 -m unittest discover -s tests
"""

import configparser
import datetime
import fnmatch
import pathlib
import re
import sys
import unittest

from test_elastic_json import LOGS, make_samples, sample
from test_splunk_extractions import JSON_LOG, PROPS, events, load_extracts, settings
from test_splunk_fields import add_on_fields, load_evals

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests" / "recipe"))
import splunk_json  # noqa: E402

EXTRACTS, EVALS = load_extracts(JSON_LOG), load_evals(JSON_LOG)
# What a Windows event does not have.
ONLY_IN_THE_LOG = {"bpftp_log_action", "bpftp_category", "bpftp_level", "bpftp_logged_in", "bpftp_anonymous", "bpftp_group", "bpftp_client_port",
                   "bpftp_client_host", "bpftp_command", "bpftp_duration_ms", "bpftp_api_user", "bpftp_api_from", "bpftp_refused",
                   "bpftp_banned_address", "bpftp_banned_by"}


def log_fields(text):
    return add_on_fields(text, {"_raw": text, "host": "ftp01.example.com"}, EXTRACTS, EVALS)


def conf(name):
    parser = configparser.ConfigParser(interpolation=None, strict=False, delimiters="=")
    parser.optionxform = str
    parser.read(ROOT / "splunk" / name, encoding="utf-8")
    return parser


class SplunkJson(unittest.TestCase):
    maxDiff = None

    def test_the_log_gives_the_fields_of_the_windows_events(self):
        compared = 0
        for xml, log in ("basic-events", "basic-lines"), ("detection-traffic", "detection-traffic"), ("security-alerts", "security-alerts"):
            # The heartbeats are of two outputs, and a 1000 has no number in the log.
            windows = [f for f in map(add_on_fields, events(xml + ".xml")) if f["bpftp_event_id"] not in ("0", "1000", "8004")]
            lines = [f for f in (log_fields(text) for text, _ in sample(log)) if "bpftp_event_id" in f and f["bpftp_event_id"] != "8004"]
            self.assertEqual([f["bpftp_event_id"] for f in lines], [f["bpftp_event_id"] for f in windows])
            for wanted, found in zip(windows, lines):
                number = wanted["bpftp_event_id"]
                more = {name for name in found if name not in wanted}
                self.assertLessEqual(more, ONLY_IN_THE_LOG | {"_raw", "host", "bpftp_result", "bpftp_protocol"}, number)
                del wanted["bpftp_computer"]  # it is for "dest"
                different = {name for name in wanted if str(found.get(name)) != str(wanted[name])}  # Splunk shows 1 and "1" the same way
                # The text has a word such as "LOGIN-ERROR:" before it, and these events have a result in the log.
                allowed = {"2003": {"bpftp_detail"}, "5002": {"bpftp_message", "action"}, "6010": {"bpftp_message", "action"},
                           "6011": {"bpftp_message", "action"}, "8002": {"bpftp_detail", "action"}, "8003": {"bpftp_detail", "action"},
                           "8005": {"bpftp_detail", "action"}, **{str(alert): {"bpftp_detail"} for alert in range(8011, 8019)},
                           "8001": {"bpftp_program"} if "bpftp_api_user" in found else set()}
                self.assertLessEqual(different, allowed.get(number, set()), (number, {n: (wanted[n], found.get(n)) for n in different}))
                compared += 1
        self.assertGreater(compared, 200)

    def test_every_line_has_the_fields_that_the_check_in_splunk_expects(self):
        broken = 0
        for name in LOGS:
            for text, line in sample(name):
                found = log_fields(text)
                if not line:
                    broken += 1
                    self.assertEqual({"bpftp_event_id", "bpftp_log_action"} & set(found), set(), text[:200])
                    continue
                _, wanted = splunk_json.event(text, "ftp01.example.com")
                self.assertEqual({n: str(v) for n, v in found.items() if n in wanted or n.startswith("bpftp_")}, wanted, text[:200])
        self.assertEqual(broken, 4)

    def test_an_event_without_a_number(self):
        [text] = [text for text, line in sample("basic-lines") if line.get("action") == "Server_IsStartedAndReady"]
        found = log_fields(text)
        self.assertNotIn("bpftp_event_id", found)
        self.assertEqual([found[n] for n in ("bpftp_log_action", "action", "severity")], ["Server_IsStartedAndReady", "unknown", "informational"])
        self.assertEqual(log_fields(text.replace('"level":"info"', '"level":"error"'))["severity"], "high")

    def test_a_hidden_value_has_its_hash_in_its_place(self):
        [text] = [text for text, line in sample("odd-lines") if line.get("event_id") == 3022]
        found = log_fields(text)
        old, new = "hash:e9bac1510ed9e17fcc39a076fb817acd", "hash:0f1e2d3c4b5a69788796a5b4c3d2e1f0"
        self.assertEqual({n: found[n] for n in ("bpftp_user", "user", "src", "bpftp_path", "file_path")}, {
            "bpftp_user": "hash:da881843ac447a1d1f61efda2637f345", "user": "hash:da881843ac447a1d1f61efda2637f345",
            "src": "hash:e92fa3675eab251ea92c1b32ccf7d4fe", "bpftp_path": old + " -> " + new, "file_path": new})

    def test_who_is_hidden_in_a_ban_and_in_an_alert(self):
        found = {f["bpftp_event_id"]: f for f in (log_fields(text) for text, line in sample("odd-lines") if line.get("event_id") in (4015, 8011))}
        self.assertEqual((found["4015"]["bpftp_banned_address"], found["4015"]["bpftp_banned_by"]), ("hash:e92fa3675eab251ea92c1b32ccf7d4fe", "server"))
        self.assertEqual({n: found["8011"][n] for n in ("user", "src", "bpftp_count", "signature")}, {
            "user": "hash:da881843ac447a1d1f61efda2637f345", "src": "hash:e92fa3675eab251ea92c1b32ccf7d4fe", "bpftp_count": 10,
            "signature": "ALERT_BRUTE_FORCE"})

    def test_the_page_says_what_becomes_of_every_name(self):
        table = splunk_json.README.split("## Field names")[1]
        self.assertEqual(re.findall(r"^\| `(\w+)` \|", table, re.M), list(make_samples.JSON_LINE))
        for name in ONLY_IN_THE_LOG:
            self.assertIn("`%s`" % name, table)

    def test_the_page_says_how_to_keep_the_commands(self):
        rule = conf("TA-bpftpserver/default/props.conf")[JSON_LOG]["TRANSFORMS-bpftp_protocol"]
        self.assertIn("[%s]\n  FORMAT = indexQueue\n" % rule, splunk_json.README)

    def test_only_the_commands_are_left_out(self):
        props, transforms = conf("TA-bpftpserver/default/props.conf")[JSON_LOG], conf("TA-bpftpserver/default/transforms.conf")
        rule = transforms[props["TRANSFORMS-bpftp_protocol"]]
        self.assertEqual((rule["DEST_KEY"], rule["FORMAT"]), ("queue", "nullQueue"))
        dropped = 0
        for name in LOGS:
            for text, line in sample(name):
                drops = re.search(rule["REGEX"], text) is not None
                self.assertEqual(drops, line.get("action", "").startswith("FTPClient_Protocol_"), text[:200])
                self.assertEqual(drops, splunk_json.COMMAND.match(text) is not None)
                dropped += drops
        self.assertGreater(dropped, 5)

    def test_the_time_of_a_line(self):
        props = conf("TA-bpftpserver/default/props.conf")[JSON_LOG]
        form = props["TIME_FORMAT"].replace("%3N", "%f")
        for text, line in sample("detection-traffic"):
            start = re.match(props["TIME_PREFIX"], text).end()
            stamp = text[start:start + int(props["MAX_TIMESTAMP_LOOKAHEAD"])]
            self.assertEqual(stamp, line["time"])
            datetime.datetime.strptime(stamp, form)
        self.assertLess(max(len(text) for text, _ in sample("odd-lines")), int(props["TRUNCATE"]))

    def test_the_forwarder_reads_the_log_and_not_the_list_of_admin_changes(self):
        inputs = conf("json-log/inputs.conf")
        [monitor] = inputs.sections()
        folder, pattern = re.fullmatch(r"monitor://(C:\\ProgramData\\.*)\\([^\\]+)", monitor).groups()
        filebeat = (ROOT / "elastic" / "json-log" / "filebeat.yml").read_text(encoding="utf-8")
        self.assertIn(folder + "\\" + pattern, filebeat)
        self.assertEqual((inputs[monitor]["sourcetype"], inputs[monitor]["index"]), (JSON_LOG, "bpftpserver"))

        def sent(file):
            return fnmatch.fnmatchcase(file, pattern) and not re.search(inputs[monitor]["blacklist"], folder + "\\" + file)
        for file in "bpftpserver.jsonl", "bpftpserver.001.jsonl", "bpftpserver-20261129.001.jsonl":
            self.assertTrue(sent(file), file)
        for file in "bpftpserver.log", "bpftpserver.001.jsonl.zip", "bpftpserver-admin-audit.jsonl", "bpftpserver-admin-audit.old.jsonl":
            self.assertFalse(sent(file), file)

    def test_the_event_type_and_the_check_use_the_source_type(self):
        search = conf("TA-bpftpserver/default/eventtypes.conf")["bpftp_events"]["search"]
        self.assertIn('OR sourcetype="%s"' % JSON_LOG, search)
        self.assertIn("sourcetype=%s " % JSON_LOG, splunk_json.LINES)
        self.assertIn(search, (PROPS.parent.parent / "README.txt").read_text(encoding="utf-8"))
        self.assertEqual(settings("EVAL", JSON_LOG).keys() - settings("EVAL").keys(), {
            "bpftp_group", "bpftp_client_host", "bpftp_command", "bpftp_api_user", "bpftp_api_from", "bpftp_refused",
            "bpftp_banned_address", "bpftp_banned_by"})


if __name__ == "__main__":
    unittest.main()
