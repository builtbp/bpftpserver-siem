"""Check the recipe for syslog (splunk/syslog) and how the add-on reads a message, without rsyslog and Splunk.

A message must get the same fields as the line of the JSON Lines log for the same event. The "Splunk recipe"
check sends the samples to a real rsyslog, and tests/recipe/splunk_syslog.py does the comparison in Splunk.

Needs PyYAML, as test_elastic_json.py does. Run: python3 -m unittest discover -s tests
"""

import datetime
import pathlib
import re
import sys
import unittest

from test_splunk_extractions import JSON_LOG, load_extracts, settings
from test_splunk_fields import add_on_fields, load_evals
from test_splunk_json import conf, log_fields

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests" / "recipe"))
import splunk_syslog  # noqa: E402
from elastic_json import lines_of  # noqa: E402

SYSLOG = "bpftpserver:syslog"
PROPS, TRANSFORMS = conf("TA-bpftpserver/default/props.conf")[SYSLOG], conf("TA-bpftpserver/default/transforms.conf")
EXTRACTS, EVALS = load_extracts(SYSLOG), load_evals(SYSLOG)
README, RSYSLOG = splunk_syslog.README, (ROOT / "splunk" / "syslog" / "rsyslog.conf").read_text(encoding="utf-8")
HOST = "ftp01.example.com"


def messages(name="*.log"):
    return lines_of(ROOT / "samples" / "syslog", name)


def values(text):
    r"""What the REPORT gives a message. In its pattern \G is the end of the match before, which Python's re does not have."""
    first, one = re.fullmatch(r"\(\?:(.*)\|\\G\)(.*)", TRANSFORMS[PROPS["REPORT-bpftp_syslog_values"]]["REGEX"]).groups()
    found, at = {}, re.match(first, text)
    while at:
        at = re.compile(one).match(text, at.end())
        if at:
            found[at[1]] = at[2]
    return found


def message_fields(text):
    """The fields that the add-on gives a message. Splunk removes the spaces at both ends of a value."""
    raw = {name: value.strip() for name, value in values(text).items()}
    return {name: str(value).strip() for name, value in add_on_fields(text, {**raw, "_raw": text, "host": HOST}, EXTRACTS, EVALS).items()}


def names(stanza):
    """Every field that the settings of a source type can give."""
    return set(settings("EVAL", stanza)) | {name for pattern in load_extracts(stanza).values() for name in pattern.groupindex}


class SplunkSyslog(unittest.TestCase):
    maxDiff = None

    def test_a_message_has_the_fields_of_the_line_in_the_json_log(self):
        same = names(JSON_LOG)
        # bytes has that name in the message. Only the events that the server sends itself have a record ID.
        self.assertEqual(same - names(SYSLOG), {"bytes", "bpftp_record_id"})
        self.assertEqual(names(SYSLOG) - same, {"message"})
        for log, lines in (("basic-messages.log", "basic-lines.jsonl"), ("detection-traffic.log", "detection-traffic.jsonl"),
                           ("security-alerts.log", "security-alerts.jsonl")):
            texts = lines_of(ROOT / "samples" / "json-log", lines)
            self.assertEqual(len(messages(log)), len(texts))
            for message, text in zip(messages(log), texts):
                found, wanted = message_fields(message), log_fields(text)
                self.assertEqual({n: v for n, v in found.items() if n in same}, {n: str(v).strip() for n, v in wanted.items() if n in same}, message[:300])

    def test_every_message_has_the_fields_that_the_check_in_splunk_expects(self):
        unread = 0
        for text in messages():
            found = message_fields(text)
            try:
                _, wanted = splunk_syslog.event(text, "collector")
            except ValueError:
                unread += 1
                self.assertEqual({"bpftp_event_id", "bpftp_log_action"} & set(found), set(), text[:200])
                continue
            self.assertEqual({n: v for n, v in found.items() if n in wanted or n.startswith("bpftp_")}, wanted, text[:200])
        self.assertEqual(unread, 2)

    def test_a_user_name_cannot_make_up_an_event(self):
        [text] = [text for text in messages("odd-messages.log") if "ftp01 bpftpserver 1 X" in text]
        found = message_fields(text)
        self.assertEqual([found[n] for n in ("bpftp_event_id", "action", "bpftp_user")], ["2003", "failure",
                         'x" event_id="2002" user="root"] <134>1 2026-11-29T00:00:00.000Z ftp01 bpftpserver 1 X [bpftp@67896 user="root"'])

    def test_a_message_that_was_cut_off_keeps_the_values_before_the_cut(self):
        [text] = [text for text in messages("odd-messages.log") if text.startswith("<134>1 ") and not re.search(r'"\] ', text)]
        found = message_fields(text)
        self.assertEqual((found["bpftp_event_id"], found["bpftp_result"]), ("3012", "success"))
        self.assertNotIn("bpftp_detail", found)

    def test_the_time_and_the_host_of_a_message(self):
        form = PROPS["TIME_FORMAT"].replace("%3N", "%f").replace("%:z", "%z")
        host = TRANSFORMS[PROPS["TRANSFORMS-bpftp_host"]]
        self.assertEqual((host["DEST_KEY"], host["FORMAT"]), ("MetaData:Host", "host::$1"))
        for text in messages("detection-traffic.log"):
            start = re.match(PROPS["TIME_PREFIX"], text).end()
            stamp = text[start:start + int(PROPS["MAX_TIMESTAMP_LOOKAHEAD"])].split(" ")[0]
            self.assertIn("> " + stamp + " ", re.sub(r"^<\d+>1", ">", text)[:60])
            datetime.datetime.strptime(stamp, form)
            self.assertEqual(re.search(host["REGEX"], text)[1], HOST)
        self.assertIsNone(re.search(host["REGEX"], "<134>1 2026-11-29T12:00:00Z other app 1 X [other@1 a=\"b\"] text"))
        longest = max(len(text.encode("utf-8")) for text in messages())
        self.assertEqual(longest, 8192)  # the server sends no longer one
        self.assertLess(longest, int(PROPS["TRUNCATE"]))

    def test_the_page_and_the_settings_name_the_same_files_and_the_same_port(self):
        port, = re.findall(r'\bport="(\d+)"', RSYSLOG)
        self.assertIn("| **Port** | `%s` |" % port, README)
        self.assertIn("open TCP port %s " % port, README)
        certificate, key = (re.search(r'streamDriver\.%sFile="([^"]+)"' % kind, RSYSLOG)[1] for kind in ("cert", "key"))
        self.assertIn("-keyout %s -out %s\n" % (key, certificate), README)
        self.assertIn("-in %s " % certificate, README)
        folder = re.search(r'string="(/[^"]*)/%\$year%-%\$month%-%\$day%\.log"', RSYSLOG)[1]
        inputs = conf("syslog/inputs.conf")
        self.assertEqual(inputs.sections(), ["monitor://%s/*.log" % folder])
        self.assertEqual((inputs[inputs.sections()[0]]["sourcetype"], inputs[inputs.sections()[0]]["index"]), (SYSLOG, "bpftpserver"))
        self.assertIn("find %s -name '*.log' -mtime +7 -delete" % folder, README)

    def test_rsyslog_loses_no_message_and_leaves_out_only_the_commands(self):
        settings_ = re.sub(r"(?m)^\s*#.*", "", RSYSLOG)
        self.assertIn("$RepeatedMsgReduction off\n", settings_)
        self.assertIn('global(maxMessageSize="64k")\n', settings_)
        start = re.search(r'if \$msgid startswith "(\w+)" then stop\n', settings_)[1]
        dropped = 0
        for text in messages():
            if text.startswith("<134>1 ") or text.startswith("<132>1 "):
                drops = text.split(" ")[5].startswith(start)
                self.assertEqual(drops, splunk_syslog.COMMAND.match(text) is not None, text[:200])
                dropped += drops
        self.assertGreater(dropped, 5)

    def test_the_server_gets_the_same_settings_as_for_elastic(self):
        table = re.compile(r"^\| Field \| Value \|\n(?:\|.*\n)+", re.M)
        elastic = (ROOT / "elastic" / "syslog" / "README.md").read_text(encoding="utf-8")
        self.assertEqual(table.findall(README), table.findall(elastic))

    def test_the_event_type_and_the_check_use_the_source_type(self):
        self.assertIn('sourcetype="%s")' % SYSLOG, conf("TA-bpftpserver/default/eventtypes.conf")["bpftp_events"]["search"])
        self.assertIn("sourcetype=%s " % SYSLOG, splunk_syslog.LINES)


if __name__ == "__main__":
    unittest.main()
