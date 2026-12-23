"""Check the recipe for syslog (elastic/syslog) without Elasticsearch.

The settings, the README and the pipeline must use the same names, and a message must become the same
document as the line of the JSON Lines log for the same event. The "Elastic recipe" check sends the
samples to a real Filebeat.

Needs PyYAML. Run: python3 -m unittest discover -s tests
"""

import json
import pathlib
import re
import sys
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "tests" / "recipe"), str(ROOT / "tools")]
import elastic_json  # noqa: E402
import elastic_syslog  # noqa: E402
import make_samples  # noqa: E402

FOLDER = ROOT / "elastic" / "syslog"
README = (FOLDER / "README.md").read_text(encoding="utf-8")
SETTINGS = yaml.safe_load((FOLDER / "filebeat.yml").read_text(encoding="utf-8"))
INPUT = SETTINGS["filebeat.inputs"][0]
KINDS = elastic_json.event_kinds()


class ElasticSyslog(unittest.TestCase):
    maxDiff = None

    def test_the_settings_differ_from_those_of_the_json_log_only_in_the_input(self):
        others = yaml.safe_load((elastic_json.FOLDER / "filebeat.yml").read_text(encoding="utf-8"))
        self.assertEqual({**SETTINGS, "filebeat.inputs": None}, {**others, "filebeat.inputs": None})

    def test_the_readme_and_the_settings_name_the_same_files_and_the_same_port(self):
        commands = elastic_syslog.command("openssl req")
        self.assertIn("-keyout %(key)s -out %(certificate)s" % INPUT["ssl"], commands)
        self.assertIn("-in %(certificate)s " % INPUT["ssl"], commands)
        port = INPUT["host"].split(":")[1]
        self.assertIn("| **Port** | `%s` |" % port, README)
        self.assertIn("open TCP port %s " % port, README)

    def test_a_quiet_connection_stays_open(self):
        """The server sends one message in 5 minutes when nothing happens. Filebeat closes a connection after that time if nothing is set."""
        self.assertRegex(INPUT["timeout"], "^[1-9][0-9]*h$")

    def test_only_commands_stay_behind(self):
        pattern = INPUT["processors"][1]["drop_event.when.regexp"]["log.syslog.msgid"]
        dropped = 0
        for text in elastic_json.lines_of(ROOT / "samples" / "syslog", "*.log"):
            message = elastic_syslog.MESSAGE.fullmatch(text)
            if message:
                self.assertEqual(bool(re.search(pattern, message.group(6))), ' action="FTPClient_Protocol_' in message.group(7), text[:200])
                dropped += bool(re.search(pattern, message.group(6)))
        self.assertGreater(dropped, 5)

    def test_the_pipeline_knows_every_value_and_its_type(self):
        known = {name: value for name, value in make_samples.JSON_LINE.items() if name not in ("time", "message", "data")}
        for line in elastic_syslog.sample_lines():
            known.update({name: value for name, value in line["data"].items() if type(value) is int})
        self.assertEqual(elastic_json.script_values("names"), [name for name in known if name in make_samples.JSON_LINE])
        self.assertEqual(elastic_json.script_values("yes_or_no"), [name for name, value in known.items() if type(value) is bool])
        self.assertEqual(sorted(elastic_json.script_values("numbers")), sorted(name for name, value in known.items() if type(value) is int))

    def test_a_message_becomes_the_document_of_the_line_in_the_json_log(self):
        for log, lines in (("basic-messages.log", "basic-lines.jsonl"), ("detection-traffic.log", "detection-traffic.jsonl"),
                           ("security-alerts.log", "security-alerts.jsonl")):
            messages = elastic_json.lines_of(ROOT / "samples" / "syslog", log)
            texts = elastic_json.lines_of(ROOT / "samples" / "json-log", lines)
            self.assertEqual(len(messages), len(texts))
            for message, text in zip(messages, texts):
                wanted = elastic_json.document(text, KINDS)
                # An event of the server itself has no client, and its message does not have these two.
                if "bpftpserver.session" not in wanted and wanted.get("event.action") != "FTPClient_LoginFailed":
                    del wanted["bpftpserver.logged_in"], wanted["bpftpserver.anonymous"]
                found = elastic_syslog.document(message, KINDS)
                self.assertEqual({name: value for name, value in found.items() if not name.startswith(("log.syslog.", "host."))}, wanted)


if __name__ == "__main__":
    unittest.main()
