"""Check the recipe for events that the server sends to Filebeat itself (elastic/https), without Elasticsearch.

The settings, the README and the script that plays the server must use the same names. The "Elastic recipe" check
sends the samples twice to a real Filebeat, and tests/recipe/elastic_https.py does the comparison.

Needs PyYAML. Run: python3 -m unittest discover -s tests
"""

import json
import pathlib
import re
import sys
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests" / "recipe"))
import elastic_https  # noqa: E402
import elastic_json  # noqa: E402
import elastic_syslog  # noqa: E402
import send_https  # noqa: E402

FOLDER = ROOT / "elastic" / "https"
README = (FOLDER / "README.md").read_text(encoding="utf-8")
TEXT = (FOLDER / "filebeat.yml").read_text(encoding="utf-8")
SETTINGS = yaml.safe_load(TEXT)
INPUT = SETTINGS["filebeat.inputs"][0]


class ElasticHttps(unittest.TestCase):
    maxDiff = None

    def test_the_settings_differ_from_those_of_the_json_log_in_the_input_and_the_wait_of_the_queue(self):
        others = yaml.safe_load((elastic_json.FOLDER / "filebeat.yml").read_text(encoding="utf-8"))
        self.assertEqual(INPUT["pipeline"], others["output.elasticsearch"].pop("pipeline"))
        self.assertEqual({**SETTINGS, "filebeat.inputs": None}, {**others, "filebeat.inputs": None, "queue.mem.flush.timeout": "0s"})

    def test_the_readme_and_the_settings_name_the_same_files_and_values(self):
        commands = elastic_syslog.command("openssl req", readme=elastic_https.README)
        self.assertIn("-keyout %(key)s -out %(certificate)s" % INPUT["ssl"], commands)
        self.assertIn("-in %(certificate)s " % INPUT["ssl"], commands)
        self.assertCountEqual(re.findall(r"^sudo filebeat keystore add (\w+)$", README, re.M), set(re.findall(r"\$\{(\w+)\}", TEXT)))
        self.assertIn("open TCP port %d " % INPUT["listen_port"], README)
        path = send_https.WAYS["filebeat"][3]
        self.assertEqual(path.split("?")[0], INPUT["url"])
        self.assertIn("| **Address** | `https://collector.example.com:%d%s`" % (INPUT["listen_port"], path), README)
        self.assertIn("| **User name** | `%s` |\n" % INPUT["username"], README)
        self.assertTrue(INPUT["basic_auth"])

    def test_only_commands_stay_behind(self):
        pattern = INPUT["processors"][0]["drop_event.when.regexp"]["json.action"]
        dropped = 0
        for text in send_https.events_of(ROOT / "samples" / "json-log"):
            drops = re.search(pattern, json.loads(text).get("action", "")) is not None
            self.assertEqual(drops, '"action":"FTPClient_Protocol_' in text, text[:200])
            dropped += drops
        self.assertGreater(dropped, 5)

    def test_the_document_gets_the_id_of_the_event_and_the_name_of_the_server(self):
        copies = {field["from"]: field["to"] for field in INPUT["processors"][1]["copy_fields"]["fields"]}
        self.assertEqual(copies, {"json.record_id": "@metadata._id", "json.computer": "host.name"})
        events = send_https.numbered(['{"event_id":2001}', '{"event_id":2002}'], "start")
        [body] = send_https.requests("filebeat", events, "ftp01.example.com")
        # This text is the one that the server's own tests expect of its requests.
        self.assertEqual(body.decode(), '[{"event_id":2001,"record_id":"%s","computer":"ftp01.example.com"},'
                                        '{"event_id":2002,"record_id":"%s","computer":"ftp01.example.com"}]'
                                        % tuple(json.loads(text)["record_id"] for text in events))

    def test_the_script_sends_every_event_in_requests_as_large_as_those_of_the_server(self):
        lines = ['{"time":"2026-11-29T14:00:35.250Z","message":"%s"}' % ("x" * size) for size in [10] * 1200 + [60000] * 20]
        events = send_https.numbered(lines, "start")
        for way, together in ("splunk", lambda body: [json.loads(line)["event"] for line in body.splitlines()]), ("filebeat", json.loads):
            bodies = list(send_https.requests(way, events, "ftp01.example.com"))
            batches = [together(body) for body in bodies]
            self.assertEqual([event["record_id"] for batch in batches for event in batch], [json.loads(text)["record_id"] for text in events])
            self.assertEqual([len(batch) for batch in batches[:2]], [500, 500])
            self.assertLessEqual(max(map(len, bodies)), send_https.MOST_BYTES)
            self.assertGreater(len(batches), 4)  # the long events fill more than one request


if __name__ == "__main__":
    unittest.main()
