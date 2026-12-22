"""Check the recipe for the JSON Lines log (elastic/json-log) without Elasticsearch.

The pipeline, the settings, the README and the searches must use the same names, and the samples
must have the form of the log. The "Elastic recipe" check runs the pipeline in Elasticsearch.

Needs PyYAML. Run: python3 -m unittest discover -s tests
"""

import fnmatch
import json
import pathlib
import re
import sys
import unittest
from xml.etree import ElementTree

import yaml

from test_splunk_extractions import events

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "tests" / "recipe"), str(ROOT / "tools")]
import elastic  # noqa: E402
import elastic_json  # noqa: E402
import make_samples  # noqa: E402

README = (elastic_json.FOLDER / "README.md").read_text(encoding="utf-8")
SETTINGS = yaml.safe_load((elastic_json.FOLDER / "filebeat.yml").read_text(encoding="utf-8"))
INPUT, OUTPUT = SETTINGS["filebeat.inputs"][0], SETTINGS["output.elasticsearch"]
KINDS = elastic_json.event_kinds()
# The types that the Elastic Common Schema expects in each category.
ECS_TYPES = {
    "authentication": {"start", "end", "info"},
    "configuration": {"access", "change", "creation", "deletion", "info"},
    "file": {"access", "change", "creation", "deletion", "info"},
    "network": {"access", "allowed", "connection", "denied", "end", "info", "protocol", "start"},
}


def sample(name):
    """[(text, the JSON object or {})] of a sample log."""
    found = []
    for text in (ROOT / "samples" / "json-log" / (name + ".jsonl")).read_text(encoding="utf-8").splitlines():
        try:
            line = json.loads(text)
        except ValueError:
            line = {}
        found.append((text, line if isinstance(line, dict) else {}))
    return found


def windows_form(line):
    """The values of the Windows event with the same Event ID."""
    data = line["data"]
    if line["event_id"] == 8001:
        setting = "/".join(filter(None, (data.get("account"), data["setting"])))
        return [data[name] for name in ("admin_user", "machine", "origin", "program", "page")] + [
            setting, data["change"], data["old_value"], data["new_value"]]
    if line["event_id"] in (8002, 8003, 8004):
        numbers = [str(data.get(name, "")) for name in ("written", "waiting", "dropped", "lost", "duration_seconds")]
        text = line["message"].split(": ", 1)[1]
        return [text, data["output"], data["state"]] + numbers + [line["reason"], data.get("version", "")]
    path = " -> ".join(filter(None, (line["path"], line["target_path"])))
    ending = [line["message"], "" if line["bytes"] == -1 else str(line["bytes"])]
    if line["event_id"] == 2003:
        ending = [line["reason"], line["protocol"], line["auth_method"]]
    return [line["user"], line["client_ip"], line["session"], path] + ending + [line["result"]]


def windows_values(name):
    """[(Event ID, its values)] of a sample of Windows events."""
    found = []
    for event in events(name + ".xml"):
        root = ElementTree.fromstring(event)
        found.append((int(root.find(".//" + elastic.NS + "EventID").text), [data.text or "" for data in root.iter(elastic.NS + "Data")]))
    return found


class ElasticJson(unittest.TestCase):
    maxDiff = None

    def test_every_file_names_the_same_pipeline_and_data_stream(self):
        method, path, _ = elastic_json.pipeline()
        self.assertEqual((method, path), ("PUT", "/_ingest/pipeline/" + OUTPUT["pipeline"]))
        self.assertEqual(OUTPUT["index"], elastic_json.STREAM)
        key = json.loads(elastic.readme_block("json", "filebeat-bpftpserver", elastic_json.README).split("\n", 1)[1])
        [stream] = key["role_descriptors"]["filebeat_bpftpserver"]["indices"][0]["names"]
        self.assertTrue(fnmatch.fnmatchcase(OUTPUT["index"], stream))
        searches = (elastic_json.FOLDER / "searches.esql").read_text(encoding="utf-8")
        self.assertEqual(set(re.findall(r"^FROM (\S+)$", searches, re.M)), {stream})
        self.assertEqual(re.findall(r"^FROM (\S+)$", README, re.M), [stream + "::failures"])

    def test_only_commands_and_the_list_of_admin_changes_stay_behind(self):
        left_out = 0
        for name in "basic-lines", "detection-traffic", "odd-lines":
            for text, line in sample(name):
                dropped = any(re.search(pattern, text) for pattern in INPUT["exclude_lines"])
                self.assertEqual(dropped, line.get("action", "").startswith("FTPClient_Protocol_"), text[:200])
                left_out += dropped
        self.assertGreater(left_out, 5)

        def sent(file):
            [path] = INPUT["paths"]
            return (fnmatch.fnmatchcase(file, path.split("\\")[-1])
                    and not any(re.search(pattern, file) for pattern in INPUT["prospector.scanner.exclude_files"]))
        for file in "bpftpserver.jsonl", "bpftpserver.001.jsonl", "bpftpserver-20261129.001.jsonl":
            self.assertTrue(sent(file), file)
        for file in "bpftpserver.log", "bpftpserver.001.jsonl.zip", "bpftpserver-admin-audit.jsonl", "bpftpserver-admin-audit.old.jsonl":
            self.assertFalse(sent(file), file)

    def test_every_event_id_has_a_category_and_type_of_the_schema(self):
        winlogbeat = (ROOT / "elastic" / "winlogbeat" / "winlogbeat.yml").read_text(encoding="utf-8")
        ids = set(re.findall(r"\b\d{4}\b", winlogbeat.split("var names")[1].split(".forEach")[0]))
        self.assertEqual(set(KINDS), ids - {"1000", "6010", "6011"})  # in this log these have no Event ID
        for event_id, kind in KINDS.items():
            for category in kind.get("category", []):
                self.assertLessEqual(set(kind["type"]), ECS_TYPES[category], event_id)
            self.assertTrue(kind.get("category") or kind["type"] in (["error"], ["info"]), event_id)

    def test_the_readme_says_what_becomes_of_every_name(self):
        self.assertEqual(re.findall(r"^\| `(\w+)` \|", README, re.M), list(make_samples.JSON_LINE))

    def test_every_sample_line_has_the_values_of_the_log_in_order(self):
        names = list(make_samples.JSON_LINE)
        for name in "basic-lines", "detection-traffic", "odd-lines":
            for text, line in sample(name):
                if line:
                    self.assertEqual(list(line)[:len(names)], names, text[:200])
                    self.assertEqual([type(line[n]) for n in names], [type(make_samples.JSON_LINE[n]) for n in names], text[:200])
                    self.assertEqual((list(line)[len(names)], type(line["data"])), ("data", dict), text[:200])
                    self.assertEqual(bool(line["data"]), 8001 <= line["event_id"] <= 8004, text[:200])

    def test_the_log_and_the_windows_events_have_the_same_values(self):
        for xml, log in ("basic-events", "basic-lines"), ("detection-traffic", "detection-traffic"):
            wanted = [item for item in windows_values(xml) if item[0] not in (1000, 5002)]  # the log has these in other words
            for event_id, values in wanted:
                if event_id == 8004:  # a heartbeat is only in the log that it is about
                    values[:2] = [values[0].replace("Windows Event Log", "JSON log"), "json"]
            lines = [line for _, line in sample(log) if line["event_id"] not in (0, 5001)]
            self.assertEqual([(line["event_id"], windows_form(line)) for line in lines], wanted)
            for line in lines:
                if line["event_id"] == 2003:
                    self.assertEqual(line["message"], "LOGIN-ERROR: " + line["reason"])

    def test_the_document_of_an_upload(self):
        """elastic_json.document() says what the check in Elasticsearch must find. Here is one in full."""
        [text] = [text for text, line in sample("basic-lines") if line["event_id"] == 3002]
        path = "C:\\ftp\\alice\\outbound\\invoices-2026-11.csv"
        self.assertEqual(elastic_json.document(text, KINDS), {
            "@timestamp": "2026-11-29T14:00:35.000Z", "event.kind": "event", "event.module": "bpftpserver", "event.dataset": "bpftpserver.log",
            "event.action": "UL_Done", "event.code": "3002", "event.category": ["file"], "event.type": ["creation"], "event.outcome": "success",
            "event.duration": 497000000, "log.level": "info", "message": json.loads(text)["message"],
            "user.name": "alice", "user.group.name": "Sales", "related.user": ["alice"],
            "source.address": "198.51.100.23", "source.ip": "198.51.100.23", "source.port": 50006, "related.ip": ["198.51.100.23"],
            "network.protocol": "ftps", "network.bytes": 482113, "source.bytes": 482113,
            "file.path": path, "file.directory": "C:\\ftp\\alice\\outbound", "file.name": "invoices-2026-11.csv", "file.extension": "csv",
            "bpftpserver.category": "file", "bpftpserver.result": "success", "bpftpserver.session": "[000006]",
            "bpftpserver.logged_in": True, "bpftpserver.anonymous": False})

    def test_the_values_that_only_some_events_have(self):
        found = {line["event_id"]: elastic_json.document(text, KINDS) for text, line in sample("basic-lines")}
        start = "bpftpserver.data."
        data = {code: {name.replace(start, ""): value for name, value in found[code].items() if name.startswith(start)} for code in found}
        self.assertEqual({code for code, values in data.items() if values}, {8001, 8002, 8003, 8004})
        self.assertEqual(data[8001], {
            "admin_user": "EXAMPLE\\administrator", "machine": "FTP01", "origin": "local console", "program": "console", "page": "Groups",
            "account": "R&D", "setting": "HomeDir", "change": "added", "old_value": "(none)", "new_value": '"C:\\ftp\\r&d"'})
        self.assertEqual(data[8002], {"output": "syslog", "state": "failed", "written": 8230, "waiting": 12, "dropped": 0,
                                      "lost": 0, "duration_seconds": 64})
        self.assertEqual(data[8004], {"output": "json", "state": "working", "written": 1234, "waiting": 0, "dropped": 0, "version": "2027.0.0.1"})
        names = "event.action", "log.level", "event.outcome", "event.reason", "message"
        self.assertEqual([[str(found[code].get(name)).split(": ")[0] for name in names] for code in (8002, 8003, 8004)], [
            ["LOG_OUTPUT_FAILED", "warning", "failure", "connection refused", "ERROR"],
            ["LOG_OUTPUT_RECOVERED", "info", "success", "connection refused", "INFO"],
            ["LOG_HEARTBEAT", "info", "None", "None", "INFO"]])

    def test_the_file_of_a_folder_change_and_of_a_rename(self):
        found = {line["event_id"]: elastic_json.document(text, KINDS) for text, line in sample("basic-lines")}
        parts = {code: {name: value for name, value in found[code].items() if "path" in name or name.startswith("file.")} for code in (3024, 3022)}
        self.assertEqual(parts[3024], {"file.path": "C:\\ftp\\alice\\outbound\\", "file.directory": "C:\\ftp\\alice",
                                       "file.name": "outbound", "file.type": "dir"})
        self.assertEqual(parts[3022], {"file.path": "C:\\ftp\\alice\\inbound\\archive\\orders.xml", "file.directory": "C:\\ftp\\alice\\inbound\\archive",
                                       "file.name": "orders.xml", "file.extension": "xml",
                                       "bpftpserver.path": "C:\\ftp\\alice\\inbound\\orders & prices.xml",
                                       "bpftpserver.target_path": "C:\\ftp\\alice\\inbound\\archive\\orders.xml"})


if __name__ == "__main__":
    unittest.main()
