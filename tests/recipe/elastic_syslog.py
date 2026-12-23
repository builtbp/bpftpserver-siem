"""The Elasticsearch side of the recipe test for syslog.

    python elastic_syslog.py command TEXT [FOLDER]   print the commands of the README that contain TEXT. Each value that
                                                     "keystore add" asks for comes from a file in FOLDER
    python elastic_syslog.py check FOLDER            compare Elasticsearch with the messages in FOLDER

A message has the values of a line of the JSON Lines log. So "check" makes that line of it, and elastic_json.py
says what Elasticsearch must have.
"""
import datetime
import json
import re
import sys

import elastic
import elastic_json
from elastic import REPO

sys.path.append(str(REPO / "tools"))
from make_samples import JSON_LINE  # noqa: E402

README = "elastic/syslog/README.md"
MESSAGE = re.compile(r'<(\d+)>1 (\S+) (\S+) (\S+) (\S+) (\S+) \[bpftp@67896((?: \w+="(?:\\.|[^"\\\]])*")+)\] (.*)')
VALUE = re.compile(r' (\w+)="((?:\\.|[^"\\\]])*)"')
SEVERITY = {3: "Error", 4: "Warning", 6: "Informational", 7: "Debug"}
# Filebeat and the pipeline add these. They are not values of a message.
ADDED = ("agent.", "ecs.", "input.", "log.source.", "event.ingested")


def command(text, folder=None, readme=README):
    block = elastic.readme_block("bash", text, readme)
    return re.sub(r"(keystore add (\w+))$", lambda found: "%s --stdin < '%s/%s'" % (found.group(1), folder, found.group(2)), block, flags=re.M)


def utc(when):
    """The time of a message in the form that the JSON Lines log has."""
    return datetime.datetime.fromisoformat(when).astimezone(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def sample_lines():
    """The samples of the JSON Lines log that have every value in "data"."""
    return [json.loads(text) for name in ("basic-lines", "security-alerts") for text in elastic_json.lines_of(REPO / "samples/json-log", name + ".jsonl")]


def as_line(element, message, when):
    """The line of the JSON Lines log with these values. The numbers in "data" have the type that the samples of that log show."""
    types = {name: type(value) for line in sample_lines() for name, value in line["data"].items()}
    line = {**JSON_LINE, "logged_in": "", "anonymous": "", "data": {}, "time": when, "message": message}
    for name, value in VALUE.findall(element):
        value = re.sub(r"\\(.)", r"\1", value)
        kind = type(JSON_LINE.get(name)) if name in JSON_LINE else types.get(name, str)
        value = value == "1" if kind is bool else kind(value)
        (line if name in JSON_LINE else line["data"])[name] = value
    return line


def document(text, kinds):
    """The document that the README promises for one message, as {field: value}."""
    found = MESSAGE.fullmatch(text)
    if not found:
        return {"event.kind": "pipeline_error", "message": text}
    priority, when, host, app, process, action, element, message = found.groups()
    priority = int(priority)
    return {**elastic_json.document(json.dumps(as_line(element, message, utc(when))), kinds), "host.name": host, "log.syslog.hostname": host,
            "log.syslog.priority": priority, "log.syslog.facility.code": priority // 8, "log.syslog.facility.name": "local0",
            "log.syslog.severity.code": priority % 8, "log.syslog.severity.name": SEVERITY[priority % 8], "log.syslog.version": "1",
            "log.syslog.appname": app, "log.syslog.procid": process, "log.syslog.msgid": action}


def check(folder):
    report, kinds = elastic.Report(), elastic_json.event_kinds()
    texts = elastic_json.lines_of(folder, "*.log")
    sent = [text for text in texts if '[bpftp@67896 action="FTPClient_Protocol_' not in text]
    wanted = [document(text, kinds) for text in sent]
    found, read = elastic_json.documents(len(sent), len(sent)), elastic_json.lines_sent()
    report("Filebeat sent every message once", read == len(sent),
           "%d messages, %d without the commands, %d sent" % (len(texts), len(sent), read))
    for source in found:
        if source["event"]["kind"] == "pipeline_error":
            source["log"].pop("syslog", None)  # what Filebeat could read of a message that is not whole
    computer, = {item["host.name"] for item in wanted if "host.name" in item}
    elastic_json.compare(report, wanted, found, computer, ADDED)
    return report.end()


if __name__ == "__main__":
    if sys.argv[1:2] == ["command"]:
        print(command(*sys.argv[2:]))
    elif sys.argv[1:2] == ["check"]:
        sys.exit(check(sys.argv[2]))
    else:
        sys.exit(__doc__)
