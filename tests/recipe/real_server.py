"""Compares what Elasticsearch or Splunk got from the installed server with that server's own JSON Lines log.

    python real_server.py elastic json-log|syslog|https FOLDER
    python real_server.py splunk json-log|https FOLDER

FOLDER has the log, in one file or more. Every line must have arrived once, with every value under the name that the README
gives it. No search runs here: the other checks run them all with the samples, which have every kind of event.
"""
import collections
import json
import os
import pathlib
import re
import sys
import time

import elastic
import elastic_https
import elastic_json
import elastic_syslog
import send_https
import splunk
import splunk_json
from make_samples import syslog_message

COMMAND = '"action":"FTPClient_Protocol_'
# The setting that turns an output on. The server logs its change, and the collector must have everything after that.
SETTING = {"syslog": "LogSyslog/Enabled", "https": "LogShip/Enabled"}
# The events that the server writes for one output only: the heartbeat of each, and the test event of the page Log Shipping.
OWN = ("LOG_HEARTBEAT", "LOG_OUTPUT_TEST")
# When the server ends, syslog ends before the log files do. This line and what comes after it are only in the files.
LAST = "LOG: File-Logging is OFF."
# A syslog message has these two only when there is a client. A line of the log always has them.
NO_CLIENT = {"bpftpserver.logged_in": False, "bpftpserver.anonymous": False}
RECORD_ID = re.compile(r',"record_id":"([^"]+)"\}\Z')


def log_of(folder, way):
    """(the lines of the log, its files). The oldest file is first: the server renames a full one to bpftpserver.001.jsonl, and so on."""
    files = sorted(path.name for path in pathlib.Path(folder).glob("bpftpserver.*jsonl"))
    if way == "json-log" and len(files) < 2:
        sys.exit("the server did not start a new file, so this cannot say whether the collector would have read it")
    return [text for name in files for text in elastic_json.lines_of(folder, name)], files


def wanted_lines(texts, way):
    """(the lines that the collector must have, the time from which on it must have them)"""
    texts = [text for text in texts if COMMAND not in text]
    if way == "json-log":
        return texts, ""
    lines = [(text, json.loads(text)) for text in texts]
    start = max(line["time"] for _, line in lines if line["data"].get("setting") == SETTING[way] and "1" in line["data"]["new_value"])
    lines = lines[:max((number for number, (_, line) in enumerate(lines) if line["message"].endswith(LAST)), default=len(lines))]
    return [text for text, line in lines if line["time"] > start and line["action"] not in OWN and (line["event_id"] or way == "syslog")], start


def arrived(get, number):
    """What get() returns, once that is as much as this, or after three minutes. Then five seconds more, for what should not come."""
    end = time.monotonic() + 180
    while len(get()) < number and time.monotonic() < end:
        time.sleep(3)
    time.sleep(5)
    return get()


def same(report, name, wanted, found):
    """Compares two lists of dictionaries in any order, and says what is different."""
    left, right = [collections.Counter(json.dumps(item, sort_keys=True) for item in items) for items in (wanted, found)]
    report(name, bool(wanted) and left == right, "%d lines in the log, %d arrived" % (len(wanted), len(found)))
    missing, extra = [[json.loads(text) for text in some.elements()] for some in (left - right, right - left)]
    for item in missing[:5]:
        near = next((other for other in extra if all(other.get(key) == item.get(key) for key in ("@timestamp", "event.action"))), None)
        print("      %s" % ({key: (item.get(key), near.get(key)) for key in sorted({**item, **near}) if item.get(key) != near.get(key)}
                           if near else "not there: %s" % item))
    for item in extra[:0 if missing else 5]:
        print("      there and not expected: %s" % item)


def document(way, text, kinds, computer):
    """The document that the README of this way promises for a line of the log."""
    if way == "syslog":
        return elastic_syslog.document(syslog_message(json.loads(text), computer=computer), kinds)
    if way == "https":
        return {**elastic_json.document(elastic_https.as_filebeat_writes(send_https.for_filebeat(text, computer)), kinds), "host.name": computer}
    return elastic_json.document(text, kinds)


def in_elastic(way, texts, start):
    report, kinds = elastic.Report(), elastic_json.event_kinds()

    def documents():
        return [source for source in elastic_json.documents(0, 0)
                if source["@timestamp"] > start and (way == "json-log" or source["event"].get("action") not in OWN)]
    found = arrived(documents, len(texts))
    computers = {source["host"]["name"] for source in found}
    report("they come from one computer", len(computers) == 1, ", ".join(sorted(computers)))
    computer = min(computers, default="")
    added = {"json-log": elastic_json, "syslog": elastic_syslog, "https": elastic_https}[way].ADDED + ("log.syslog.procid", "bpftpserver.record_id")
    rows = [{**NO_CLIENT, **dict(elastic_json.flat(source))} for source in found]
    if way == "https":
        ids = {row["bpftpserver.record_id"] for row in rows}
        report("every event has an ID of its own", len(ids) == len(rows), "%d" % len(ids))
    same(report, "every line of the server is in Elasticsearch once, with the names in the README",
         *([{name: value for name, value in item.items() if not name.startswith(added)} for item in items]
           for items in ([{**NO_CLIENT, **document(way, text, kinds, computer)} for text in texts], rows)))
    return report


def in_splunk(way, texts, start):
    report = splunk.Report()

    def events():
        rows = [(json.loads(row["_raw"]), row) for row in splunk.run(splunk_json.LINES + "| table " + splunk.COLUMNS)[1]]
        return [row for line, row in rows if line["time"] > start and (way == "json-log" or line["action"] not in OWN)]
    rows = arrived(events, len(texts))
    same(report, "every line of the server is in Splunk once", [{"line": text} for text in texts],
         [{"line": RECORD_ID.sub("}", row["_raw"])} for row in rows])
    wanted = {}
    for row in rows:
        event, fields = splunk_json.event(RECORD_ID.sub("}", row["_raw"]), row["host"])
        if way == "https":
            fields["bpftp_record_id"] = RECORD_ID.search(row["_raw"]).group(1)
        wanted[row["_raw"]] = event.time, fields
    if way == "https":
        ids = {fields["bpftp_record_id"] for _, fields in wanted.values()}
        report("every event has an ID of its own", len(ids) == len(rows), "%d" % len(ids))
    report.values({row["_raw"]: row for row in rows}, wanted)
    hosts = {row["host"] for row in rows}
    report("they come from one computer", len(hosts) == 1, ", ".join(sorted(hosts)))
    return report


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] not in ("elastic", "splunk"):
        sys.exit(__doc__)
    where, way, folder = sys.argv[1:]
    log, files = log_of(folder, way)
    for name in "RECIPE_PASSWORD", "HTTPS_SECRET":
        if os.environ.get(name) and any(os.environ[name] in text for text in log):
            sys.exit("the log has the value of " + name)
    texts, start = wanted_lines(log, way)
    numbers = collections.Counter(json.loads(text)["event_id"] for text in texts)
    print("The log is in %d files. It has %d lines for the collector, with these Event IDs: %s"
          % (len(files), len(texts), ", ".join(map(str, sorted(numbers)))))
    sys.exit((in_elastic if where == "elastic" else in_splunk)(way, texts, start).end())
