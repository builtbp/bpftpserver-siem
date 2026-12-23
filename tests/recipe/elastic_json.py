"""The Elasticsearch side of the recipe test for the JSON Lines log.

    python elastic_json.py keys FOLDER      run pipeline.console, and create the API key of the README
    python elastic_json.py commands FILE    write the commands of step 5 in the README to FILE
    python elastic_json.py check FOLDER N   compare Elasticsearch with the logs in FOLDER, once Filebeat
                                            has sent every line N times

"check" works out every document and the rows of every search from the logs, so it passes only when
Elasticsearch has exactly those. document() says the same as the table in elastic/json-log/README.md.
"""
import collections
import datetime
import json
import pathlib
import re
import sys
import time

import elastic
from elastic import REPO, call

FOLDER = REPO / "elastic/json-log"
README = "elastic/json-log/README.md"
STREAM = "logs-bpftpserver.log-default"
# Name in the log -> names in Elasticsearch. A name that is in neither list keeps its name, after "bpftpserver.".
FIELDS = {
    "action": ["event.action"], "level": ["log.level"], "message": ["message"], "reason": ["event.reason"],
    "user": ["user.name", "related.user"], "group": ["user.group.name"], "client_ip": ["source.address"],
    "client_port": ["source.port"], "client_host": ["source.domain"], "bytes": ["network.bytes"],
}
OTHERS = ("time", "event_id", "protocol", "path", "target_path", "duration_ms", "data")  # document() works these out
LISTS = ("related.user", "related.ip")
# Filebeat and the pipeline add these. They are not values of the log. The data stream adds nothing to a
# document: data_stream.type, dataset and namespace are only in its mapping.
ADDED = ("agent.", "ecs.", "host.", "input.", "log.offset", "log.file.", "event.ingested")


def console_request(text):
    """(method, path, body) of a request for Kibana Dev Tools. Kibana makes a JSON string of text in triple quotes."""
    text = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
    first, body = text.split("\n", 1)
    method, path = first.split()
    return method, "/" + path, json.loads(re.sub(r'"""(.*?)"""', lambda m: json.dumps(m.group(1)), body, flags=re.S))


def pipeline():
    return console_request((FOLDER / "pipeline.console").read_text(encoding="utf-8"))


def script_values(name):
    """The parameter with this name, from the script of the pipeline that has it."""
    scripts = [step["script"].get("params", {}) for step in pipeline()[2]["processors"] if "script" in step]
    return next(values[name] for values in scripts if name in values)


def event_kinds():
    """{Event ID: its category and type, and its kind if it is no plain event}"""
    return script_values("events")


def make_key(folder):
    print("pipeline:", call(*pipeline()))
    first, body = elastic.readme_block("json", "filebeat-bpftpserver", README).split("\n", 1)
    method, path = first.split()
    answer = call(method, path, json.loads(body))
    key = answer["id"] + ":" + answer["api_key"]
    (pathlib.Path(folder) / "ES_API_KEY").write_text(key, encoding="ascii", newline="")
    elastic.check_rights(key, STREAM)


# What the log has --------------------------------------------------------------------------------

def known(value):
    return value not in (None, "") and not (type(value) is int and value == -1)


def document(text, kinds):
    """The document that the README promises for one line, as {field: value}."""
    try:
        line = json.loads(text)
        when = line["time"]
    except (ValueError, TypeError, KeyError):
        return {"event.kind": "pipeline_error", "message": text}
    found = {"@timestamp": when, "event.kind": "event", "event.module": "bpftpserver", "event.dataset": "bpftpserver.log"}
    data = line["data"]
    for name in [name for name in data if name.endswith("_hash")]:
        hidden = name[:-5]
        (line if hidden in line else data)[hidden] = "hash:" + data.pop(name)
    line["user"] = data.get("admin_user", line["user"])
    found.update({"bpftpserver.data." + name: value for name, value in data.items()})
    for name, value in line.items():
        if known(value) and (name, value) != ("client_port", 0):
            for field in FIELDS.get(name, ["bpftpserver." + name] if name not in OTHERS else []):
                found[field] = [value] if field in LISTS else value
    code = line["event_id"]
    kind = kinds.get(str(code), {})
    if code:
        found["event.code"] = str(code)
    found.update({"event." + name: kind[name] for name in ("kind", "category", "type") if name in kind})
    if line["result"]:
        found["event.outcome"] = "success" if line["result"] == "success" else "failure"
    if line["protocol"]:
        found["network.protocol"] = line["protocol"].lower()
    address = line["client_ip"].split("%")[0]
    if re.fullmatch(r"[\d.]+|[\da-f:]*:[\da-f:.]+", address):
        found.update({"source.ip": address, "related.ip": [address]})
    if line["bytes"] >= 0:
        found[("source" if line["action"].startswith("UL_") else "destination") + ".bytes"] = line["bytes"]
    if line["duration_ms"] >= 0:
        found["event.duration"] = line["duration_ms"] * 1000000
    path = line["target_path"] if code == 3022 else line["path"]
    if line["target_path"]:
        found.update({"bpftpserver.path": line["path"], "bpftpserver.target_path": line["target_path"]})
    if path:
        folder, _, name = re.match(r"(?s)(.*?)([/\\]?)([^/\\]*)[/\\]?\Z", path).groups()
        dot = re.match(r"(?s).+\.([^.]+)\Z", name)
        parts = {"path": path, "directory": folder, "name": name}
        if kind.get("folder"):
            parts["type"] = "dir"
        elif dot:
            parts["extension"] = dot.group(1)
        found.update({"file." + part: value for part, value in parts.items() if value})
    return found


def flat(value, prefix=""):
    for name, item in value.items():
        if isinstance(item, dict):
            yield from flat(item, prefix + name + ".")
        else:
            yield prefix + name, item


def moment(text):
    return datetime.datetime.fromisoformat(text.rstrip("Z")).replace(tzinfo=datetime.timezone.utc)


def as_event(found, computer):
    """A document in the form that elastic.py gives a Windows event, so both use the same expected rows."""
    names = {"User": "user.name", "ClientIP": "source.address", "Method": "bpftpserver.auth_method", "Bytes": "network.bytes",
             "Detail": "message", "Message": "message", "Output": "bpftpserver.data.output", "Lost": "bpftpserver.data.lost",
             "Page": "bpftpserver.data.page", "Setting": "bpftpserver.data.setting", "Action": "bpftpserver.data.change"}
    return elastic.Event(None, moment(found["@timestamp"]), int(found.get("event.code", 0)), True,
                         {name: found[field] for name, field in names.items() if field in found}, computer)


# What Elasticsearch has --------------------------------------------------------------------------

def lines_sent():
    """How many lines the pipeline has read so far. It also reads a line that Elasticsearch already has."""
    nodes = call("GET", "/_nodes/stats/ingest")["nodes"].values()
    return sum(node["ingest"]["pipelines"].get("bpftpserver", {}).get("count", 0) for node in nodes)


def documents(sent, stored):
    """Every document, once the pipeline has read this many lines and Elasticsearch has stored this many."""
    def found():
        call("POST", "/%s/_refresh?ignore_unavailable=true" % STREAM)
        return call("POST", "/%s/_search?ignore_unavailable=true" % STREAM, {"size": 10000})["hits"]["hits"]
    end = time.monotonic() + 180
    while (lines_sent() < sent or len(found()) < stored) and time.monotonic() < end:
        time.sleep(3)
    time.sleep(5)  # for a line that Filebeat should not send
    return [hit["_source"] for hit in found()]


def lines_of(folder, pattern):
    return [text for log in sorted(pathlib.Path(folder).glob(pattern)) for text in log.read_text(encoding="utf-8").split("\n") if text]


def compare(report, wanted, found, computer, added=ADDED):
    """Compares the documents and the rows of every search with what they should be."""
    report("Elasticsearch has every line once", len(found) == len(wanted), "%d lines" % len(found))
    got = [{name: value for name, value in flat(source) if not name.startswith(added)} for source in found]
    for item in got:
        if item["event.kind"] == "pipeline_error":  # it has no time of its own, and says what was wrong
            del item["@timestamp"], item["error.message"]
    order = lambda item: json.dumps(item, sort_keys=True)  # noqa: E731
    left, right = collections.Counter(map(order, wanted)), collections.Counter(map(order, got))
    report("every value has the name in the README and is unchanged", left == right, "%d lines differ" % sum((left - right).values()) if left != right else "")
    for text in list((left - right).elements())[:3]:
        print("      expected and not there: %s" % text)
    for text in list((right - left).elements())[:3]:
        print("      there and not expected: %s" % text)

    events = [as_event(item, computer) for item in wanted if item["event.kind"] != "pipeline_error"]
    searches, detections = elastic.expected(events)
    actions = collections.Counter((item.get("event.code"), item.get("event.action")) for item in wanted)
    searches["Event IDs"] = [(count,) + key for key, count in actions.items()]
    searches["Admin changes"] = [(e.time,) + tuple(e.values[name] for name in ("User", "Page", "Setting", "Action", "Message"))
                                 for e in events if e.id == 8001]
    searches["Lines that the pipeline"] = [(moment(source["@timestamp"]), source["error"]["message"], source["message"])
                                           for source in found if source["event"]["kind"] == "pipeline_error"]
    print("      the log has %d Event IDs and %d actions" % (len({code for code, _ in actions} - {None}), len({a for _, a in actions} - {None})))
    times = {"gte": min(e.time for e in events).isoformat(), "lte": "now+1d"}
    elastic.compare(report, FOLDER, searches, detections, times)


def check(folder, times_sent):
    report, kinds = elastic.Report(), event_kinds()
    texts = lines_of(folder, "*.jsonl")
    sent = [text for text in texts if '"action":"FTPClient_Protocol_' not in text]
    found, read = documents(len(sent) * times_sent, len(sent)), lines_sent()
    report("Filebeat sent every line %s" % ("once" if times_sent == 1 else "%d times" % times_sent), read == len(sent) * times_sent,
           "%d lines in the log, %d without the commands, %d sent" % (len(texts), len(sent), read))
    compare(report, [document(text, kinds) for text in sent], found, found[0]["host"]["name"])
    return report.end()


if __name__ == "__main__":
    command, target = sys.argv[1:3]
    if command == "keys":
        make_key(target)
    elif command == "commands":
        elastic.write_script(target, elastic.readme_block("powershell", "Start-Service", README).splitlines())
    elif command == "check":
        sys.exit(check(target, int(sys.argv[3])))
    else:
        sys.exit(__doc__)
