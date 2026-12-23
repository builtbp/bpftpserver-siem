"""The Splunk side of the recipe test for the JSON Lines log.

    python splunk_json.py check FOLDER    compare Splunk with the logs in FOLDER

"check" works out the fields of every line and the rows of every search from the logs, so it passes only
when Splunk returns exactly those. The names are those of the Windows events, so splunk.py does most of it.
"""
import collections
import json
import re
import sys

import splunk
from elastic import Event
from elastic_json import lines_of, moment

LINES = "index=bpftpserver sourcetype=bpftpserver:json "
README = (splunk.REPO / "splunk/json-log/README.md").read_text(encoding="utf-8")
COMMAND = re.compile(r'\{"time":"[^"]*","action":"FTPClient_Protocol_')  # the add-on leaves these out
NO_NUMBER = 1  # for lines without an Event ID: no event has this one
# Fields that the Windows events do not have, or have for some events only, and the name in the log.
MORE = {"bpftp_log_action": "action", "bpftp_category": "category", "bpftp_level": "level", "bpftp_result": "result",
        "bpftp_protocol": "protocol", "bpftp_logged_in": "logged_in", "bpftp_anonymous": "anonymous", "bpftp_group": "group",
        "bpftp_client_port": "client_port", "bpftp_client_host": "client_host", "bpftp_command": "command",
        "bpftp_duration_ms": "duration_ms", "bpftp_reason": "reason"}


def known_values(line):
    """The values of a line that the server knows, as text, and those in "data". A hidden value is "hash:" and its hash."""
    data = line["data"]
    for name in [name for name in data if name.endswith("_hash")]:
        (line if name[:-5] in line else data)[name[:-5]] = "hash:" + data.pop(name)
    return [{name: "true" if value is True else str(value) for name, value in values.items()
             if value is not False and value not in ("", -1, data) and (name, value) not in (("client_port", 0), ("event_id", 0))}
            for values in (line, data)]


def event(text, computer):
    """A line in the form that elastic.py gives a Windows event, so both use the same expected values, and its fields."""
    line, data = known_values(json.loads(text))
    number = int(line.get("event_id", NO_NUMBER))
    if number in splunk.MESSAGES:
        values = {"Message": line["message"]}
    elif number == 8001:
        names = {"admin_user": "User", "machine": "Machine", "origin": "Origin", "program": "Program", "page": "Page",
                 "change": "Action", "old_value": "OldValue", "new_value": "NewValue"}
        values = {names[name]: value for name, value in data.items() if name in names}
        values["Setting"] = "/".join(data[name] for name in ("account", "setting") if name in data)
    elif 8002 <= number <= 8005:
        values = {name.title().replace("_", ""): value for name, value in data.items()}
        values["Detail"] = line["message"]
    elif number in splunk.ALERTS:
        names = {"user": "User", "client_ip": "ClientIP", "message": "Detail", "count": "Count", "minutes": "Minutes", "total_bytes": "Bytes",
                 "since_last": "SinceLast", "held_alerts": "HeldAlerts"}
        values = {names[name]: value for name, value in {**line, **data}.items() if name in names}
    else:
        names = {"user": "User", "client_ip": "ClientIP", "session": "SessionID", "message": "Detail", "bytes": "Bytes", "result": "Result"}
        if number == 2003:
            names.update(protocol="Protocol", auth_method="Method")
        values = {names[name]: value for name, value in line.items() if name in names}
        if "path" in line:
            values["Path"] = " -> ".join(line[name] for name in ("path", "target_path") if name in line)
    found = Event(text, moment(line["time"]), number, True, values, computer)

    fields = splunk.fields(found)
    if number == 2003:  # in Windows the whole text of the event is the reason
        fields.update(bpftp_reason=None, reason=line.get("reason"))
    if number == NO_NUMBER:
        fields["bpftp_event_id"] = None
    if fields["action"] == "unknown" and line.get("result") in ("success", "failure"):
        fields["action"] = line["result"]
    fields.update({field: line[name] for field, name in MORE.items() if name in line})
    fields.update({"bpftp_" + name: data.get(name) for name in ("api_user", "api_from", "banned_address", "banned_by")})
    return found, {name: value for name, value in fields.items() if value is not None}


def compare(page, source, readme, texts, command, event):
    """Compares Splunk with the lines of a log: "source" is the search for all of them, and "event" the function that reads one."""
    report = splunk.Report()
    sent = [text for text in texts if not command.match(text)]
    splunk.arrived(len(sent), source)
    rows = splunk.run(source + "| table " + splunk.COLUMNS)[1]
    left, right = collections.Counter(sent), collections.Counter(row["_raw"] for row in rows)
    report("Splunk has every line once, without the commands", left == right,
           "%d lines in the log, %d without the commands, %d in Splunk" % (len(texts), len(sent), len(rows)))
    for name, texts in ("not in Splunk", left - right), ("not in the log", right - left):
        for text in list(texts.elements())[:3]:
            print("      %s: %s" % (name, text[:300]))

    found = {row["_raw"]: row for row in rows}
    events, broken = {}, set()
    for text in sent:
        try:
            events[text] = event(text, rows[0]["host"])
        except (ValueError, KeyError, TypeError):  # not a line of the log, or only a part of one
            broken.add(text)
    report("a line that cannot be read is no event", bool(broken)
           and not any("bpftp_event_id" in found.get(text, {}) for text in broken), "%d lines" % len(broken))
    report.values(found, {text: (line.time, fields) for text, (line, fields) in events.items()})
    wrong = {(row["host"], events[text][0].computer) for text, row in found.items() if text in events and row["host"] != events[text][0].computer}
    report("every event has its host", not wrong, str(wrong or ""))
    lines = [events[text][0] for text in sent if text in events]  # the log can have the same line twice
    report.searches([line for line in lines if line.id != NO_NUMBER])

    # The three searches on the page itself.
    actions, no_number, unread = re.findall("`(%s[^`]*)`" % re.escape(source), readme)
    kinds = collections.Counter(events[text][1]["bpftp_log_action"] for text in sent if text in events)
    report.rows(page + "/README.md, the kinds of events", splunk.table(actions), [(name, str(count)) for name, count in kinds.items()])
    report.rows(page + "/README.md, events without an Event ID", splunk.table(no_number + " | table _raw"),
                [(line.record,) for line in lines if line.id == NO_NUMBER])
    report.rows(page + "/README.md, lines that cannot be read", splunk.table(unread + " | table _raw"), [(text,) for text in broken])
    return report.end()


def check(folder):
    return compare("json-log", LINES, README, lines_of(folder, "*.jsonl"), COMMAND, event)


if __name__ == "__main__":
    command, target = sys.argv[1:]
    sys.exit(check(target) if command == "check" else __doc__)
