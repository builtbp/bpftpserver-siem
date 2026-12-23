"""The Splunk side of the recipe test.

    python splunk.py wait FOLDER     wait until every event saved by list_events.ps1 has arrived
    python splunk.py check FOLDER    compare Splunk with the Windows log saved by list_events.ps1

"check" works out the fields of every event and the rows of every search from the Windows log, so it
passes only when Splunk returns exactly those. SPLUNK_PASSWORD comes from install_splunk.ps1.
"""
import base64
import collections
import datetime
import json
import os
import pathlib
import re
import ssl
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

import elastic
from elastic import REPO

EVENTS = "index=bpftpserver eventtype=bpftp_events "
COLUMNS = ("_time _raw host sourcetype bpftp_* action user src session_id object_path file_path file_name bytes reason "
           "authentication_method signature type")
# bpftp_p1 to bpftp_p10 are the values before the add-on names them, and bpftp_computer is for "dest".
ONCE = "| dedup bpftp_record_id keepempty=true "  # the server can send an event again, and only then it has this ID
NOT_COMPARED = re.compile(r"_|host$|sourcetype$|bpftp_(p\d+|computer)$")
MESSAGES = (0, 1000, 5002, 6010, 6011)
ALERTS = set(range(8011, 8019))
CHANGES = {"added": "created", "changed": "modified", "removed": "deleted"}
ACTIONS = {2002: "success", 2003: "failure", 3002: "created", 3003: "failure", 3012: "success", 3013: "failure",
           3021: "deleted", 3022: "modified", 3023: "created"}
FILE_CHANGES = {3002, 3021, 3022, 3023}
EVENT_TYPES = {"bpftp_authentication": {2002, 2003}, "bpftp_file_change": FILE_CHANGES, "bpftp_file_read": {3012},
               "bpftp_admin_change": {8001}, "bpftp_access_denied": set(range(4001, 4017)), "bpftp_security_alert": ALERTS}
TAGS = {"authentication": {2002, 2003}, "change": FILE_CHANGES | {8001}, "endpoint": FILE_CHANGES, "filesystem": FILE_CHANGES,
        "data": {3012}, "access": {3012}, "alert": ALERTS}


def call(path, form=None):
    """Asks Splunk's management port: a POST with a form or with bytes, or else a GET."""
    sign_in = base64.b64encode(("admin:" + os.environ["SPLUNK_PASSWORD"]).encode()).decode()
    data = form if isinstance(form, bytes) else urllib.parse.urlencode(form).encode("ascii") if form else None
    request = urllib.request.Request("https://localhost:8089" + path, data, {"Authorization": "Basic " + sign_in})
    # Splunk made its own certificate when it was installed, on this same machine.
    with urllib.request.urlopen(request, context=ssl._create_unverified_context(), timeout=120) as reply:
        return json.loads(reply.read() or "null")


def run(text):
    """Runs one search over all time. Gives the names of its columns, and its rows as dictionaries."""
    text = re.sub(r"```.*?```", "", text, flags=re.S).strip()
    form = {"search": text if text.startswith("|") else "search " + text, "exec_mode": "oneshot", "output_mode": "json",
            "count": 0, "earliest_time": "0", "latest_time": "+90d"}  # the event of limited mode is from a clock that was set ahead
    answer = call("/services/search/jobs", form)
    problems = [m["text"] for m in answer.get("messages", []) if m["type"] != "INFO"]
    if problems:
        raise SystemExit("%s\n%s" % (text, problems))
    return [f["name"] for f in answer.get("fields", [])], answer["results"]  # no fields when there are no rows


def table(text):
    """The rows of a search, as tuples in the order of its columns."""
    columns, rows = run(text)
    return [tuple(moment(row[c]) if c == "_time" else row.get(c) for c in columns) for row in rows]


def moment(text):
    return datetime.datetime.fromisoformat(text).astimezone(datetime.timezone.utc)


# What the add-on should give ---------------------------------------------------------------------

def fields(event):
    """The fields that splunk/README.md names, worked out from the values of the event in the Windows log."""
    v, number = event.values, event.id
    if number in MESSAGES:
        found = {"bpftp_message": v.get("Message"), "action": "unknown"}
    elif 8001 <= number <= 8005:
        names = {"User": "admin_user", "Action": "change_action", "OldValue": "old_value", "NewValue": "new_value",
                 "DurationSeconds": "duration_seconds"}
        found = {"bpftp_" + names.get(name, name.lower()): text for name, text in v.items()}
        found.update(user=v.get("User"), action=CHANGES.get(v.get("Action"), "unknown"))
    elif number in ALERTS:
        names = {"ClientIP": "client_ip", "Bytes": "total_bytes", "SinceLast": "since_last", "HeldAlerts": "held_alerts"}
        found = {"bpftp_" + names.get(name, name.lower()): text for name, text in v.items()}
        title = re.match("(?:SECURITY ALERT: )?([^:]+):", v["Detail"])[1]
        found.update(user=v.get("User"), src=v.get("ClientIP"), signature=title, type="alert", action="unknown")
    else:
        old, new = v["Path"].split(" -> ") if number == 3022 else (None, v.get("Path"))
        found = {
            "bpftp_user": v.get("User"), "user": v.get("User"), "bpftp_client_ip": v.get("ClientIP"), "src": v.get("ClientIP"),
            "bpftp_session": v.get("SessionID"), "session_id": v.get("SessionID"), "bpftp_path": v.get("Path"),
            "object_path": v.get("Path"), "bpftp_detail": v.get("Detail"), "bpftp_result": v.get("Result"),
            "bpftp_bytes": v.get("Bytes"), "bytes": v.get("Bytes"), "bpftp_protocol": v.get("Protocol"),
            "bpftp_auth_method": v.get("Method"), "authentication_method": v.get("Method")}
        if number == 3022:
            found.update(bpftp_path_from=old, bpftp_path_to=new)
        if number in FILE_CHANGES:
            found.update(file_path=new, file_name=re.split(r"[\\/]", new.rstrip("\\/"))[-1])
        if number == 2003:
            found.update(bpftp_reason=v["Detail"], reason=v["Detail"])
        result = v.get("Result") if v.get("Result") in ("success", "failure") else "unknown"
        found["action"] = "blocked" if 4001 <= number <= 4016 else ACTIONS.get(number, result)
    return {"bpftp_event_id": str(number), **{name: text for name, text in found.items() if text}}


def wanted_rows(events):
    """The rows of the searches under "Everyday searches" in splunk/README.md, and of those behind the dashboard.

    Splunk gives every value as text.
    """
    def rows(chosen, *names):
        return [(e.time,) + tuple({"id": str(e.id), "computer": e.computer}.get(n, e.values.get(n)) for n in names) for e in chosen]

    def of(*ids):
        return [e for e in events if e.id in ids]

    def by(chosen, *names):  # "stats by" leaves out events without the value
        found = collections.defaultdict(list)
        for e in chosen:
            if all(n in e.values for n in names):
                found[tuple(e.values[n] for n in names)].append(e)
        return found.items()

    def several(values):
        values = sorted(set(values))
        return values[0] if len(values) == 1 else values

    def newest(*ids):  # the dashboard's tables show 100 events
        return sorted(of(*ids), key=lambda e: e.time, reverse=True)[:100]

    def accounts_of(found):  # a failed login has the name as the client typed it
        return str(len({e.values["User"].lower() for e in found if "User" in e.values}))

    def minute(when):
        return when.strftime("%Y-%m-%d %H:%M")

    def ctime(when):  # as "convert ctime()" writes it
        return when.strftime("%m/%d/%Y %H:%M:%S.%f")[:-3]

    sizes = [(key[0], sum(int(e.values.get("Bytes", 0)) for e in found), str(len(found))) for key, found in by(of(3012, 3013), "User")]
    failed = [e for e in of(2003) if e.values.get("Method") != "publickey"]
    refused = of(*range(4001, 4007), *range(4010, 4015), 4016)
    accounts = collections.defaultdict(set)
    for (address, user), found in by(failed, "ClientIP", "User"):
        for e in found:
            accounts[elastic.period(e.time, 10), address].add(user.lower())
    dashboard = {
        "tiles": [tuple(str(len(chosen)) for chosen in (of(2002), failed, of(3002), of(3012), refused))],
        "logins": [(str(len(of(2002))), str(len(failed)))],
        "addresses": [key + (str(len(found)), accounts_of(found), several(e.values["Protocol"] for e in found), minute(max(e.time for e in found)))
                      for key, found in by(failed, "ClientIP")],
        "spray": [(minute(start), address, str(len(users))) for (start, address), users in accounts.items() if len(users) >= 5],
        "blocked": [(minute(e.time), "Refused" if e.id != 4015 else "Allowed" if "[+" in e.values["Detail"] else "Banned", e.values.get("Detail"))
                    for e in newest(*range(4010, 4017))],
        "downloads": [(user, str(round(size / 1024 ** 2, 1))) for user, size, files in sorted(sizes, key=lambda row: -row[1])[:10]],
        "files": [(minute(e.time), "Deleted" if e.id == 3021 else "Renamed", e.values.get("User"), e.values.get("Path")) for e in newest(3021, 3022)],
        "admin": [(minute(e.time),) + tuple(e.values.get(n) for n in "User Origin Page Setting Action OldValue NewValue".split())
                  for e in newest(8001)],
        "problems": [(minute(e.time), str(e.id), e.values.get("ClientIP"), e.values.get("Message") or e.values.get("Detail"))
                     for e in newest(5001, 5002, 6001, 6002, 6010, 6011, 7001, 7002, 7003, 8002, 8005, 9001, 9002, 9004)],
    }
    readme = {
        "Failed logins by address": [key + (str(len(found)), accounts_of(found), several(e.values["Protocol"] for e in found))
                                     for key, found in by(of(2003), "ClientIP")],
        "Who logged in": [key + (str(len(found)), ctime(max(e.time for e in found)))
                          for key, found in by(of(2002), "User", "ClientIP")],
        "Bytes downloaded by user": [(user, str(size), files, str(round(size / 1024 ** 2, 1))) for user, size, files in sizes],
        "Everything one connection": rows([e for e in events if e.values.get("SessionID") == "[000006]"], "id", "User", "Path", "Detail"),
        "Deletes and renames": rows(of(3021, 3022), "User", "ClientIP", "id", "Path"),
        "Bans and refused": rows(of(*range(4010, 4017)), "id", "ClientIP", "Detail"),
        "Admin changes": rows(of(8001), "User", "Origin", "Setting", "Action", "OldValue", "NewValue"),
        "One of the server's logs": rows(of(8002, 8003, 8005), "computer", "id", "Output", "Lost", "Detail"),
        "Alerts that the server": rows(of(*ALERTS), "computer", "id", "User", "ClientIP", "Detail"),
        "Servers without": [(name, ctime(max(e.time for e in of(8004) if e.computer == name))) for name in {e.computer for e in of(8004)}],
    }
    return readme, dashboard


# The comparison ----------------------------------------------------------------------------------

def arrived(wanted, events=EVENTS):
    """Waits until a search can read this many events, or for 4 minutes. Gives the number of them.

    count(_raw) reads every event. A plain count can have the newest events half a minute before a search can read them.
    """
    end = time.monotonic() + 240
    while True:
        count = int(table(events + "| stats count(_raw)")[0][0])
        if count >= wanted or time.monotonic() > end:
            return count
        time.sleep(5)


class Report(elastic.Report):
    """Also compares the rows of a search, and the fields of the events."""

    def rows(self, name, got, wanted):
        got, wanted = sorted(got, key=str), sorted(wanted, key=str)
        self(name, bool(wanted) and got == wanted, "%d rows" % len(got))
        if got != wanted:
            print("      expected %s\n      got      %s" % ([r for r in wanted if r not in got][:4], [r for r in got if r not in wanted][:4]))

    def values(self, found, wanted):
        """Compares the time and the fields of each event: a row of Splunk, and (time, fields)."""
        shown = {key: {name: text for name, text in row.items() if not NOT_COMPARED.match(name)} for key, row in found.items()}
        differ = [(fields, shown[key]) for key, (_, fields) in wanted.items() if key in shown and shown[key] != fields]
        for want, got in differ[:3]:
            print("      Event ID %s: %s" % (want.get("bpftp_event_id"), {n: (want.get(n), got.get(n)) for n in {**want, **got} if want.get(n) != got.get(n)}))
        self("every field has its value", not differ, "%d events differ" % len(differ) if differ else "")
        late = [(found[key]["_time"], when) for key, (when, _) in wanted.items() if key in found and moment(found[key]["_time"]) != when]
        self("every event has its time", not late, "%s instead of %s" % late[0] if late else "")

    def searches(self, events):
        """Runs every search of the README, the dashboard and the detections."""
        ids = collections.Counter(e.id for e in events)
        for column, expected in ("eventtype", EVENT_TYPES), ("tag", TAGS):
            got = table(EVENTS + ONCE + "| stats count by %s bpftp_event_id | table %s bpftp_event_id count" % (column, column))
            self.rows(column + "s", [row for row in got if row[0] in expected],
                      [(name, str(i), str(ids[i])) for name, wanted in expected.items() for i in wanted if ids[i]])

        readme = (REPO / "splunk/README.md").read_text(encoding="utf-8")
        wanted, on_dashboard = wanted_rows(events)
        searches = re.findall(r"^``` (.*?) ```\n(.*?)(?=^```|\Z)", re.search(r"^````spl$(.*?)^````$", readme, re.M | re.S).group(1), re.M | re.S)
        assert len(searches) == len(wanted), "every search in splunk/README.md needs its expected rows here"
        for title, text in searches:
            if "now()" in text:  # as if it was run a little before the 15 minutes are over, and then after
                last = max(e.time for e in events if e.id == 8004).timestamp()
                early, text = [text.replace("now()", "%f" % (last + 60 * minutes)) for minutes in (14, 16)]
                self("README.md, %s, before that" % title.split(".")[0], not table(early))
            self.rows("README.md, " + title.split(".")[0], table(text), next(rows for start, rows in wanted.items() if title.startswith(start)))

        # The dashboard as Splunk has it.
        view = call("/servicesNS/nobody/TA-bpftpserver/data/ui/views/bpftpserver?output_mode=json")["entry"][0]["content"]["eai:data"]
        sources = json.loads(ET.fromstring(view).findtext("definition"))["dataSources"].values()
        assert {source["name"] for source in sources} == set(on_dashboard), "every search of the dashboard needs its expected rows here"
        for source in sources:
            name, text = source["name"], source["options"]["query"]
            if name == "logins":  # the time range decides how many columns the chart has, so only the sums are compared
                text += ' | stats sum("Logins") sum("Failed logins")'
            self.rows("dashboard, " + name, table(text), on_dashboard[name])

        # The Sigma queries, in file order. Those without a limit give whole events, so only their number is compared.
        wanted = elastic.expected(events)[1]
        queries = re.findall(r"^eventtype=.*?(?=^eventtype=|^```|\Z)", (REPO / "splunk/searches/detections.spl").read_text(encoding="utf-8"), re.M | re.S)
        assert len(queries) == len(wanted), "every query in detections.spl needs its expected rows here"
        for query, rows in zip(queries, wanted):
            name = "detections.spl, Event ID " + re.search(r"bpftp_event_id(?:=| IN )(\d+|\([\d, ]+\))", query).group(1)
            if isinstance(rows, int):
                got = len(run(query)[1])
                self(name, got == rows > 0, "%d events" % got)
            else:  # (count, time, values) as (time, values, count); "stats by" leaves out events without the value
                self.rows(name, table(query), [row[1:] + (str(row[0]),) for row in rows if None not in row])


def check(folder):
    report, folder = Report(), pathlib.Path(folder)
    events = elastic.windows_events(folder, elastic.contract(folder))
    arrived(len(events))
    rows = run(EVENTS + "| table " + COLUMNS)[1]
    found = {re.search(r"<EventRecordID>(\d+)<", row["_raw"]).group(1): row for row in rows}
    report("every event arrived once", len(rows) == len(found) and set(found) == {e.record for e in events},
           "%d in Windows, %d in Splunk" % (len(events), len(rows)))
    for e in [e for e in events if e.record not in found][:5]:
        print("      not in Splunk: Event ID %d of %s" % (e.id, e.time))
    kinds = collections.Counter(row["sourcetype"] for row in rows)
    report("every event has the add-on's source type", set(kinds) == {"bpftpserver:eventlog"}, str(dict(kinds)))
    report.values(found, {e.record: (e.time, fields(e)) for e in events})
    report.searches(events)
    return report.end()


if __name__ == "__main__":
    command, target = sys.argv[1:]
    if command == "wait":
        wanted = len((pathlib.Path(target) / "events.xml").read_text(encoding="utf-8-sig").splitlines())
        count = arrived(wanted)
        print("%d events in Windows, %d in Splunk" % (wanted, count))
        sys.exit(count != wanted)
    elif command == "check":
        sys.exit(check(target))
    else:
        sys.exit(__doc__)
