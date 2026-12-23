"""The Elasticsearch side of the recipe test.

    python elastic.py keys FOLDER       create the two API keys with the requests in elastic/README.md
    python elastic.py commands FILE     write the commands of step 5 in elastic/README.md to FILE
    python elastic.py wait FOLDER       wait until every event saved by list_events.ps1 has arrived
    python elastic.py check FOLDER      compare Elasticsearch with the Windows log saved by list_events.ps1

"check" works out the expected rows of every search from the Windows log, so a search passes only
when it returns exactly those rows. ES_PASSWORD and ES_CA_FILE come from install_elastic.ps1.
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
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

REPO = pathlib.Path(__file__).resolve().parents[2]
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
Event = collections.namedtuple("Event", "record time id named values computer", defaults=[None])
LATER = {8001: "User Machine Origin Program Page Setting Action OldValue NewValue".split(),
         **dict.fromkeys((8002, 8003, 8004, 8005), "Detail Output State Written Waiting Dropped Lost DurationSeconds Reason Version".split()),
         **dict.fromkeys(range(8011, 8019), "User ClientIP Detail Count Minutes Bytes SinceLast HeldAlerts".split())}


class Report:
    """Prints one line for each check, and counts those that failed."""
    failed = 0

    def __call__(self, name, good, detail=""):
        print("%s  %s%s" % ("PASS" if good else "FAIL", name, ": " + detail if detail else ""))
        self.failed += not good

    def end(self):
        print("%d checks failed" % self.failed if self.failed else "Every check passed")
        return 1 if self.failed else 0


def call(method, path, body=None, key=None):
    context = ssl.create_default_context(cafile=os.environ["ES_CA_FILE"])
    sign_in = base64.b64encode((key or "elastic:" + os.environ["ES_PASSWORD"]).encode()).decode()
    request = urllib.request.Request("https://localhost:9200" + path, method=method,
                                     data=None if body is None else (body if isinstance(body, str) else json.dumps(body)).encode("utf-8"),
                                     headers={"Authorization": ("ApiKey " if key else "Basic ") + sign_in,
                                              "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, context=context, timeout=60) as reply:
            return json.load(reply)
    except urllib.error.HTTPError as error:
        raise SystemExit("%s %s: %s %s" % (method, path, error.code, error.read().decode("utf-8", "replace")[:600]))


def readme_block(language, text, readme="elastic/README.md"):
    """The code block in this README that contains this text."""
    blocks = re.findall(r"^```%s$(.*?)^```$" % language, (REPO / readme).read_text(encoding="utf-8"), re.M | re.S)
    blocks = [b for b in blocks if text in b]
    assert len(blocks) == 1, "%d %s blocks with %r in %s" % (len(blocks), language, text, readme)
    return blocks[0].strip()


def check_rights(key, index):
    """The READMEs say what the key that stays on the FTP server can do."""
    wanted = {"create_doc": True, "read": False, "index": False, "delete": False, "delete_index": False}
    question = {"index": [{"names": [index], "privileges": list(wanted)}]}
    found = call("POST", "/_security/user/_has_privileges", question, key)["index"][index]
    print("The key that stays on the FTP server:", found)
    if found != wanted:
        raise SystemExit("the README says this key can add events, but not read, change or delete them")


def make_keys(folder):
    for name, text in ("ES_API_KEY", "winlogbeat-setup"), ("second.key", "winlogbeat-bpftpserver"):
        first, body = readme_block("json", text).split("\n", 1)
        method, path = first.split()
        answer = call(method, path, json.loads(body))
        key = answer["id"] + ":" + answer["api_key"]
        (pathlib.Path(folder) / name).write_text(key, encoding="ascii", newline="")
    check_rights(key, "winlogbeat-test")


def write_commands(file):
    """Step 5 in order. It stops at the first command that fails, and reads the second key from a file."""
    lines = []
    for text in "setup --index-management", "keystore add ES_API_KEY --force", "Start-Service":
        lines += readme_block("powershell", text).splitlines()
    for number, line in enumerate(lines):
        if line.endswith(" --force"):
            line = 'cmd /c "%s --stdin < C:\\recipe\\keystore\\second.key"' % line
        lines[number] = line
    write_script(file, lines)


def write_script(file, lines):
    lines = [line + ("; if ($LASTEXITCODE) { exit 1 }" if "beat.exe" in line else "") for line in lines]
    pathlib.Path(file).write_text("\n".join(lines) + "\n", encoding="ascii", newline="\r\n")
    print("\n".join(lines))


# What Windows has ------------------------------------------------------------------------------

def contract(folder):
    """Value names per Event ID: the ones the installer registered, and those that came later."""
    return {**LATER, **{e["id"]: e["names"] for e in json.loads((folder / "registered.json").read_text(encoding="utf-8-sig"))}}


def windows_events(folder, names):
    events = []
    for line in (folder / "events.xml").read_text(encoding="utf-8-sig").splitlines():
        system, data = ET.fromstring(line).find(NS + "System"), ET.fromstring(line).findall(NS + "EventData/" + NS + "Data")
        number = int(system.find(NS + "EventID").text)
        stamp = system.find(NS + "TimeCreated").get("SystemTime")[:23]
        when = datetime.datetime.fromisoformat(stamp.rstrip("Z")).replace(tzinfo=datetime.timezone.utc)
        values = {name: item.text for name, item in zip(names[number], data) if item.text}
        assert all(item.get("Name") in (None, name) for name, item in zip(names[number], data)), "Event ID %d" % number
        events.append(Event(system.find(NS + "EventRecordID").text, when, number, data[0].get("Name") is not None, values,
                            system.find(NS + "Computer").text))
    return events


# What each search should return ------------------------------------------------------------------

def period(when, minutes):
    return when.replace(minute=when.minute - when.minute % minutes, second=0, microsecond=0)


def groups(events, minutes, limit, *fields):
    found = collections.Counter((period(e.time, minutes),) + tuple(e.values.get(f) for f in fields) for e in events)
    return [(count,) + key for key, count in found.items() if count >= limit]


def lower_case(event):
    """A failed login has the name as the client typed it. "Admin" and "admin" count as one account."""
    return event._replace(values={name: value.lower() if name == "User" else value for name, value in event.values.items()})


def expected(events):
    by_id = collections.defaultdict(list)
    for event in events:
        by_id[event.id].append(event)

    def rows(ids, *fields):
        return [(e.time,) + tuple(str(e.id) if f == "id" else e.values.get(f) for f in fields) for i in ids for e in by_id[i]]

    logins = [lower_case(e) for e in by_id[2003] if e.values.get("Method") != "publickey"]
    accounts = collections.defaultdict(set)
    for e in logins:
        accounts[period(e.time, 10), e.values.get("ClientIP")] |= {e.values["User"]} if "User" in e.values else set()
    sizes, count = collections.Counter(), collections.Counter()
    for e in by_id[3012] + by_id[3013]:
        sizes[e.values.get("User")] += int(e.values.get("Bytes", 0))
        count[e.values.get("User")] += 1
    brute = groups(logins, 5, 10, "ClientIP", "User")
    spray = [(len(users),) + key for key, users in accounts.items() if len(users) >= 5]
    deletes, downloads = groups(by_id[3021], 10, 50, "User"), groups(by_id[3012], 10, 100, "User")
    banned = [row for row in rows([4015], "Detail") if "[+" not in row[1]]
    limited, secure = rows([5002], "Message"), rows([6001, 6002], "id", "ClientIP", "Detail")
    heartbeats = collections.defaultdict(list)
    for e in by_id[8004]:
        heartbeats[e.computer].append(e.time)
    searches = {
        "Event IDs": [(len(e), str(i)) for i, e in by_id.items() if e],
        "Address added": banned,
        "Repeated failed": brute,
        "Password spray": spray,
        "Mass delete": deletes,
        "Mass download": downloads,
        "More than 1 GB": [(size, count[user], user) for user, size in sizes.items() if size > 1024 ** 3],
        "FTPS or SFTP": secure,
        "Running in limited": limited,
        "Admin changes": rows([8001], "User", "Origin", "Setting", "Action", "OldValue", "NewValue"),
        "A log output stopped": rows([8002, 8003, 8005], "id", "Output", "Lost", "Detail"),
        "Security alerts": rows(range(8011, 8019), "id", "User", "ClientIP", "Detail"),
        "Servers without": [(max(times), computer) for computer, times in heartbeats.items()],
    }
    stopped = [e for e in by_id[8002] + by_id[8003] + by_id[8005] if "No record was lost" not in e.values["Detail"]]
    # The Sigma queries, in file order. Those without a limit return whole documents, so only their number is compared.
    detections = [len(banned), brute, spray, len(limited), len(stopped), deletes, downloads, len(secure)]
    return searches, detections


def panels(events):
    """What each panel of the dashboard should show."""
    def number(chosen, *fields):
        found = collections.Counter(tuple(e.values.get(f) for f in fields) for e in chosen)
        return [(count,) + key for key, count in found.items()]

    failed = [lower_case(e) for e in events if e.id == 2003]
    sizes = collections.Counter()
    for e in events:
        if e.id in (3012, 3013):
            sizes[e.values.get("User")] += int(e.values.get("Bytes", 0))
    return {
        "Events from the server": [(len(events),)],
        "Failed logins": [(len(failed),)],
        "Events by ID": [(count, str(i)) for i, count in collections.Counter(e.id for e in events).items()],
        "Failed logins by address and account": number(failed, "ClientIP", "User"),
        "Password spray: 5 or more accounts in 10 minutes": [(users, address, start) for users, start, address in expected(events)[0]["Password spray"]],
        "Bytes downloaded by account": [(sizes[user], count, user) for count, user in number([e for e in events if e.id in (3012, 3013)], "User")],
        "Deleted files": number([e for e in events if e.id == 3021], "User", "Path"),
    }


# What Elasticsearch has --------------------------------------------------------------------------

def search(text, times):
    text = "\n".join(line for line in text.splitlines() if not line.startswith("//"))
    answer = call("POST", "/_query", {"query": text, "filter": {"range": {"@timestamp": times}}})

    def value(column, item):
        if column["type"] == "date" and item:
            return datetime.datetime.fromisoformat(item).astimezone(datetime.timezone.utc)
        return item
    return [tuple(value(c, v) for c, v in zip(answer["columns"], row)) for row in answer["values"]]


def same_rows(report, name, got, wanted):
    got, wanted = sorted(got, key=str), sorted(wanted, key=str)
    report(name, bool(wanted) and got == wanted, "%d rows" % len(got))
    if got != wanted:
        print("      expected %s\n      got      %s" % (wanted[:5], got[:5]))


def compare(report, folder, searches, detections, times):
    """Runs every search in searches.esql and detections.esql in this folder."""
    parts = [p for p in re.split(r"\n\s*\n", (folder / "searches.esql").read_text(encoding="utf-8")) if "\nFROM " in "\n" + p]
    assert len(parts) == len(searches), "every search in searches.esql needs its expected rows here"
    for part in parts:
        title = part.splitlines()[0].lstrip("/ ")
        wanted = next(rows for start, rows in searches.items() if title.startswith(start))
        if "NOW()" in part:  # as if it was run a little before the 15 minutes are over, and then after
            first = min(when for when, _ in wanted)
            early, part = [part.replace("NOW()", '"%s"::datetime' % (first + datetime.timedelta(minutes=m)).isoformat().replace("+00:00", "Z"))
                           for m in (14, 60 * 24)]
            report(title + ", before that", not search(early, times))
        same_rows(report, title, search(part, times), wanted)

    queries = re.findall(r"^from .*?(?=^from |^//|\Z)", (folder / "detections.esql").read_text(encoding="utf-8"), re.M | re.S)
    assert len(queries) == len(detections), "every query in detections.esql needs its expected rows here"
    for query, wanted in zip(queries, detections):
        got = search(query, times)
        good = len(got) == wanted if isinstance(wanted, int) else sorted(got, key=str) == sorted(wanted, key=str)
        number = wanted if isinstance(wanted, int) else len(wanted)
        report("detections.esql, Event ID %s" % "/".join(re.findall(r'"(\d{4})"', query)), good and number > 0, "%d rows" % len(got))


def compare_dashboard(report, wanted, times):
    """Runs the search of every panel of the dashboard."""
    saved = [json.loads(line) for line in (REPO / "elastic/dashboard/bpftpserver.ndjson").read_text(encoding="utf-8").splitlines()]
    (board,) = [item["attributes"] for item in saved if item.get("type") == "dashboard"]
    found = {panel["embeddableConfig"]["title"]: panel["embeddableConfig"]["attributes"]["state"] for panel in json.loads(board["panelsJSON"])}
    assert set(found) == set(wanted), "every panel of the dashboard needs its expected rows here"
    for title, state in found.items():
        layers = [layer["query"] for source in state["datasourceStates"].values() for layer in source.get("layers", {}).values()]
        assert layers == [state["query"]], title  # Kibana keeps the search in two places
        same_rows(report, "dashboard, " + title, search(state["query"]["esql"], times), wanted[title])


def documents(wanted):
    """Every document of our provider, once all of them have arrived."""
    end = time.monotonic() + 180
    while True:
        call("POST", "/winlogbeat-*/_refresh")
        found = call("POST", "/winlogbeat-*/_search", {
            "size": 10000, "query": {"term": {"winlog.provider_name": "BulletProof FTP Server"}},
            "_source": ["winlog.record_id", "winlog.event_data", "event.code"]})["hits"]["hits"]
        if len(found) >= wanted or time.monotonic() > end:
            return [hit["_source"] for hit in found]
        time.sleep(3)


def check(folder):
    folder, report = pathlib.Path(folder), Report()
    names = contract(folder)
    events = windows_events(folder, names)
    config = (REPO / "elastic/winlogbeat/winlogbeat.yml").read_text(encoding="utf-8")
    lists = {name: json.loads(text) for name, text in re.findall(r"var (\w+) = (\[.*?\]);", config)}
    listed = {int(i): lists.get(n) or json.loads(n) for i, n in re.findall(r'"(\d+)": (\[[^\]]*\]|\w+)', config)}
    listed.update(dict.fromkeys(json.loads(re.search(r"(\[[\d,\s]+\])\.forEach", config).group(1)), lists["activity"]))
    wrong = sorted(i for i, n in names.items() if listed.get(i) != n)
    report("the names in winlogbeat.yml are the ones Windows has", not wrong, "%d Event IDs%s" % (len(names), ", wrong: %s" % wrong if wrong else ""))

    unnamed = collections.Counter(e.id for e in events if not e.named)
    named = collections.Counter(e.id for e in events if e.named)
    both = sorted(set(unnamed) & set(named))
    report("the log holds events without names and with names", bool(both),
           "%d without, %d with; Event IDs that have both: %s" % (sum(unnamed.values()), sum(named.values()), both))

    # traffic.py uses the names a%20b.txt and bell<07>name. The path in an event is the one on the server's disk.
    shown = {e.values.get("User", "") for e in events} | {e.values.get("Path", "").split("\\")[-1] for e in events}
    odd = sorted(name for name in shown if name.startswith(("a%", "bell")))
    report("Windows has a%20b.txt with a space after the %, and a control character as text",
           odd == ["a% 20b.txt", "bell\\x07name"], ", ".join(odd))

    found = documents(len(events))
    report("every event arrived once", sorted(str(d["winlog"]["record_id"]) for d in found) == sorted(e.record for e in events),
           "%d in Windows, %d in Elasticsearch" % (len(events), len(found)))
    by_record = {str(d["winlog"]["record_id"]): d for d in found}
    differ = [e for e in events if e.record in by_record and by_record[e.record]["winlog"].get("event_data", {}) != e.values]
    for e in differ[:3]:
        print("      Event ID %d: Windows %s, Elasticsearch %s" % (e.id, e.values, by_record[e.record]["winlog"].get("event_data")))
    report("every value has its name and is unchanged", not differ, "%d events differ" % len(differ) if differ else "")

    times = {"gte": "now-1d", "lte": "now+60d"}
    compare(report, REPO / "elastic/esql", *expected(events), times)
    compare_dashboard(report, panels(events), times)
    return report.end()


if __name__ == "__main__":
    command, target = sys.argv[1:]
    if command == "keys":
        make_keys(target)
    elif command == "commands":
        write_commands(target)
    elif command == "wait":
        wanted = len((pathlib.Path(target) / "events.xml").read_text(encoding="utf-8-sig").splitlines())
        arrived = len(documents(wanted))
        print("%d events in Windows, %d in Elasticsearch" % (wanted, arrived))
        sys.exit(arrived != wanted)
    elif command == "check":
        sys.exit(check(target))
    else:
        sys.exit(__doc__)
