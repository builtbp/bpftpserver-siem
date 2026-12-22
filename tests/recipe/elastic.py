"""The Elasticsearch side of the recipe test.

    python elastic.py key FILE          create the API key with the request in elastic/README.md
    python elastic.py commands FILE     write the "test and start" commands in elastic/README.md to FILE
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
Event = collections.namedtuple("Event", "record time id named values")


def call(method, path, body=None):
    context = ssl.create_default_context(cafile=os.environ["ES_CA_FILE"])
    sign_in = base64.b64encode(("elastic:" + os.environ["ES_PASSWORD"]).encode()).decode()
    request = urllib.request.Request("https://localhost:9200" + path, method=method,
                                     data=None if body is None else json.dumps(body).encode("utf-8"),
                                     headers={"Authorization": "Basic " + sign_in, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, context=context, timeout=60) as reply:
            return json.load(reply)
    except urllib.error.HTTPError as error:
        raise SystemExit("%s %s: %s %s" % (method, path, error.code, error.read().decode("utf-8", "replace")[:600]))


def readme_block(language, text):
    """The code block in elastic/README.md that contains this text."""
    readme = (REPO / "elastic/README.md").read_text(encoding="utf-8")
    blocks = [b for b in re.findall(r"^```%s$(.*?)^```$" % language, readme, re.M | re.S) if text in b]
    assert len(blocks) == 1, "%d %s blocks with %r in elastic/README.md" % (len(blocks), language, text)
    return blocks[0].strip()


def make_key(file):
    first, body = readme_block("json", "/_security/api_key").split("\n", 1)
    method, path = first.split()
    answer = call(method, path, json.loads(body))
    pathlib.Path(file).write_text(answer["id"] + ":" + answer["api_key"], encoding="ascii", newline="")
    print("API key made with the request in elastic/README.md")


# What Windows has ------------------------------------------------------------------------------

def contract(folder):
    """Value names per Event ID: the ones the installer registered, and those of 8001."""
    names = {e["id"]: e["names"] for e in json.loads((folder / "registered.json").read_text(encoding="utf-8-sig"))}
    names.setdefault(8001, "User Machine Origin Program Page Setting Action OldValue NewValue".split())
    return names


def windows_events(folder, names):
    events = []
    for line in (folder / "events.xml").read_text(encoding="utf-8-sig").splitlines():
        system, data = ET.fromstring(line).find(NS + "System"), ET.fromstring(line).findall(NS + "EventData/" + NS + "Data")
        number = int(system.find(NS + "EventID").text)
        stamp = system.find(NS + "TimeCreated").get("SystemTime")[:23]
        when = datetime.datetime.fromisoformat(stamp.rstrip("Z")).replace(tzinfo=datetime.timezone.utc)
        values = {name: item.text for name, item in zip(names[number], data) if item.text}
        assert all(item.get("Name") in (None, name) for name, item in zip(names[number], data)), "Event ID %d" % number
        events.append(Event(system.find(NS + "EventRecordID").text, when, number, data[0].get("Name") is not None, values))
    return events


# What each search should return ------------------------------------------------------------------

def period(when, minutes):
    return when.replace(minute=when.minute - when.minute % minutes, second=0, microsecond=0)


def groups(events, minutes, limit, *fields):
    found = collections.Counter((period(e.time, minutes),) + tuple(e.values.get(f) for f in fields) for e in events)
    return [(count,) + key for key, count in found.items() if count >= limit]


def expected(events):
    by_id = collections.defaultdict(list)
    for event in events:
        by_id[event.id].append(event)

    def rows(ids, *fields):
        return [(e.time,) + tuple(str(e.id) if f == "id" else e.values.get(f) for f in fields) for i in ids for e in by_id[i]]

    accounts = collections.defaultdict(set)
    for e in by_id[2003]:
        accounts[period(e.time, 10), e.values.get("ClientIP")] |= {e.values["User"]} if "User" in e.values else set()
    sizes, count = collections.Counter(), collections.Counter()
    for e in by_id[3012] + by_id[3013]:
        sizes[e.values.get("User")] += int(e.values.get("Bytes", 0))
        count[e.values.get("User")] += 1
    brute = groups(by_id[2003], 5, 10, "ClientIP", "User")
    spray = [(len(users),) + key for key, users in accounts.items() if len(users) >= 5]
    deletes, downloads = groups(by_id[3021], 10, 50, "User"), groups(by_id[3012], 10, 100, "User")
    banned, limited, secure = rows([4015], "Detail"), rows([5002], "Message"), rows([6001, 6002], "id", "ClientIP", "Detail")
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
    }
    # The Sigma queries, in file order. Those without a limit return whole documents, so only their number is compared.
    detections = [len(banned), brute, spray, len(limited), deletes, downloads, len(secure)]
    return searches, detections


# What Elasticsearch has --------------------------------------------------------------------------

def search(text):
    text = "\n".join(line for line in text.splitlines() if not line.startswith("//"))
    answer = call("POST", "/_query", {"query": text, "filter": {"range": {"@timestamp": {"gte": "now-1d", "lte": "now+60d"}}}})

    def value(column, item):
        if column["type"] == "date" and item:
            return datetime.datetime.fromisoformat(item.rstrip("Z")).replace(tzinfo=datetime.timezone.utc)
        return item
    return [tuple(value(c, v) for c, v in zip(answer["columns"], row)) for row in answer["values"]]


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
    folder, failed = pathlib.Path(folder), []

    def report(name, good, detail=""):
        print("%s  %s%s" % ("PASS" if good else "FAIL", name, "" if not detail else ": " + detail))
        if not good:
            failed.append(name)

    names = contract(folder)
    events = windows_events(folder, names)
    config = (REPO / "elastic/winlogbeat/winlogbeat.yml").read_text(encoding="utf-8")
    listed = {int(i): json.loads(n) for i, n in re.findall(r'"(\d+)": (\[[^\]]*\])', config)}
    others = json.loads(re.search(r"var others = (\[.*?\]);", config).group(1))
    wrong = sorted(i for i, n in names.items() if listed.get(i, others) != n)
    report("the names in winlogbeat.yml are the ones Windows has", not wrong, "%d Event IDs%s" % (len(names), ", wrong: %s" % wrong if wrong else ""))

    unnamed = collections.Counter(e.id for e in events if not e.named)
    named = collections.Counter(e.id for e in events if e.named)
    both = sorted(set(unnamed) & set(named))
    report("the log holds events without names and with names", bool(both),
           "%d without, %d with; Event IDs that have both: %s" % (sum(unnamed.values()), sum(named.values()), both))

    found = documents(len(events))
    report("every event arrived once", sorted(str(d["winlog"]["record_id"]) for d in found) == sorted(e.record for e in events),
           "%d in Windows, %d in Elasticsearch" % (len(events), len(found)))
    by_record = {str(d["winlog"]["record_id"]): d for d in found}
    differ = [e for e in events if e.record in by_record and by_record[e.record]["winlog"].get("event_data", {}) != e.values]
    for e in differ[:3]:
        print("      Event ID %d: Windows %s, Elasticsearch %s" % (e.id, e.values, by_record[e.record]["winlog"].get("event_data")))
    report("every value has its name and is unchanged", not differ, "%d events differ" % len(differ) if differ else "")

    searches, detections = expected(events)
    text = (REPO / "elastic/esql/searches.esql").read_text(encoding="utf-8")
    parts = [p for p in re.split(r"\n\s*\n", text) if "\nFROM " in "\n" + p]
    assert len(parts) == len(searches), "every search in searches.esql needs its expected rows here"
    for part in parts:
        title = part.splitlines()[0].lstrip("/ ")
        wanted = next(rows for start, rows in searches.items() if title.startswith(start))
        got = search(part)
        report(title, bool(wanted) and sorted(got, key=str) == sorted(wanted, key=str), "%d rows" % len(got))
        if sorted(got, key=str) != sorted(wanted, key=str):
            print("      expected %s\n      got      %s" % (sorted(wanted, key=str)[:5], sorted(got, key=str)[:5]))

    text = (REPO / "elastic/esql/detections.esql").read_text(encoding="utf-8")
    queries = re.findall(r"^from .*?(?=^from |^//|\Z)", text, re.M | re.S)
    assert len(queries) == len(detections), "every query in detections.esql needs its expected rows here"
    for query, wanted in zip(queries, detections):
        got = search(query)
        good = len(got) == wanted if isinstance(wanted, int) else sorted(got, key=str) == sorted(wanted, key=str)
        number = wanted if isinstance(wanted, int) else len(wanted)
        report("detections.esql, Event ID %s" % "/".join(re.findall(r'"(\d{4})"', query)), good and number > 0, "%d rows" % len(got))

    print("%d checks failed" % len(failed) if failed else "Every check passed")
    return 1 if failed else 0


if __name__ == "__main__":
    command, target = sys.argv[1:]
    if command == "key":
        make_key(target)
    elif command == "commands":
        pathlib.Path(target).write_text(readme_block("powershell", "Start-Service"), encoding="ascii", newline="\r\n")
    elif command == "wait":
        wanted = len((pathlib.Path(target) / "events.xml").read_text(encoding="utf-8-sig").splitlines())
        arrived = len(documents(wanted))
        print("%d events in Windows, %d in Elasticsearch" % (wanted, arrived))
        sys.exit(arrived != wanted)
    elif command == "check":
        sys.exit(check(target))
    else:
        sys.exit(__doc__)
