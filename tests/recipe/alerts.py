"""The recipe test for the two searches for alerts, in country-and-hours.spl and country-and-hours.esql.

    python alerts.py splunk [syslog|https HOST PORT FINGERPRINT]
    python alerts.py elastic [syslog|https HOST PORT FINGERPRINT]
    python alerts.py splunk|elastic log FILE...

It makes up logins and admin changes, and sends them to this collector: as syslog messages, or over HTTPS and then
each of them twice. Without a collector it puts them into Splunk or Elasticsearch itself, in the form that Windows
events have there. Then it runs both searches as if it was a different time each time, and compares the rows with
those that it works out in its own way.
It asks the product for addresses in different countries, so none are written here.

With "log" it sends nothing, and runs only the search for admin changes. The product already has them from the log of one
server, and these are the files of that log. A name can be a pattern.
"""
import collections
import datetime
import itertools
import json
import pathlib
import re
import sys
import time
import urllib.parse
import zoneinfo

import elastic
import elastic_json
import send_https
import send_syslog
import splunk
import splunk_json
from elastic import REPO

sys.path.append(str(REPO / "tools"))
import make_samples  # noqa: E402

UTC = datetime.timezone.utc
SECOND, HOUR, DAY = datetime.timedelta(seconds=1), datetime.timedelta(hours=1), datetime.timedelta(days=1)
SERVERS = "alerts1.example.com", "alerts2.example.com"
SHARED = "anonymous", "ftp"
Login = collections.namedtuple("Login", "server user address when")
Change = collections.namedtuple("Change", "server user when page setting origin program", defaults=("local console", "console"))


# Logins from a new country -----------------------------------------------------------------------

def find_addresses(lookup):
    """Four addresses in four countries, the last one IPv6. "lookup" gives [(address, country)] for a list of addresses."""
    found = {}
    for candidates, wanted in (["%d.0.0.1" % n for n in range(1, 224)], 3), (["2001:%x00::1" % n for n in range(2, 80)], 4):
        for address, country in sorted(lookup(candidates)):
            if country and country not in found.values() and len(found) < wanted:
                found[address] = country
    assert len(found) == 4, "too few countries: %s" % found
    return found


def make_logins(a, b, c, d, now):
    """Each of the four addresses is in another country."""
    def login(hours, user, address, server=0):
        return Login(SERVERS[server], user, address, now - hours * HOUR)

    return [
        login(72, "alice", a), login(2, "Alice", b), login(1.9, "alice", b), login(1.8, "alice", a), login(0.5, "alice", b), login(0.4, "alice", c),
        login(48, "alice", c, server=1), login(1.5, "alice", a, server=1),  # new on this server
        login(48, "bob", a), login(40, "bob", b), login(1.5, "bob", b),  # new once
        login(1.6, "carol", c), login(0.3, "carol", a),  # the first login of an account is not new
        login(1.3, "dan", a), login(1.2, "dan", b), login(0.2, "dan", c),
        login(48, "EXAMPLE\\erin", a), login(30, "example\\ERIN", d),
        login(20 * 24, "frank", a), login(1.5, "frank", b), login(14.5 * 24, "grace", a), login(1.5, "grace", b),  # no login for 14 days
        login(16 * 24, "heidi", b), login(100, "heidi", a), login(1.4, "heidi", b),  # b was more than 14 days ago
        login(48, "niaj", a), login(-0.2, "niaj", b),  # the clock of the server is ahead
        # Shared accounts, and addresses without a country.
        login(48, "anonymous", a), login(1.5, "Anonymous", b), login(48, "FTP", a), login(0.1, "ftp", c),
        login(48, "ivan", "192.168.1.5"), login(1.5, "ivan", a), login(48, "judy", a), login(1.5, "judy", "203.0.113.9"),
        login(48, "hidden", "hash:" + 32 * "0"), login(1.5, "hidden", a)]


def new_countries(logins, countries):
    """[(time, server, account, country)]: goes through the logins like somebody who keeps a list of the countries of each account."""
    known, found = collections.defaultdict(list), []
    for event in sorted(logins, key=lambda e: e.when):
        account, country = event.user.lower(), countries.get(event.address)
        if country and account not in SHARED:
            own = known[event.server, account]
            if own and country not in own:
                found.append((event.when, event.server, account, country))
            own.append(country)
    return found


def country_rows(logins, countries, now):
    """What the search finds at this time: [(first login, server, account, country, countries of the account, addresses, logins)]."""
    logins, rows = [e for e in logins if now - 15 * DAY < e.when < now], []
    for when, server, account, country in new_countries(logins, countries):
        if when > now - DAY:
            own = [e for e in logins if (e.server, e.user.lower()) == (server, account) and countries.get(e.address)]
            there = [e for e in own if countries[e.address] == country]
            rows.append((when, server, account, country, sorted({countries[e.address] for e in own}), sorted({e.address for e in there}), len(there)))
    return sorted(rows)


# Admin changes outside working hours -------------------------------------------------------------

ZONES = "America/New_York", "Europe/Berlin", "Asia/Kolkata", "UTC"
HOURS = (("08:00", "18:00", "12345"), ("22:00", "06:00", "12345"), ("08:00", "08:00", "15"), ("07:30", "16:15", "0123456"),
         ("18:00", "02:00", "56"), ("00:00", "24:00", "12345"))


def make_changes():
    """A change every quarter of an hour, and one just before it, for a whole week and on the days when the clocks change. And a few by one account."""
    changes = []
    for day in "2026-03-07", "2026-03-28", "2026-10-24", "2026-10-31", "2026-12-14", "2026-12-18":  # four days from each
        for quarter in range(4 * 24 * 4):
            when = datetime.datetime.fromisoformat(day + "T00:00:00+00:00") + quarter * HOUR / 4
            for moment in when - datetime.timedelta(milliseconds=1), when:
                changes.append(Change(SERVERS[0], "EXAMPLE\\user%04d" % len(changes), moment, "Connections", "FtpServer/Port"))
    night = datetime.datetime(2026, 12, 19, 23, 10, tzinfo=UTC)  # a Saturday in New York, and a Sunday in Berlin
    return changes + [Change(server, "EXAMPLE\\administrator", night + minutes * HOUR / 60, page, setting) for server, minutes, page, setting in (
        (SERVERS[0], 0, "Connections", "FtpServer/Port"), (SERVERS[0], 5, "FTPS", "FTPS/Enabled"), (SERVERS[0], 90, "FTPS", "FTPS/Enabled"),
        (SERVERS[1], 5, "Logging", "LogEventLog/Enabled"))]


def changes_in(texts, server, name_of):
    """The admin changes in these lines of a server's log. name_of() gives the name of the setting, as the product has it."""
    found = []
    for text in texts:
        if '"event_id":8001,' in text:
            line, data = splunk_json.known_values(json.loads(text))
            found.append(Change(server, data["admin_user"], elastic_json.moment(line["time"]), data["page"], name_of(data), data["origin"], data["program"]))
    return found


def outside(when, zone, start, end, days):
    """Looks for a working day that began on this day or the day before, and has not ended."""
    def clock(text):
        return datetime.timedelta(hours=int(text[:2]), minutes=int(text[3:]))

    local = when.astimezone(zoneinfo.ZoneInfo(zone)).replace(tzinfo=None)
    for back in 0, 1:
        day = datetime.datetime.combine(local.date(), datetime.time()) - back * DAY
        begin, stop = day + clock(start), day + clock(end)
        if stop <= begin:
            stop += DAY
        if str(day.isoweekday() % 7) in days and begin <= local < stop:
            return False
    return True


def change_rows(changes, zone, *hours):
    """What the search finds: [(first change, server, user, changes, pages, settings, origins, programs, hour)]."""
    groups = collections.defaultdict(list)
    for change in changes:
        if outside(change.when, zone, *hours):
            local = change.when.astimezone(zoneinfo.ZoneInfo(zone))
            hour = change.when - datetime.timedelta(minutes=local.minute, seconds=local.second, microseconds=local.microsecond)
            groups[change.server, change.user, hour].append(change)
    return sorted((min(c.when for c in found), server, user, len(found),
                   *(sorted({getattr(c, name) for c in found}) for name in ("page", "setting", "origin", "program")), hour)
                  for (server, user, hour), found in groups.items())


# The events --------------------------------------------------------------------------------------

def values(event):
    """(server, time, Event ID, values), with the values in the order of the Windows event."""
    if isinstance(event, Login):
        return event.server, event.when, 2002, [event.user, event.address, "[000001]", "", "INFO: logged in.", "", "success"]
    return event.server, event.when, 8001, [event.user, "FTP01", event.origin, event.program, event.page, event.setting, "changed", '"0"', '"1"']


def as_syslog(collector, events):
    """Sends the events to the collector, as the server does."""
    messages = [make_samples.syslog_message(json.loads(make_samples.json_event(when, number, data)), computer=server)
                for server, when, number, data in map(values, events)]
    send_syslog.send(*collector, [message.encode("utf-8") for message in messages])


def over_https(way, collector, events):
    """Sends the events to the collector as the server does when every answer gets lost once."""
    for server in SERVERS:
        lines = [make_samples.json_event(when, number, data) for computer, when, number, data in map(values, events) if computer == server]
        send_https.send(way, *collector, send_https.numbered(lines, server), server)


# The products ------------------------------------------------------------------------------------

def as_list(value):
    return sorted(value) if isinstance(value, list) else [value]


def replaced(text, old, new):
    assert text.count(old) == 1, "%r is %d times in the search" % (old, text.count(old))
    return text.replace(old, new)


class Splunk:
    https_way, https_copies, servers = "splunk", 2, SERVERS

    def __init__(self, collector):
        text = (REPO / "splunk/searches/country-and-hours.spl").read_text(encoding="utf-8")
        self.country, self.hours = re.findall(r"^eventtype=.*?(?=^```|\Z)", text, re.M | re.S)
        self.set_zone("UTC")

    def set_zone(self, zone):
        """Splunk works with the time zone of the user who runs a search."""
        splunk.call("/services/authentication/users/admin", {"tz": zone, "output_mode": "json"})
        self.zone = zone

    def computer(self):
        (name,), = splunk.table("index=bpftpserver | stats count by dest | table dest")
        return name

    @staticmethod
    def setting(data):
        return "/".join(data[name] for name in ("account", "setting") if name in data)

    def lookup(self, addresses):
        return splunk.table('| makeresults | eval address=split("%s", ",") | mvexpand address | iplocation address | table address Country' % ",".join(addresses))

    def put(self, events):
        """The forwarder tells Splunk the time of each event. This way in has no place for it, so here it is in front of the event."""
        for server in SERVERS:
            lines = ["%s %s\n" % (when.isoformat(timespec="milliseconds"), make_samples.event_xml(1, when, number, data, computer=server))
                     for computer, when, number, data in map(values, events) if computer == server]
            place = {"index": "bpftpserver", "host": server, "source": "XmlWinEventLog:Application", "sourcetype": "XmlWinEventLog"}
            splunk.call("/services/receivers/stream?" + urllib.parse.urlencode(place), "".join(lines).encode("utf-8"))

    def arrived(self, wanted):
        return splunk.arrived(wanted, "index=bpftpserver (host=%s OR host=%s) " % SERVERS)

    def run(self, text, earliest, begin, now):
        """The rows of our servers, as if it was this time."""
        text = replaced(text, "earliest=%s latest=now" % earliest, "earliest=%d latest=%d" % (begin, now)).replace("now()", "%d" % now)
        return [row for row in splunk.table(text) if row[1] in self.servers]

    @staticmethod
    def moment(text, offset):
        return datetime.datetime.strptime(text + offset, "%m/%d/%Y %H:%M:%S.%f%z")

    def new_countries(self, now):
        return [(self.moment(first, "+0000"), server, account, country, as_list(countries), as_list(addresses), int(number))
                for first, server, account, country, countries, addresses, number in
                self.run(self.country, "-15d", (now - 15 * DAY).timestamp(), now.timestamp())]

    def changes(self, zone, start, end, days):
        if zone != self.zone:
            self.set_zone(zone)
        text = replaced(self.hours, 'start="08:00", end="18:00", days="12345"', 'start="%s", end="%s", days="%s"' % (start, end, days))
        return [(self.moment(first, hour[-5:]), server, user, int(number), *map(as_list, (pages, settings, origins, programs)),
                 datetime.datetime.strptime(hour, "%Y-%m-%d %H:%M %z"))
                for first, server, user, number, pages, settings, origins, programs, hour in self.run(text, "-24h", 0, time.time())]


class Elastic:
    https_way, https_copies, servers = "filebeat", 1, SERVERS  # the record ID is the ID of the document

    def __init__(self, collector):
        folder, self.index, self.server = ("json-log", "logs-bpftpserver.log-*", "host.name") if collector else ("esql", "winlogbeat-*", "winlog.computer_name")
        text = (REPO / "elastic" / folder / "country-and-hours.esql").read_text(encoding="utf-8")
        self.country, self.hours = [part for part in re.split(r"\n\s*\n", text.strip()) if "\nFROM " in part]

    def computer(self):
        (name,), = elastic.search("FROM %s | STATS BY %s" % (self.index, self.server), {"gte": "2026-01-01"})
        return name

    @staticmethod
    def setting(data):
        return data["setting"]

    def lookup(self, addresses):
        """The first search with IP_LOCATION makes Elasticsearch download its list of addresses."""
        for _ in range(60):
            rows = elastic.search("ROW address = %s | MV_EXPAND address | IP_LOCATION place = address | KEEP address, place.country_name | LIMIT 1000"
                                  % json.dumps(addresses), {})
            if not any("database_unavailable" in str(found) for _, found in rows):
                return rows
            time.sleep(3)
        raise SystemExit("Elasticsearch has no list of addresses")

    def put(self, events):
        """The check in elastic.py shows that Winlogbeat gives real events this form."""
        lines = []
        for server, when, number, data in map(values, events):
            names = make_samples.NAMES.get(number, make_samples.ACTIVITY)
            lines += [{"create": {}}, {
                "@timestamp": when.isoformat(timespec="milliseconds").replace("+00:00", "Z"), "event": {"code": str(number), "provider": "BulletProof FTP Server"},
                "winlog": {"provider_name": "BulletProof FTP Server", "event_id": str(number), "computer_name": server,
                           "event_data": {name: text for name, text in zip(names, data) if text}}}]
        stream = elastic.call("GET", "/_data_stream/winlogbeat-*")["data_streams"][0]["name"]
        answer = elastic.call("POST", "/%s/_bulk" % stream, "".join(json.dumps(line) + "\n" for line in lines))
        assert not answer["errors"], str(answer)[:600]

    def arrived(self, wanted):
        for _ in range(60):
            elastic.call("POST", "/%s/_refresh" % self.index)
            (count,), = elastic.search('FROM %s | WHERE %s IN ("%s", "%s") | STATS COUNT(*)' % (self.index, self.server, *SERVERS), {"gte": "2026-01-01"})
            if count >= wanted:
                break
            time.sleep(2)
        return count

    def new_countries(self, now):
        rows = elastic.search(replaced(self.country, "NOW()", '"%s"::datetime' % now.isoformat().replace("+00:00", "Z")),
                              {"gte": (now - 15 * DAY).isoformat(), "lte": now.isoformat()})
        return [row[:4] + (as_list(row[4]), as_list(row[5]), row[6]) for row in rows if row[1] in SERVERS]

    def changes(self, zone, start, end, days):
        text = replaced(replaced(self.hours, '"America/New_York"', '"%s"' % zone),
                        'start = "08:00", end = "18:00", days = "12345"', 'start = "%s", end = "%s", days = "%s"' % (start, end, days))
        rows = elastic.search(text, {"gte": "2026-01-01", "lte": "now"})
        return [(*row[:4], *map(as_list, row[4:8]), *row[8:]) for row in rows if row[1] in self.servers]


def compare(report, name, wrong, checked):
    """"wrong" has (what was checked, the rows that the test expects, the rows of the search)."""
    report(name, checked and not wrong, "%d of %d are wrong" % (len(wrong), checked) if wrong else "%d checked" % checked)
    for what, wanted, got in wrong[:3]:
        print("      %s\n      expected %s\n      got      %s" % (what, [r for r in wanted if r not in got][:3], [r for r in got if r not in wanted][:3]))


def check_changes(report, product, changes):
    """Runs the second search with many time zones and working hours. "changes" are all that these servers have."""
    wrong, checked, alerts = [], 0, 0
    for zone, hours in itertools.product(ZONES, HOURS):
        wanted, got = change_rows(changes, zone, *hours), sorted(product.changes(zone, *hours))
        checked, alerts = checked + len(changes), alerts + len(got)
        if got != wanted:
            wrong.append(("%s, %s to %s on %s" % (zone, *hours), wanted, got))
    compare(report, "admin changes outside working hours", wrong, checked)
    print("      %d changes, %d alerts" % (len(changes), alerts))


def check_log(report, product, *files):
    """The same with the admin changes of a server's own log."""
    texts = [text for file in map(pathlib.Path, files) for text in elastic_json.lines_of(file.parent, file.name)]
    product.servers = [product.computer()]
    check_changes(report, product, changes_in(texts, product.servers[0], product.setting))


def check(report, product, way=None, *collector):
    countries = find_addresses(product.lookup)
    today = datetime.datetime.now(UTC).replace(microsecond=0)
    logins, changes = make_logins(*countries, today), make_changes()
    if way == "https":
        over_https(product.https_way, collector, logins + changes)
    elif way == "syslog":
        as_syslog(collector, logins + changes)
    else:
        product.put(logins + changes)
    wanted = len(logins + changes) * (product.https_copies if way == "https" else 1)
    count = product.arrived(wanted)
    assert count == wanted, "%d of %d events arrived" % (count, wanted)

    wrong, alerts, runs = [], set(), [today + n * HOUR / 2 + SECOND for n in range(-16, 64)]
    for now in runs:
        wanted, got = country_rows(logins, countries, now), sorted(product.new_countries(now))
        alerts |= {row[1:4] for row in got}
        if got != wanted:
            wrong.append((now, wanted, got))
    print("      %d alerts: %s" % (len(alerts), ", ".join("%s from %s" % row[1:] for row in sorted(alerts))))
    compare(report, "logins from a new country, at %d different times" % len(runs), wrong, len(runs))
    check_changes(report, product, changes)


if __name__ == "__main__":
    name, *more = sys.argv[1:] or [""]
    product, way = {"splunk": Splunk, "elastic": Elastic}.get(name), (more or [None])[0]
    if not product or way and not (len(more) > 1 if way == "log" else len(more) == 4 and way in ("syslog", "https")):
        sys.exit(__doc__)
    report = elastic.Report()
    if way == "log":
        check_log(report, product(way), *more[1:])
    else:
        check(report, product(way), *more)
    sys.exit(report.end())
