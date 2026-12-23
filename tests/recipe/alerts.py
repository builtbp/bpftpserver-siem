"""The recipe test for the two searches for alerts, in country-and-hours.spl and country-and-hours.esql.

    python alerts.py splunk [HOST PORT FINGERPRINT]
    python alerts.py elastic [HOST PORT FINGERPRINT]

It makes up logins and admin changes, and sends them to this syslog collector. Without a collector it puts them
into Splunk or Elasticsearch itself, in the form that Windows events have there. Then it runs both searches as if
it was started at different times, and compares the rows with those that it works out in its own way.
It asks the product for addresses in different countries, so none are written here.
"""
import collections
import datetime
import itertools
import json
import math
import re
import sys
import time
import urllib.parse
import zoneinfo

import elastic
import send_syslog
import splunk
from elastic import REPO

sys.path.append(str(REPO / "tools"))
import make_samples  # noqa: E402

UTC = datetime.timezone.utc
MINUTE, HOUR, DAY = datetime.timedelta(minutes=1), datetime.timedelta(hours=1), datetime.timedelta(days=1)
SERVERS = "alerts1.example.com", "alerts2.example.com"
SHARED = "anonymous", "ftp"
Login = collections.namedtuple("Login", "session server user address when arrived")
Change = collections.namedtuple("Change", "server user when page setting")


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
    def login(hours, user, address, server=0, late=0):
        when = now - hours * HOUR
        return SERVERS[server], user, address, when, when + late * HOUR

    return [Login("[%06d]" % number, *values) for number, values in enumerate([
        login(72, "alice", a), login(2, "Alice", b), login(1.9, "alice", b), login(1.8, "alice", a), login(0.5, "alice", b), login(0.4, "alice", c),
        login(48, "alice", c, server=1), login(1.5, "alice", a, server=1),  # new on this server
        login(48, "bob", a), login(40, "bob", b), login(1.5, "bob", b),  # new once
        login(1.6, "carol", c), login(0.3, "carol", a),  # the first login of an account is not new
        login(1.3, "dan", a), login(1.2, "dan", b), login(0.2, "dan", c),  # two countries in the first hour
        login(48, "EXAMPLE\\erin", a), login(30, "example\\ERIN", d, late=28.5),  # arrives a day late
        login(50, "olivia", a, late=48.5), login(3, "olivia", b),  # the first one arrives after the second
        login(20 * 24, "frank", a), login(1.5, "frank", b), login(14.5 * 24, "grace", a), login(1.5, "grace", b),  # no login for 14 days
        login(16 * 24, "heidi", b), login(100, "heidi", a), login(1.4, "heidi", b),  # b was more than 14 days ago
        login(48, "niaj", a), login(-0.2, "niaj", b, late=-1),  # the clock of the server is ahead
        # When one of Splunk's runs ends and the next one begins, and half a minute before that.
        login(48, "peggy", a), login(61 / 60, "peggy", b), login(1 / 60, "peggy", c),
        login(48, "rupert", a), login(61.5 / 60, "rupert", b), login(1.5 / 60, "rupert", c),
        # Shared accounts, and addresses without a country.
        login(48, "anonymous", a), login(1.5, "Anonymous", b), login(48, "FTP", a), login(0.1, "ftp", c),
        login(48, "ivan", "192.168.1.5"), login(1.5, "ivan", a), login(48, "judy", a), login(1.5, "judy", "203.0.113.9"),
        login(48, "hidden", "hash:" + 32 * "0"), login(1.5, "hidden", a),
    ], 1)]


def new_countries(logins, countries, turn):
    """{turn: {(server, account, country)}}: goes through the logins like somebody who keeps a list of the countries of each account.
    "turn" gives the place of a login in that order. Logins with the same turn are compared with those of the turns before."""
    known, found = collections.defaultdict(set), collections.defaultdict(set)
    for now, together in itertools.groupby(sorted(logins, key=turn), turn):
        together = {(e.server, e.user.lower(), countries.get(e.address)) for e in together if e.user.lower() not in SHARED}
        together = {row for row in together if row[2]}
        found[now] = {row for row in together if known[row[:2]] and row[2] not in known[row[:2]]}
        for server, account, country in together:
            known[server, account].add(country)
    return found


def country_rows(logins, countries, new, others):
    """[(first login, server, account, country, countries of the account, addresses, logins)] for these new countries.
    With "others" the new countries of the account are left out of the list."""
    rows = []
    for server, account, country in new:
        own = [e for e in logins if (e.server, e.user.lower()) == (server, account) and countries.get(e.address)]
        there = [e for e in own if countries[e.address] == country]
        known = {countries[e.address] for e in own if not (others and (server, account, countries[e.address]) in new)}
        rows.append((min(e.when for e in there), server, account, country, sorted(known), sorted({e.address for e in there}), len(there)))
    return sorted(rows)


# Admin changes outside working hours -------------------------------------------------------------

ZONES = "America/New_York", "Europe/Berlin", "Asia/Kolkata", "UTC"
HOURS = (("08:00", "18:00", "12345"), ("22:00", "06:00", "12345"), ("08:00", "08:00", "15"), ("07:30", "16:15", "0123456"),
         ("18:00", "02:00", "56"), ("00:00", "24:00", "12345"))


def make_changes():
    """A change every quarter of an hour, and one just before it, also on the days when the clocks change. And a few by one account."""
    changes = []
    for day in "2026-03-07", "2026-03-28", "2026-10-24", "2026-10-31", "2026-12-14":
        for quarter in range(4 * 24 * 4):
            when = datetime.datetime.fromisoformat(day + "T00:00:00+00:00") + quarter * HOUR / 4
            for moment in when - datetime.timedelta(milliseconds=1), when:
                changes.append(Change(SERVERS[0], "EXAMPLE\\user%04d" % len(changes), moment, "Connections", "FtpServer/Port"))
    night = datetime.datetime(2026, 12, 19, 23, 10, tzinfo=UTC)  # a Saturday in New York, and a Sunday in Berlin
    return changes + [Change(server, "EXAMPLE\\administrator", night + minutes * HOUR / 60, page, setting) for server, minutes, page, setting in (
        (SERVERS[0], 0, "Connections", "FtpServer/Port"), (SERVERS[0], 5, "FTPS", "FTPS/Enabled"), (SERVERS[0], 90, "FTPS", "FTPS/Enabled"),
        (SERVERS[1], 5, "Logging", "LogEventLog/Enabled"))]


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


def change_rows(changes, hour=lambda when: None):
    """[(first change, server, user, changes, pages, settings, origin, program, hour)]. "hour" is for a search that groups by it."""
    groups = collections.defaultdict(list)
    for change in changes:
        groups[change.server, change.user, hour(change.when)].append(change)
    return sorted((min(c.when for c in found), server, user, len(found), sorted({c.page for c in found}), sorted({c.setting for c in found}),
                   "local console", "console", begin) for (server, user, begin), found in groups.items())


# The events --------------------------------------------------------------------------------------

def values(event):
    """(server, time, Event ID, values), with the values in the order of the Windows event."""
    if isinstance(event, Login):
        return event.server, event.when, 2002, [event.user, event.address, event.session, "", "INFO: logged in.", "", "success"]
    return event.server, event.when, 8001, [event.user, "FTP01", "local console", "console", event.page, event.setting, "changed", '"0"', '"1"']


def as_syslog(collector, events):
    """Sends the events to the collector, as the server does."""
    messages = [make_samples.syslog_message(json.loads(make_samples.json_event(when, number, data)), computer=server)
                for server, when, number, data in map(values, events)]
    send_syslog.send(*collector, [message.encode("utf-8") for message in messages])


def as_splunk_forwarder(events):
    """The forwarder tells Splunk the time of each event. This way in has no place for it, so here it is in front of the event."""
    for server in SERVERS:
        lines = ["%s %s\n" % (when.isoformat(timespec="milliseconds"), make_samples.event_xml(1, when, number, data, computer=server))
                 for computer, when, number, data in map(values, events) if computer == server]
        place = {"index": "bpftpserver", "host": server, "source": "XmlWinEventLog:Application", "sourcetype": "XmlWinEventLog"}
        if lines:
            splunk.call("/services/receivers/stream?" + urllib.parse.urlencode(place), "".join(lines).encode("utf-8"))


def as_winlogbeat(events):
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


# The searches ------------------------------------------------------------------------------------

def compare(report, name, wrong, checked):
    """"wrong" has (what was checked, the rows that the test expects, the rows of the search)."""
    report(name, checked and not wrong, "%d of %d are wrong" % (len(wrong), checked) if wrong else "%d checked" % checked)
    for what, wanted, got in wrong[:3]:
        print("      %s\n      expected %s\n      got      %s" % (what, [r for r in wanted if r not in got][:3], [r for r in got if r not in wanted][:3]))


def as_list(value):
    return sorted(value) if isinstance(value, list) else [value]


def replaced(text, old, new):
    assert text.count(old) == 1, "%r is %d times in the search" % (old, text.count(old))
    return text.replace(old, new)


def check_splunk(report, collector):
    """Splunk's searches find what arrived in the hour or the five minutes before the run, and leave the last minute to the next run."""
    country, hours = re.findall(r"^eventtype=.*?(?=^```|\Z)", (REPO / "splunk/searches/country-and-hours.spl").read_text(encoding="utf-8"), re.M | re.S)
    sent = []

    def lookup(addresses):
        return splunk.table('| makeresults | eval address=split("%s", ",") | mvexpand address | iplocation address | table address Country' % ",".join(addresses))

    def set_zone(zone):
        """Splunk works with the time zone of the user who runs a search."""
        splunk.call("/services/authentication/users/admin", {"tz": zone, "output_mode": "json"})

    def store(events):
        """Gives the times between which these events arrived. Splunk knows the time of arrival in whole seconds."""
        begin = math.ceil(time.time()) + 1
        time.sleep(begin - time.time())
        as_syslog(collector, events) if collector else as_splunk_forwarder(events)
        sent.extend(events)
        count = splunk.arrived(len(sent), "index=bpftpserver (host=%s OR host=%s) " % SERVERS)
        assert count == len(sent), "%d of %d events arrived" % (count, len(sent))
        return begin, math.ceil(time.time())

    def rows(text, now):
        """The rows of our servers, when the search is started at this time."""
        return [row for row in splunk.table(replaced(text, "latest=now", "latest=%d" % now).replace("now()", "%d" % now)) if row[1] in SERVERS]

    def moment(text, zone):
        return datetime.datetime.strptime(text, "%m/%d/%Y %H:%M:%S.%f").replace(tzinfo=zoneinfo.ZoneInfo(zone))

    set_zone("UTC")
    countries = find_addresses(lookup)
    latest = datetime.datetime.now(UTC).replace(microsecond=0)
    logins = make_logins(*countries, latest)
    store(logins)
    # Now Splunk has them all. So the search is told when each of them arrives.
    country = replaced(country, "_indextime", "case(%s)" % ", ".join('bpftp_session="%s", %d' % (e.session, e.arrived.timestamp()) for e in logins))
    wrong, alerts, runs = [], [], [latest + n * HOUR for n in range(-75, 3)]
    for now in runs:
        seen = [e for e in logins if now - 14 * DAY <= e.when < now and max(e.when, e.arrived) < now - MINUTE]
        new = new_countries(seen, countries, lambda e: max(e.when, e.arrived) >= now - HOUR - MINUTE)[True]
        wanted = country_rows(seen, countries, new, others=True)
        found = rows(replaced(country, "earliest=-14d ", "earliest=%d " % (now - 14 * DAY).timestamp()), now.timestamp())
        got = sorted((moment(first, "UTC"), server, account, name, as_list(known), as_list(addresses), int(number))
                     for first, server, account, name, known, addresses, number in found)
        alerts += [row[1:4] for row in got]
        if got != wanted:
            wrong.append((now, wanted, got))
    print("      %d alerts: %s" % (len(alerts), ", ".join("%s from %s" % row[1:] for row in alerts)))
    compare(report, "logins from a new country", wrong, len(runs))

    changes, wrong, checked = make_changes(), [], 0
    hours = replaced(hours, "earliest=-24h ", "earliest=0 ")  # the changes are from the whole year
    began, ended = store(changes)
    in_time, too_late = began + 6 * 60, ended + 6 * 60 + 1  # the five minutes of the second run begin after the last event
    assert ended <= began + 5 * 60, "the events took %d seconds" % (ended - began)
    for zone, (start, end, days) in itertools.product(ZONES, HOURS):
        set_zone(zone)
        text = replaced(hours, 'start="08:00", end="18:00", days="12345"', 'start="%s", end="%s", days="%s"' % (start, end, days))

        def shown(row):
            """An hour that comes twice in the autumn has the same name both times, so the names are compared."""
            return (row[0].astimezone(zoneinfo.ZoneInfo(zone)).replace(tzinfo=None, fold=0),) + row[1:]
        for now in (in_time,) if checked else (began + 60, in_time, too_late):
            wanted = change_rows([c for c in changes if outside(c.when, zone, start, end, days)]) if now == in_time else []
            got = [(moment(first, zone), server, user, int(number), as_list(pages), as_list(settings), origins, programs, None)
                   for first, server, user, number, pages, settings, origins, programs in rows(text, now)]
            checked += len(changes)
            if sorted(map(shown, got)) != sorted(map(shown, wanted)):
                wrong.append(("%s, %s to %s on %s, run at %d" % (zone, start, end, days, now), wanted, got))
    set_zone("")
    compare(report, "admin changes outside working hours", wrong, checked)


def check_elastic(report, collector):
    """Kibana remembers what it has reported. So Elasticsearch's searches find everything of the last day, and all events can arrive at once."""
    folder, index, server = ("json-log", "logs-bpftpserver.log-*", "host.name") if collector else ("esql", "winlogbeat-*", "winlog.computer_name")
    text = (REPO / "elastic" / folder / "country-and-hours.esql").read_text(encoding="utf-8")
    country, hours = [part + "\n| LIMIT 10000" for part in re.split(r"\n\s*\n", text.strip()) if "\nFROM " in part]

    def lookup(addresses):
        """The first search with IP_LOCATION makes Elasticsearch download its list of addresses."""
        for _ in range(60):
            rows = elastic.search("ROW address = %s | MV_EXPAND address | IP_LOCATION place = address | KEEP address, place.country_name | LIMIT 1000"
                                  % json.dumps(addresses), {})
            if not any("database_unavailable" in str(found) for _, found in rows):
                return rows
            time.sleep(3)
        raise SystemExit("Elasticsearch has no list of addresses")

    countries = find_addresses(lookup)
    latest = datetime.datetime.now(UTC).replace(microsecond=0)
    logins, changes = make_logins(*countries, latest), make_changes()
    as_syslog(collector, logins + changes) if collector else as_winlogbeat(logins + changes)
    for _ in range(60):
        elastic.call("POST", "/%s/_refresh" % index)
        (count,), = elastic.search('FROM %s | WHERE %s IN ("%s", "%s") | STATS COUNT(*)' % (index, server, *SERVERS), {"gte": "2026-01-01"})
        if count >= len(logins + changes):
            break
        time.sleep(2)
    assert count == len(logins + changes), "%d of %d events arrived" % (count, len(logins + changes))

    wrong, alerts, runs = [], set(), [latest + n * HOUR / 2 for n in range(-16, 64)]
    for now in runs:
        seen = [e for e in logins if now - 15 * DAY <= e.when <= now]
        new = {row for when, found in new_countries(seen, countries, lambda e: e.when).items() if when >= now - DAY for row in found}
        wanted = country_rows(seen, countries, new, others=False)
        rows = elastic.search(replaced(country, "NOW()", '"%s"::datetime' % now.isoformat().replace("+00:00", "Z")),
                              {"gte": (now - 15 * DAY).isoformat(), "lte": now.isoformat()})
        got = sorted(row[:4] + (as_list(row[4]), as_list(row[5]), row[6]) for row in rows if row[1] in SERVERS)
        alerts |= {row[1:4] for row in got}
        if got != wanted:
            wrong.append((now, wanted, got))
    print("      %d alerts: %s" % (len(alerts), ", ".join("%s from %s" % row[1:] for row in sorted(alerts))))
    compare(report, "logins from a new country", wrong, len(runs))

    wrong, checked = [], 0
    for zone, (start, end, days) in itertools.product(ZONES, HOURS):
        text = replaced(replaced(hours, '"America/New_York"', '"%s"' % zone),
                        'start = "08:00", end = "18:00", days = "12345"', 'start = "%s", end = "%s", days = "%s"' % (start, end, days))

        def hour(when):
            local = when.astimezone(zoneinfo.ZoneInfo(zone))
            return when - datetime.timedelta(minutes=local.minute, seconds=local.second, microseconds=local.microsecond)
        wanted = change_rows([c for c in changes if outside(c.when, zone, start, end, days)], hour)
        got = sorted((first, server, user, number, as_list(pages), as_list(settings), origins, programs, begin)
                     for first, server, user, number, pages, settings, origins, programs, begin in
                     elastic.search(text, {"gte": "2026-01-01", "lte": latest.isoformat()}) if server in SERVERS)
        checked += len(changes)
        if got != wanted:
            wrong.append(("%s, %s to %s on %s" % (zone, start, end, days), wanted, got))
    compare(report, "admin changes outside working hours", wrong, checked)


if __name__ == "__main__":
    check = {"splunk": check_splunk, "elastic": check_elastic}.get(sys.argv[1]) if len(sys.argv) in (2, 5) else None
    if not check:
        sys.exit(__doc__)
    report = elastic.Report()
    check(report, sys.argv[2:])
    sys.exit(report.end())
