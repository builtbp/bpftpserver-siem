"""Check the searches for alerts in country-and-hours.spl and country-and-hours.esql, without Splunk and Elasticsearch.

They must have the same settings in both, and in the rules for Microsoft Sentinel. The "Splunk recipe" and "Elastic recipe"
checks run them, and compare them with what tests/recipe/alerts.py works out. So its answers are checked here too.

Needs PyYAML, and on Windows also tzdata. Run: python3 -m unittest discover -s tests
"""

import datetime
import pathlib
import re
import sys
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests" / "recipe"))
import alerts  # noqa: E402

SPLUNK, WINLOGBEAT, JSON_LOG = ((ROOT / name).read_text(encoding="utf-8") for name in (
    "splunk/searches/country-and-hours.spl", "elastic/esql/country-and-hours.esql", "elastic/json-log/country-and-hours.esql"))
COUNTRY, HOURS = (yaml.safe_load((ROOT / "sentinel/analytics-rules" / name).read_text(encoding="utf-8"))
                  for name in ("BPFTPNewCountry.yaml", "BPFTPAdminChangeOutsideHours.yaml"))
NAMES = {"logs-bpftpserver.log-*": "winlogbeat-*", "event.code ==": 'winlog.provider_name == "BulletProof FTP Server" AND event.code ==',
         "host.name": "winlog.computer_name", "source.ip": "winlog.event_data.ClientIP", "user.name": "winlog.event_data.User"}


def text_of(rule, name):
    """What a rule for Sentinel has for "let name = "."""
    return re.search(r"let %s = (.*);" % name, rule["query"]).group(1)


class Settings(unittest.TestCase):
    def test_elastic_has_the_same_searches_for_windows_events_and_for_the_json_log(self):
        text = re.sub(r"bpftpserver\.data\.(\w)", lambda name: "winlog.event_data." + name[1].upper(), JSON_LOG)
        for old, new in NAMES.items():
            text = text.replace(old, new)
        searches = [[line for line in both.splitlines() if not line.startswith("// They need")] for both in (text, WINLOGBEAT)]
        self.assertEqual(*searches)

    def test_splunk_and_elastic_have_the_settings_of_the_rules_for_sentinel(self):
        shared = "IN (%s)" % ", ".join('"%s"' % name for name in re.findall(r"'(.*?)'", text_of(COUNTRY, "Shared")))
        start, end = (re.search(r"[\d:]+", text_of(HOURS, name)).group() for name in ("Start", "End"))
        days = "".join(re.findall(r"\d", text_of(HOURS, "Days")))
        for search in SPLUNK, WINLOGBEAT, JSON_LOG:
            self.assertIn(shared, search)
            self.assertIn('start="%s", end="%s", days="%s"' % (start, end, days), search.replace(" = ", "="))

    def test_the_searches_and_the_readmes_have_the_schedule_of_the_rules_for_sentinel(self):
        self.assertEqual((COUNTRY["queryFrequency"], COUNTRY["queryPeriod"], HOURS["queryFrequency"], HOURS["queryPeriod"]), ("1h", "14d", "5m", "1d"))
        self.assertEqual(re.findall(r'earliest=-\w+|"-\w+"', SPLUNK), ["earliest=-14d", '"-1m"', '"-61m"', "earliest=-24h", '"-6m"', '"-1m"'])
        splunk, elastic = ((ROOT / name / "README.md").read_text(encoding="utf-8") for name in ("splunk", "elastic"))
        for words in "**Run every hour**", "`*/5 * * * *`", "`-61m`", "`-6m`":
            self.assertIn(words, splunk)
        # Kibana gives a search the events of this time only: the 14 days before the last day, and the last day.
        self.assertIn("| **Set the time window** | 15 days | 1 day |", elastic)
        self.assertIn("| **Rule schedule** | Every 1 hour | Every 5 minutes |", elastic)


class WhatTheRecipeTestExpects(unittest.TestCase):
    def test_new_countries(self):
        now = datetime.datetime(2026, 12, 14, 12, tzinfo=alerts.UTC)
        logins = alerts.make_logins("a", "b", "c", "d", now)
        found = alerts.new_countries(logins, {name: name.upper() for name in "abcd"}, lambda e: e.when)
        one, two = alerts.SERVERS
        self.assertEqual(sorted((round((now - when) / alerts.HOUR, 1), *row) for when, rows in found.items() for row in rows), [
            (-0.2, one, "niaj", "B"), (0.0, one, "peggy", "C"), (0.0, one, "rupert", "C"), (0.2, one, "dan", "C"), (0.3, one, "carol", "A"),
            (0.4, one, "alice", "C"), (1.0, one, "peggy", "B"), (1.0, one, "rupert", "B"),
            (1.2, one, "dan", "B"), (1.5, one, "frank", "B"), (1.5, one, "grace", "B"), (1.5, two, "alice", "A"),
            (2.0, one, "alice", "B"), (3.0, one, "olivia", "B"), (30.0, one, "example\\erin", "D"), (40.0, one, "bob", "B"), (100.0, one, "heidi", "A")])

    def test_working_hours(self):
        office, night, whole_days = ("08:00", "18:00", "12345"), ("22:00", "06:00", "12345"), ("08:00", "08:00", "15")
        for when, hours, expected in (
                ("2026-12-14T07:59:59.999-05:00", office, True), ("2026-12-14T08:00:00-05:00", office, False),  # a Monday
                ("2026-12-14T17:59:59.999-05:00", office, False), ("2026-12-14T18:00:00-05:00", office, True),
                ("2026-12-12T12:00:00-05:00", office, True), ("2026-12-13T12:00:00-05:00", office, True),
                ("2026-03-06T12:30:00+00:00", office, True), ("2026-03-09T12:30:00+00:00", office, False),  # summer time began in between
                ("2026-12-14T03:00:00-05:00", night, True), ("2026-12-14T22:00:00-05:00", night, False),
                ("2026-12-19T05:59:00-05:00", night, False), ("2026-12-19T06:00:00-05:00", night, True), ("2026-12-19T23:00:00-05:00", night, True),
                ("2026-12-14T07:59:00-05:00", whole_days, True), ("2026-12-15T07:59:00-05:00", whole_days, False), ("2026-12-15T08:00:00-05:00", whole_days, True)):
            with self.subTest(when=when, hours=hours):
                self.assertEqual(alerts.outside(datetime.datetime.fromisoformat(when), "America/New_York", *hours), expected)


if __name__ == "__main__":
    unittest.main()
