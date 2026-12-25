"""Check the searches for alerts in country-and-hours.spl and country-and-hours.esql, without Splunk and Elasticsearch.

They must have the same settings in both, and in the rules for Microsoft Sentinel. The "Splunk recipe" and "Elastic recipe"
checks run them, and compare them with what tests/recipe/alerts.py works out. So its answers are checked here too.

Needs PyYAML, and on Windows also tzdata. Run: python3 -m unittest discover -s tests
"""

import contextlib
import datetime
import io
import pathlib
import re
import sys
import tempfile
import unittest
from unittest import mock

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

    def test_the_newest_rows_come_first_and_elasticsearch_gives_more_than_1000(self):
        self.assertEqual(re.findall(r"^\| table (\w+), .*\n\| sort 0 - (\w+)$", SPLUNK, re.M), [("first_login",) * 2, ("first_change",) * 2])
        for text in WINLOGBEAT, JSON_LOG:
            self.assertEqual(re.findall(r"^\| KEEP (\w+), .*\n\| SORT (\w+) DESC\n(.*)$", text, re.M),
                             [("first_login", "first_login", "| LIMIT 10000"), ("first_change", "first_change", "| LIMIT 10000")])

    def test_splunk_and_elastic_have_the_settings_of_the_rules_for_sentinel(self):
        shared = "IN (%s)" % ", ".join('"%s"' % name for name in re.findall(r"'(.*?)'", text_of(COUNTRY, "Shared")))
        start, end = (re.search(r"[\d:]+", text_of(HOURS, name)).group() for name in ("Start", "End"))
        days = "".join(re.findall(r"\d", text_of(HOURS, "Days")))
        for search in SPLUNK, WINLOGBEAT, JSON_LOG:
            self.assertIn(shared, search)
            self.assertIn('start="%s", end="%s", days="%s"' % (start, end, days), search.replace(" = ", "="))

    def test_the_searches_and_the_readmes_have_the_schedule_of_the_rules_for_sentinel(self):
        self.assertEqual((COUNTRY["queryFrequency"], COUNTRY["queryPeriod"], HOURS["queryFrequency"], HOURS["queryPeriod"]), ("1h", "14d", "5m", "1d"))
        # Both read the last day, and for the countries the 14 days before it. Kibana gives a search the events of its time window only.
        self.assertEqual(re.findall(r'earliest=-\w+|"-\w+"', SPLUNK), ["earliest=-15d", '"-24h"', "earliest=-24h"])
        splunk, elastic = ((ROOT / name / "README.md").read_text(encoding="utf-8") for name in ("splunk", "elastic"))
        self.assertIn("| **Set the time window** | 15 days | 1 day |", elastic)
        self.assertIn("| **Rule schedule** | Every 1 hour | Every 5 minutes |", elastic)
        self.assertIn("| **Alert type** | Run every hour | Run on Cron Schedule, `*/5 * * * *` |", splunk)

    def test_an_alert_in_splunk_comes_again_when_one_of_these_fields_is_new(self):
        """A row stays in the results for a day, or for 25 hours when it is about a whole hour. So 2 days are enough."""
        fields = ["`%s`" % ",".join(names.split(", ")) for names in re.findall(r"^\| stats .* by (.*)$", SPLUNK, re.M)]
        self.assertEqual(len(fields), 2)
        readme = (ROOT / "splunk/README.md").read_text(encoding="utf-8")
        self.assertIn("| **Suppress results containing field value** | %s | %s |" % tuple(fields), readme)
        self.assertIn("| **Suppress triggering for** | 2 days | 2 days |", readme)

    def test_an_alert_in_kibana_comes_again_when_one_of_these_columns_is_new(self):
        """Kibana tells alerts apart by the BY columns of the last STATS that are in the result. The other columns can change."""
        for text in WINLOGBEAT, JSON_LOG:
            found = re.findall(r"^\| STATS .* BY (.*)\n(?:\| WHERE .*\n)?\| KEEP (.*)$", text, re.M)
            names = [re.findall(r"(?:^|, )(\w+)(?= = |, |$)", columns) for columns, _ in found]
            self.assertEqual(names, [["server", "account", "country"], ["server", "user", "hour"]])
            for columns, (_, kept) in zip(names, found):
                self.assertLessEqual(set(columns), set(kept.split(", ")))


class WhatTheRecipeTestExpects(unittest.TestCase):
    def test_new_countries(self):
        now = datetime.datetime(2026, 12, 14, 12, tzinfo=alerts.UTC)
        logins, countries = alerts.make_logins("a", "b", "c", "d", now), {name: name.upper() for name in "abcd"}
        one, two = alerts.SERVERS
        self.assertEqual([(round((now - when) / alerts.HOUR, 1), *row) for when, *row in alerts.new_countries(logins, countries)][::-1], [
            (-0.2, one, "niaj", "B"), (0.2, one, "dan", "C"), (0.3, one, "carol", "A"), (0.4, one, "alice", "C"), (1.2, one, "dan", "B"),
            (1.5, one, "grace", "B"), (1.5, one, "frank", "B"), (1.5, two, "alice", "A"), (2.0, one, "alice", "B"),
            (30.0, one, "example\\erin", "D"), (40.0, one, "bob", "B"), (100.0, one, "heidi", "A")])
        # The search sees 15 days. So the only login from A of "frank" is too old, and "heidi" was in B too long ago.
        rows = {row[2]: row for row in alerts.country_rows(logins, countries, now)}
        self.assertEqual(sorted(rows), ["alice", "carol", "dan", "grace", "heidi"])
        self.assertEqual(rows["heidi"], (now - 1.4 * alerts.HOUR, one, "heidi", "B", ["A", "B"], ["b"], 1))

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

    def test_a_log_without_admin_changes_fails(self):
        report = alerts.elastic.Report()
        with contextlib.redirect_stdout(io.StringIO()):
            alerts.check_changes(report, mock.Mock(**{"changes.return_value": []}), [])
        self.assertEqual(report.failed, 1)

    def test_no_time_is_inside_all_the_working_hours_of_the_test(self):
        week = [datetime.datetime(2026, 12, 14, tzinfo=datetime.timezone.utc) + number * datetime.timedelta(minutes=15) for number in range(7 * 96)]
        self.assertTrue(all(any(alerts.outside(when, "UTC", *hours) for hours in alerts.HOURS) for when in week))

    def test_the_admin_changes_of_a_log(self):
        texts = (ROOT / "samples/json-log/basic-lines.jsonl").read_text(encoding="utf-8").split("\n")
        first = datetime.datetime(2026, 11, 29, 14, 2, 27, tzinfo=alerts.UTC)  # a Sunday
        for product, accounts in (alerts.Splunk, ["R&D/HomeDir", "alice/Pass"]), (alerts.Elastic, ["HomeDir", "Pass"]):
            with self.subTest(product):
                changes = alerts.changes_in(texts, "FTP01", product.setting)
                rows = alerts.change_rows(changes, "America/New_York", "08:00", "18:00", "12345")
                self.assertEqual(rows[0], (first, "FTP01", "EXAMPLE\\administrator", 3, ["Connections", "Groups", "User accounts"],
                                           ["FtpServer/Port", *accounts], ["local console", "remote desktop from ADMIN-PC 198.51.100.7"],
                                           ["console"], first.replace(minute=0, second=0)))
                self.assertEqual([row[2:4] + row[7:8] for row in rows[1:]], [("EXAMPLE\\svc-ftp", 1, ["admin API"])])
                self.assertEqual(alerts.change_rows(changes, "America/New_York", "08:00", "18:00", "0"), [])

    def test_the_admin_changes_of_a_log_in_two_files(self):
        """The workflows give a pattern for the files of the installed server. It must not find the file of the admin API."""
        texts = (ROOT / "samples/json-log/basic-lines.jsonl").read_text(encoding="utf-8").splitlines(keepends=True)
        second = [number for number, text in enumerate(texts) if '"event_id":8001,' in text][1]
        with tempfile.TemporaryDirectory() as folder:
            for name, lines in (("001.jsonl", texts[:second]), ("jsonl", texts[second:])):
                (pathlib.Path(folder) / ("bpftpserver." + name)).write_text("".join(lines), encoding="utf-8")
            (pathlib.Path(folder) / "bpftpserver-admin-audit.jsonl").write_text(texts[second], encoding="utf-8")
            for product, workflow in (alerts.Splunk, "splunk-recipe.yml"), (alerts.Elastic, "elastic-recipe.yml"):
                pattern, = re.findall(r'alerts\.py \w+ log "\$\(Split-Path \$env:SETTINGS\)\\(.+)"',
                                      (ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8"))
                with self.subTest(product), mock.patch.object(alerts, "check_changes") as check:
                    alerts.check_log(None, mock.Mock(**{"computer.return_value": "FTP01"}, setting=product.setting), "%s/%s" % (folder, pattern))
                    self.assertEqual(check.call_args.args[2], alerts.changes_in(texts, "FTP01", product.setting))


if __name__ == "__main__":
    unittest.main()
