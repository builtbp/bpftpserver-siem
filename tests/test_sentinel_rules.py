"""Check the Microsoft Sentinel analytics rules against the Sigma rules, and run them offline on a schedule.

The runs are simulated: each one sees the events that a scheduled rule in Microsoft Sentinel would
see at that time. sentinel/analytics-rules/README.md says what was tested in Microsoft Sentinel itself.

Needs PyYAML. Run: python3 -m unittest discover -s tests
"""

import datetime as dt
import json
import math
import pathlib
import random
import re
import sys
import unittest

import yaml

import test_detections

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sentinel" / "tools"))

import build_analytics_rules  # noqa: E402
from kql_lite import INGESTED, Table  # noqa: E402
from offline_workspace import EVENT_COLUMNS, START, arrival, event, hash_of, hide, open_workspace, record, sample_events  # noqa: E402

MINUTE = dt.timedelta(minutes=1)
RULES = {path.stem: yaml.safe_load(path.read_text(encoding="utf-8")) for path in sorted((ROOT / "sentinel" / "analytics-rules").glob("*.yaml"))}
BRUTE_FORCE, SPRAY = RULES["BPFTPBruteForce"], RULES["BPFTPPasswordSpray"]
# Written by hand, because Sigma cannot say what they look for.
HEARTBEAT, COUNTRY, HOURS = RULES["BPFTPHeartbeatMissing"], RULES["BPFTPNewCountry"], RULES["BPFTPAdminChangeOutsideHours"]
BY_HAND = [HEARTBEAT, COUNTRY, HOURS]
FROM_SIGMA = {name: rule for name, rule in RULES.items() if rule not in BY_HAND}


def sigma_rules():
    """{ID: (rule, event IDs)} for the Sigma rules that detect something by themselves."""
    found = {}
    for path in (ROOT / "sigma" / "rules").glob("*.yml"):
        rules = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        ids = {r.get("name"): r["detection"]["selection"]["EventID"] for r in rules if "detection" in r}
        used = [name for r in rules if "correlation" in r for name in r["correlation"]["rules"]]
        for r in rules:
            if "correlation" in r:
                found[r["id"]] = (r, [ids[name] for name in r["correlation"]["rules"]])
            elif r.get("name") not in used:
                selected = r["detection"]["selection"]["EventID"]
                found[r["id"]] = (r, selected if isinstance(selected, list) else [selected])
    return found


def span(text):
    return test_detections.parse_span(text)


def run(rule, rows, first=START, late=5 * MINUTE, more=None):
    """[(time of the run, result), ...] for each run of the rule, until some runs after the last event arrived.

    Microsoft Sentinel runs a query about five minutes after the time it is scheduled for. The query then sees the
    events of the look-back that have arrived by then ("late"), and now() is the scheduled time.
    """
    kinds = [[row for row in rows if (row["Type"] == "Event") == windows] for windows in (True, False)]
    workspace, found, now = open_workspace(kinds[0], records=kinds[1]), [], first
    events = workspace.query("BPFTPEvents")  # Each run would read the same values, so they are read once.
    # Microsoft Sentinel limits the tables, so it goes by the time that Azure stored.
    stored = [(arrival(r["TimeGenerated"], r["IngestionTime"])["TimeGenerated"], r) for r in events.rows]
    last = max(max(r[INGESTED], r["TimeGenerated"]) for r in rows) + (more or 3 * span(rule["queryFrequency"]))
    while now <= last:
        visible = [r for time, r in stored if now - span(rule["queryPeriod"]) <= time <= now and r["IngestionTime"] <= now + late]
        if visible:
            workspace.now = now
            workspace.globals["BPFTPEvents"] = Table(events.columns, visible)
            found += [(now, result) for result in workspace.query(rule["query"]).rows]
        now += span(rule["queryFrequency"])
    return found


def failed_login(when, delay=MINUTE, user="admin", address="203.0.113.50", server="ftp01.example.com"):
    row = event(2003, [user, address, "", "", "User:[%s] was DENIED: unknown account or wrong password." % user, "FTP", "password", "failure"],
                when, when + delay)
    return {**row, "Computer": server}


def log_output(number, output, text, when=START):
    """The server's report about one of its logs: 8002 when it stopped, 8003 when it works again, 8005 when the collector refused events."""
    values = [text, output, "failed" if number == 8002 else "working", "482", "0", "0", "0", "60", "Access is denied", ""]
    return event(number, values, when, level=3 if number in (8002, 8005) else 4)


def shown(value):
    """A value as Microsoft Sentinel writes it into the details of an alert."""
    if isinstance(value, dt.datetime):
        return value.strftime("%Y-%m-%dT%H:%M:%S.0000000Z")
    return json.dumps(value, ensure_ascii=False) if isinstance(value, list) else str(value)


class RuleFiles(unittest.TestCase):
    def test_generated_rules_are_current(self):
        for path, text in build_analytics_rules.outputs().items():
            self.assertEqual(path.read_text(encoding="utf-8"), text, "run python sentinel/tools/build_analytics_rules.py")

    def test_one_rule_for_each_sigma_detection(self):
        self.assertEqual(sorted(r["id"] for r in FROM_SIGMA.values()), sorted(sigma_rules()))
        self.assertEqual(len({r["id"] for r in RULES.values()}), len(RULES))

    def test_logic_comes_from_sigma(self):
        for name, rule in FROM_SIGMA.items():
            sigma, event_ids = sigma_rules()[rule["id"]]
            query = rule["query"]
            with self.subTest(name):
                self.assertEqual(rule["severity"].lower(), sigma["level"])
                self.assertEqual(["attack." + re.sub(r"\B([A-Z])", r"-\1", t).lower() for t in rule["tactics"]]
                                 + ["attack." + t.lower() for t in rule["relevantTechniques"]], sigma.get("tags", []))
                selected = re.search(r"EventID (?:==|in) \(?([\d, ]+)", query).group(1)
                self.assertEqual([int(i) for i in selected.split(",")], event_ids)
                correlation = sigma.get("correlation")
                self.assertEqual("Threshold" in query, bool(correlation))
                if correlation:
                    self.assertIn("let Window = %s;" % correlation["timespan"], query)
                    self.assertIn("let Threshold = %d;" % correlation["condition"]["gte"], query)
                    # "Name" is the user name in lower case.
                    self.assertIn("| extend Name = tolower(User)\n", query)
                    self.assertIn("    by WindowStart, %s\n" % ", ".join(correlation["group-by"]).replace("User", "Name"), query)
                    counted = correlation["condition"].get("field", "").replace("User", "Name")
                    self.assertIn(" = count_distinct(%s),\n" % counted if counted else " = count(),\n    SeenBefore", query)
                    self.assertTrue(rule["description"].count(str(correlation["condition"]["gte"])) == 1)

    def test_a_sigma_rule_that_cannot_be_converted_is_an_error(self):
        """Dropping an exception without a word would make a rule raise false alarms."""
        good = {"selection": {"EventID": 4015}, "filter_x": {"Detail|contains": "[+"}, "condition": "selection and not filter_x"}
        convert = lambda detection: build_analytics_rules.events_filter({"title": "A rule", "detection": detection})  # noqa: E731
        self.assertEqual(convert(good), "EventID == 4015 and Detail !contains '[+'")
        for change in ({"condition": "selection"}, {"condition": "selection or filter_x"}, {"selection": {"EventID": 4015, "User": "admin"}},
                       {"filter_x": {"Detail|endswith": "x"}}, {"filter_x": {"Detail": "a*"}}, {"filter_x": {"Detail": ["a", "b"]}},
                       {"filter_x": {"Detail": "a", "User": "b"}}, {"filter_x": {"Detail": None}}, {"filter_x": {"Detail": ""}},
                       {"filter_x": {"Detail": 21}}, {"filter_x": {"Detail": [21, 22]}}, {"filter_x": [{"Detail": "a"}]}, {"filter_x": {}}):
            with self.subTest(change), self.assertRaises(SystemExit):
                convert({**good, **change})

    def test_a_count_that_cannot_be_converted_is_an_error(self):
        """The query counts the events of an account in fixed windows. For anything else it would count something wrong."""
        events, settings = {"title": "Events", "detection": {"selection": {"EventID": 2003}, "condition": "selection"}}, {"every": "5m", "total": "FailedLogins", "add": {}}
        good = {"type": "event_count", "rules": ["events"], "group-by": ["ClientIP", "User"], "timespan": "5m", "condition": {"gte": 10}}
        convert = lambda correlation: build_analytics_rules.count_query({"title": "A rule", "correlation": correlation}, settings, {"events": events})  # noqa: E731
        self.assertIn("    by WindowStart, ClientIP, Name\n", convert(good)[0])
        distinct = {"type": "value_count", "group-by": ["ClientIP"], "condition": {"gte": 5, "field": "User"}}
        self.assertIn(" = count_distinct(Name),\n", convert({**good, **distinct})[0])
        for change in ({"group-by": ["ClientIP"]}, {**distinct, "condition": {"gte": 5, "field": "Path"}},  # No account in it.
                       {"timespan": "1d"}, {"timespan": "13h"}, {"timespan": "30s"}, {"condition": {"gt": 10}}, {"condition": {"gte": 10, "field": "User"}},
                       {"type": "value_count"}, {"type": "temporal"}, {"rules": ["events", "events"]}, {"aliases": {}}):
            with self.subTest(change), self.assertRaises(SystemExit):
                convert({**good, **change})

    def test_microsofts_format(self):
        """https://learn.microsoft.com/azure/sentinel/isv/sentinel-analytic-rules-creation"""
        for name, rule in RULES.items():
            with self.subTest(name):
                self.assertEqual([k for k in rule if k != "alertDetailsOverride"], [
                    "id", "name", "description", "severity", "status", "requiredDataConnectors", "queryFrequency", "queryPeriod", "triggerOperator",
                    "triggerThreshold", "tactics", "relevantTechniques", "query", "entityMappings", "customDetails", "eventGroupingSettings",
                    "incidentConfiguration", "version", "kind"])
                self.assertRegex(rule["id"], r"\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
                self.assertLessEqual(len(rule["name"]), 100)
                self.assertFalse(rule["name"].endswith("."))
                self.assertTrue(rule["description"].startswith("Identifies ") and rule["description"].isascii())
                self.assertLessEqual(len(rule["description"]), 255)
                self.assertLessEqual(rule["description"].count(". ") + 1, 5)
                every, back = span(rule["queryFrequency"]), span(rule["queryPeriod"])
                self.assertTrue(5 * MINUTE <= every <= back < span("2d") or span("1h") <= every <= back <= span("14d"))
                self.assertEqual((rule["triggerOperator"], rule["triggerThreshold"], rule["kind"]), ("gt", 0, "Scheduled"))
                self.assertTrue(0 < len(rule["query"]) <= 10000)
                self.assertNotRegex(rule["query"], r"search \*|union \*|\S.*//(?! )")
                self.assertTrue(1 <= len(rule["entityMappings"]) <= 10)
                self.assertLessEqual(len(rule["customDetails"]), 20)
                self.assertLessEqual(max(map(len, rule["customDetails"])), 20)
                self.assertRegex(rule["version"], r"\A\d+\.\d+\.\d+\Z")

    def test_the_query_knows_the_schedule(self):
        for name, rule in RULES.items():
            self.assertIn("let Frequency = %s;\nlet LookBack = %s;\n" % (rule["queryFrequency"], rule["queryPeriod"]), rule["query"], name)

    def test_the_alert_uses_columns_that_the_query_returns(self):
        for name, rule in RULES.items():
            workspace = open_workspace([], now=START)
            columns = workspace.query(rule["query"]).columns
            title = rule.get("alertDetailsOverride", {}).get("alertDisplayNameFormat", "")
            wanted = [m["columnName"] for e in rule["entityMappings"] for m in e["fieldMappings"]]
            wanted += list(rule["customDetails"].values()) + re.findall(r"\{\{(\w+)\}\}", title)
            self.assertLessEqual(set(wanted), set(columns), name)
            self.assertTrue({"StartTime", "EndTime"} <= set(columns), name)
            self.assertEqual(list(rule["customDetails"])[-3:], ["LastHeartbeat", "Interval", "Servers"] if rule is HEARTBEAT else
                             ["FirstEvent", "LastEvent", "Servers"], name)

    def test_entities(self):
        account, ip, host = ("Account", "FullName", "User"), ("IP", "Address", "ClientIP"), ("Host", "FullName", "Computer")
        expected = {"BPFTPBruteForce": [account, ip], "BPFTPPasswordSpray": [ip], "BPFTPMassDownload": [account, ip], "BPFTPMassDelete": [account, ip],
                    "BPFTPAddressBanned": [ip, host], "BPFTPSecureProtocolError": [ip, host], "BPFTPLimitedMode": [host], "BPFTPLogOutputStopped": [host],
                    "BPFTPHeartbeatMissing": [host], "BPFTPNewCountry": [account, ip, host], "BPFTPAdminChangeOutsideHours": [account, host]}
        for name, rule in RULES.items():
            mapped = [(e["entityType"], m["identifier"], m["columnName"]) for e in rule["entityMappings"] for m in e["fieldMappings"]]
            self.assertEqual(mapped, expected[name], name)

    def test_alerts_and_incidents(self):
        for name, rule in RULES.items():
            counts = "Threshold" in rule["query"] or rule in BY_HAND
            self.assertEqual(rule["eventGroupingSettings"], {"aggregationKind": "AlertPerResult" if counts else "SingleAlert"}, name)
            self.assertEqual(rule["incidentConfiguration"], {"createIncident": True, "groupingConfiguration": {
                "enabled": True, "reopenClosedIncident": False, "lookbackDuration": "PT5H" if counts else "P1D",
                "matchingMethod": "AllEntities" if counts else "AnyAlert"}}, name)

    def test_the_readme_lists_every_rule(self):
        text = (ROOT / "sentinel" / "analytics-rules" / "README.md").read_text(encoding="utf-8")
        rows = {name: columns.split(" | ") for name, columns in re.findall(r"(?m)^\| \[`(\w+)\.yaml`\]\(\1\.yaml\) \| (.*) \|$", text)}
        self.assertEqual(sorted(rows), sorted(RULES))
        for name, (alerts_on, severity, every) in rows.items():
            query, minutes = RULES[name]["query"], span(RULES[name]["queryFrequency"]) // MINUTE
            limits = re.findall(r"let (?:Threshold|Window|Silence) = (\d+)", query)[::-1] or re.findall(r"let LookBack = (\d+)d", query if RULES[name] is COUNTRY else "")
            self.assertEqual(re.findall(r"\d+", alerts_on), limits, name)
            self.assertEqual((severity, every), (RULES[name]["severity"], "1 hour" if minutes == 60 else "%d minutes" % minutes), name)

    def test_a_client_cannot_write_the_title_of_an_alert(self):
        """Anyone can send any user name with a failed login."""
        for rule in (BRUTE_FORCE, SPRAY):
            self.assertEqual(re.findall(r"\{\{(\w+)\}\}", rule["alertDetailsOverride"]["alertDisplayNameFormat"]), ["ClientIP"])


class Detections(unittest.TestCase):
    """The rules find the same as the Sigma rules on the sample events."""

    def test_counting_rules(self):
        base, correlations = test_detections.load_rules()
        logs = [(test_detections.event_time(e), test_detections.fields(test_detections.load_extracts(), e))
                for e in test_detections.events("detection-traffic.xml")]
        rows = sample_events("detection-traffic.xml")[0]
        first = min(r["TimeGenerated"] for r in rows).replace(minute=0, second=0)
        self.assertEqual(len(correlations), 4)
        for sigma in correlations:
            rule = next(r for r in RULES.values() if r["id"] == sigma["id"])
            alerts = run(rule, rows, first)
            keys = [tuple(alert[k] for k in sigma["correlation"]["group-by"]) for _, alert in alerts]
            self.assertEqual(set(keys), test_detections.fired(sigma, base, logs), sigma["title"])
            self.assertEqual(len(keys), 1, "%s: one burst, one alert" % sigma["title"])

    def test_counting_rules_with_hidden_values(self):
        """A server can hide names, addresses and paths. Hashes count like the values. Without a value there is nothing to count by."""
        rows, values = sample_events("detection-traffic.xml")
        first = min(r["TimeGenerated"] for r in rows).replace(minute=0, second=0)
        kinds = {"User": "user", "ClientIP": "ip"}
        for sigma in test_detections.load_rules()[1]:
            rule, by = next(r for r in RULES.values() if r["id"] == sigma["id"]), sigma["correlation"]["group-by"]
            (_, plain), = run(rule, rows, first)
            for mode in ("hash", "drop"):
                hidden = [{**event(i, hide(i, v, mode, mode, mode), r["TimeGenerated"]), "Computer": r["Computer"]} for r, (i, v) in zip(rows, values)]
                found = [[alert[key] for key in by] for _, alert in run(rule, hidden, first)]
                self.assertEqual(found, [[hash_of(kinds[key], plain[key]) for key in by]] if mode == "hash" else [], (sigma["title"], mode))

    def test_upper_and_lower_case_do_not_matter(self):
        """A client can write the name of one account in many ways. The server counts them together, and gives them the same hash."""
        def many(make, *counts):
            names = [name for name, count in counts for _ in range(count)]
            return [make(START + n * dt.timedelta(seconds=2), name) for n, name in enumerate(names)]

        def failed(when, name):
            return failed_login(when, user=name)

        def file(event_id):
            return lambda when, name: event(event_id, [name, "198.51.100.23", "7", "/a", "", "5", "success"], when)

        anna, others = [("ANNA", 1), ("anna", 1), ("Anna", 1)], [("bob", 1), ("carol", 1), ("dave", 1), ("erin", 1)]
        download, delete = RULES["BPFTPMassDownload"], RULES["BPFTPMassDelete"]
        for rule, count, rows, expected in (
                (BRUTE_FORCE, "FailedLogins", many(failed, ("ANNA", 3), ("anna", 3), ("Anna", 4)), [("anna", 10)]),
                (BRUTE_FORCE, "FailedLogins", many(failed, ("ANNA", 3), ("anna", 3), ("Anna", 3), ("bob", 5)), []),
                # An alert about an address has a list of accounts: as many as it counts.
                (SPRAY, "AccountCount", many(failed, *anna, *others), [(["anna", "bob", "carol", "dave", "erin"], 5)]),
                (SPRAY, "AccountCount", many(failed, *anna, *others[:3]), []),
                (download, "Downloads", many(file(3012), ("CONTOSO\\Anna", 60), ("contoso\\anna", 40)), [("contoso\\anna", 100)]),
                (delete, "DeletedFiles", many(file(3021), ("ANNA", 20), ("anna", 30)), [("anna", 50)])):
            with self.subTest(rule["name"], expected=expected):
                alerts = [alert for _, alert in run(rule, rows)]
                self.assertEqual([(alert["User"].lower() if "User" in alert else sorted(alert["Accounts"].split(", ")), alert[count]) for alert in alerts], expected)
                self.assertFalse([alert for alert in alerts if "Name" in alert])

    def test_a_ban_with_a_hidden_address(self):
        """Nothing of its text is left: not the address, and not the mark that says whether the address is banned or allowed."""
        for mark in "-!+":
            values = hide(4015, ["", "", "", "", "BAN-IP: [%s203.0.113.50] was added to the ban-ip-list." % mark, "", ""], ip="hash")
            self.assertEqual([alert["ClientIP"] for _, alert in run(RULES["BPFTPAddressBanned"], [event(4015, values)])], [""], mark)
            # When the server sends its log itself, a ban has the hash of its address, and an address that is allowed has none.
            digits = "" if mark == "+" else hash_of("ip", "203.0.113.50")
            row = {**record(4015, values), "data": {"banned_address_hash": digits.removeprefix("hash:"), "banned_by": "server"} if digits else {}}
            self.assertEqual([alert["ClientIP"] for _, alert in run(RULES["BPFTPAddressBanned"], [row])], [digits], mark)

    def test_single_event_rules(self):
        rows = sample_events("basic-events.xml")[0]
        for name, activities in (("BPFTPAddressBanned", 1), ("BPFTPLimitedMode", 1), ("BPFTPLogOutputStopped", 2), ("BPFTPSecureProtocolError", 2)):
            alerts = run(RULES[name], rows)
            self.assertEqual([a["Events"] for _, a in alerts], [1] * activities, name)

    def test_an_alert_on_single_events_counts_all_of_them(self):
        """Sentinel shows each different value of a detail once. So the counts of two results, 1 and 1, would read as 1."""
        def at(server, number, address="", detail="error"):
            return {**event(number, ["", address, "", "", detail, "", "failure"]), "Computer": server}
        def stopped(output):
            return log_output(8002, output, output + " stopped working.")
        # The server writes a ban without an address of its own. BPFTPEvents reads ClientIP from this text, so three bans give three results.
        ban = "BAN-IP: [-%s] was added to the ban-ip-list."
        for name, results, rows in (
                ("BPFTPSecureProtocolError", 2, [at("ftp01", 6001, "203.0.113.50"), at("ftp01", 6002)]),
                ("BPFTPSecureProtocolError", 2, [at("ftp01", 6001, "203.0.113.50")] * 4 + [at("ftp02", 6002)] * 3),
                ("BPFTPAddressBanned", 3, [at("ftp01", 4015, detail=ban % address) for address in ("203.0.113.50", "203.0.113.51", "203.0.113.52")]),
                ("BPFTPLimitedMode", 2, [at("ftp01", 5002), at("ftp02", 5002)]),
                ("BPFTPLogOutputStopped", 2, [stopped("text"), stopped("json"), stopped("json")])):
            rule = RULES[name]
            with self.subTest(name, events=len(rows)):
                alerts = [alert for _, alert in run(rule, rows)]
                self.assertEqual(len(alerts), results)
                self.assertEqual({alert[rule["customDetails"]["Events"]] for alert in alerts}, {len(rows)})
                self.assertEqual(sum(alert["Events"] for alert in alerts), len(rows))

    def test_a_log_output_that_works_again(self):
        """An outage of less than a minute gives only an 8003, and the server writes that only if lines were lost."""
        again = "JSON log works again. It had stopped at 2026-11-29 14:02:39 for %s (Access is denied). %s"
        rule, short = RULES["BPFTPLogOutputStopped"], log_output(8003, "json", again % ("20 seconds", "3 records were lost."))
        self.assertEqual([alert["Events"] for _, alert in run(rule, [short])], [1])
        # A longer one: an alert when it stops, and one more with the final number if lines were lost.
        stopped = log_output(8002, "json", "JSON log stopped working at 2026-11-29 14:02:39 (Access is denied). 2 records are lost so far.")
        for end, expected in (("No record was lost.", 1), ("1 record was lost.", 2), ("41 records were lost.", 2)):
            rows = [stopped, log_output(8003, "json", again % ("40 minutes", end), START + 40 * MINUTE)]
            self.assertEqual(len(run(rule, rows)), expected, end)

    def test_a_collector_that_refuses_events(self):
        refused = log_output(8005, "https", "Log shipping: the collector refused 2 events (logs.example.com did not accept the request (status 400)). They are kept and tried again later.")
        (_, alert), = run(RULES["BPFTPLogOutputStopped"], [refused])
        self.assertEqual((alert["Output"], alert["Events"]), ("https", 1))

    def test_normal_use_that_sigma_leaves_out(self):
        """An SSH client that offers its keys is not an attack, and an allowed address is not a ban."""
        keys = [event(2003, ["user%d" % (n % 6), "203.0.113.50", "", "", "Invalid Public-Key submitted for user:[user%d]" % (n % 6), "SFTP", "publickey", "failure"],
                      START + n * dt.timedelta(seconds=2)) for n in range(72)]
        self.assertEqual((run(BRUTE_FORCE, keys), run(SPRAY, keys)), ([], []))
        for mark, alerts in (("+", 0), ("-", 1), ("!", 1)):
            row = event(4015, ["", "", "", "", "BAN-IP: [%s203.0.113.50] was added to the ban-ip-list." % mark, "", ""])
            self.assertEqual(len(run(RULES["BPFTPAddressBanned"], [row])), alerts, mark)

    def test_what_an_alert_shows(self):
        rows = [failed_login(START + n * dt.timedelta(seconds=10), server="ftp0%d.example.com" % (n % 2)) for n in range(12)]
        (_, alert), = run(BRUTE_FORCE, rows)
        self.assertEqual((alert["User"], alert["ClientIP"], alert["FailedLogins"], alert["Protocols"], sorted(alert["Servers"])),
                         ("admin", "203.0.113.50", 12, ["FTP"], ["ftp00.example.com", "ftp01.example.com"]))
        self.assertEqual((alert["StartTime"], alert["EndTime"]), (START, START + dt.timedelta(seconds=110)))

    def test_an_alert_says_when_its_events_happened(self):
        """One alert covers all results of a rule on single events, so each of them must carry the times of all."""
        minutes = (3, 7, 12)
        errors = [event(6001, ["", "203.0.113.%d" % m, "7", "", "FTPS-ERROR", "", "failure"], START + m * MINUTE) for m in minutes]
        logins = [failed_login(START + m * MINUTE / 4) for m in range(1, 13)]
        for rule, rows, first, last in ((RULES["BPFTPSecureProtocolError"], errors, 3, 12), (BRUTE_FORCE, logins, 0.25, 3)):
            details = [(alert[rule["customDetails"]["FirstEvent"]], alert[rule["customDetails"]["LastEvent"]]) for _, alert in run(rule, rows)]
            self.assertEqual(set(details), {(START + first * MINUTE, START + last * MINUTE)}, rule["name"])

    def test_the_details_of_an_alert_fit(self):
        """Sentinel drops each detail that does not fit into 2 KB as a whole. A client must not be able to cause that."""
        for letter in ("x", '"', "\\", "\u6f22", "\U0001f600"):
            for length in (30, 150, 4000):
                names = ["%02d %s" % (n, letter * length) for n in range(45)]
                servers = ["ftp%02d.example.com" % n for n in range(20)]
                for rule, rows in (
                        (BRUTE_FORCE, [failed_login(START, user=names[0], server=server) for server in servers]),
                        (SPRAY, [failed_login(START, user=name) for name in names]),
                        (RULES["BPFTPSecureProtocolError"], [event(6001, ["", "203.0.113.%d" % n, "7", "", name, "", "failure"]) for n, name in enumerate(names)]),
                        (RULES["BPFTPAddressBanned"], [event(4015, ["", "203.0.113.%d" % n, "", "", name, "", ""]) for n, name in enumerate(names)])):
                    with self.subTest(rule["name"], letter=letter, length=length):
                        alerts = [alert for _, alert in run(rule, rows)]
                        self.assertEqual(len(alerts), 1 if "Threshold" in rule["query"] else 45)
                        details = {}
                        for name, column in rule["customDetails"].items():
                            details[name] = list(dict.fromkeys(shown(alert[column]) for alert in alerts))  # all results, each value once
                        self.assertLess(len(json.dumps(details, ensure_ascii=False).encode("utf-8")), 2048)
                        self.assertTrue(all(value not in ("", "[]") for values in details.values() for value in values))
                        self.assertIn("00 " + letter * 27, details.get("Account", details.get("Accounts", details.get("Details")))[0])

    def test_logins_without_a_name_are_not_an_account(self):
        rows = [failed_login(START, user="") for _ in range(20)]
        self.assertEqual(run(BRUTE_FORCE, rows), [])
        rows += [failed_login(START, user="user%d" % n) for n in range(4)]
        self.assertEqual(run(SPRAY, rows), [])


class Timing(unittest.TestCase):
    """A burst gives one alert, whenever its events arrive. The rules run every five minutes."""

    def burst(self, count, start=0.0, delay=1.0):
        """This many failed logins from "start" minutes after START, five seconds apart, arriving after "delay" minutes."""
        return [failed_login(START + start * MINUTE + n * dt.timedelta(seconds=5), delay * MINUTE) for n in range(count)]

    def runs(self, rows):
        """The minutes after START of the runs that gave an alert. Running late or on time must not matter."""
        on_time, late = ([(now - START) / MINUTE for now, _ in run(BRUTE_FORCE, rows, late=late)] for late in (0 * MINUTE, 5 * MINUTE))
        self.assertEqual(on_time, late)
        return on_time

    def test_a_burst_alerts_once(self):
        self.assertEqual(self.runs(self.burst(12, start=1)), [5])

    def test_one_less_than_the_threshold_is_quiet(self):
        self.assertEqual(self.runs(self.burst(9)), [])
        self.assertEqual(self.runs(self.burst(10)), [5])

    def test_a_burst_across_two_runs_alerts_once(self):
        # All within one window, but the run at 5 minutes sees only six of the twelve events.
        rows = self.burst(6, start=1) + self.burst(6, start=2, delay=6)
        self.assertEqual(self.runs(rows), [10])

    def test_a_burst_that_arrives_late_alerts_once(self):
        for delay in (4, 17, 60, 6 * 60, 23 * 60):
            self.assertEqual(len(self.runs(self.burst(12, delay=delay))), 1, delay)

    def test_more_events_after_the_alert_do_not_repeat_it(self):
        rows = self.burst(12) + self.burst(12, start=2, delay=9) + self.burst(20, start=3, delay=70)
        self.assertEqual(self.runs(rows), [5])

    def test_a_long_attack_gives_one_alert_per_window(self):
        attack = self.burst(12 * 25)  # 25 minutes, so five windows.
        self.assertEqual(self.runs(attack), [5, 10, 15, 20, 25])
        self.assertEqual(len({alert["WindowStart"] for _, alert in run(BRUTE_FORCE, attack)}), 5)

    def test_events_that_arrive_exactly_at_a_run(self):
        rows = [{**row, INGESTED: START + 5 * MINUTE} for row in self.burst(12)]
        self.assertEqual(self.runs(rows), [5])

    def test_a_server_clock_that_is_ahead(self):
        for ahead in (1, 3, 4.9, 12):
            self.assertEqual(len(self.runs(self.burst(12, start=ahead, delay=-ahead + 0.2))), 1, ahead)

    def test_runs_at_other_times_than_the_windows(self):
        """A rule starts to run when somebody creates it, so its runs rarely start with a window."""
        bursts = {"quick": self.burst(12, start=1), "in two parts": self.burst(6, start=1) + self.burst(6, start=2, delay=6),
                  "late": self.burst(12, delay=60), "more events": self.burst(12) + self.burst(12, start=2, delay=9),
                  # The first part of the window has left the look-back when the second part arrives.
                  "a day apart": self.burst(12) + self.burst(12, start=3, delay=24 * 60 - 2.9)}
        for name, rows in bursts.items():
            for minutes in (0.3, 2, 4.9):
                self.assertEqual(len(run(BRUTE_FORCE, rows, first=START + minutes * MINUTE)), 1, (name, minutes))

    def test_limits_that_the_readme_describes(self):
        # Split by the end of a window: 9 and 9 stay quiet, 10 and 10 give two alerts.
        self.assertEqual(self.runs(self.burst(9, start=4.2) + self.burst(9, start=5)), [])
        self.assertEqual(len(self.runs(self.burst(10, start=4) + self.burst(10, start=5))), 2)
        # Events that arrive more than a day late are not counted.
        self.assertEqual(self.runs(self.burst(12, delay=24 * 60 + 5)), [])
        # After more than two days, Azure gives the events that the agent collects the time of their arrival. So they count.
        self.assertEqual(len(run(BRUTE_FORCE, self.burst(12, delay=49 * 60), first=START + dt.timedelta(days=2))), 1)
        # A changed rule starts a new schedule, here at 12 minutes. The run at 10 minutes had this alert already.
        rows = self.burst(12, start=5.5, delay=2)
        self.assertEqual([len(run(BRUTE_FORCE, rows, first=START + minutes * MINUTE)) for minutes in (10, 12)], [1, 1])

    def test_random_traffic(self):
        """Each window alerts in the first run that knows enough events, and in no other."""
        pick = random.Random(2003)
        for rule, users, threshold, window in ((BRUTE_FORCE, 2, 10, 5 * MINUTE), (SPRAY, 7, 5, 10 * MINUTE)):
            alerts_seen = 0
            for _ in range(8):
                rows, windows = [], {}
                for _ in range(pick.randrange(60, 160)):
                    user, address = "user%d" % pick.randrange(users), "203.0.113.%d" % pick.randrange(2)
                    row = failed_login(START + pick.uniform(0, 20) * MINUTE, pick.choice((0.1, 1, 4, 11, 40)) * pick.random() * MINUTE, user, address)
                    start = START + (row["TimeGenerated"] - START) // window * window
                    windows.setdefault((start, address) + ((user,) if rule is BRUTE_FORCE else ()), []).append((row[INGESTED], user))
                    rows.append(row)
                expected, first = set(), START + pick.uniform(0, 5) * MINUTE
                for key, events in windows.items():
                    for now in (first + 5 * n * MINUTE for n in range(25)):
                        known = [user for arrived, user in events if arrived <= now]
                        if len(known if rule is BRUTE_FORCE else set(known)) >= threshold:
                            expected.add((now,) + key)
                            break
                alerts = [(now, a["WindowStart"], a["ClientIP"]) + ((a["User"],) if rule is BRUTE_FORCE else ()) for now, a in run(rule, rows, first)]
                self.assertEqual(sorted(alerts), sorted(expected))
                alerts_seen += len(alerts)
            self.assertGreater(alerts_seen, 20)

    def test_single_events_count_in_one_run(self):
        rule = RULES["BPFTPSecureProtocolError"]
        pick = random.Random(6001)
        rows = [event(pick.choice((6001, 6002)), ["", "198.51.100.90", "", "", "error %d" % n, "", "failure"],
                      START + pick.uniform(0, 600) * MINUTE, START + pick.uniform(600, 1200) * MINUTE) for n in range(150)]
        for late in (0 * MINUTE, 5 * MINUTE):
            self.assertEqual(sum(alert["Events"] for _, alert in run(rule, rows, late=late)), 150)

    def test_a_single_event_at_an_awkward_time(self):
        """It arrives exactly at a run, or the clock of its server is ahead."""
        for generated, arrived in ((1, 5), (5, 5), (1, 0.5), (4, 0.5), (12, 0.5)):
            row = event(4015, ["", "", "", "", "BAN-IP: [-203.0.113.50] was added to the ban-ip-list."], START + generated * MINUTE, START + arrived * MINUTE)
            self.assertEqual([alert["Events"] for _, alert in run(RULES["BPFTPAddressBanned"], [row])], [1], (generated, arrived))


class AfterDaysWithoutAConnection(unittest.TestCase):
    """All events of four days arrive at once. Azure gives those that are more than two days old the time of their arrival."""
    ARRIVAL = START + dt.timedelta(days=4, hours=9)  # A Thursday, 23:00.

    def at(self, kind, number, values, *hours):
        """The same event some hours after START. The kind is event() for the agent, or record() for the server itself."""
        return [kind(number, values, START + dt.timedelta(hours=n), self.ARRIVAL) for n in hours]

    def failed(self, user, address):
        return [user, address, "", "", "Wrong password", "FTP", "password", "failure"]

    def quiet_days(self, kind):
        """Nothing here is a burst, a new country or a change at night. The single events are more than a day old."""
        rows = self.at(kind, 2003, self.failed("admin", "203.0.113.50"), *range(0, 105, 4))
        for n in range(8):
            rows += self.at(kind, 2003, self.failed("user%d" % n, "203.0.113.51"), 7 * n)
        rows += self.at(kind, 3012, ["alice", "198.51.100.23", "", "/a", "", "5", "success"], *(n / 2 for n in range(210)))
        rows += self.at(kind, 3021, ["bob", "198.51.100.24", "", "/a", "", "", "success"], *range(105))
        rows += self.at(kind, 8001, ["admin", "FTP01", "", "console", "Security", "MaxAttempts", "changed", "5", "9"], 20, 25, 44, 49, 68, 92)
        rows += self.at(kind, 2002, ["carol", NewCountry.NORWAY], *range(0, 105, 12))
        rows += self.at(kind, 8004, ["Working.", "eventlog", "working"], *(n / 2 for n in range(210)), 104.9)
        for number, values in ((4015, ["", "203.0.113.9"]), (5002, ["Limited mode"]), (6001, ["", "203.0.113.9"]), (8002, ["Stopped.", "text", "failed"])):
            rows += self.at(kind, number, values, 5)
        return rows

    def test_quiet_days_raise_no_alert(self):
        for name, rule in RULES.items():
            with self.subTest(name):
                self.assertEqual(run(rule, self.quiet_days(record), first=self.ARRIVAL), [])
                # The Event table has no other time than the one that Azure replaced. So the events of the agent do raise alerts.
                self.assertEqual(bool(run(rule, self.quiet_days(event), first=self.ARRIVAL)), rule not in (HEARTBEAT, COUNTRY))

    def test_what_happened_on_the_last_day_alerts_once(self):
        burst = self.at(record, 2003, self.failed("eve", "203.0.113.52"), *(100 + n / 600 for n in range(12)))
        ((_, alert),) = run(BRUTE_FORCE, self.quiet_days(record) + burst, first=self.ARRIVAL)
        self.assertEqual((alert["User"], alert["FailedLogins"], alert["StartTime"]), ("eve", 12, START + dt.timedelta(hours=100)))

    def test_a_new_country_alerts_with_the_time_of_the_login(self):
        rows = self.quiet_days(record) + self.at(record, 2002, ["carol", NewCountry.JAPAN], 30)
        rows.append(record(2002, ["carol", NewCountry.NORWAY], START - dt.timedelta(days=1)))  # Before the days without a connection.
        ((_, alert),) = run(COUNTRY, rows, first=self.ARRIVAL)
        self.assertEqual((alert["Country"], alert["StartTime"]), ("Japan", START + dt.timedelta(hours=30)))


class Heartbeats(unittest.TestCase):
    """One alert for each silence: 30 minutes after the last heartbeat arrived, or three intervals if that is longer."""

    def beats(self, first, last, every=5, delay=1.0, server="ftp01.example.com"):
        """Heartbeats from "first" to "last", in minutes after START. Each arrives "delay" minutes after it was written."""
        values = ["Heartbeat: Windows Event Log is working.", "eventlog", "working", "482", "0", "0", "", "", "", "2027.0.0.1"]
        return [{**event(8004, values, START + m * MINUTE, START + (m + delay) * MINUTE), "Computer": server} for m in range(first, last + 1, every)]

    def runs(self, rows, hours=4):
        """(server, minutes after START) of the runs that gave an alert, until some hours after the last event. Running late or on time must not matter."""
        on_time, late = ([(alert["Computer"].split(".")[0], (now - START) / MINUTE) for now, alert in run(HEARTBEAT, rows, late=late, more=hours * 60 * MINUTE)]
                         for late in (0 * MINUTE, 5 * MINUTE))
        self.assertEqual(on_time, late)
        return on_time

    def test_a_silence_alerts_once(self):
        self.assertEqual(self.runs(self.beats(0, 60)), [("ftp01", 95)])  # The last one arrived at 61. The runs are at 85, 90, 95 ...

    def test_a_server_that_goes_on_is_quiet(self):
        """Also with a restart, and with an update that takes less than half an hour."""
        rows = self.beats(0, 120) + self.beats(123, 300) + self.beats(325, 600)
        self.assertEqual(self.runs(rows), [("ftp01", 635)])

    def test_each_silence_alerts(self):
        """The usual interval counts, not the average one: the night between the two did not make the second limit longer."""
        self.assertEqual(self.runs(self.beats(0, 60) + self.beats(660, 700)), [("ftp01", 95), ("ftp01", 735)])
        self.assertEqual(self.runs(self.beats(0, 60) + self.beats(660, 660)), [("ftp01", 95), ("ftp01", 695)])

    def test_each_server_alerts(self):
        rows = self.beats(0, 60) + self.beats(0, 300, server="ftp02.example.com") + self.beats(2, 32, server="ftp03.example.com")
        self.assertEqual(self.runs(rows), [("ftp03", 65), ("ftp01", 95), ("ftp02", 335)])

    def test_a_longer_interval_means_a_longer_limit(self):
        for every, last, alert in ((10, 100, 135), (11, 99, 135), (20, 100, 165), (60, 600, 785)):
            self.assertEqual(self.runs(self.beats(0, last, every)), [("ftp01", alert)], every)

    def test_a_new_interval(self):
        """Somebody changes it on a running server. To a longer one: two alerts, until two gaps show it. To a shorter one: the old limit for a while."""
        self.assertEqual(self.runs(self.beats(0, 600) + self.beats(660, 1200, 60)), [("ftp01", 635), ("ftp01", 695), ("ftp01", 1385)])
        self.assertEqual(self.runs(self.beats(0, 600) + self.beats(620, 1200, 20)), [("ftp01", 1265)])
        for last, alert in ((630, 815), (660, 695), (900, 935)):
            self.assertEqual(self.runs(self.beats(0, 600, 60) + self.beats(605, last)), [("ftp01", alert)], last)

    def test_a_restart_does_not_shorten_the_limit(self):
        """The server sends a heartbeat when it starts. Three restarts in a row do not make the interval of an hour a short one."""
        rows = self.beats(0, 600, 60) + [row for start in (610, 613, 617) for row in self.beats(start, start)] + self.beats(677, 1277, 60)
        self.assertEqual(self.runs(rows), [("ftp01", 1460)])

    def test_the_longest_interval(self):
        """The rule looks back one day, too short for 6 hours or more. No alert is better than one after each heartbeat."""
        self.assertEqual(self.runs(self.beats(0, 1500, 300), hours=25), [("ftp01", 2405)])
        for every, last in ((360, 1440), (1440, 2880)):
            self.assertEqual(self.runs(self.beats(0, last, every), hours=25), [], every)

    def test_one_heartbeat_does_not_show_the_interval(self):
        self.assertEqual(self.runs(self.beats(0, 0)), [])

    def test_heartbeats_that_arrive_late(self):
        """The server went on, but nothing came for 40 minutes. That is a silence too, and the next one counts from the arrival."""
        rows = [{**row, INGESTED: START + 80 * MINUTE} if row["TimeGenerated"] > START + 40 * MINUTE else row for row in self.beats(0, 75)]
        self.assertEqual(self.runs(rows), [("ftp01", 75), ("ftp01", 110)])

    def test_a_server_clock_that_is_ahead(self):
        self.assertEqual(self.runs(self.beats(0, 60, delay=-3)), [("ftp01", 90)])

    def test_other_events_are_not_heartbeats(self):
        logins = [event(2002, ["alice", "192.0.2.10", "[000042]", "", "Login ok", "", ""], START + m * MINUTE) for m in range(0, 300, 5)]
        self.assertEqual(self.runs(self.beats(0, 60) + logins), [("ftp01", 95)])
        self.assertEqual(self.runs(logins), [])

    def test_what_an_alert_shows(self):
        ((_, alert),) = run(HEARTBEAT, self.beats(0, 60, 10), more=120 * MINUTE)
        self.assertEqual({name: alert[column] for name, column in HEARTBEAT["customDetails"].items()},
                         {"LastHeartbeat": START + 60 * MINUTE, "Interval": 10 * MINUTE, "Servers": "ftp01.example.com"})
        self.assertEqual(HEARTBEAT["alertDetailsOverride"], {"alertDisplayNameFormat": HEARTBEAT["name"] + " ({{Computer}})"})

    def test_a_workspace_without_heartbeats(self):
        """Servers that do not write them yet, or write them no more, raise nothing."""
        self.assertEqual(self.runs([event(2002, ["alice", "192.0.2.10", "[000042]", "", "Login ok", "", ""])]), [])


class NewCountry(unittest.TestCase):
    """One alert for each country where an account did not log in before. The rule runs every hour and looks back 14 days.

    The addresses and their countries are made up: see country() in offline_workspace.py.
    """
    NORWAY, BRAZIL, JAPAN = "192.0.2.10", "198.51.100.10", "203.0.113.10"

    def login(self, hours, address, user="alice", late=0.02, server="ftp01.example.com"):
        when = START + dt.timedelta(hours=hours)
        return {**event(2002, [user, address, "[000042]", "", "Login ok", "", ""], when, when + dt.timedelta(hours=late)), "Computer": server}

    def runs(self, rows):
        """(hours after START, server, account, country, earlier countries, logins). Running late or on time must not matter."""
        first = min(r["TimeGenerated"] for r in rows)
        first = START + (first - START) // span("1h") * span("1h")
        on_time, late = ([((now - START) / span("1h"), a["Computer"].split(".")[0], a["User"], a["Country"], a["KnownCountries"], a["Logins"])
                          for now, a in run(COUNTRY, rows, first, late=late)] for late in (0 * MINUTE, 5 * MINUTE))
        self.assertEqual(on_time, late)
        return on_time

    def test_a_new_country_alerts_once(self):
        rows = [self.login(-24 * day, self.NORWAY) for day in range(1, 6)]
        self.assertEqual(self.runs(rows), [])
        rows += [self.login(hours, self.BRAZIL) for hours in (0.5, 0.6, 3, 40)]
        self.assertEqual(self.runs(rows), [(1, "ftp01", "alice", "Brazil", "Norway", 2)])
        # Back home, and to a third country.
        rows += [self.login(5, self.NORWAY), self.login(6.5, self.JAPAN)]
        self.assertEqual(self.runs(rows), [(1, "ftp01", "alice", "Brazil", "Norway", 2), (7, "ftp01", "alice", "Japan", "Brazil, Norway", 1)])

    def test_an_account_without_earlier_logins_is_quiet(self):
        """The first logins show what is normal, also if they come from two countries in the same hour."""
        self.assertEqual(self.runs([self.login(0.2, self.NORWAY)]), [])
        self.assertEqual(self.runs([self.login(0.2, self.NORWAY), self.login(0.4, self.BRAZIL)]), [])
        self.assertEqual(self.runs([self.login(0.2, self.NORWAY), self.login(1.4, self.BRAZIL)]), [(2, "ftp01", "alice", "Brazil", "Norway", 1)])

    def test_a_login_that_arrives_exactly_at_a_run(self):
        """That run is the first to see it, so for the next one it is an earlier login."""
        rows = [self.login(-5, self.NORWAY, late=0), self.login(-4.5, self.BRAZIL)]
        self.assertEqual(self.runs(rows), [(-4, "ftp01", "alice", "Brazil", "Norway", 1)])

    def test_the_rule_forgets_after_14_days(self):
        rows = [self.login(-24 * 14 - 1, self.BRAZIL), self.login(-24, self.NORWAY), self.login(0.5, self.BRAZIL)]
        self.assertEqual(self.runs(rows)[-1], (1, "ftp01", "alice", "Brazil", "Norway", 1))
        self.assertEqual(self.runs([self.login(-24 * 13, self.BRAZIL)] + rows[1:])[-1][0], -23)  # Norway was new then. Brazil is known now.

    def test_each_server_has_its_own_accounts(self):
        rows = [self.login(-5, self.NORWAY), self.login(-4.5, self.BRAZIL, server="ftp02.example.com"), self.login(0.5, self.BRAZIL)]
        self.assertEqual(self.runs(rows), [(1, "ftp01", "alice", "Brazil", "Norway", 1)])

    def test_the_server_does_not_care_about_capital_letters(self):
        rows = [self.login(-5, self.NORWAY), self.login(0.5, self.BRAZIL, "ALICE"), self.login(2.5, self.BRAZIL, "Alice")]
        self.assertEqual(self.runs(rows), [(1, "ftp01", "ALICE", "Brazil", "Norway", 1)])

    def test_accounts_that_many_people_use(self):
        for name in ("anonymous", "Anonymous", "ftp"):
            self.assertEqual(self.runs([self.login(-5, self.NORWAY, name), self.login(0.5, self.BRAZIL, name)]), [], name)

    def test_logins_without_a_name(self):
        """The server can leave the names out. Then nobody knows whose first login from a country it is."""
        self.assertEqual(self.runs([self.login(-5, self.NORWAY, ""), self.login(0.5, self.BRAZIL, "")]), [])

    def test_addresses_without_a_country(self):
        """A private address, a hash in place of the address, and none. They raise nothing, and they are not a history."""
        for address in ("10.0.0.5", "hash:0123456789abcdef0123456789abcdef", ""):
            with self.subTest(address):
                self.assertEqual(self.runs([self.login(-5, self.NORWAY), self.login(0.5, address)]), [])
                self.assertEqual(self.runs([self.login(-5, address), self.login(0.5, self.NORWAY)]), [])

    def test_logins_that_arrive_late(self):
        """The alert comes when the login arrives. If the older login arrives after the new one, there was nothing to compare with."""
        self.assertEqual(self.runs([self.login(-5, self.NORWAY), self.login(0.5, self.BRAZIL, late=7)]), [(8, "ftp01", "alice", "Brazil", "Norway", 1)])
        self.assertEqual(self.runs([self.login(-5, self.NORWAY, late=9), self.login(0.5, self.BRAZIL)]), [(4, "ftp01", "alice", "Norway", "Brazil", 1)])
        self.assertEqual(self.runs([self.login(-5, self.NORWAY), self.login(0.9, self.BRAZIL, late=-0.5)]), [(1, "ftp01", "alice", "Brazil", "Norway", 1)])

    def test_other_events_are_not_logins(self):
        failed = [failed_login(START + 30 * MINUTE, user="alice", address=self.BRAZIL)] * 5
        self.assertEqual(self.runs([self.login(-5, self.NORWAY)] + failed), [])

    def test_what_an_alert_shows(self):
        ((_, alert),) = run(COUNTRY, [self.login(-5, self.NORWAY), self.login(0.25, self.BRAZIL), self.login(0.5, "198.51.100.77")], START)
        self.assertEqual({name: alert[column] for name, column in COUNTRY["customDetails"].items()}, {
            "Account": "alice", "Country": "Brazil", "KnownCountries": "Norway", "Logins": 2,
            "FirstEvent": START + 15 * MINUTE, "LastEvent": START + 30 * MINUTE, "Servers": "ftp01.example.com"})
        self.assertEqual((alert["User"], alert["ClientIP"]), ("alice", self.BRAZIL))
        self.assertEqual(COUNTRY["alertDetailsOverride"], {"alertDisplayNameFormat": COUNTRY["name"] + " ({{Country}})"})

    def test_random_logins(self):
        """The same alerts as a count that remembers every login."""
        pick, alerts_seen = random.Random(2002), 0
        countries = {self.NORWAY: "Norway", self.BRAZIL: "Brazil", self.JAPAN: "Japan"}
        for _ in range(3):
            logins = [(pick.choice(("ftp01", "ftp02")), "user%d" % pick.randrange(4), pick.choice(list(countries)), pick.uniform(-24 * 16, 30), pick.choice((0.01, 0.4, 3, -0.3)))
                      for _ in range(60)]
            rows = [self.login(hours, address, user, late, server + ".example.com") for server, user, address, hours, late in logins]
            expected, start = [], math.floor(min(hours for _, _, _, hours, _ in logins))
            for now in range(start, 34):
                known = {}
                for server, user, address, hours, late in logins:
                    if now - 24 * 14 <= hours <= now and hours + late <= now:
                        key = known.setdefault((server, user), {})
                        key[countries[address]] = min(key.get(countries[address], now), max(hours, hours + late))
                for (server, user), seen in known.items():
                    before = [c for c, since in seen.items() if since <= now - 1]
                    expected += [(now, server, user, c) for c, since in seen.items() if since > now - 1 and before]
            found = [alert[:4] for alert in self.runs(rows)]
            self.assertEqual(sorted(found), sorted(expected))
            alerts_seen += len(found)
        self.assertGreater(alerts_seen, 20)


def with_hours(zone="Etc/UTC", start="08:00", end="18:00", days=(1, 2, 3, 4, 5)):
    """The rule with other working hours, the way a customer changes them."""
    query = HOURS["query"]
    for name, value in (("TimeZone", "'%s'" % zone), ("Start", "time(%s)" % start), ("End", "time(%s)" % end), ("Days", "dynamic(%s)" % list(days))):
        query, changed = re.subn(r"(?m)^let %s = .*;$" % name, "let %s = %s;" % (name, value), query)
        assert changed == 1, name
    return {**HOURS, "query": query}


class WorkingHours(unittest.TestCase):
    """An admin change raises an alert when it was made outside the working hours."""

    def change(self, when, user="CONTOSO\\admin", delay=MINUTE, setting="alice/Home", new='"D:\\b"', server="ftp01.example.com", page="User accounts",
               origin="local console", program="console"):
        if isinstance(when, str):
            when = dt.datetime.fromisoformat(when + ":00+00:00")
        values = [user, "FTP01", origin, program, page, setting, "changed", '"D:\\a"', new]
        return {**event(8001, values, when, when + delay), "Computer": server}

    def outside(self, when, **hours):
        """Does a change at this time (UTC) raise an alert?"""
        row = self.change(when)
        alerts = run(with_hours(**hours), [row], row["TimeGenerated"] - 7 * MINUTE)
        self.assertLessEqual(len(alerts), 1)
        return bool(alerts)

    def test_inside_and_outside(self):
        """2026-12-22 is a Tuesday."""
        new_york, berlin, india = {"zone": "America/New_York"}, {"zone": "Europe/Berlin"}, {"zone": "Asia/Kolkata", "start": "09:30", "days": (0, 1, 2, 3, 4)}
        for hours, when, outside in (
                ({}, "2026-12-22T07:59", True), ({}, "2026-12-22T08:00", False), ({}, "2026-12-22T17:59", False), ({}, "2026-12-22T18:00", True),
                ({}, "2026-12-25T12:00", False), ({}, "2026-12-26T12:00", True), ({}, "2026-12-27T12:00", True), ({}, "2026-12-28T12:00", False),
                # In winter New York is 5 hours behind, in summer 4.
                (new_york, "2026-12-22T12:59", True), (new_york, "2026-12-22T13:00", False), (new_york, "2026-12-22T22:59", False), (new_york, "2026-12-22T23:00", True),
                (new_york, "2026-07-01T11:59", True), (new_york, "2026-07-01T12:00", False), (new_york, "2026-07-01T21:59", False), (new_york, "2026-07-01T22:00", True),
                # It is Friday there and Saturday in UTC.
                ({**new_york, "end": "23:00"}, "2026-12-26T03:59", False), ({**new_york, "end": "23:00"}, "2026-12-26T04:00", True),
                # Both sides of the night when the clocks change.
                (berlin, "2026-03-27T07:00", False), (berlin, "2026-03-27T06:59", True), (berlin, "2026-03-30T06:00", False), (berlin, "2026-03-30T05:59", True),
                # Half an hour off, and a week that starts on Sunday.
                (india, "2026-12-27T04:00", False), (india, "2026-12-27T03:59", True), (india, "2026-12-25T06:00", True)):
            self.assertEqual(self.outside(when, **hours), outside, (hours, when))

    def test_hours_that_go_past_midnight(self):
        """22:00 to 06:00, Monday to Friday: the last shift ends on Saturday morning."""
        night = {"start": "22:00", "end": "06:00"}
        for when, outside in (("2026-12-21T21:59", True), ("2026-12-21T22:00", False), ("2026-12-22T05:59", False), ("2026-12-22T06:00", True),
                              ("2026-12-26T02:00", False), ("2026-12-26T06:00", True), ("2026-12-26T23:00", True), ("2026-12-27T02:00", True),
                              ("2026-12-28T02:00", True), ("2026-12-28T22:00", False)):
            self.assertEqual(self.outside(when, **night), outside, when)
        # Until midnight, and the whole day.
        for when, outside in (("2026-12-22T23:59", False), ("2026-12-23T00:00", True), ("2026-12-25T23:59", False), ("2026-12-26T00:00", True)):
            self.assertEqual(self.outside(when, end="00:00"), outside, when)
        for when, outside in (("2026-12-25T00:00", False), ("2026-12-25T23:59", False), ("2026-12-26T00:00", True)):
            self.assertEqual(self.outside(when, start="00:00", end="00:00"), outside, when)

    def test_every_hour_of_two_weeks(self):
        """Compared with a walk through the shifts."""
        utc = dt.timezone.utc
        for start, end, days in (("08:00", "18:00", (1, 2, 3, 4, 5)), ("22:00", "06:00", (0, 5, 6)), ("06:00", "05:00", (3,))):
            begin, finish = ([int(part) for part in text.split(":")][0] for text in (start, end))
            working = {dt.datetime(2026, 12, day, begin, tzinfo=utc) + dt.timedelta(hours=n) for day in range(1, 31)
                       for n in range((finish - begin) % 24 or 24) if dt.datetime(2026, 12, day).isoweekday() % 7 in days}
            times, found = [dt.datetime(2026, 12, 8, tzinfo=utc) + dt.timedelta(hours=n) for n in range(24 * 14)], []
            for half in range(0, len(times), 12):  # The changes of half a day arrive together, so that a few runs see them all.
                arrival = times[half] + dt.timedelta(hours=12)
                rows = [self.change(when, user=when.isoformat(), delay=arrival - when) for when in times[half:half + 12]]
                found += [alert["StartTime"] for _, alert in run(with_hours(start=start, end=end, days=days), rows, arrival)]
            self.assertEqual(found, [when for when in times if when not in working], start)

    def test_a_time_zone_that_nobody_knows(self):
        """Silence would look like a quiet night. So every change raises an alert, and the alert says why."""
        for zone in ("Pacific Standard Time", "America/New York", ""):
            row = self.change("2026-12-22T12:00")
            ((_, alert),) = run(with_hours(zone), [row], row["TimeGenerated"])
            self.assertEqual(alert["LocalTime"], "unknown time zone " + zone)

    def test_one_alert_for_each_account_and_run(self):
        """One save writes one event for each value that it changes."""
        rows = [self.change(START + n * dt.timedelta(seconds=1), setting="LogFile/Kind%d" % n) for n in range(39)]
        rows += [self.change(START, user="CONTOSO\\eve"), self.change(START, server="ftp02.example.com"), self.change(START + 7 * MINUTE)]
        alerts = [((now - START) / MINUTE, a["Computer"][:5], a["User"], a["Changes"]) for now, a in run(HOURS, rows)]
        self.assertEqual(sorted(alerts), [(5, "ftp01", "CONTOSO\\admin", 39), (5, "ftp01", "CONTOSO\\eve", 1), (5, "ftp02", "CONTOSO\\admin", 1),
                                          (10, "ftp01", "CONTOSO\\admin", 1)])

    def test_changes_that_arrive_late(self):
        """The time of the change counts, not the time it arrived."""
        self.assertEqual(run(HOURS, [self.change("2026-12-22T17:00", delay=300 * MINUTE)]), [])
        row = self.change("2026-12-22T05:00", delay=300 * MINUTE)
        self.assertEqual([alert["LocalTime"] for _, alert in run(HOURS, [row], row["TimeGenerated"])], ["2026-12-22 05:00"])

    def test_each_change_counts_in_one_run(self):
        pick = random.Random(8001)
        rows = [self.change(START + pick.uniform(0, 90) * MINUTE, delay=pick.choice((-2, 0.5, 5, 60, 600)) * MINUTE) for _ in range(150)]
        for late in (0 * MINUTE, 5 * MINUTE):
            self.assertEqual(sum(alert["Changes"] for _, alert in run(HOURS, rows, late=late)), 150)

    def test_changes_by_a_script_can_be_left_out(self):
        """With the line that the README gives."""
        text = (ROOT / "sentinel" / "analytics-rules" / "README.md").read_text(encoding="utf-8")
        ((line, after),) = re.findall(r"add `(\| where Program [^`]+)` after the line with `(EventID == \d+)`", text)
        self.assertEqual(HOURS["query"].count(after + "\n"), 1)
        query = HOURS["query"].replace(after + "\n", after + "\n" + line + "\n")
        rows = [self.change(START), self.change(START, program='admin API (api_user="webadmin" api_from="198.51.100.8")')]
        self.assertEqual([[alert["Changes"] for _, alert in run(rule, rows)] for rule in (HOURS, {**HOURS, "query": query})], [[2], [1]])

    def test_other_events_are_not_changes(self):
        self.assertEqual(run(HOURS, [failed_login(START), log_output(8002, "json", "JSON log stopped working.")]), [])

    def test_what_an_alert_shows(self):
        desk, api = "remote desktop from LAPTOP7 192.0.2.7", 'admin API (api_user="webadmin" api_from="198.51.100.8")'
        rows = [self.change("2026-12-22T23:15", origin=desk), self.change("2026-12-22T23:16", page="Groups", setting="staff/Delete", new='"1"', program=api)]
        ((_, alert),) = run(with_hours("Europe/Berlin"), rows, rows[0]["TimeGenerated"])
        self.assertEqual({name: alert[column] for name, column in HOURS["customDetails"].items()}, {
            "Account": "CONTOSO\\admin", "Changes": 2, "LocalTime": "2026-12-23 00:15", "Pages": "User accounts, Groups",
            "Details": 'alice/Home changed: "D:\\a" -> "D:\\b" | staff/Delete changed: "D:\\a" -> "1"', "Origins": desk + ", local console", "Programs": "console, " + api,
            "FirstEvent": rows[0]["TimeGenerated"], "LastEvent": rows[1]["TimeGenerated"], "Servers": "ftp01.example.com"})
        self.assertEqual(HOURS["alertDetailsOverride"], {"alertDisplayNameFormat": HOURS["name"] + " ({{User}})"})

    def test_the_details_of_an_alert_fit(self):
        for letter in ("x", '"', "\\", "\u6f22", "\U0001f600"):
            rows = [self.change(START, setting="%d %s" % (n, letter * 300), new=letter * 4000, page="Settings -> Logging -> Page %d" % n,
                                user="CONTOSO\\" + letter * 20, origin="remote desktop from %s 203.0.113.%d" % (letter * 15, 100 + n),
                                program='admin API (api_user="%d%s" api_from="198.51.100.%d")' % (n, letter * 200, n)) for n in range(9)]
            ((_, alert),) = run(HOURS, rows)
            details = {name: [shown(alert[column])] for name, column in HOURS["customDetails"].items()}
            self.assertLess(len(json.dumps(details, ensure_ascii=False).encode("utf-8")), 2048, letter)


if __name__ == "__main__":
    unittest.main()
