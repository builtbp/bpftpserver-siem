"""Check the Microsoft Sentinel workbook, and run its queries offline with few, many and no events.

sentinel/tools/kql_lite.py runs the queries. How the workbook looks can only be checked in a live
workspace: see sentinel/workbooks/README.md.

Needs PyYAML. Run: python3 -m unittest discover -s tests
"""

import datetime as dt
import json
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sentinel" / "tools"))

from offline_workspace import START, event, open_workspace, sample_events  # noqa: E402

WORKBOOK = json.loads((ROOT / "sentinel" / "workbooks" / "BulletProofFTPServer.json").read_text(encoding="utf-8"))
QUERIES = {item["name"]: item["content"] for item in WORKBOOK["items"] if item["type"] == 3}
PICKERS = {p["name"]: p for item in WORKBOOK["items"] if item["type"] == 9 for p in item["content"]["parameters"]}
MINUTE = dt.timedelta(minutes=1)
SERVER_FILTER = "| where '*' in ({Server}) or Computer in ({Server})\n"
# The events that the server does not log until an administrator turns them on, and the name of that setting.
OFF_BY_DEFAULT = {2002: "User Logged In", 3002: "Finished Uploading a New File", 3012: "Finished Downloading a File", 3021: "Deleted or Renamed a File"}


def show(name, rows, servers=()):
    """The rows a workbook item gets. The workbook puts the picked values into the query as text."""
    picker = PICKERS["Server"]
    picked = servers or [picker["typeSettings"]["selectAllValue"]]
    text = QUERIES[name]["query"].replace("{Server}", picker["delimiter"].join(picker["quote"] + s + picker["quote"] for s in picked))
    return open_workspace(rows, now=START).query(text.replace("{TimeRange:grain}", "1h"))


def totals(rows, servers=()):
    return {row["Tile"]: row["Events"] for row in show("totals", rows, servers).rows}


def event_ids(query):
    return {int(n) for group in re.findall(r"EventID (?:==|in) \(?([\d, ]+)", query) for n in re.findall("[0-9]+", group)}


def activity(event_id, user="", address="", path="", detail="", size="", minutes=0, server="ftp01.example.com", level=4):
    row = event(event_id, [user, address, "[000042]", path, detail or "text", size, ""], START + minutes * MINUTE, level=level)
    return {**row, "Computer": server}


def failed_login(user, address, reason, minutes=0, protocol="FTP", server="ftp01.example.com"):
    row = event(2003, [user, address, "", "", reason, protocol, "password", "failure"], START + minutes * MINUTE, level=3)
    return {**row, "Computer": server}


def log_output(event_id, output, state="working", dropped=0, detail="text", minutes=0, server="ftp01.example.com"):
    values = [detail, output, state, "482", "0", str(dropped), "", "", "", "2027.0.0.1" if event_id == 8004 else ""]
    return {**event(event_id, values, START + minutes * MINUTE, level=3 if event_id in (8002, 8005) else 4), "Computer": server}


class Layout(unittest.TestCase):
    def test_pickers(self):
        time, server = PICKERS["TimeRange"], PICKERS["Server"]
        self.assertEqual((time["type"], time["isRequired"], server["type"], server["isRequired"], server["multiSelect"]), (4, True, 2, True, True))
        self.assertEqual((server["value"], server["typeSettings"]["additionalResourceOptions"]), (["value::all"], ["value::all"]))
        rows = [activity(2002, server=name) for name in ("ftp02.example.com", "ftp01.example.com", "ftp02.example.com")]
        self.assertEqual(open_workspace(rows).query(server["query"]).rows, [{"Computer": "ftp01.example.com"}, {"Computer": "ftp02.example.com"}])

    def test_every_query_follows_the_pickers(self):
        for name, content in {**QUERIES, "Server": PICKERS["Server"]}.items():
            self.assertEqual((content["timeContextFromParameter"], content["queryType"], content["resourceType"]),
                             ("TimeRange", 0, "microsoft.operationalinsights/workspaces"), name)
            self.assertEqual(re.findall(r"\b(\w*Events?)\n", content["query"]), ["BPFTPEvents"], name)
            self.assertNotIn("ago(", content["query"], name)
            if name != "Server":
                self.assertIn("BPFTPEvents\n" + SERVER_FILTER, content["query"].replace("\n    ", "\n"), name)

    def test_names_are_unique(self):
        names = [item["name"] for item in WORKBOOK["items"]]
        self.assertEqual(len(names), len(set(names)))

    def test_settings_name_columns_that_the_query_returns(self):
        for name, content in QUERIES.items():
            columns = set(show(name, []).columns)
            grid, chart, tiles = (content.get(k, {}) for k in ("gridSettings", "chartSettings", "tileSettings"))
            used = [f["columnMatch"] for f in grid.get("formatters", [])] + [s["columnId"] for s in grid.get("labelSettings", [])]
            used += [chart.get("xAxis"), *chart.get("yAxis", []), chart.get("group")] if chart else []
            used += [part["columnMatch"] for part in tiles.values() if isinstance(part, dict)]
            self.assertTrue(used, name)
            self.assertLessEqual(set(used), columns, name)

    def test_charts_name_every_series(self):
        for name in ("logins over time", "files over time", "data over time"):
            query = QUERIES[name]["query"]
            series = {row["Activity"] for row in show(name, [activity(n, "a", "192.0.2.1", size="1") for n in event_ids(query)]).rows}
            self.assertEqual({s["seriesName"] for s in QUERIES[name]["chartSettings"]["seriesLabelSettings"]}, series, name)

    def test_empty_items_say_why(self):
        for name, content in QUERIES.items():
            if name == "totals":
                continue
            message = content["noDataMessage"]
            self.assertRegex(message, r"\ANo .* in this time range\.", name)
            needs = [setting for event_id, setting in OFF_BY_DEFAULT.items() if event_id in event_ids(content["query"])]
            for setting in needs:
                self.assertIn(setting, message, name)
            self.assertEqual("by default" in message and "Settings > Logging > Events > Windows Event Log" in message, bool(needs), name)


class Content(unittest.TestCase):
    def test_no_events(self):
        for name in QUERIES:
            if name != "totals":
                self.assertEqual(show(name, []).rows, [], name)
        rows = show("totals", []).rows
        self.assertEqual([row["Events"] for row in rows], [0] * 9)
        self.assertEqual([row["Tile"] for row in rows if row["Hint"]], ["Successful logins", "Uploads", "Downloads", "Deletes"])

    def test_totals(self):
        rows = [activity(n, detail="BAN-IP: [-203.0.113.50] was added to the ban-ip-list.", level=2)
                for n in (2001, 2002, 2003, 2003, 2004, 3001, 3002, 3003, 3011, 3012, 3012, 3012, 3021, 3022, 4003, 4011, 4015, 5001, 6002, 9001)]
        rows.append(event(8001, ["EXAMPLE\\admin", "PC1", "local", "console", "Logging", "Log/Level", "changed", "1", "2"]))
        rows.append(event(1000, ["The service started."]))  # Not a warning, so not counted.
        rows += [log_output(8002, "json", "failed"), log_output(8005, "https"), log_output(8003, "json"), log_output(8004, "eventlog")]  # The first two are warnings.
        rows.append(activity(4015, detail="BAN-IP: [+192.0.2.10] was added to the ban-ip-list."))  # An address that is allowed, so not a ban.
        shown = show("totals", rows).rows
        self.assertEqual([(row["Tile"], row["Events"]) for row in shown], [
            ("Failed logins", 2), ("Successful logins", 1), ("Uploads", 1), ("Downloads", 3), ("Deletes", 1), ("Refused or denied", 2),
            ("Bans", 1), ("Errors and warnings", 5), ("Admin changes", 1)])
        self.assertEqual({row["Hint"] for row in shown}, {""})

    def test_a_table_shows_whatever_a_total_counts(self):
        names = {event_id: "event-%d" % event_id for event_id in event_ids(QUERIES["totals"]["query"])}
        rows = [activity(event_id, name, detail=name, level=2) for event_id, name in names.items()]
        self.assertGreater(len(rows), 30)
        self.assertEqual(sum(totals(rows).values()), len(rows))
        shown = {value for name, content in QUERIES.items() if content["visualization"] == "table"
                 for row in show(name, rows).rows for value in row.values() if isinstance(value, str)}
        self.assertLessEqual(set(names.values()), shown)

    def test_logins(self):
        rows = [failed_login("admin", "203.0.113.50", "User:[admin] was DENIED: reason %d." % n, minutes=n, protocol="SFTP" if n else "FTP") for n in range(3)]
        rows += [failed_login("alice", "198.51.100.23", "User:[alice] was DENIED: the account has expired.", minutes=90)]
        rows += [activity(2002, "alice", "198.51.100.23", minutes=n) for n in (5, 100)]
        first, second = show("failed logins", rows).rows
        self.assertEqual((first["ClientIP"], first["User"], first["Failed"], first["Protocols"], first["Last"], first["Detail"]),
                         ("203.0.113.50", "admin", 3, "FTP, SFTP", START + 2 * MINUTE, "User:[admin] was DENIED: reason 2."))
        self.assertEqual((second["User"], second["Failed"]), ("alice", 1))
        self.assertEqual(show("successful logins", rows).rows, [{"User": "alice", "ClientIP": "198.51.100.23", "Logins": 2, "Last": START + 100 * MINUTE}])
        hours = {(row["TimeGenerated"], row["Activity"]): row["Logins"] for row in show("logins over time", rows).rows}
        self.assertEqual(hours, {(START, "Login failed"): 3, (START, "Login"): 1, (START + 60 * MINUTE, "Login failed"): 1, (START + 60 * MINUTE, "Login"): 1})

    def test_files(self):
        rows = [activity(3002, "alice", size="1000"), activity(3002, "alice", size="24"), activity(3012, "alice", size="5000000000", minutes=61),
                activity(3012, "bob", size=""), activity(3021, "alice", "198.51.100.23", "D:\\FTP\\a&b.txt", minutes=62), activity(3003, "alice", size="7")]
        alice, bob = show("files by account", rows).rows
        self.assertEqual([alice[c] for c in ("User", "Uploads", "Uploaded", "Downloads", "Downloaded", "Deletes", "Last")],
                         ["alice", 2, 1024, 1, 5000000000, 1, START + 62 * MINUTE])
        self.assertEqual([bob[c] for c in ("User", "Uploads", "Uploaded", "Downloads", "Downloaded", "Deletes")], ["bob", 0, 0, 1, 0, 0])
        self.assertEqual([(row["TimeGenerated"], row["Activity"], row["Bytes"]) for row in show("data over time", rows).rows],
                         [(START, "Upload finished", 1024), (START + 60 * MINUTE, "Download finished", 5000000000), (START, "Download finished", 0)])
        self.assertEqual(sum(row["Files"] for row in show("files over time", rows).rows), 4)
        (deleted,) = show("latest deletes", rows).rows
        self.assertEqual((deleted["User"], deleted["ClientIP"], deleted["FilePath"]), ("alice", "198.51.100.23", "D:\\FTP\\a&b.txt"))

    def test_refused_and_banned(self):
        ban = "BAN-IP: [%s] was added to the ban-ip-list."
        rows = [activity(4015, detail=ban % rule, minutes=n) for n, rule in enumerate(("-203.0.113.50", "!2001:db8:0:1::/64", "-*.example.net", "+192.0.2.10"))]
        rows += [activity(4011, address="203.0.113.50", detail="refused", minutes=n) for n in (10, 11)]
        rows += [activity(4003, "bob", "198.51.100.24", detail="INFO: request DENIED to delete 'D:\\FTP\\plan.txt'.", minutes=20)]
        shown = [(row["ClientIP"], row["Activity"], row["Events"], row["Detail"]) for row in show("refused addresses", rows).rows]
        self.assertEqual(shown, [
            ("203.0.113.50", "Refused: banned", 2, "refused"),
            ("", "Address added to the ban list", 1, ban % "-*.example.net"),
            ("", "Address added to the ban list", 1, ban % "!2001:db8:0:1::/64"),
            ("203.0.113.50", "Address added to the ban list", 1, ban % "-203.0.113.50")])
        (denied,) = show("denied requests", rows).rows
        self.assertEqual((denied["User"], denied["ClientIP"], denied["Activity"], denied["Detail"]),
                         ("bob", "198.51.100.24", "Delete denied", "INFO: request DENIED to delete 'D:\\FTP\\plan.txt'."))

    def test_errors(self):
        rows = [activity(6002, detail="SFTP error A", minutes=n, level=2) for n in range(3)] + [activity(9001, detail="Server error B", minutes=9, level=2)]
        rows += [event(6010, ["Renewal failed."], START, level=3), event(6011, ["Reload done."], START), activity(4003, level=3)]
        rows += [log_output(8002, "json", "failed", detail="JSON log stopped.", minutes=5), log_output(8003, "json"), log_output(8004, "eventlog")]
        shown = [(row["EventLevelName"], row["Activity"], row["Events"], row["Detail"]) for row in show("errors", rows).rows]
        self.assertEqual(shown, [("Error", "Server error", 1, "Server error B"), ("Warning", "Log output stopped", 1, "JSON log stopped."),
                                 ("Error", "SFTP error", 3, "SFTP error A"), ("Warning", "Certificate renewal failed", 1, "Renewal failed.")])

    def test_log_outputs(self):
        """The latest report about each output, the failed ones first."""
        rows = [log_output(8004, "eventlog", minutes=n) for n in (0, 5, 10)] + [log_output(8004, "eventlog", server="ftp02.example.com", minutes=8)]
        rows += [log_output(8002, "syslog", "failed", minutes=6), log_output(8003, "syslog", dropped=7, detail="Syslog works again.", minutes=9)]
        rows += [log_output(8003, "json", minutes=1), log_output(8002, "json", "failed", dropped=3, detail="JSON log stopped.", minutes=7)]
        rows += [log_output(8002, "later", "failed", minutes=2), activity(9001, detail="Server error B", minutes=11, level=2)]
        rows += [log_output(8004, "https", minutes=12), log_output(8005, "https", detail="2 events refused.", minutes=13)]
        rows += [log_output(8002, "https", "off", dropped=2, detail="2 records were lost.", minutes=3, server="ftp02.example.com")]
        shown = [[row[c] for c in ("Computer", "Output", "Last", "State", "Dropped", "Detail")] for row in show("log outputs", rows).rows]
        self.assertEqual(shown, [
            ["ftp01.example.com", "JSON log", START + 7 * MINUTE, "failed", 3, "JSON log stopped."],
            ["ftp01.example.com", "later", START + 2 * MINUTE, "failed", 0, "text"],
            ["ftp02.example.com", "Log shipping", START + 3 * MINUTE, "off", 2, "2 records were lost."],
            ["ftp01.example.com", "Log shipping", START + 13 * MINUTE, "working", 0, "2 events refused."],
            ["ftp01.example.com", "Windows Event Log", START + 10 * MINUTE, "working", 0, "text"],
            ["ftp01.example.com", "Syslog", START + 9 * MINUTE, "working", 7, "Syslog works again."],
            ["ftp02.example.com", "Windows Event Log", START + 8 * MINUTE, "working", 0, "text"]])

    def test_admin_changes(self):
        values = ["EXAMPLE\\admin", "PC1", "local", "console", "Logging", "Log/Level", "changed", "1", "2"]
        (row,) = show("admin changes", [event(8001, values)]).rows
        self.assertEqual([row[c] for c in ("User", "Machine", "Page", "Setting", "Action", "OldValue", "NewValue")],
                         ["EXAMPLE\\admin", "PC1", "Logging", "Log/Level", "changed", "1", "2"])

    def test_server_picker(self):
        servers = ("ftp01.example.com", "ftp02.example.com", "ftp03.example.com")
        rows = [{**activity(n, "alice", "198.51.100.23", detail="text", level=2), "Computer": server}
                for server in servers for n in (2002, 2003, 3002, 3012, 3021, 4003, 4011, 6002, 8001, 8002)]
        self.assertEqual(sum(totals(rows).values()), len(rows))
        self.assertEqual(totals(rows, servers[:1])["Failed logins"], 1)
        self.assertEqual(totals(rows, servers[1:])["Failed logins"], 2)
        for name in set(QUERIES) - {"totals"}:
            only = [row for row in rows if row["Computer"] == servers[1]]
            self.assertTrue(show(name, only).rows, name)
            self.assertEqual(show(name, rows, servers[1:2]).rows, show(name, only).rows, name)

    def test_many_events(self):
        """A grid shows the first 100 rows: the busiest accounts and addresses, or the latest events."""
        rows = [activity(n, "user%03d" % i, "2001:db8::%x" % i, "D:\\FTP\\%d.txt" % i, "text %d" % i, "1", minutes=i, level=2)
                for i in range(130) for n in (2002, 3021, 4003, 4011, 6002, 8001)]
        rows += [failed_login("user%03d" % i, "2001:db8::%x" % i, "text", minutes=i) for i in range(130) for _ in range(2 if i < 60 else 1)]
        rows += [log_output(8004, "eventlog", server="ftp%03d.example.com" % i) for i in range(130)]
        for name in ("failed logins", "successful logins", "files by account", "latest deletes", "refused addresses", "denied requests", "errors",
                     "log outputs", "admin changes"):
            self.assertEqual(len(show(name, rows).rows), 100, name)
        self.assertEqual([row["Failed"] for row in show("failed logins", rows).rows], [2] * 60 + [1] * 40)
        self.assertEqual(show("latest deletes", rows).rows[0]["User"], "user129")

    def test_samples(self):
        rows = sample_events("basic-events.xml")[0] + sample_events("detection-traffic.xml")[0]
        counted, ids = totals(rows), [row["EventID"] for row in rows]
        self.assertEqual([counted[k] for k in ("Failed logins", "Successful logins", "Uploads", "Downloads", "Deletes")], [ids.count(n) for n in (2003, 2002, 3002, 3012, 3021)])
        self.assertEqual(sum(row["Failed"] for row in show("failed logins", rows).rows), counted["Failed logins"])
        self.assertEqual(sum(row["Logins"] for row in show("logins over time", rows).rows), counted["Failed logins"] + counted["Successful logins"])
        by_account = show("files by account", rows).rows
        for column in ("Uploads", "Downloads", "Deletes"):
            self.assertEqual(sum(row[column] for row in by_account), counted[column])
        refused = sum(row["Events"] for name in ("refused addresses", "denied requests") for row in show(name, rows).rows)
        self.assertEqual(refused, counted["Refused or denied"] + counted["Bans"])
        self.assertEqual(sum(row["Events"] for row in show("errors", rows).rows), counted["Errors and warnings"])


if __name__ == "__main__":
    unittest.main()
