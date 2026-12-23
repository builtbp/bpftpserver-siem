"""Run the Microsoft Sentinel parsers offline, on the samples and on hand-written events.

sentinel/tools/kql_lite.py runs the published KQL itself, so these tests check the text that gets
deployed. It is not a Kusto engine: sentinel/parsers/README.md says what was tested in Microsoft
Sentinel itself.

Needs PyYAML. Run: python3 -m unittest discover -s tests
"""

import datetime as dt
import itertools
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sentinel" / "tools"))

import build_asim_parsers  # noqa: E402
from build_azuredeploy import RECORD_FIELDS, TABLE_COLUMNS  # noqa: E402
from kql_lite import INGESTED, KqlError, Table, Workspace, has, has_any_ipv4_prefix  # noqa: E402
from offline_workspace import (  # noqa: E402
    MESSAGE_IDS, PARSERS, START, event, hash_of, hide, load_parser, names_for, open_workspace, record, record_row, sample_events, sample_records, username_type)

AUTHENTICATION = "AuthenticationBuiltBPBulletProofFTPServer"
FILE_EVENT = "FileEventBuiltBPBulletProofFTPServer"
SCHEMAS = {"Authentication": AUTHENTICATION, "FileEvent": FILE_EVENT}
SHIPPING = "LogShipping"  # The end of the names of the ASIM parsers that read the server's own records.
STATS = " (00:00:01 - 2.000 KB - 2.000 KBytes/s)"

# Every way a <Data> element can arrive: named or not, either quote, empty or self-closed, on one line or not,
# and with or without something around it.
FORMS = {
    "named": {},
    "named, single quotes": {"quote": "'"},
    "named, self-closed": {"closed": True},
    "named, escaped quotes": {"quotes_escaped": True},
    "unnamed": {"named": False},
    "unnamed, self-closed": {"named": False, "closed": True},
    "one element per line": {"closed": True, "gap": "\r\n  "},
    "no wrapper": {"wrapper": ("", "")},
    "wrapper with a namespace": {"wrapper": ('<EventData xmlns="http://schemas.microsoft.com/win/2004/08/events/event">', "</EventData>")},
    "DataItem wrapper": {"wrapper": ('<DataItem type="System.XmlData" time="2026-11-29T14:00:00.0000000Z"><EventData>', "</EventData></DataItem>")},
}

# Values that are easy to read wrongly.
HARD_VALUES = [
    "", "alice", "smith&jones", "O'Brien", 'say "hi"', "<b>", "a > b", "&lt;", "&amp;amp;", "D:\\FTP\\R&D\\plan <1>.txt",
    "2001:db8::17", "100% 5", "caf\u00e9 \u6587\u4ef6.txt", "x" * 4000, "/>", " padded ", "42",
]

# (event ID, values) for the events the server writes, worded the way it words them.
REAL_EVENTS = [
    (1000, ["The service could not start: port 21 is in use."]),
    (2001, ["", "198.51.100.23", "[000042]", "", "INFO: ftp-client connected.", "", ""]),
    (2002, ["alice", "198.51.100.23", "[000042]", "", "INFO: logged in.", "", "success"]),
    (2003, ["admin", "203.0.113.50", "[000043]", "", "User:[admin] was DENIED: unknown account or wrong password.", "FTPS", "password", "failure"]),
    (2003, ["bob", "2001:db8::17", "", "", "Invalid Public-Key submitted for user:[bob] IP:[2001:db8::17] Port:[50022]", "SFTP", "publickey", "failure"]),
    (2004, ["alice", "198.51.100.23", "[000042]", "", "INFO: user disconnected gracefully. (00:01:07)", "", "success"]),
    (2004, ["", "198.51.100.24", "[000044]", "", "INFO: user disconnected gracefully.", "", "success"]),
    (3001, ["alice", "198.51.100.23", "[000042]", "D:\\FTP\\alice\\report.csv", "INFO: upload started of 'report.csv' into 'D:\\FTP\\alice'.", "", ""]),
    (3002, ["alice", "198.51.100.23", "[000042]", "D:\\FTP\\alice\\report.csv", "INFO: upload finished of 'report.csv' into 'D:\\FTP\\alice'. Stats:" + STATS + ".", "2048", "success"]),
    (3003, ["alice", "198.51.100.23", "[000042]", "D:\\FTP\\alice\\big.iso", "INFO: upload aborted of 'big.iso' into 'D:\\FTP\\alice'. Stats:" + STATS + ".", "1024", "aborted"]),
    (3003, ["alice", "198.51.100.23", "[000042]", "D:\\FTP\\alice\\big.iso", "INFO: upload aborted. Partial file of 'D:\\FTP\\alice\\big.iso' was deleted.", "1024", "aborted"]),
    (3011, ["alice", "198.51.100.23", "[000042]", "\\\\nas\\share\\orders.xml", "INFO: download started of '\\\\nas\\share\\orders.xml'.", "", ""]),
    (3012, ["alice", "198.51.100.23", "[000042]", "\\\\nas\\share\\orders.xml", "INFO: download finished of '\\\\nas\\share\\orders.xml'. Stats:" + STATS, "5000000000", "success"]),
    (3013, ["alice", "198.51.100.23", "[000042]", "D:\\FTP\\alice\\big.iso", "INFO: download aborted of 'D:\\FTP\\alice\\big.iso'. Stats:" + STATS, "0", "aborted"]),
    (3021, ["smith&jones", "198.51.100.25", "[000045]", "D:\\FTP\\R&D\\old.tmp", "INFO: request ALLOWED to delete the file 'D:\\FTP\\R&D\\old.tmp'.", "", "success"]),
    (3021, ["alice", "198.51.100.23", "[000042]", "D:\\FTP\\alice\\Reports 2026\\", "INFO: request ALLOWED to delete the file 'D:\\FTP\\alice\\Reports 2026\\'.", "", "success"]),
    (3022, ["alice", "198.51.100.23", "[000042]", "D:\\FTP\\alice\\a.txt -> D:\\FTP\\alice\\b.txt", "INFO: request ALLOWED to rename file from 'D:\\FTP\\alice\\a.txt' to 'D:\\FTP\\alice\\b.txt'.", "", "success"]),
    (3023, ["CONTOSO\\carol", "198.51.100.26", "[000046]", "D:\\FTP\\new", "INFO: request ALLOWED to create folder 'D:\\FTP\\new'.", "", "success"]),
    (3024, ["alice", "198.51.100.23", "[000042]", "D:\\FTP\\alice", "INFO: request ALLOWED to change into 'D:\\FTP\\alice'.", "", "success"]),
    (4002, ["dave@example.com", "198.51.100.27", "[000047]", "D:\\FTP\\secret.txt", "INFO: request DENIED to download 'D:\\FTP\\secret.txt'.", "", "denied"]),
    (4003, ["alice", "198.51.100.23", "[000042]", "D:\\FTP\\keep.txt", "INFO: request DENIED to delete the file 'D:\\FTP\\keep.txt'.", "", "denied"]),
    (4003, ["alice", "198.51.100.23", "[000042]", "upload.exe", "INFO: request DENIED to delete the file 'upload.exe'.", "", "denied"]),
    (4003, ["alice", "198.51.100.23", "[000042]", "<invalid path>", "INFO: request DENIED to delete the file '<invalid path>'.", "", "denied"]),
    (4004, ["alice", "198.51.100.23", "[000042]", "D:\\FTP\\x -> y.txt", "INFO: request DENIED to rename 'D:\\FTP\\x -> y.txt'. (Initial Protocol Request)", "", "denied"]),
    (4004, ["alice", "198.51.100.23", "[000042]", "D:\\FTP\\a.txt -> D:\\FTP\\b.txt", "INFO: request DENIED to rename file from 'D:\\FTP\\a.txt' to 'D:\\FTP\\b.txt'.", "", "denied"]),
    (4005, ["alice", "198.51.100.23", "[000042]", "D:\\FTP\\new", "INFO: request DENIED to create folder 'D:\\FTP\\new'.", "", "denied"]),
    (4011, ["", "", "", "", "INFO: ftp-client connection failed. IP:[203.0.113.60] is BANNED from the BulletProof FTP Server.", "", "denied"]),
    (4015, ["", "", "", "", "BAN-IP: [-203.0.113.50] was added to the ban-ip-list.", "", ""]),
    (5002, ["The license has expired. The server is running in limited mode."]),
    (6001, ["", "198.51.100.90", "[000048]", "", "TLS handshake failed: no shared cipher", "", "failure"]),
    (8001, ["CONTOSO\\admin", "FTP01", "remote desktop from PC7 192.0.2.15", "console", "Security", "Security/MaxAttempts", "changed", '"5"', '"10"']),
    (8002, ["Syslog stopped working at 2026-11-29 14:02:39 (Connection refused). 12 records are waiting.",
            "syslog", "failed", "910", "12", "0", "0", "60", "Connection refused", ""]),
    (8002, ["JSON log stopped working at 2026-11-29 14:02:39 (There is not enough space on the disk). 3 records are lost so far.",
            "json", "failed", "1842", "0", "3", "3", "41", "There is not enough space on the disk", ""]),
    (8003, ["JSON log works again. It had stopped at 2026-11-29 14:02:39 for 4 minutes (There is not enough space on the disk). 7 records were lost.",
            "json", "working", "1850", "0", "7", "7", "240", "There is not enough space on the disk", ""]),
    (8002, ["Syslog: 12 records were lost when the server stopped (Connection refused).",
            "syslog", "failed", "910", "0", "12", "12", "", "Connection refused", ""]),
    (8004, ["Heartbeat: Windows Event Log is working. Since the server started: 482 written, 0 waiting, 0 lost. Version 2027.0.0.1.",
            "eventlog", "working", "482", "0", "0", "", "", "", "2027.0.0.1"]),
    (8005, ["Log shipping: the collector refused 2 events (Azure did not accept the request: check the name of the stream). They are kept and tried again later.",
            "https", "working", "910", "2", "0", "", "", "Azure did not accept the request: check the name of the stream", ""]),
    (8005, ["Log shipping: the collector refused 40 events (they are too long). They are kept and tried again later. 3 older ones had to make room and are lost.",
            "https", "working", "910", "1000", "3", "3", "", "they are too long", ""]),
    (8011, ["admin", "203.0.113.50", "Brute force: 10 failed logins for account [admin] from 203.0.113.50 in 5 minutes.", "10", "5", "", "", ""]),
    (8012, ["erin", "203.0.113.50", "Password spray: failed logins for 5 different accounts from 203.0.113.50 in 10 minutes, the last one for account [erin]. "
            "That makes 64 failed logins since the last alert.", "5", "10", "", "64", ""]),
    (8013, ["", "2001:db8:0:1::17", "Address banned: the server has banned 2001:db8:0:1::/64.", "", "", "", "", ""]),
    (8014, ["alice", "198.51.100.23", "Mass download: account [alice] downloaded 100 files (4.6 GB) in 10 minutes, the last one to 198.51.100.23.",
            "100", "10", "5000000000", "", ""]),
    (8014, ["", "", "Mass download: there were 92 more alerts in the last 10 minutes, among them for [bob], [carol].", "", "10", "", "", "92"]),
    (8015, ["alice", "198.51.100.23", "Mass delete: account [alice] deleted 50 files and folders in 10 minutes, the last one from 198.51.100.23.",
            "50", "10", "", "", ""]),
    (8016, ["CONTOSO\\admin", "", "Admin change outside working hours: [CONTOSO\\admin] changed a setting or an account on Sunday at 03:12. "
            "That makes 14 changes since the last alert.", "", "", "", "14", ""]),
    (8017, ["", "198.51.100.90", "Failed handshakes: 20 failed TLS or SSH handshakes from 198.51.100.90 in 5 minutes.", "20", "5", "", "", ""]),
    (8018, ["CONTOSO\\admin", "", "Test alert: [CONTOSO\\admin] has sent it from the alerts page of the server. No rule has raised it.",
            "", "", "", "", ""]),
]

# The columns of BPFTPEvents that hold a value of an event. Without a value, a number is null and a text is empty.
NUMBERS = ("Bytes", "Written", "Waiting", "Dropped", "Lost", "DurationSeconds", "Count", "Minutes", "SinceLast", "HeldAlerts")
VALUES = ("User", "ClientIP", "SessionID", "FilePath", "Detail", "Result", "Protocol", "Method",
          "Machine", "Origin", "Program", "Page", "Setting", "Action", "OldValue", "NewValue",
          "Output", "State", "Reason", "Version", *NUMBERS)


def real_rows(**form):
    return [event(event_id, values, START + dt.timedelta(seconds=n), **form) for n, (event_id, values) in enumerate(REAL_EVENTS)]


def real_records():
    # The server gives no record the event ID 1000.
    return [record(event_id, values, START + dt.timedelta(seconds=n)) for n, (event_id, values) in enumerate(REAL_EVENTS) if event_id != 1000]


def record_of(row):
    """The record that the server sends itself, for a row of the Event table."""
    values = open_workspace([row]).query("BPFTPEvents").rows[0]
    names = ["FilePath" if name == "Path" else name for name in names_for(row["EventID"])]
    if row["EventID"] in MESSAGE_IDS:
        names = ["Detail"]
    return {**record(row["EventID"], ["" if values[name] is None else str(values[name]) for name in names], row["TimeGenerated"]), "computer": row["Computer"]}


def named_columns(event_id, values):
    """What BPFTPEvents must return for these values, from the event contract."""
    if event_id in MESSAGE_IDS:
        return {"Detail": values[0]}
    row = {("FilePath" if n == "Path" else n): v for n, v in zip(names_for(event_id), values)}
    return {n: (int(v) if v else None) if n in NUMBERS else v for n, v in row.items()}


class Interpreter(unittest.TestCase):
    """The parts of kql_lite.py that the other tests rely on, checked against Microsoft's KQL reference."""

    def value(self, expression):
        return Workspace({"T": Table(["A"], [{"A": 1}])}).query("T | project X = " + expression).rows[0]["X"]

    def test_values(self):
        for expression, expected in {
            r"@'a\b'": "a\\b", r"'a\\b'": "a\\b", '@"say ""hi"""': 'say "hi"', "1 + 2 * 3": 7, "(1 + 2) * 3": 9, "3 - 2 + 1": 2, "3 - (2 + 1)": 0,
            "tolong('482113')": 482113, "tolong('')": None, "tolong('x')": None, "tostring(long(null))": "",
            "'Dir/file' has 'FILE'": True, "'Dirfile' has 'file'": False, "'a&b' has 'b'": True, "'a' =~ 'A'": True,
            "'Dir/file' has_any ('FILE')": True, "'Dirfile' has_any ('file')": False, "'a&b' has_any ('x', 'b')": True,
            "'North America' startswith 'north'": True, "'a' == 'A'": False, "'B' in~ ('a', 'b')": True,
            "'x' !in ('a', 'b')": True, "extract(@'(a+)(b)?', 2, 'caat')": "", "extract(@'(\\d+)', 1, 'no digits')": "",
            "extract_all(@'(\\d)', 'a1b2')": ["1", "2"], "extract_all(@'(\\d)', 'ab')": None,
            "extract_all(@'(\\d)', 'a1b2')[5]": None, "array_length(extract_all(@'(\\d)', 'ab'))": None,
            "replace_strings('&amp;lt;', dynamic(['&lt;', '&amp;']), dynamic(['<', '&']))": "&lt;",
            "iff(long(null) == 1, 'yes', 'no')": "no", "coalesce('', 'b')": "b", "indexof('a -> b', ' -> ')": 1,
            "has_any_ipv4_prefix('05:04:54 192.0.2.1 GET', dynamic(['192.0.', '198.51.']))": True,
            "has_any_ipv4_prefix('05:04:54 192.0.2.1 GET', dynamic(['192.0']))": False,
            "long(null) == 1 or true": True, "isempty(extract(@'x(y)', 1, 'z'))": True,
            "toscalar(T | summarize N = count(), M = max(A))": 1, "toscalar(T | where A == 7)": None,
        }.items():
            with self.subTest(expression):
                self.assertEqual(self.value(expression), expected)

    def test_dates_and_times(self):
        """Tried on Microsoft's engine, like the next two."""
        noon = "(datetime(2026-12-22) + 12h)"
        for expression, expected in {
            "(time(06:00) - time(22:00)) % 1d": dt.timedelta(hours=8), "time(8:30) / 1h": 8.5, "(time(00:00) - time(00:00)) % 1d": dt.timedelta(0),
            "toint(dayofweek(datetime(2026-12-22)) / 1d)": 2, "toint(dayofweek(datetime(2026-12-27) + 23h) / 1d)": 0,
            "startofday(%s) == datetime(2026-12-22)" % noon: True, "isnull(startofday(datetime(null)))": True,
            "datetime_utc_to_local(%s, 'America/New_York') - datetime(2026-12-22)" % noon: dt.timedelta(hours=7),
            "datetime_utc_to_local(datetime(2026-07-01), 'America/New_York') - datetime(2026-07-01)": dt.timedelta(hours=-4),
            "datetime_utc_to_local(%s, 'Asia/Kolkata') - datetime(2026-12-22)" % noon: dt.timedelta(hours=17, minutes=30),
            "isnull(datetime_utc_to_local(%s, 'Pacific Standard Time'))" % noon: True, "isnull(datetime_utc_to_local(%s, ''))" % noon: True,
            "format_datetime(%s + 90s, 'yyyy-MM-dd HH:mm')" % noon: "2026-12-22 12:01", "format_datetime(datetime(null), 'HH:mm')": "",
        }.items():
            with self.subTest(expression):
                self.assertEqual(self.value(expression), expected)

    def test_properties_and_lists(self):
        for expression, expected in {
            "tostring(bag_pack('a', 'x', 'b', 2).a)": "x", "tostring(bag_pack('a', 'x').c)": "", "tostring(bag_pack('a', 'x')['a'])": "x",
            "strcat_array(array_sort_asc(dynamic(['b', 'C', 'a'])), ' ')": "C a b", "tolower('AbC')": "abc",
            "replace_regex('A-B: C: text: x', @'^(?:[A-Z-]+: )+', '')": "text: x", "replace_regex('text', 'x', 'y')": "teyt",
        }.items():
            with self.subTest(expression):
                self.assertEqual(self.value(expression), expected)

    def test_join_and_arg_min(self):
        rows = [{"A": 3, "B": "x", "C": "p"}, {"A": 1, "B": "x", "C": "q"}, {"A": 2, "B": "y", "C": "r"}, {"A": 4, "B": "X", "C": "s"}]
        workspace = Workspace({"T": Table(["A", "B", "C"], rows)})
        self.assertEqual(workspace.query("T | summarize arg_min(A, C), N = count() by B | order by A asc").rows,
                         [{"B": "x", "A": 1, "C": "q", "N": 2}, {"B": "y", "A": 2, "C": "r", "N": 1}, {"B": "X", "A": 4, "C": "s", "N": 1}])
        found = workspace.query("let R = T | where A < 3 | project B, D = A; T | join kind=inner R on B | order by A asc")
        self.assertEqual((found.columns, [(r["A"], r["B"], r["B1"], r["D"]) for r in found.rows]), (["A", "B", "C", "B1", "D"], [(1, "x", "x", 1), (2, "y", "y", 2), (3, "x", "x", 1)]))

    def test_union(self):
        """Tried on Microsoft's engine."""
        rows = [{"A": 1, "B": "x"}, {"A": 2, "B": "y"}]
        workspace = Workspace({"Log_1": Table(["A", "B"], rows), "Log_2": Table(["B", "A"], [{"A": 3, "B": "z"}])})
        for query in ("union Log_1, Log_2", "union Log*", "union (Log_1 | where A > 0), Log_2 | where A < 9", "union isfuzzy=true (union No*thing), (union L*_*)"):
            self.assertEqual([(r["A"], r["B"]) for r in workspace.query(query).rows], [(1, "x"), (2, "y"), (3, "z")], query)
        found = workspace.query("union isfuzzy=true (datatable(A: int, C: string, D: long) []), (union No*)")
        self.assertEqual((found.columns, found.rows), (["A", "C", "D"], []))
        found = workspace.query("union isfuzzy=true (datatable(A: int, C: string, D: long) []), (union Log_*) | where A == 1")
        self.assertEqual(found.rows, [{"A": 1, "B": "x", "C": "", "D": None}])

    def test_the_first_row_of_each_group(self):
        """Tried on Microsoft's engine."""
        rows = [{"A": 3, "B": "x", "C": "p"}, {"A": 1, "B": "x", "C": "q"}, {"A": 2, "B": "y", "C": "r"}]
        found = Workspace({"T": Table(["B", "C", "A"], rows)}).query("T | summarize arg_min(A, *) by B")
        self.assertEqual((found.columns, found.rows), (["B", "A", "C"], [{"B": "x", "A": 1, "C": "q"}, {"B": "y", "A": 2, "C": "r"}]))

    def test_the_items_of_one_extend_do_not_see_each_other(self):
        """Tried on Microsoft's engine: B is 10 there too, and a column that is new in the same extend is unknown."""
        self.assertEqual(Workspace({"T": Table(["A"], [{"A": 5}])}).query("T | extend A = 1, B = A * 2").rows, [{"A": 1, "B": 10}])

    def test_the_row_before(self):
        """Tried on Microsoft's engine, as are the percentiles below."""
        rows = [{"A": 3, "B": "x"}, {"A": 1, "B": "y"}, {"A": 2, "B": "y"}]
        found = Workspace({"T": Table(["A", "B"], rows)}).query("T | order by A asc | extend P = prev(A), Q = prev(B), D = A - prev(A)").rows
        self.assertEqual([(r["A"], r["P"], r["Q"], r["D"]) for r in found], [(1, None, "", None), (2, 1, "y", 1), (3, 2, "y", 1)])
        found = Workspace({"T": Table(["A", "B"], rows)}).query("T | order by A asc | extend D = A - prev(A) | extend L = min_of(A, prev(D)), M = max_of(D, prev(D))").rows
        self.assertEqual([(r["A"], r["D"], r["L"], r["M"]) for r in found], [(1, None, 1, None), (2, 1, 2, 1), (3, 1, 1, 1)])

    def test_percentiles(self):
        for values, expected in (([5], 5), ([1, 9], 1), ([9, 1, 2], 2), ([1, 2, 3, 9], 2), ([None, 4], 4), ([None], None)):
            table = Table(["A"], [{"A": v} for v in values])
            self.assertEqual(Workspace({"T": table}).query("T | summarize P = percentile(A, 50)").rows, [{"P": expected}], values)

    def test_anything_unknown_is_an_error(self):
        for query in ("T | extend B = prev(A)", "T | order by A asc | where A > 0 | extend B = prev(A)", "T | order by A asc | project B = prev(A)",
                      "T | mv-expand A", "T | extend B = 1, C = B", "T | extend B = no_such_function(A)", "T | where No == 1", "T | project-away No",
                      "T | extend B = extract(@'(?<=x)(y)', 1, 'xy')", "T | where A has 'x'", "No",
                      "T | project A | extend B = ingestion_time()", "T | extend B = time(24:00)", "union No*", "union T, No*", "union isfuzzy=true No*",
                      "union T, (T | project B = A) | where A == 1", "union T, (T | project A = 'x')", "T | summarize arg_min(A, *) by B = A + 1",
                      "union (datatable(A: int) []), (datatable(A: long) [])", "T | extend B = replace_regex('a', '(a)', @'\\1')", "T | join kind=leftouter T on A", "T | join kind=inner T on No"):
            with self.subTest(query), self.assertRaises(KqlError):
                Workspace({"T": Table(["A"], [{"A": 1}])}).query(query)


class EventsFunction(unittest.TestCase):
    """BPFTPEvents reads every value of every event into the right column."""

    def assert_row(self, row, event_id, values):
        expected = named_columns(event_id, values)
        for column in VALUES:
            if column == "ClientIP" and event_id in (4011, 4015):
                continue  # Can come from the text: see test_address_from_the_text_of_a_ban.
            self.assertEqual(row[column], expected.get(column, None if column in NUMBERS else ""), (event_id, column))

    def test_samples_read_the_same_as_with_an_xml_parser(self):
        for name in ("basic-events.xml", "detection-traffic.xml", "security-alerts.xml"):
            rows, expected = sample_events(name)
            result = open_workspace(rows).query("BPFTPEvents").rows
            self.assertEqual(len(result), len(expected))
            for row, (event_id, values) in zip(result, expected):
                self.assertEqual(row["EventID"], event_id)
                self.assert_row(row, event_id, values)

    def test_real_wording_in_every_form(self):
        for name, form in FORMS.items():
            with self.subTest(name):
                for row, (event_id, values) in zip(open_workspace(real_rows(**form)).query("BPFTPEvents").rows, REAL_EVENTS):
                    self.assert_row(row, event_id, values)

    def test_hard_values_in_every_position_and_form(self):
        for name, form in FORMS.items():
            with self.subTest(name):
                cases = []
                for event_id in (3024, 2003, 8001, 8002, 8014, 1000):
                    names = names_for(event_id)
                    for shift in range(len(HARD_VALUES)):
                        values = [HARD_VALUES[(shift + i) % len(HARD_VALUES)] for i in range(len(names))]
                        cases.append((event_id, ["" if n in NUMBERS else v for n, v in zip(names, values)]))
                rows = open_workspace([event(i, v, **form) for i, v in cases]).query("BPFTPEvents").rows
                for row, (event_id, values) in zip(rows, cases):
                    self.assert_row(row, event_id, values)

    def test_values_can_be_missing_at_the_end(self):
        for event_id, values in ((3012, ["alice", "198.51.100.23", "7", "/a", "text"]), (2003, ["bob", "203.0.113.7", "7", "", "why", "FTP", "password"]),
                                 (3012, []), (8001, ["CONTOSO\\admin", "FTP01"]), (8002, ["Text log stopped working.", "text", "failed", "7"]),
                                 (8011, ["alice", "203.0.113.7", "Brute force", "10"])):
            self.assert_row(open_workspace([event(event_id, values)]).query("BPFTPEvents").rows[0], event_id, values)
        # A value cut off in the middle, without its closing tag.
        row = event(3012, [], data="<EventData><Data Name=\"User\">alice</Data><Data Name=\"ClientIP\">198.51.1")
        self.assertEqual(open_workspace([row]).query("BPFTPEvents").rows[0]["ClientIP"], "198.51.1")

    def test_a_single_value_is_a_message_whatever_the_event(self):
        row = open_workspace([event(1999, ["Only a message"])]).query("BPFTPEvents").rows[0]
        self.assertEqual((row["User"], row["Detail"], row["Activity"]), ("", "Only a message", "Event 1999"))

    def test_only_this_servers_events(self):
        rows = [dict(event(2002, ["alice"]), Source="Another source"), dict(event(2002, ["alice"]), EventLog="System")]
        self.assertEqual(open_workspace(rows).query("BPFTPEvents").rows, [])

    def test_every_event_has_a_name(self):
        ids = [0, 1000, *range(2001, 2005), *range(3001, 3004), *range(3011, 3014), *range(3021, 3025), *range(4001, 4007),
               *range(4010, 4017), 5001, 5002, 6001, 6002, 6010, 6011, 7001, 7002, 7003,
               *range(8001, 8007), *range(8011, 8019), *range(9001, 9005)]
        names = open_workspace([event(i, ["x", "y"]) for i in ids]).query("BPFTPEvents").column("Activity")
        self.assertFalse([n for n in names if not n or n.startswith("Event ")])

    def test_address_from_the_text_of_a_ban(self):
        for event_id, address, text, expected in (
                (4015, "", "BAN-IP: [-203.0.113.50] was added to the ban-ip-list.", "203.0.113.50"),
                (4015, "", "BAN-IP: [!203.0.113.51] was added to the ban-ip-list.", "203.0.113.51"),
                (4015, "", "BAN-IP: [-2001:db8::17] was added to the ban-ip-list.", "2001:db8::17"),
                (4015, "", "BAN-IP: [+203.0.113.52] was added to the ban-ip-list.", ""),        # an address that is allowed
                (4015, "", "BAN-IP: [-203.0.113.*] was added to the ban-ip-list.", ""),         # a range
                (4015, "", "BAN-IP: [-2001:db8:0:1::/64] was added to the ban-ip-list.", ""),   # a network
                (4015, "192.0.2.200", "BAN-IP: [-203.0.113.50] was added to the ban-ip-list.", "192.0.2.200"),
                (4011, "", "INFO: ftp-client connection failed. IP:[203.0.113.60] is BANNED from the BulletProof FTP Server.", "203.0.113.60"),
                (6002, "", "SFTP error for [203.0.113.61]", "")):
            with self.subTest(text):
                row = open_workspace([event(event_id, ["", address, "", "", text, "", ""])]).query("BPFTPEvents").rows[0]
                self.assertEqual(row["ClientIP"], expected)


class ServerRecords(unittest.TestCase):
    """BPFTPEvents returns the same for the records that the server sends itself as for the Windows events."""

    # A record always names the protocol, and its text is the line in the server's log. A Windows event names the protocol of a failed login only.
    OTHER = ("Protocol", "RenderedDescription")

    def read(self, rows=(), records=None):
        return open_workspace(rows, records=records).query("BPFTPEvents").rows

    def assert_same(self, events, **settings):
        """The same values as events and as records."""
        from_events = self.read([event(i, values) for i, values in events])
        from_records = self.read(records=[record(i, values, **settings) for i, values in events])
        self.assertEqual(len(from_records), len(events))
        for a, b, (event_id, values) in zip(from_events, from_records, events):
            self.assertEqual({k: v for k, v in a.items() if k not in self.OTHER}, {k: v for k, v in b.items() if k not in self.OTHER}, (event_id, values))
            self.assertEqual(b["Protocol"], a["Protocol"] or settings.get("protocol", ""))

    def test_every_event(self):
        # The server gives no record the event ID 1000.
        self.assert_same([(i, values) for i, values in REAL_EVENTS if i != 1000], protocol="SFTP")

    def test_the_test_event(self):
        """Only a server that sends its log itself sends this one, from its settings page."""
        text = "This is a test event. An admin has sent it from the log shipping page of the server."
        (row,) = self.read(records=[record(8006, [text, "https", "", "", "", "", "", "", "", ""])])
        self.assertEqual([row[c] for c in ("Activity", "Detail", "Output", "EventLevelName", "User", "Written")], ["Test event", text, "https", "Information", "", None])

    def test_events_without_a_result(self):
        """Only logins and what clients do have a result. Another record can hold one too, but the Windows event has no such value."""
        for event_id in (5002, 6010, 6011, *range(8001, 8007), *range(8011, 8019)):
            (row,) = self.read(records=[{**record(event_id, ["text"]), "result": "failure"}])
            self.assertEqual((row["EventID"], row["Result"]), (event_id, ""))

    def test_the_address_of_a_ban(self):
        """The record names the client, also when the server bans its whole IPv6 network, and it has the hash of a hidden address."""
        hidden = "BANIP_AddedToList: details left out by the privacy setting"
        for entry, data, expected in (
                ("[-203.0.113.50]", {"banned_address": "203.0.113.50", "banned_by": "server"}, "203.0.113.50"),
                ("[!203.0.113.51]", {"banned_address": "203.0.113.51", "banned_by": "server"}, "203.0.113.51"),
                ("[-2001:db8:0:1::/64]", {"banned_address": "2001:db8:0:1::17", "banned_by": "server"}, "2001:db8:0:1::17"),
                ("[-2001:db8::18]", {"banned_address": "2001:db8::18", "banned_by": "admin"}, "2001:db8::18"),
                # Entries for more than one address.
                ("[-203.0.113.*]", {"banned_address": "203.0.113.*", "banned_by": "admin"}, ""),
                ("[-203.0.113.[1-9]]", {"banned_address": "203.0.113.[1-9]", "banned_by": "admin"}, ""),
                ("[-203.0.113.1?]", {"banned_address": "203.0.113.1?", "banned_by": "admin"}, ""),
                ("[-2001:db8::/32]", {"banned_address": "2001:db8::/32", "banned_by": "admin"}, ""),
                ("[-*.example.com]", {"banned_address": "*.example.com", "banned_by": "admin"}, ""),
                # An address that is allowed, and a server that does not say more than the text.
                ("[+203.0.113.52]", {}, ""),
                ("[-203.0.113.53]", {}, "203.0.113.53"),
                # Hidden, with a hash and without.
                (None, {"banned_address_hash": "5" * 32, "banned_by": "server"}, "hash:" + "5" * 32),
                (None, {"banned_by": "server"}, "")):
            with self.subTest(entry=entry, data=data):
                text = hidden if entry is None else "BAN-IP: %s was added to the ban-ip-list." % entry
                (row,) = self.read(records=[{**record(4015, ["", "", "", "", text, "", ""]), "data": data}])
                self.assertEqual((row["ClientIP"], row["Detail"]), (expected, text))

    def test_hard_values(self):
        cases = []
        for event_id in (3024, 2003, 8001, 8002, 8014, 5002):
            names = names_for(event_id)
            for shift in range(len(HARD_VALUES)):
                values = {n: HARD_VALUES[(shift + i) % len(HARD_VALUES)] for i, n in enumerate(names)}
                values.update({n: "" for n in NUMBERS if n in names})
                if event_id == 8001:
                    values.update(Page="User accounts", Setting=values["Setting"].replace("/", "") + "/Pass" if values["Setting"] else "-/Pass",
                                  **{n: values[n] or "-" for n in ("OldValue", "NewValue")})
                cases.append((event_id, list(values.values())))
        self.assert_same(cases)

    def test_samples(self):
        """The two files of each pair are about the same traffic."""
        for name, lines, others in (("detection-traffic.xml", "detection-traffic.jsonl", ()), ("basic-events.xml", "basic-lines.jsonl", (1000, 5002, 8004)),
                                    ("security-alerts.xml", "security-alerts.jsonl", ())):
            columns = [c for c in VALUES if c not in self.OTHER] + ["Computer", "EventID", "EventLevelName", "Activity"]
            events, records = ([[r[c] for c in columns] for r in found if r["EventID"] not in others]  # Those have other values in the two files.
                               for found in (self.read(sample_events(name)[0]), self.read(records=sample_records(lines))))
            self.assertGreater(len(events), 10)
            self.assertEqual(records, events)

    def test_admin_changes(self):
        for values in (["CONTOSO\\admin", "FTP01", "local console", "service", "Settings -> Security", "Security/MaxAttempts", "changed", '"5"', '"10"'],
                       ["CONTOSO\\admin", "FTP01", "local console", "console", "User accounts", "alice/Pass", "changed", "(hidden)", "(hidden)"],
                       ["", "FTP01", "", 'admin API (api_user="anna" api_from="192.0.2.7")', "Groups", "staff/HomeDir", "added", "(none)", '"D:\\FTP"'],
                       ["", "FTP01", "", 'admin API (api_user="a\\"b\\\\c" api_from="2001:db8::7")', "Groups", "staff/HomeDir", "removed", '"D:\\FTP"', "(none)"],
                       # The server hides names and addresses: as a hash, or without one.
                       ["hash:" + "1" * 32, "FTP01", "hash:" + "2" * 32, "console", "User accounts", "hash:%s/Pass" % ("3" * 32), "changed", "-", "-"],
                       ["", "FTP01", "", 'admin API (api_user="hash:%s" api_from="hash:%s")' % ("4" * 32, "5" * 32), "Groups", "-/HomeDir", "changed", "-", "-"],
                       ["", "FTP01", "", 'admin API (api_user="-" api_from="-")', "Settings -> Logging -> Events", "LogFile/ChgDir", "changed", "-", "-"]):
            self.assert_same([(8001, values)])

    def test_every_way_to_hide(self):
        for modes in itertools.product(("keep", "hash", "drop"), repeat=3):
            self.assert_same([(i, hide(i, values, *modes)) for i, values in REAL_EVENTS if i != 1000])

    def test_levels(self):
        for level, name in ((2, "Error"), (3, "Warning"), (4, "Information")):
            self.assertEqual(self.read(records=[record(9001, [], level=level)])[0]["EventLevelName"], name)

    def test_a_record_that_arrived_more_than_once_counts_once(self):
        rows = [record(i, values, START + dt.timedelta(seconds=n)) for n, (i, values) in enumerate(REAL_EVENTS)]
        again = [{**row, INGESTED: row[INGESTED] + dt.timedelta(minutes=minutes)} for minutes in (7, 90) for row in rows[::2]]
        found = self.read(records=again + rows)
        self.assertEqual(len(found), len(rows))
        self.assertEqual(sorted(map(str, found)), sorted(map(str, self.read(records=rows))))  # With the time of the first arrival.
        # The same event at another time, at another server or with another number is another event.
        row = rows[0]
        others = [{**row, "TimeGenerated": START - dt.timedelta(hours=1)}, {**row, "computer": "ftp02"}, {**row, "record_id": "x"}, {**row, "event_id": 2004}]
        self.assertEqual(len(self.read(records=[row] + others)), 5)

    def test_an_event_that_arrived_days_late_keeps_its_time(self):
        """Azure replaces the time of a record that is more than two days old. So the copies of one record can have several times."""
        hours = [dt.timedelta(hours=n) for n in (47, 49, 72)]
        copies = [{**record(*REAL_EVENTS[2], START, START + late), "record_id": "x"} for late in hours]
        self.assertEqual([row["TimeGenerated"] for row in copies], [START, START + hours[1], START + hours[2]])
        for number in (1, 2, 3):
            for arrived in itertools.permutations(copies, number):
                (row,) = self.read(records=arrived)
                self.assertEqual((row["TimeGenerated"], row["IngestionTime"]), (START, min(r[INGESTED] for r in arrived)))

    def test_a_time_that_cannot_be_right(self):
        """The time of the arrival stays when the record says a time that is more than a day ahead, or none."""
        ahead = record(*REAL_EVENTS[2], START + dt.timedelta(days=3), START)
        none = {**record(*REAL_EVENTS[2]), "event_time": None}
        self.assertEqual([row["TimeGenerated"] for row in self.read(records=[ahead, none])], [START, START])

    def test_a_record_without_an_event_id_is_left_out(self):
        self.assertEqual(self.read(records=[record_row({**dict.fromkeys(RECORD_FIELDS, ""), "event_id": 0, "data": {}, "bytes": -1}, START)]), [])

    def test_a_workspace_can_have_one_table_or_both(self):
        events, records = [event(*REAL_EVENTS[1])], [record(*REAL_EVENTS[2])]
        for given, expected in (((events, None), [2001]), ((events, []), [2001]), (([], records), [2002]), ((events, records), [2001, 2002]), (([], None), [])):
            self.assertEqual([r["EventID"] for r in self.read(*given)], expected)

    def test_the_function_and_the_table_have_the_same_types(self):
        """Microsoft's engine makes two columns of one that has two types."""
        text = re.search(r"datatable\((TimeGenerated.*?)\) \[\]", (PARSERS / "BPFTPEvents.kql").read_text(encoding="utf-8"), re.DOTALL).group(1)
        table = {name: kind.replace("boolean", "bool") for name, kind in TABLE_COLUMNS.items()}
        for name, kind in (item.split(": ") for item in re.split(r",\s+", text)):
            self.assertEqual(table[name], kind, name)


# --- ASIM -----------------------------------------------------------------------------------------

EMPTY_LIST = ("dynamic", "dynamic([])")
# The filter parameters of Microsoft's imAuthentication and imFileEvent: name, type, default, in order.
PARAMETERS = {
    "Authentication": [
        ("starttime", "datetime", "datetime(null)"), ("endtime", "datetime", "datetime(null)"),
        ("username_has_any", *EMPTY_LIST), ("targetappname_has_any", *EMPTY_LIST), ("srcipaddr_has_any_prefix", *EMPTY_LIST),
        ("srchostname_has_any", *EMPTY_LIST), ("eventtype_in", *EMPTY_LIST), ("eventresultdetails_in", *EMPTY_LIST),
        ("eventresult", "string", "*")],
    "FileEvent": [
        ("starttime", "datetime", "datetime(null)"), ("endtime", "datetime", "datetime(null)"),
        ("eventtype_in", *EMPTY_LIST), ("srcipaddr_has_any_prefix", *EMPTY_LIST), ("actorusername_has_any", *EMPTY_LIST),
        ("targetfilepath_has_any", *EMPTY_LIST), ("srcfilepath_has_any", *EMPTY_LIST), ("hashes_has_any", *EMPTY_LIST),
        ("dvchostname_has_any", *EMPTY_LIST)],
}
SWITCHES = [("disabled", "bool", False), ("pack", "bool", False)]

# From ASIM/dev/ASimTester/ASimTester.csv in github.com/Azure/Azure-Sentinel (MIT licence): the Mandatory fields, the
# fields that must come with another one, the aliases, and the allowed values of the fields that these parsers set.
MANDATORY = """Dvc EventCount EventEndTime EventProduct EventResult EventSchema EventSchemaVersion EventStartTime EventType
    EventVendor TimeGenerated Type""".split()
MANDATORY_FILE_EVENT = "ActorUsername TargetFilePath TargetFilePathType".split()
NEEDS_TYPE = {"DvcDomain": "DvcDomainType", "DvcId": "DvcIdType", "TargetUsername": "TargetUsernameType", "TargetDomain": "TargetDomainType",
              "TargetDvcId": "TargetDvcIdType", "TargetAppName": "TargetAppType", "ActorUsername": "ActorUsernameType",
              "SrcDvcId": "SrcDvcIdType"}
ALIASES = {
    "Authentication": {"Application": "TargetAppName", "IpAddr": "SrcIpAddr", "User": "TargetUsername", "Src": "SrcIpAddr",
                       "Dst": "TargetFQDN", "Dvc": "DvcFQDN", "LogonTarget": "TargetAppName"},
    "FileEvent": {"Application": "TargetAppName", "IpAddr": "SrcIpAddr", "User": "ActorUsername", "Src": "SrcIpAddr", "Dvc": "DvcFQDN",
                  "FileName": "TargetFileName", "FilePath": "TargetFilePath"},
}
ALLOWED = {
    "EventResult": "Success|Failure|Partial|NA",
    "EventSeverity": "Informational|Low|Medium|High",
    "DvcIdType": "|AzureResourceId|MDEid|MD4IoTid|VMConnectionId|AwsVpcId|VectraId|AppGateId|Other",
    "TargetDvcIdType": "|AzureResourceId|MDEid|MD4IoTid|VMConnectionId|AwsVpcId|VectraId|AppGateId|Other",
    "SrcDvcIdType": "|AzureResourceId|MDEid|MD4IoTid|VMConnectionId|AwsVpcId|VectraId|AppGateId|Other",
    "DvcDomainType": "|Windows|FQDN",
    "TargetDomainType": "|Windows|FQDN|ResourceGroup",
    "TargetUsernameType": "|UPN|Windows|DN|Simple",
    "ActorUsernameType": "|UPN|Windows|DN|Simple",
    "TargetAppType": "Process|Service|Resource|URL|SaaS application|Other",
    "LogonMethod": "|Managed Identity|Service Principal|Username & Password|Multi factor authentication|Passwordless|PKI|PAM|Other",
    "TargetFilePathType": "Windows Local|Windows Share|Unix|URL|FileNameOnly",
    "SrcFilePathType": "|Windows Local|Windows Share|Unix|URL",
}
ALLOWED_BY_SCHEMA = {
    "Authentication": {
        "EventType": "Logon|Logoff|Elevate",
        "EventSubType": "System|Interactive|RemoteInteractive|Service|RemoteService|Remote|AssumeRole|NetworkCleartext",
        "EventResultDetails": "|No such user or password|Incorrect password|Account expired|Password expired|User locked|User disabled|"
                              "Logon violates policy|Session expired|No such user|Incorrect key|MFA not satisfied|Other"},
    "FileEvent": {
        "EventType": "FileAccessed|FileCreated|FileModified|FileDeleted|FileRenamed|FileCopied|FileMoved|FolderCreated|FolderDeleted|"
                     "FolderMoved|FolderCopied|FolderModified|FileCreatedOrModified|FileAttributesUpdated|FolderAttributesAccessed",
        "EventSubType": "|Upload|Checkin|Download|Preview|Checkout|Extended|Recycle|Versions|Site"},
}

# Every column the parsers return, with its type. All but ASimMatchingUsername (filtering version only) are ASIM fields.
COMMON_COLUMNS = """
    TimeGenerated:datetime Type:string EventCount:int EventStartTime:datetime EventEndTime:datetime EventType:string EventSubType:string
    EventResult:string EventOriginalResultDetails:string EventOriginalType:string EventMessage:string EventUid:string EventSeverity:string
    EventVendor:string EventProduct:string EventSchema:string EventSchemaVersion:string AdditionalFields:dynamic
    Dvc:string DvcHostname:string DvcDomain:string DvcDomainType:string DvcFQDN:string DvcId:string DvcIdType:string DvcScopeId:string DvcOs:string
    SrcIpAddr:string SrcDvcId:string SrcDvcIdType:string Src:string IpAddr:string User:string Application:string
    TargetAppName:string TargetAppType:string"""
# These are only in what the server sends itself.
SHIPPING_COLUMNS = "EventOriginalUid:string SrcPortNumber:int SrcHostname:string SrcDomain:string SrcDomainType:string SrcFQDN:string"
COLUMNS = {
    "Authentication": COMMON_COLUMNS + """
        EventResultDetails:string LogonMethod:string LogonProtocol:string LogonTarget:string
        TargetUsername:string TargetUsernameType:string TargetSessionId:string Dst:string TargetHostname:string TargetDomain:string
        TargetDomainType:string TargetFQDN:string TargetDvcId:string TargetDvcIdType:string TargetDvcScopeId:string TargetDvcOs:string""",
    "FileEvent": COMMON_COLUMNS + """
        ActorUsername:string ActorUsernameType:string ActorSessionId:string
        TargetFilePath:string TargetFilePathType:string TargetFileName:string TargetFileSize:long FilePath:string FileName:string
        SrcFilePath:string SrcFilePathType:string SrcFileName:string""",
}
PYTHON_TYPES = {"string": str, "int": int, "long": (int, type(None)), "datetime": dt.datetime, "dynamic": (dict, type(None))}


def code_only(query):
    """The query without its comments and string literals."""
    return re.sub(r"""@?'[^'\n]*'|@?"[^"\n]*"|//[^\n]*""", "''", query)


class AsimText(unittest.TestCase):
    """What Microsoft's rules say about the text of a parser."""

    # For each schema: the parser for Windows events, and the one for the server's own records.
    ALL = [(schema, suffix + end) for schema, suffix in SCHEMAS.items() for end in ("", SHIPPING)]

    def test_parameters_match_microsoft(self):
        for schema, suffix in self.ALL:
            for prefix, expected in (("vim", PARAMETERS[schema] + SWITCHES), ("ASim", SWITCHES)):
                parser = load_parser(prefix + suffix)
                self.assertEqual([(p["Name"], p["Type"], p["Default"]) for p in parser["ParserParams"]], expected)
                query = parser["ParserQuery"]
                declared = query[query.index("let parser = (") + 14:query.index(")\n{\n")]
                literal = {"*": "'*'", False: "false"}
                self.assertEqual([line.strip(" ,") for line in declared.strip().splitlines()],
                                 ["%s: %s=%s" % (n, t, literal.get(d, d)) for n, t, d in expected])
                passed = query[query.rindex("parser(") + 7:query.rindex(")")]
                self.assertEqual([p.strip() for p in passed.split(",")], ["%s=%s" % (n, n) for n, _, _ in expected])

    def test_header(self):
        for schema, suffix in self.ALL:
            for prefix, built_in in (("vim", "_Im_"), ("ASim", "_ASim_")):
                parser = load_parser(prefix + suffix)
                self.assertEqual(list(parser), ["Parser", "Product", "Normalization", "References", "Description", "Notes", "ParserName",
                                                "EquivalentBuiltInParser", "ParserParams", "ParserQuery"])
                self.assertEqual(parser["ParserName"], prefix + suffix)
                self.assertEqual(parser["EquivalentBuiltInParser"], built_in + schema + "_" + suffix.removeprefix(schema))
                self.assertEqual(parser["Normalization"], {"Schema": schema, "Version": "1.0.0"})

    def test_one_record_in_gives_at_most_one_record_out(self):
        banned = r"\b(mv-\w+|join|summarize|distinct|arg_min|arg_max|externaldata|union|materialize|toscalar|_GetWatchlist|workspace)\b"
        for path in PARSERS.glob("*.yaml"):
            code = code_only(load_parser(path.stem)["ParserQuery"])
            self.assertIsNone(re.search(banned, code), path.name)
            self.assertEqual(re.findall(r"\b(?:Event|BPFTPServer_CL)\b", code), ["BPFTPServer_CL" if path.stem.endswith(SHIPPING) else "Event"],
                             "%s: reads one table once" % path.name)
            self.assertIsNone(re.search(r"\b(ago|now)\s*\(", code), "%s: filters by time" % path.name)
            for line in code.splitlines():
                if "TimeGenerated" in line and re.search("[<>]", line):
                    self.assertRegex(line, r"TimeGenerated (>= starttime|<= endtime)")

    def test_generated_parsers_are_current(self):
        for path, text in build_asim_parsers.outputs().items():
            self.assertEqual(path.read_text(encoding="utf-8"), text, "run python sentinel/tools/build_asim_parsers.py")

    def test_every_query_reads_the_values_the_same_way(self):
        texts = [(PARSERS / "BPFTPEvents.kql").read_text(encoding="utf-8")]
        texts += [load_parser(p.stem)["ParserQuery"] for p in PARSERS.glob("*.yaml") if not p.stem.endswith(SHIPPING)]
        for pattern in (r"extract_all\(.*?, EventData\)", r"(?s)let Field = .*?\n\};"):
            found = {re.sub(r"\s+", " ", re.search(pattern, t).group()) for t in texts}
            self.assertEqual(len(found), 1, found)

    def test_both_kinds_of_parser_map_the_reasons_the_same_way(self):
        texts = [load_parser("vim" + AUTHENTICATION + end)["ParserQuery"] for end in ("", SHIPPING)]
        first, second = (re.search(r"(?s)\| extend Reason = .*?'Other'\)\n", text).group() for text in texts)
        self.assertEqual(first, second)


class AsimOutput(unittest.TestCase):
    """What Microsoft's ASIM schema and data testers check, on every event we have."""

    @classmethod
    def setUpClass(cls):
        rows = sample_events("basic-events.xml")[0] + sample_events("detection-traffic.xml")[0] + real_rows()
        rows[-1]["Computer"] = rows[-2]["Computer"] = "ftp01"
        for row in rows[::2]:
            row["_ResourceId"], row["_SubscriptionId"] = "/subscriptions/example/vm/ftp01", "example"
        records = sample_records("basic-lines.jsonl") + sample_records("detection-traffic.jsonl") + real_records()
        records[-1]["computer"] = "ftp01"
        for number, row in enumerate(records):
            row["client_port"], row["client_host"] = 50000 + number, ("", "pc7", "pc7.example.net")[number % 3]
        cls.workspace = open_workspace(rows, records=records)

    def tables(self):
        for schema, suffix in SCHEMAS.items():
            for call in ("vim%s()", "ASim%s", "vim%s(pack=true)"):
                for end in ("", SHIPPING):
                    yield schema, call % (suffix + end), self.workspace.query(call % (suffix + end))

    def test_columns_and_types(self):
        for schema, call, table in self.tables():
            expected = dict(c.split(":") for c in COLUMNS[schema].split())
            if call.startswith("vimAuthentication"):
                expected["ASimMatchingUsername"] = "string"
            if SHIPPING in call:
                expected.update(c.split(":") for c in SHIPPING_COLUMNS.split() + ["NetworkApplicationProtocol:string"] * (schema == "FileEvent"))
            self.assertEqual(sorted(table.columns), sorted(expected), call)
            self.assertTrue(table.rows)
            for row in table.rows:
                for name, kind in expected.items():
                    self.assertIsInstance(row[name], PYTHON_TYPES[kind], (call, name))

    def test_mandatory_fields_have_a_value(self):
        for schema, call, table in self.tables():
            for name in MANDATORY + (MANDATORY_FILE_EVENT if schema == "FileEvent" else []):
                self.assertIn(name, table.columns)
                self.assertFalse([r for r in table.rows if r[name] in ("", None)], (call, name))

    def test_values_are_allowed(self):
        for schema, call, table in self.tables():
            for name, allowed in {**ALLOWED, **ALLOWED_BY_SCHEMA[schema]}.items():
                if name in table.columns:
                    self.assertLessEqual(set(table.column(name)), set(allowed.split("|")), (call, name))

    def test_type_fields_and_aliases(self):
        for schema, call, table in self.tables():
            for row in table.rows:
                for name, kind in NEEDS_TYPE.items():
                    if name in row:
                        self.assertEqual(row[name] == "", row[kind] == "", (call, name, row[name], row[kind]))
                for alias, name in ALIASES[schema].items():
                    self.assertEqual(row[alias], row[name] or row["DvcHostname"] if name.endswith("FQDN") else row[name], (call, alias))

    def test_at_most_one_record_per_event(self):
        for _, call, table in self.tables():
            self.assertEqual(len(set(table.column("EventUid"))), len(table.rows), call)

    def test_both_versions_return_the_same(self):
        for suffix in (name + end for name in SCHEMAS.values() for end in ("", SHIPPING)):
            filtering, plain = self.workspace.query("vim%s()" % suffix), self.workspace.query("ASim" + suffix)
            self.assertTrue(plain.rows)
            self.assertEqual([{k: v for k, v in r.items() if k != "ASimMatchingUsername"} for r in filtering.rows], plain.rows)

    def test_what_only_the_servers_own_records_have(self):
        for schema, suffix in SCHEMAS.items():
            rows = self.workspace.query("ASim" + suffix + SHIPPING).rows
            self.assertEqual({r["Type"] for r in rows}, {"BPFTPServer_CL"})
            self.assertEqual(len({r["EventOriginalUid"] for r in rows}), len(rows))
            self.assertTrue(all(r["SrcPortNumber"] >= 50000 for r in rows))
            self.assertEqual({(r["SrcHostname"], r["SrcFQDN"]) for r in rows}, {("", ""), ("pc7", ""), ("pc7", "pc7.example.net")})
            self.assertLessEqual({"FTP"}, {r["LogonProtocol" if schema == "Authentication" else "NetworkApplicationProtocol"] for r in rows})

    def test_an_event_that_arrived_days_late(self):
        """Azure replaced its TimeGenerated. The filter on time, and Microsoft's own rules, go by that."""
        arrived = START + dt.timedelta(days=3)
        workspace = open_workspace([], records=[record(event_id, ["alice", "", "", "/a"], START, arrived) for event_id in (2002, 3012)])
        for suffix in SCHEMAS.values():
            for call in ("ASim%s" + SHIPPING, "vim%s" + SHIPPING + "(starttime=datetime(%s))" % arrived.strftime("%Y-%m-%d")):
                (row,) = workspace.query(call % suffix).rows
                self.assertEqual([row[name] for name in ("TimeGenerated", "EventStartTime", "EventEndTime")], [arrived, START, START], call)

    def test_pack_and_disabled(self):
        for suffix, keys in ((name + end, keys) for name, keys in ((AUTHENTICATION, {"Method", "Result"}), (FILE_EVENT, {"Result"})) for end in ("", SHIPPING)):
            for prefix in ("vim", "ASim"):
                self.assertEqual(self.workspace.query("%s%s(disabled=true)" % (prefix, suffix)).rows, [])
                self.assertEqual(set(map(type, self.workspace.query("%s%s()" % (prefix, suffix)).column("AdditionalFields"))), {type(None)})
                for bag in self.workspace.query("%s%s(pack=true)" % (prefix, suffix)).column("AdditionalFields"):
                    self.assertEqual(set(bag), keys)

    def test_the_lines_to_add_to_microsofts_custom_parsers(self):
        """The calls in sentinel/parsers/README.md work inside Im_...Custom and ASim_...Custom, which declare these parameters."""
        readme = (PARSERS / "README.md").read_text(encoding="utf-8")
        for schema, suffix in AsimText.ALL:
            for name, parameters in (("vim" + suffix, PARAMETERS[schema]), ("ASim" + suffix, [])):
                call = re.search(r"`(%s\(.*\))`" % name.replace(SHIPPING, ""), readme).group(1).replace(name.replace(SHIPPING, ""), name)
                declared = ["%s: %s=%s" % (n, t, "'*'" if d == "*" else d) for n, t, d in parameters + [("pack", "bool", "false")]]
                self.workspace.add_function("Custom", "(%s)" % ", ".join(declared), call)
                self.assertEqual(self.workspace.query("Custom(pack=true)").rows, self.workspace.query(name + "(pack=true)").rows)


# Every reason the server writes for a failed login (event 2003), with the ASIM value each one maps to.
# The name and the address are made up. SFTP adds the address and port to most of them.
SUFFIX = " IP:[203.0.113.50] Port:[50022]"
NO_MATCH, POLICY = "No such user or password", "Logon violates policy"
REASONS = [
    # FTP and FTPS
    ("User:[admin] was DENIED: unknown account or wrong password.", NO_MATCH),
    ("User:[admin] was DENIED: the account home folder is not available.", "Other"),
    ("User:[admin] was DENIED: the client address is not allowed for this account.", POLICY),
    ("User:[admin] was DENIED: the account has too many connections.", POLICY),
    ("User:[admin] was DENIED: the account is already connected from another address.", POLICY),
    ("User:[admin] was DENIED: this protocol is not allowed for the account.", POLICY),
    ("User:[admin] was DENIED: the server is in limited mode because the license expired.", "Other"),
    ("User:[admin] was DENIED: the account or its group is disabled.", "User disabled"),
    ("User:[admin] was DENIED: the account has expired.", "Account expired"),
    ("User:[admin] was DENIED: the server is full.", "Other"),
    ("User:[admin] was DENIED: login check failed (code 42).", "Other"),
    ("DEFEND-ATTACKS: IP:[203.0.113.50] has surpassed max number of login attempts:[5]", POLICY),
    ("DEFEND-ATTACKS: IP:[203.0.113.50] refused because the login-attempt table is full.", "Other"),
    # SFTP
    ("User:[admin] was DENIED: the server is closed to new connections." + SUFFIX, "Other"),
    ("User:[admin] was DENIED: authentication factors must resolve to the same account." + SUFFIX, "Other"),
    ("User:[admin] was DENIED: SFTP is not enabled for this account." + SUFFIX, POLICY),
    ("User:[admin] was DENIED: its home folder pattern cannot be filled for this login." + SUFFIX, "Other"),
    ("User:[admin] was DENIED: requested authentication method is not authorized." + SUFFIX, POLICY),
    ("User:[admin] was DENIED: SFTP is not one of the allowed protocols." + SUFFIX, POLICY),
    ("User:[admin] was DENIED: the account or its group is disabled." + SUFFIX, "User disabled"),
    ("User:[admin] was DENIED: the account has no home folder." + SUFFIX, "Other"),
    ("User:[admin] was DENIED: home IP does not match IP:[203.0.113.50]." + SUFFIX, POLICY),
    ("SFTP client was DENIED access due to IP Access-Control List. IP:[203.0.113.50] HostName:[host.example.net]" + SUFFIX, POLICY),
    ("User:[admin] was DENIED: the account has expired." + SUFFIX, "Account expired"),
    ("User:[admin] was DENIED: connection limit reached." + SUFFIX, POLICY),
    ("User:[admin] was DENIED: too many sessions from IP:[203.0.113.50]." + SUFFIX, POLICY),
    ("User:[admin] was DENIED: the server is in limited mode because the license expired." + SUFFIX, "Other"),
    ("Invalid Password submitted for user:[admin]" + SUFFIX, NO_MATCH),
    ("User:[admin] was DENIED: connected, but the account is restricted to only specific protocols and SFTP (FTP over SSH) is not one of them." + SUFFIX, POLICY),
    ("User:[admin]  was DENIED: Requested Authentication:[Public-Key], but not an authorized method" + SUFFIX, POLICY),
    ("User:[admin] was DENIED: Invalid Account." + SUFFIX, "No such user"),
    ("User:[admin] was DENIED: the account the public key matched is no longer available." + SUFFIX, "Other"),
    ("User:[admin] was DENIED: the public key is no longer valid for this account." + SUFFIX, "Incorrect key"),
    ("User:[admin] was DENIED: the directory refused the account for a key login." + SUFFIX, "Other"),
    ("User:[admin] was DENIED: an account without a login name cannot change its password." + SUFFIX, "Other"),
    ("SFTP is not enabled for user:[admin]" + SUFFIX, POLICY),
    ("Stored public key (ssh-ed25519) for user:[admin] could not be loaded: bad data" + SUFFIX, "Other"),
    ("Invalid Public-Key submitted for user:[admin]" + SUFFIX, "Incorrect key"),
    ("Invalid Public-Key submitted for user:[admin] The ssh-ed25519 key offered starts with a zero byte" + SUFFIX, "Incorrect key"),
    ("Keyboard-interactive answer to the Username prompt does not match SSH login:[admin] (answer not logged)" + SUFFIX, "Other"),
    # A reason that a later release may add, and the wording of the sample events.
    ("User:[admin] was DENIED: something new.", "Other"),
    ("Wrong password", "Other"),
    ("", "Other"),
]


class FromEvents(unittest.TestCase):
    """The tests below run twice: on Windows events, and on the records that the server sends itself about the same things."""

    END = ""  # of the name of the parser

    def row(self, *args, **settings):
        return record(*args, **settings) if self.END else event(*args, **settings)

    def workspace_of(self, rows):
        return open_workspace([], records=rows) if self.END else open_workspace(rows)

    def ask(self, rows, call):
        """The rows that a parser returns, for example with the call "ASimFileEventBuiltBPBulletProofFTPServer"."""
        return self.workspace_of(rows).query(re.sub(r"(BulletProofFTPServer)\b", r"\1" + self.END, call)).rows


class LoginEvents(FromEvents):
    def query(self, rows, text="vim%s()" % AUTHENTICATION):
        return self.ask(rows, text)

    def failure(self, reason, user="admin", method="password"):
        return self.row(2003, [user, "203.0.113.50", "", "", reason, "SFTP", method, "failure"])

    def test_every_reason_the_server_writes(self):
        rows = self.query([self.failure(reason) for reason, _ in REASONS])
        for row, (reason, expected) in zip(rows, REASONS):
            with self.subTest(reason):
                self.assertEqual(row["EventResultDetails"], expected)
                self.assertEqual(row["EventOriginalResultDetails"], reason)
                self.assertEqual((row["EventType"], row["EventResult"]), ("Logon", "Failure"))

    def test_the_name_a_client_sends_cannot_choose_the_reason(self):
        names = ("x] was DENIED: the account has expired.", "Invalid Password submitted for user:[x]", "] was DENIED: ", "[")
        cases = [(name, reason, expected) for name in names for reason, expected in REASONS if "[admin]" in reason]
        rows = self.query([self.failure(reason.replace("admin", name), user=name) for name, reason, _ in cases])
        self.assertEqual(len(rows), len(cases))
        for row, (name, reason, expected) in zip(rows, cases):
            self.assertEqual((row["EventResultDetails"], row["TargetUsername"]), (expected, name), reason)

    def test_methods(self):
        for method, expected in (("password", "Username & Password"), ("keyboard-interactive", "Username & Password"),
                                 ("publickey", "PKI"), ("hostbased", "Other"), ("", "")):
            row = self.query([self.failure("text", method=method)])[0]
            self.assertEqual((row["LogonMethod"], row["LogonProtocol"]), (expected, "SFTP"))

    def test_logins_and_logoffs(self):
        rows = self.query(real_records() if self.END else real_rows())
        self.assertEqual([(r["EventOriginalType"], r["EventType"], r["EventResult"], r["TargetUsername"]) for r in rows], [
            ("2002", "Logon", "Success", "alice"), ("2003", "Logon", "Failure", "admin"), ("2003", "Logon", "Failure", "bob"),
            ("2004", "Logoff", "Success", "alice")])  # Not the client that left without logging in.

    def test_refused_connections_are_not_logins(self):
        self.assertEqual(self.query([self.row(i, ["alice", "203.0.113.50", "", "", "refused", "", "denied"]) for i in range(4010, 4017)]), [])

    def test_names_and_addresses(self):
        for user, kind in (("alice", "Simple"), ("CONTOSO\\alice", "Windows"), ("alice@example.com", "UPN"), ("", "")):
            self.assertEqual(self.query([self.failure("text", user=user)])[0]["TargetUsernameType"], kind)
        for address, expected in (("2001:db8::1% 5", "2001:db8::1"), ("2001:db8::17", "2001:db8::17"), ("203.0.113.7", "203.0.113.7"), ("", "")):
            self.assertEqual(self.query([self.row(2002, ["alice", address])])[0]["SrcIpAddr"], expected)


class LoginRecords(LoginEvents):
    END = SHIPPING


class FileEvents(FromEvents):
    def one(self, event_id, path, detail="", size=""):
        rows = self.ask([self.row(event_id, ["alice", "198.51.100.23", "[000042]", path, detail, size, ""])], "ASim%s" % FILE_EVENT)
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_what_each_event_becomes(self):
        for event_id, expected in {
            3002: ("FileCreated", "Upload", "Success"), 3003: ("FileCreated", "Upload", "Partial"), 4001: ("FileCreated", "Upload", "Failure"),
            3012: ("FileAccessed", "Download", "Success"), 3013: ("FileAccessed", "Download", "Partial"), 4002: ("FileAccessed", "Download", "Failure"),
            3021: ("FileDeleted", "", "Success"), 4003: ("FileDeleted", "", "Failure"),
            3022: ("FileRenamed", "", "Success"), 4004: ("FileRenamed", "", "Failure"),
            3023: ("FolderCreated", "", "Success"), 4005: ("FolderCreated", "", "Failure"),
        }.items():
            row = self.one(event_id, "D:\\FTP\\a.txt")
            self.assertEqual((row["EventType"], row["EventSubType"], row["EventResult"]), expected, event_id)
            self.assertEqual(row["EventSeverity"], "Informational" if expected[2] == "Success" else "Low")

    def test_other_events_are_left_out(self):
        others = [0, 1000, 2001, 2002, 2003, 2004, 3001, 3011, 3024, 4006, 4010, 4015, 5002, 6001, 8001, 9001]
        rows = [self.row(i, ["alice", "198.51.100.23", "", "D:\\FTP", "text"]) for i in others]
        self.assertEqual(self.ask(rows, "ASim%s" % FILE_EVENT), [])

    def test_transfers_count_once(self):
        rows = self.ask(real_records() if self.END else real_rows(), "ASim%s" % FILE_EVENT)
        self.assertEqual([r["EventOriginalType"] for r in rows if r["EventSubType"]], ["3002", "3003", "3012", "3013", "4002", "4003"])

    def test_size_comes_from_the_bytes_value(self):
        self.assertEqual(self.one(3012, "D:\\a", "INFO: download finished of 'D:\\a'. Stats:" + STATS, "5000000000")["TargetFileSize"], 5000000000)
        self.assertIsNone(self.one(3012, "D:\\a", "INFO: download finished of 'D:\\a'. Stats:" + STATS)["TargetFileSize"])

    def test_paths(self):
        for path, kind, name in (
                ("D:\\FTP\\alice\\report.csv", "Windows Local", "report.csv"), ("\\\\nas\\share\\report.csv", "Windows Share", "report.csv"),
                ("D:\\FTP\\new\\", "Windows Local", "new"), ("\\\\?\\D:\\FTP\\a.txt", "Windows Local", "a.txt"), ("/outbound/a.txt", "Unix", "a.txt"),
                ("a.txt", "FileNameOnly", "a.txt"), ("in\\a.txt", "Windows Local", "a.txt"), ("D:\\FTP\\R&D <1>\\a & b.txt", "Windows Local", "a & b.txt"),
                ("D:\\FTP\\home\\\\other\\a.txt", "Windows Local", "a.txt")):
            row = self.one(3012, path)
            self.assertEqual((row["TargetFilePath"], row["TargetFilePathType"], row["TargetFileName"]), (path, kind, name))
            self.assertEqual((row["SrcFilePath"], row["SrcFilePathType"], row["SrcFileName"]), ("", "", ""))

    def test_renames(self):
        one_step, two_step = "INFO: request DENIED to rename 'x'. (Initial Protocol Request)", "INFO: request DENIED to rename file from 'x' to 'y'."
        for event_id, detail, path, source, target in (
                (3022, "INFO: request ALLOWED to rename file from 'x' to 'y'.", "D:\\a.txt -> E:\\b.txt", "D:\\a.txt", "E:\\b.txt"),
                (3022, "", "D:\\a.txt -> D:\\b -> c.txt", "D:\\a.txt", "D:\\b -> c.txt"),
                (4004, two_step, "D:\\a.txt -> D:\\b.txt", "D:\\a.txt", "D:\\b.txt"),
                (4004, one_step, "D:\\a.txt", "D:\\a.txt", "D:\\a.txt"),
                (4004, one_step, "D:\\a -> b.txt", "D:\\a -> b.txt", "D:\\a -> b.txt")):
            row = self.one(event_id, path, detail)
            self.assertEqual((row["SrcFilePath"], row["TargetFilePath"]), (source, target), (event_id, path))
            self.assertEqual((row["SrcFilePathType"], row["TargetFilePathType"]), ("Windows Local", "Windows Local"))
        self.assertEqual(self.one(4004, "a.txt", one_step)["SrcFilePathType"], "")  # ASIM allows FileNameOnly for the target only.

    def test_a_refused_upload_that_arrives_as_a_refused_delete(self):
        for path, expected in (("upload.exe", ("FileCreated", "Upload")), ("D:\\FTP\\keep.txt", ("FileDeleted", "")),
                               ("<invalid path>", ("FileDeleted", "")), ("", ("FileDeleted", ""))):
            row = self.one(4003, path)
            self.assertEqual((row["EventType"], row["EventSubType"], row["EventOriginalType"]), expected + ("4003",), path)

    def test_a_removed_folder(self):
        """The server writes it as a deleted file, with a backslash at the end of the path."""
        for event_id, path, expected in (
                (3021, "D:\\FTP\\alice\\Reports 2026\\", ("FolderDeleted", "D:\\FTP\\alice\\Reports 2026", "Windows Local", "Reports 2026")),
                (3021, "\\\\nas\\share\\new\\", ("FolderDeleted", "\\\\nas\\share\\new", "Windows Share", "new")),
                (4003, "D:\\FTP\\new\\", ("FolderDeleted", "D:\\FTP\\new", "Windows Local", "new")),
                (3021, "D:\\FTP\\old.tmp", ("FileDeleted", "D:\\FTP\\old.tmp", "Windows Local", "old.tmp")),
                (3021, "\\", ("FileDeleted", "\\", "Windows Local", ""))):
            row = self.one(event_id, path)
            self.assertEqual((row["EventType"], row["TargetFilePath"], row["TargetFilePathType"], row["TargetFileName"]), expected, path)
            self.assertEqual((row["EventSubType"], row["EventOriginalType"], row["FilePath"]), ("", str(event_id), expected[1]))


class FileRecords(FileEvents):
    END = SHIPPING


class HiddenValues(FromEvents):
    """The server can write a hash, or nothing, in place of user names, addresses and paths."""

    def test_the_hashes_in_the_servers_documentation(self):
        for kind, value, digits in (("user", "anna", "da881843ac447a1d1f61efda2637f345"), ("ip", "203.0.113.5", "e92fa3675eab251ea92c1b32ccf7d4fe"),
                                    ("ip", "2001:db8::5", "d60312f53ade89aea4f82cbef0c3a429"), ("path", "/home/anna/report.pdf", "e9bac1510ed9e17fcc39a076fb817acd"),
                                    ("path", "\\Home\\Anna\\Report.PDF", "e9bac1510ed9e17fcc39a076fb817acd")):
            self.assertEqual(hash_of(kind, value), "hash:" + digits)

    def output(self, events):
        workspace = self.workspace_of([self.row(i, values) for i, values in events])
        return {schema: {r["EventUid"]: {k: v for k, v in r.items() if k != "EventOriginalUid"} for r in workspace.query("ASim" + suffix + self.END).rows}
                for schema, suffix in SCHEMAS.items()}

    def expected(self, schema, row, values, seen, modes):
        """The record of an event with hidden values: "row" is the record without them, "seen" are the values that arrive."""
        (user, address, _, path, text, *_), (_, ip, where) = values, modes
        row = {**row, "EventMessage": seen[4], "User": seen[0], "SrcDvcId": seen[1] if ip == "hash" else ""}
        row["SrcDvcIdType"] = "Other" if row["SrcDvcId"] else ""
        if ip != "keep":
            row.update(SrcIpAddr="", IpAddr="", Src=row["SrcDvcId"] if schema == "Authentication" else "")
        if row["EventOriginalResultDetails"]:
            row["EventOriginalResultDetails"] = seen[4]
        name = "TargetUsername" if schema == "Authentication" else "ActorUsername"
        row.update({name: seen[0], name + "Type": username_type(seen[0])})
        if schema == "Authentication":
            if "table is full" in text and seen[4] != text:  # Nothing is left of this text that sets it apart.
                row["EventResultDetails"] = POLICY
        elif where != "keep":
            # A hash does not say whether it stands for a path or a file name, a file or a folder.
            source, _, target = seen[3].partition(" -> ")
            row.update(TargetFilePath=target or source, FilePath=target or source, TargetFilePathType="", TargetFileName="", FileName="",
                       SrcFilePath=source if row["SrcFilePath"] else "", SrcFilePathType="", SrcFileName="")
            if row["EventOriginalType"] in ("3021", "4003"):
                row.update(EventType="FileDeleted", EventSubType="")
        return row

    def test_every_way_to_hide(self):
        events = REAL_EVENTS + [(2003, ["admin", "203.0.113.50", "", "", reason, "SFTP", "password", "failure"]) for reason, _ in REASONS]
        plain = self.output(events)
        for modes in itertools.product(("keep", "hash", "drop"), repeat=3):
            seen = [hide(i, values, *modes) for i, values in events]
            hidden = self.output([(i, values) for (i, _), values in zip(events, seen)])
            for schema in SCHEMAS:
                self.assertEqual(list(hidden[schema]), list(plain[schema]), modes)  # The same events, so an aborted upload still counts once.
                for uid, row in hidden[schema].items():
                    n = int(uid.removeprefix("item-"))
                    with self.subTest(modes=modes, event=events[n]):
                        self.assertEqual(row, self.expected(schema, plain[schema][uid], events[n][1], seen[n], modes))

    def test_only_a_hash_is_hidden(self):
        """A client can ask for any file name, so a name that only looks like a hash is a name."""
        for path in ("hash:", "hash:report.csv", "hash:" + "0" * 31, "hash:" + "0" * 33, "hash:" + "A" * 32, "my hash:" + "0" * 32):
            (row,) = self.ask([self.row(4003, ["alice", "198.51.100.23", "", path, "text", "", "denied"])], "ASim" + FILE_EVENT)
            self.assertEqual((row["EventType"], row["TargetFileName"], row["TargetFilePathType"]), ("FileCreated", path, "FileNameOnly"))


class HiddenValuesInRecords(HiddenValues):
    END = SHIPPING


class Filters(unittest.TestCase):
    """A filtering parser returns exactly the rows that its filter keeps from the unfiltered output."""

    END = ""

    NAMES = ["alice", "ALICE", "smith&jones", "smith", "jones", "O'Brien", 'say "hi"', "<b>", "CONTOSO\\carol", "carol", "dave@example.com",
             "x", "&lt;", "amp", "Data", "Name", "nobody", "hash", hash_of("user", "alice")]
    PATHS = ["D:\\FTP", "report.csv", "R&D", "old.tmp", "a.txt", "b.txt", "D:\\FTP\\R&D\\old.tmp", "plan <1>.txt", "nas", "gt", "->", "missing",
             hash_of("path", "D:\\FTP\\alice\\a.txt"), hash_of("path", "D:\\FTP\\alice\\b.txt")]
    PREFIXES = ["198.51.100.", "198.51.100.23", "203.0.113.5", "203.", "198.51.100.2", "192.0.2.", "2001:db8:", "198.51"]

    @classmethod
    def setUpClass(cls):
        rows = real_rows()
        for n, name in enumerate(["O'Brien", 'say "hi"', "<b>", "&lt;", "smith", "x&lt;y"]):
            for event_id, values in ((2003, ["User:[%s] was DENIED: the account has expired." % name, "FTP", "password", "failure"]),
                                     (3012, ["INFO: download finished", "10", "success"])):
                path = "" if event_id == 2003 else "D:\\FTP\\R&D\\plan <1>.txt"
                rows.append(event(event_id, [name, "203.0.113.%d" % (5 + n), "", path] + values, START + dt.timedelta(minutes=n), quotes_escaped=n % 2 == 0))
        rows[3]["Computer"] = "ftp02"
        rows += [event(i, hide(i, values, "hash", "hash", "hash"), START + dt.timedelta(hours=1, seconds=n)) for n, (i, values) in enumerate(REAL_EVENTS)]
        records = [record_of(row) for row in rows]
        for n, row in enumerate(records):
            row["client_host"] = ("", "pc7", "pc7.example.net", "pc8.example.net")[n % 4]
        cls.workspace = open_workspace(rows, records=records)

    def check(self, suffix, arguments, keep):
        everything = self.workspace.query("ASim" + suffix + self.END).rows
        found = self.workspace.query("vim%s(%s)" % (suffix + self.END, arguments)).column("EventUid")
        self.assertEqual(found, [r["EventUid"] for r in everything if keep(r)], arguments)
        return found

    def lists(self, values):
        """Every value alone, and pairs."""
        yield from ([v] for v in values)
        yield from ([v, w] for v, w in zip(values, values[1:]))

    def check_list(self, suffix, parameter, values, keep):
        hits = 0
        for wanted in self.lists(values):
            literal = "dynamic([%s])" % ", ".join('@"%s"' % v.replace('"', '""') for v in wanted)
            hits += len(self.check(suffix, "%s=%s" % (parameter, literal), lambda r: keep(r, wanted)))
        self.assertTrue(hits, "%s never matched anything" % parameter)

    def test_names(self):
        for suffix, parameter, column in ((AUTHENTICATION, "username_has_any", "TargetUsername"), (FILE_EVENT, "actorusername_has_any", "ActorUsername")):
            self.check_list(suffix, parameter, self.NAMES, lambda r, wanted: any(has(r[column], w) for w in wanted))

    def test_paths(self):
        for parameter, column in (("targetfilepath_has_any", "TargetFilePath"), ("srcfilepath_has_any", "SrcFilePath")):
            self.check_list(FILE_EVENT, parameter, self.PATHS, lambda r, wanted: any(has(r[column], w) for w in wanted))

    def test_addresses(self):
        for suffix in SCHEMAS.values():
            self.check_list(suffix, "srcipaddr_has_any_prefix", self.PREFIXES, lambda r, wanted: has_any_ipv4_prefix(r["SrcIpAddr"], wanted))

    def test_types_and_results(self):
        self.check_list(AUTHENTICATION, "eventtype_in", ["Logon", "logoff", "Elevate"], lambda r, wanted: r["EventType"].lower() in [w.lower() for w in wanted])
        self.check_list(FILE_EVENT, "eventtype_in", ["FileCreated", "filedeleted", "FolderDeleted", "FileRenamed", "FileModified"],
                        lambda r, wanted: r["EventType"].lower() in [w.lower() for w in wanted])
        self.check_list(AUTHENTICATION, "eventresultdetails_in", ["Incorrect key", "account expired", "Other"],
                        lambda r, wanted: r["EventResultDetails"].lower() in [w.lower() for w in wanted])
        for result in ("Success", "Failure", "Partial"):
            self.check(AUTHENTICATION, "eventresult='%s'" % result, lambda r: r["EventResult"] == result)
        self.check(AUTHENTICATION, "eventresult='*'", lambda r: True)

    def test_application_and_host(self):
        self.check_list(AUTHENTICATION, "targetappname_has_any", ["BulletProof", "sshd"], lambda r, wanted: "BulletProof" in wanted)
        self.check_list(FILE_EVENT, "dvchostname_has_any", ["ftp01", "ftp02", "ftp03"], lambda r, wanted: r["DvcHostname"] in wanted)
        for full in ("ftp01.example.com", "example"):  # The whole computer name counts, as in Microsoft's parsers for Windows events.
            self.assertTrue(self.check(FILE_EVENT, "dvchostname_has_any=dynamic(['%s'])" % full, lambda r: full in r["DvcFQDN"]))
        if self.END:
            self.check_list(AUTHENTICATION, "srchostname_has_any", ["pc7", "example.net", "pc9"], lambda r, wanted: any(has(r["SrcFQDN"] or r["SrcHostname"], w) for w in wanted))
        else:  # A Windows event does not have the client's host name.
            self.assertEqual(self.check(AUTHENTICATION, "srchostname_has_any=dynamic(['pc7'])", lambda r: False), [])
        self.assertEqual(self.check(FILE_EVENT, "hashes_has_any=dynamic(['d55c5a4d'])", lambda r: False), [])

    def test_time(self):
        first, last = START + dt.timedelta(seconds=3), START + dt.timedelta(seconds=20)
        self.workspace.globals.update(From=first, Until=last)
        for suffix in SCHEMAS.values():
            for arguments, keep in (("starttime=From", lambda r: r["TimeGenerated"] >= first), ("endtime=Until", lambda r: r["TimeGenerated"] <= last),
                                    ("starttime=From, endtime=Until", lambda r: first <= r["TimeGenerated"] <= last)):
                self.assertTrue(self.check(suffix, arguments, keep))

    def test_filters_combine(self):
        self.assertTrue(self.check(AUTHENTICATION, "username_has_any=dynamic(['admin', 'bob']), eventresult='Failure', eventtype_in=dynamic(['Logon']), "
                                   "srcipaddr_has_any_prefix=dynamic(['203.0.113.'])", lambda r: r["TargetUsername"] == "admin"))

    def test_matching_name_column(self):
        name = "vim" + AUTHENTICATION + self.END
        self.assertEqual({r["ASimMatchingUsername"] for r in self.workspace.query(name + "(username_has_any=dynamic(['admin']))").rows}, {"TargetUsername"})
        self.assertEqual({r["ASimMatchingUsername"] for r in self.workspace.query(name + "()").rows}, {"-"})


class FiltersOnRecords(Filters):
    END = SHIPPING


if __name__ == "__main__":
    unittest.main()
