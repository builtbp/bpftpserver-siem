"""Check the fields the Splunk add-on gives to the synthetic samples of Windows events, without Splunk.

Runs the EXTRACT patterns, then works out every EVAL line of props.conf with spl_eval.py.
Splunk itself is still the real test: splunk/README.md says what ran there.

Run: python3 -m unittest discover -s tests
"""

import re
import unittest

import spl_eval
from test_splunk_extractions import APPLICATION_LOG, WINDOWS, events, fields, load_extracts, settings


def load_evals(stanza):
    return {name: spl_eval.Parser(text).tree for name, text in settings("EVAL", stanza).items()}


EXTRACTS, EVALS = load_extracts(), load_evals(WINDOWS)

ALICE = {"bpftp_user": "alice", "user": "alice", "bpftp_client_ip": "198.51.100.23", "src": "198.51.100.23",
         "bpftp_session": "[000006]", "session_id": "[000006]", "severity": "informational"}
ADMIN = {"bpftp_admin_user": r"EXAMPLE\administrator", "user": r"EXAMPLE\administrator", "bpftp_machine": "FTP01",
         "bpftp_program": "console", "change_type": "configuration", "status": "success", "severity": "informational"}
DENIED = "User:[bob] was DENIED: unknown account or wrong password."
OUTBOUND = "C:\\ftp\\alice\\outbound\\"
INBOUND = "C:\\ftp\\alice\\inbound\\"

# Event ID and the number of that sample in the two files -> every field, apart from the five in "common".
EXPECTED = {
    (2002, 0): {**ALICE, "bpftp_detail": "INFO: logged in.", "bpftp_result": "success", "action": "success"},
    (2003, 0): {
        "bpftp_user": "bob", "user": "bob", "bpftp_client_ip": "203.0.113.77", "src": "203.0.113.77",
        "bpftp_session": "[000007]", "session_id": "[000007]", "bpftp_detail": DENIED, "bpftp_reason": DENIED,
        "reason": DENIED, "bpftp_protocol": "FTPS", "bpftp_auth_method": "password", "authentication_method": "password",
        "bpftp_result": "failure", "action": "failure", "severity": "medium"},
    (2004, 0): {**ALICE, "bpftp_detail": "INFO: user disconnected gracefully. (00:01:24)", "action": "unknown"},
    (3002, 0): {
        **ALICE, "bpftp_path": OUTBOUND + "invoices-2026-11.csv", "object_path": OUTBOUND + "invoices-2026-11.csv",
        "file_path": OUTBOUND + "invoices-2026-11.csv", "file_name": "invoices-2026-11.csv",
        "bpftp_detail": "INFO: upload finished of 'invoices-2026-11.csv' into '" + OUTBOUND
                        + "'. Stats: (00:00:01 - 470.813 KB - 470.813 KBytes/s).",
        "bpftp_bytes": 482113, "bytes": 482113, "bpftp_result": "success", "action": "created", "status": "success",
        "change_type": "filesystem", "object_category": "file"},
    (3013, 0): {
        **ALICE, "bpftp_path": OUTBOUND + "backup.zip", "object_path": OUTBOUND + "backup.zip",
        "bpftp_detail": "INFO: download aborted of '" + OUTBOUND + "backup.zip'. Stats: (00:00:01 - 64.000 KB - 64.000 KBytes/s)",
        "bpftp_bytes": 65536, "bytes": 65536, "bpftp_result": "aborted", "action": "failure", "severity": "medium"},
    (3022, 0): {
        **ALICE, "bpftp_path": INBOUND + "orders & prices.xml -> " + INBOUND + "archive\\orders.xml",
        "object_path": INBOUND + "orders & prices.xml -> " + INBOUND + "archive\\orders.xml",
        "bpftp_path_from": INBOUND + "orders & prices.xml", "bpftp_path_to": INBOUND + "archive\\orders.xml",
        "file_path": INBOUND + "archive\\orders.xml", "file_name": "orders.xml",
        "bpftp_detail": "INFO: request ALLOWED to rename file from '" + INBOUND + "orders & prices.xml' to '"
                        + INBOUND + "archive\\orders.xml'.",
        "bpftp_result": "success", "action": "modified", "status": "success", "change_type": "filesystem",
        "object_category": "file"},
    (4003, 0): {
        **ALICE, "bpftp_path": "C:\\ftp\\readonly\\terms.pdf", "object_path": "C:\\ftp\\readonly\\terms.pdf",
        "bpftp_detail": "INFO: request DENIED to delete the file 'C:\\ftp\\readonly\\terms.pdf'.",
        "bpftp_result": "denied", "action": "blocked", "severity": "medium"},
    (4015, 0): {"bpftp_detail": "BAN-IP: [-192.0.2.200] was added to the ban-ip-list.", "action": "blocked",
                "severity": "medium"},
    (5002, 0): {
        "bpftp_message": "BulletProof FTP Server is running in limited mode because the license subscription has "
                         "expired. Logins are refused.", "action": "unknown", "severity": "high"},
    (6002, 0): {
        "bpftp_detail": "SFTP-ERROR: SFTP connection from IP:[203.0.113.91] HostName:[host.example.net] refused by the banned-IP list.",
        "bpftp_result": "failure", "action": "failure", "severity": "high"},
    (8001, 0): {
        **ADMIN, "bpftp_origin": "local console", "bpftp_page": "Connections", "bpftp_setting": "FtpServer/Port",
        "bpftp_change_action": "changed", "bpftp_old_value": '"21"', "bpftp_new_value": '"2121"', "action": "modified",
        "object": "FtpServer", "object_attrs": 'Port="2121"', "object_category": "setting"},
    (8001, 1): {
        **ADMIN, "bpftp_origin": "remote desktop from ADMIN-PC 198.51.100.7", "bpftp_page": "User accounts",
        "bpftp_setting": "alice/Pass", "bpftp_change_action": "changed", "bpftp_old_value": "(hidden)",
        "bpftp_new_value": "(hidden)", "action": "modified", "object": "alice", "object_attrs": "Pass=(hidden)",
        "object_category": "user"},
    (8001, 2): {
        **ADMIN, "bpftp_origin": "local console", "bpftp_page": "Groups", "bpftp_setting": "R&D/HomeDir",
        "bpftp_change_action": "added", "bpftp_old_value": "(none)", "bpftp_new_value": '"C:\\ftp\\r&d"',
        "action": "created", "object": "R&D", "object_attrs": 'HomeDir="C:\\ftp\\r&d"', "object_category": "group"},
    (8002, 0): {
        "bpftp_detail": "Syslog stopped working at 2026-11-29 09:02:11 (connection refused). 12 records are waiting.",
        "bpftp_output": "syslog", "bpftp_state": "failed", "bpftp_written": 8230, "bpftp_waiting": 12, "bpftp_dropped": 0,
        "bpftp_lost": 0, "bpftp_duration_seconds": 64, "bpftp_reason": "connection refused", "action": "unknown", "severity": "high"},
    (8004, 0): {
        "bpftp_detail": "Heartbeat: Windows Event Log is working. Since the server started: 1234 written, 0 waiting, 0 lost. "
                        "Version 2027.0.0.1.",
        "bpftp_output": "eventlog", "bpftp_state": "working", "bpftp_written": 1234, "bpftp_waiting": 0, "bpftp_dropped": 0,
        "bpftp_version": "2027.0.0.1", "action": "unknown", "severity": "informational"},
    (8005, 0): {
        "bpftp_detail": "Log shipping: the collector refused 2 events (logs.example.com did not accept the request (status 400)). "
                        "They are kept and tried again later.",
        "bpftp_output": "https", "bpftp_state": "working", "bpftp_written": 8260, "bpftp_waiting": 2, "bpftp_dropped": 0,
        "bpftp_lost": 0, "bpftp_reason": "logs.example.com did not accept the request (status 400)", "action": "unknown", "severity": "medium"},
    (8011, 1): {
        "bpftp_user": "admin", "user": "admin", "bpftp_client_ip": "203.0.113.50", "src": "203.0.113.50",
        "bpftp_detail": "Brute force: 10 failed logins for account [admin] from 203.0.113.50 in 5 minutes. "
                        "That makes 41 failed logins since the last alert.",
        "bpftp_count": 10, "bpftp_minutes": 5, "bpftp_since_last": 41, "signature": "Brute force", "type": "alert", "action": "unknown",
        "severity": "high"},
    (8011, 2): {
        "bpftp_detail": "Brute force: there were 3 more alerts in the last 10 minutes, for [judy], [mallory], [root].",
        "bpftp_minutes": 10, "bpftp_held_alerts": 3, "signature": "Brute force", "type": "alert", "action": "unknown", "severity": "high"},
    (8013, 0): {
        "bpftp_client_ip": "203.0.113.51", "src": "203.0.113.51", "bpftp_detail": "Address banned: the server has banned 203.0.113.51.",
        "signature": "Address banned", "type": "alert", "action": "unknown", "severity": "medium"},
    (8014, 0): {
        "bpftp_user": "svc-export", "user": "svc-export", "bpftp_client_ip": "198.51.100.60", "src": "198.51.100.60",
        "bpftp_detail": "Mass download: account [svc-export] downloaded 100 files (2.3 MB) in 10 minutes, the last one to 198.51.100.60.",
        "bpftp_count": 100, "bpftp_minutes": 10, "bpftp_total_bytes": 2457600, "signature": "Mass download", "type": "alert",
        "action": "unknown", "severity": "medium"},
    (8018, 0): {
        "bpftp_user": r"EXAMPLE\administrator", "user": r"EXAMPLE\administrator",
        "bpftp_detail": r"Test alert: [EXAMPLE\administrator] has sent it from the alerts page of the server. No rule has raised it.",
        "signature": "Test alert", "type": "alert", "action": "unknown", "severity": "medium"},
}


def add_on_fields(event, others=(), extracts=EXTRACTS, evals=EVALS):
    """Every field of an event but the bpftp_p1 to bpftp_p10 helpers. "others" are fields it has from elsewhere."""
    found = {**dict(others), **fields(extracts, event)}
    result = {**found, **{name: spl_eval.evaluate(tree, found) for name, tree in evals.items()}}
    return {k: v for k, v in result.items() if v is not None and not re.fullmatch(r"bpftp_p\d+", k)}


class SplunkFields(unittest.TestCase):
    maxDiff = None

    def test_every_field_of_the_samples(self):
        seen = {}
        for event in events("basic-events.xml") + events("security-alerts.xml"):
            f = add_on_fields(event)
            event_id = f.pop("bpftp_event_id")
            common = {k: f.pop(k) for k in ("app", "vendor_product", "signature_id", "dest", "bpftp_computer")}
            self.assertEqual(common, {
                "app": "bpftpserver", "vendor_product": "BulletProof FTP Server", "signature_id": event_id,
                "dest": "ftp01.example.com", "bpftp_computer": "ftp01.example.com"})
            key = int(event_id), seen.get(event_id, 0)
            seen[event_id] = key[1] + 1
            if key in EXPECTED:
                with self.subTest(key):
                    self.assertEqual(f, EXPECTED[key])
        self.assertEqual([k for k in EXPECTED if seen.get(str(k[0]), 0) <= k[1]], [])

    def test_events_with_and_without_names_give_the_same_fields(self):
        named = [add_on_fields(e) for e in events("basic-events.xml")]
        self.assertEqual([add_on_fields(e) for e in events("basic-events-without-names.xml")][:len(named)], named)

    def test_file_name_of_a_path_with_forward_slashes(self):
        event = next(e for e in events("basic-events.xml") if ">3002</EventID>" in e)
        path = fields(EXTRACTS, event)["bpftp_p4"]
        self.assertEqual(add_on_fields(event.replace(path, "/alice/outbound/a.csv"))["file_name"], "a.csv")

    def test_a_deleted_folder(self):
        event = next(e for e in events("detection-traffic.xml") if ">3021</EventID>" in e)
        path = fields(EXTRACTS, event)["bpftp_p4"]
        for deleted, name, category in (path, path.rsplit("\\", 1)[1], "file"), (INBOUND, "inbound", "directory"), ("/alice/in/", "in", "directory"):
            found = add_on_fields(event.replace(path, deleted))
            self.assertEqual([found[n] for n in ("file_path", "file_name", "object_category")], [deleted, name, category])

    def test_events_of_other_programs_keep_their_fields(self):
        event = events("basic-events.xml")[2].replace("BulletProof FTP Server", "Some Other App")
        others = {name: "theirs" for name in EVALS if not name.startswith("bpftp_")}
        self.assertGreater(len(others), 15)
        self.assertEqual(add_on_fields(event, others, evals=load_evals(APPLICATION_LOG)), others)

    def test_no_standard_field_comes_from_the_text_of_an_event(self):
        # Splunk can find user=evil in the name of a file, and make a field of it before it works out the EVAL lines.
        found = {name: "evil" for name in EVALS}
        for event in events("basic-events.xml") + events("security-alerts.xml"):
            self.assertEqual(add_on_fields(event, found), add_on_fields(event))

    def test_an_event_without_our_source_type_has_the_fields_for_the_searches(self):
        # It arrived before the add-on was there. The searches and the dashboard need no other field.
        for event in events("basic-events.xml") + events("detection-traffic.xml") + events("security-alerts.xml"):
            whole = add_on_fields(event)
            self.assertEqual(add_on_fields(event, evals=load_evals(APPLICATION_LOG)),
                             {name: value for name, value in whole.items() if name.startswith("bpftp_") or name == "dest"})


if __name__ == "__main__":
    unittest.main()
