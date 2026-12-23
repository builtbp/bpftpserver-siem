#!/usr/bin/env python3
"""Generate made-up BulletProof FTP Server events in the form the server writes them.

Every user name, address, host name and path is made up. The layout, the number of
values, their names and the texts follow real events of 2027.0.0.1 BETA, as Windows
and a Splunk forwarder (renderXml = true) render them, one event per line. The values:

  Activity, access-control and error events:
    User, ClientIP, SessionID, Path, Detail, Bytes, Result
  Login failed (2003):
    User, ClientIP, SessionID, Path (empty), Detail (the reason), Protocol, Method, Result
  Admin change (8001, in builds later than that beta):
    User, Machine, Origin, Program, Page, Setting, Action, OldValue, NewValue
  Log outputs (8002 to 8005, in builds later than that beta):
    Detail, Output, State, Written, Waiting, Dropped, Lost, DurationSeconds, Reason, Version
  Security alerts (8011 to 8018, in builds later than that beta):
    User, ClientIP, Detail, Count, Minutes, Bytes, SinceLast, HeldAlerts
  Messages (0, 1000, 5002, 6010, 6011):
    Message

An event that an earlier build wrote has the same values in the same order, but no names.

Builds later than that beta can write a JSON Lines log too. It has the same events with more
values (JSON_LINE below), and lines that Windows does not get, such as the clients' commands.
The form of its lines follows a log that a lab build wrote and, for "data", the server's contract.

They can send the same lines as syslog messages (RFC 5424). A line has its values in the structured
data element [bpftp@67896 ...], and those that are not known are left out.

Usage:
  python3 tools/make_samples.py            # rewrite the files in samples/
  python3 tools/make_samples.py --check    # fail if the files are out of date
"""

import argparse
import datetime as dt
import json
import pathlib
import re
import sys
from xml.sax.saxutils import escape

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "samples"

GUID = "{e71c4e37-e0cd-40f1-8725-ea358d116367}"
COMPUTER = "ftp01.example.com"
START = dt.datetime(2026, 11, 29, 14, 0, 0, tzinfo=dt.timezone.utc)

ACTIVITY = ["User", "ClientIP", "SessionID", "Path", "Detail", "Bytes", "Result"]
LOGIN_FAILED = ["User", "ClientIP", "SessionID", "Path", "Detail", "Protocol", "Method", "Result"]
ADMIN_CHANGE = ["User", "Machine", "Origin", "Program", "Page", "Setting", "Action", "OldValue", "NewValue"]
LOG_OUTPUT = ["Detail", "Output", "State", "Written", "Waiting", "Dropped", "Lost", "DurationSeconds", "Reason", "Version"]
SECURITY_ALERT = ["User", "ClientIP", "Detail", "Count", "Minutes", "Bytes", "SinceLast", "HeldAlerts"]
ALERTS = range(8011, 8019)
MESSAGE = ["Message"]
NAMES = {0: MESSAGE, 1000: MESSAGE, 5002: MESSAGE, 6010: MESSAGE, 6011: MESSAGE, 2003: LOGIN_FAILED, 8001: ADMIN_CHANGE,
         8002: LOG_OUTPUT, 8003: LOG_OUTPUT, 8004: LOG_OUTPUT, 8005: LOG_OUTPUT, **dict.fromkeys(ALERTS, SECURITY_ALERT)}

# Event ID -> level (2 error, 3 warning, 4 information), category, version. The rest follow from the ID.
KIND = {0: (3, 0, 0), 1000: (3, 5, 2), 2003: (3, 2, 0), 3003: (3, 3, 0), 3013: (3, 3, 0), 6010: (3, 6, 0), 6011: (4, 6, 1),
        8001: (4, 9, 0), 8002: (3, 8, 0), 8003: (4, 8, 0), 8004: (4, 8, 0), 8005: (3, 8, 0), **dict.fromkeys(ALERTS, (3, 9, 0))}
KIND_BY_THOUSAND = {2: (4, 2, 0), 3: (4, 3, 0), 4: (3, 4, 0), 5: (2, 5, 0), 6: (2, 6, 0)}


def event_xml(record_id, when, event_id, values, named=True, computer=COMPUTER):
    names = NAMES.get(event_id, ACTIVITY)
    assert len(values) == len(names), event_id
    level, task, version = KIND.get(event_id) or KIND_BY_THOUSAND[event_id // 1000]
    provider = "<Provider Name='BulletProof FTP Server' Guid='%s'" % GUID
    if named:
        head = "%s/><EventID>%d</EventID><Version>%d</Version>" % (provider, event_id, version)
        keywords, execution, security = "0x8000000000000000", "ProcessID='4120' ThreadID='4308'", "<Security UserID='S-1-5-18'/>"
        data = "".join("<Data Name='%s'>%s</Data>" % (n, escape(v)) for n, v in zip(names, values))
    else:
        head = "%s EventSourceName='BulletProof FTP Server'/><EventID Qualifiers='0'>%d</EventID><Version>0</Version>" % (provider, event_id)
        keywords, execution, security = "0x80000000000000", "ProcessID='0' ThreadID='0'", "<Security/>"
        data = "".join("<Data>%s</Data>" % escape(v) for v in values)
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>%s<Level>%d</Level><Task>%d</Task>"
        "<Opcode>0</Opcode><Keywords>%s</Keywords><TimeCreated SystemTime='%s0Z'/><EventRecordID>%d</EventRecordID><Correlation/>"
        "<Execution %s/><Channel>Application</Channel><Computer>%s</Computer>%s</System><EventData>%s</EventData></Event>"
        % (head, level, task, keywords, when.strftime("%Y-%m-%dT%H:%M:%S.%f"), record_id, execution, computer, security, data)
    )


def stats(size):
    return "Stats: (00:00:01 - %.3f KB - %.3f KBytes/s)" % (size / 1024, size / 1024)


def upload(user, ip, session, folder, name, size):
    path = folder + "\\" + name
    return [(3001, [user, ip, session, path, "INFO: upload started of '%s' into '%s\\'." % (name, folder), "", ""]),
            (3002, [user, ip, session, path, "INFO: upload finished of '%s' into '%s\\'. %s." % (name, folder, stats(size)), str(size), "success"])]


def download(user, ip, session, path, size):
    return [(3011, [user, ip, session, path, "INFO: download started of '%s'." % path, "", ""]),
            (3012, [user, ip, session, path, "INFO: download finished of '%s'. %s" % (path, stats(size)), str(size), "success"])]


def delete(user, ip, session, path):
    return (3021, [user, ip, session, path, "INFO: request ALLOWED to delete the file '%s'." % path, "", "success"])


def login_failed(user, ip, session, protocol, method="password"):
    reason = "User:[%s] was DENIED: unknown account or wrong password." % user
    if protocol == "SFTP":
        reason = "Invalid %s submitted for user:[%s] IP:[%s] Port:[50022]" % ("Public-Key" if method == "publickey" else "Password", user, ip)
    return (2003, [user, ip, session, "", reason, protocol, method, "failure"])


def basic_rows():
    """One or more of each common event, in a plausible order."""
    who = ["alice", "198.51.100.23", "[000006]"]
    home = "C:\\ftp\\alice"
    old, new = home + "\\inbound\\orders & prices.xml", home + "\\inbound\\archive\\orders.xml"
    return [
        (1000, ["License watch timer started. A registration code entered while the program is running is picked up without a restart; "
                "a code for another edition needs a restart for the features that edition adds."]),
        (2001, ["", "198.51.100.23", "[000006]", "", "INFO: ftp-client connection made from IP:198.51.100.23", "", ""]),
        (2002, who + ["", "INFO: logged in.", "", "success"]),
        (3024, who + [home + "\\outbound\\", "INFO: request ALLOWED to access the folder '%s\\ -> %s\\outbound\\'." % (home, home), "", "success"]),
        *upload(*who, home + "\\outbound", "invoices-2026-11.csv", 482113),
        *download(*who, old, 90412),
        (3013, who + [home + "\\outbound\\backup.zip", "INFO: download aborted of '%s\\outbound\\backup.zip'. %s" % (home, stats(65536)), "65536", "aborted"]),
        (3022, who + ["%s -> %s" % (old, new), "INFO: request ALLOWED to rename file from '%s' to '%s'." % (old, new), "", "success"]),
        (3023, who + [home + "\\outbound\\2026-12", "INFO: request ALLOWED to create folder '%s\\outbound\\2026-12'." % home, "", "success"]),
        delete(*who, home + "\\outbound\\old.tmp"),
        (4003, who + ["C:\\ftp\\readonly\\terms.pdf", "INFO: request DENIED to delete the file 'C:\\ftp\\readonly\\terms.pdf'.", "", "denied"]),
        (2004, who + ["", "INFO: user disconnected gracefully. (00:01:24)", "", ""]),  # no time if nobody logged in
        login_failed("bob", "203.0.113.77", "[000007]", "FTPS"),
        login_failed("carol", "203.0.113.78", "", "SFTP", "publickey"),
        (4015, ["", "", "", "", "BAN-IP: [-192.0.2.200] was added to the ban-ip-list.", "", ""]),
        (4015, ["", "", "", "", "BAN-IP: [+192.0.2.10] was added to the ban-ip-list.", "", ""]),  # an allowed address
        (4011, ["", "192.0.2.200", "[000009]", "", "INFO: ftp-client connection failed. IP:[192.0.2.200] is BANNED from the BulletProof FTP Server.", "", "denied"]),
        (6001, ["", "198.51.100.90", "[000010]", "", "FTPS-ERROR: SSLHandshake Failed: PeerAddr:[198.51.100.90] SocketType:[ControlSocket] Error, wrong SSL version", "", "failure"]),
        (6002, ["", "", "", "", "SFTP-ERROR: SFTP connection from IP:[203.0.113.91] HostName:[host.example.net] refused by the banned-IP list.", "", "failure"]),
        (8001, ["EXAMPLE\\administrator", "FTP01", "local console", "console", "Connections", "FtpServer/Port", "changed", '"21"', '"2121"']),
        (8001, ["EXAMPLE\\administrator", "FTP01", "remote desktop from ADMIN-PC 198.51.100.7", "console", "User accounts", "alice/Pass", "changed", "(hidden)", "(hidden)"]),
        (8001, ["EXAMPLE\\administrator", "FTP01", "local console", "console", "Groups", "R&D/HomeDir", "added", "(none)", '"C:\\ftp\\r&d"']),
        (5002, ["BulletProof FTP Server is running in limited mode because the license subscription has expired. Logins are refused."]),
        (6010, ["FTPS certificate renewal failed. The server will try again within a day. The name ftp.example.com was not found."]),
        (6011, ["FTPS certificate reloaded. Connected sessions were kept."]),
        (8001, ["EXAMPLE\\svc-ftp", "FTP01", "local console", 'admin API (api_user="webadmin" api_from="198.51.100.8")', "User accounts",
                "bob/Enabled", "changed", '"1"', '"0"']),
        (8002, ["Syslog stopped working at 2026-11-29 09:02:11 (connection refused). 12 records are waiting.",
                "syslog", "failed", "8230", "12", "0", "0", "64", "connection refused", ""]),
        (8003, ["Syslog works again. It had stopped at 2026-11-29 09:02:11 for 1 minute (connection refused). No record was lost.",
                "syslog", "working", "8245", "0", "0", "0", "71", "connection refused", ""]),
        (8004, ["Heartbeat: Windows Event Log is working. Since the server started: 1234 written, 0 waiting, 0 lost. Version 2027.0.0.1.",
                "eventlog", "working", "1234", "0", "0", "", "", "", "2027.0.0.1"]),
        (8005, ["Log shipping: the collector refused 2 events (logs.example.com did not accept the request (status 400)). "
                "They are kept and tried again later.",
                "https", "working", "8260", "2", "0", "0", "", "logs.example.com did not accept the request (status 400)", ""]),
    ]


def basic_set(named=True):
    rows = basic_rows() + ([] if named else [(0, ["A general message of a release before these events"])])
    return [event_xml(100000 + i, START + dt.timedelta(seconds=7 * i), event_id, values, named)
            for i, (event_id, values) in enumerate(rows)]


def attack_rows():
    """Traffic that the detection rules should fire on, and normal traffic that they should ignore."""
    rows = []

    def add(minutes, seconds, event):
        rows.append((START + dt.timedelta(hours=1, minutes=minutes, seconds=seconds),) + event)

    # Brute force: 12 failed logins for one account from one address in 2 minutes.
    for i in range(12):
        add(0, 10 * i, login_failed("admin", "203.0.113.50", "[%06d]" % (100 + i), "FTP"))
    # Three more, with the name typed in another way. It is the same account.
    for i, user in enumerate(["Admin", "ADMIN", "Admin"]):
        add(2, 10 * i, login_failed(user, "203.0.113.50", "[%06d]" % (112 + i), "FTP"))
    # Password spray: one address tries 8 accounts in 4 minutes, the first of them twice.
    for i, user in enumerate(["dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory", "Dave"]):
        add(5, 30 * i, login_failed(user, "203.0.113.51", "", "SFTP"))
    # Mass download: 120 finished downloads by one user in 6 minutes.
    for i in range(120):
        add(12, 3 * i, download("svc-export", "198.51.100.60", "[000200]", "C:\\ftp\\archive\\file-%03d.pdf" % i, 24576)[1])
    # Mass delete: 60 deletes by one user in 3 minutes.
    for i in range(60):
        add(20, 3 * i, delete("temp-contractor", "198.51.100.61", "[000201]", "C:\\ftp\\projects\\doc-%03d.docx" % i))
    # Normal: 3 failed logins from different addresses, 10 minutes apart.
    for i in range(3):
        add(30 + 10 * i, 0, login_failed("alice", "198.51.100.%d" % (30 + i), "[%06d]" % (300 + i), "FTPS"))
    # Normal: a client that offers its SSH keys before it logs in, 14 refused keys for 5 accounts in 3 minutes.
    for i, user in enumerate(["build"] * 10 + ["deploy", "backup", "reports", "mirror"]):
        add(60, 12 * i, login_failed(user, "198.51.100.70", "", "SFTP", "publickey"))
    return rows


def alert_rows():
    """The alerts that the server raises itself for this traffic, and one or more of each other kind."""
    rows = []

    def add(minutes, seconds, event_id, detail, user="", ip="", count="", within="", size="", since="", held=""):
        rows.append((START + dt.timedelta(hours=1, minutes=minutes, seconds=seconds), event_id, [user, ip, detail, count, within, size, since, held]))

    admin = "EXAMPLE\\administrator"
    guessed = "Brute force: 10 failed logins for account [admin] from 203.0.113.50 in 5 minutes."
    add(1, 31, 8011, guessed, "admin", "203.0.113.50", "10", "5")
    add(7, 1, 8012, "Password spray: failed logins for 5 different accounts from 203.0.113.51 in 10 minutes, the last one for account [heidi].",
        "heidi", "203.0.113.51", "5", "10")
    rows.append((START + dt.timedelta(hours=1, minutes=8, seconds=30), 4015,
                 ["", "", "", "", "BAN-IP: [-203.0.113.51] was added to the ban-ip-list.", "", ""]))
    add(8, 31, 8013, "Address banned: the server has banned 203.0.113.51.", ip="203.0.113.51")
    add(16, 58, 8014, "Mass download: account [svc-export] downloaded 100 files (2.3 MB) in 10 minutes, the last one to 198.51.100.60.",
        "svc-export", "198.51.100.60", "100", "10", "2457600")
    add(22, 28, 8015, "Mass delete: account [temp-contractor] deleted 50 files and folders in 10 minutes, the last one from 198.51.100.61.",
        "temp-contractor", "198.51.100.61", "50", "10")
    add(25, 0, 8016, "Admin change outside working hours: [%s] changed a setting or an account on Sunday at 10:25." % admin, admin)
    add(26, 0, 8017, "Failed handshakes: 20 failed TLS or SSH handshakes from 198.51.100.90 in 5 minutes.", ip="198.51.100.90", count="20", within="5")
    # The same again after the quiet time of 15 minutes, and the alerts that were too many.
    add(27, 0, 8011, guessed + " That makes 41 failed logins since the last alert.", "admin", "203.0.113.50", "10", "5", since="41")
    add(35, 0, 8011, "Brute force: there were 3 more alerts in the last 10 minutes, for [judy], [mallory], [root].", within="10", held="3")
    add(40, 0, 8018, "Test alert: [%s] has sent it from the alerts page of the server. No rule has raised it." % admin, admin)
    return rows


def xml_set(first, rows):
    return [event_xml(first + i, when, event_id, values) for i, (when, event_id, values) in enumerate(rows)]


# The JSON Lines log ------------------------------------------------------------------------------

# Every line has all of these, in this order. These values say "none" or "not known". "data" has more values of some events.
JSON_LINE = {
    "time": "", "action": "", "event_id": 0, "category": "", "level": "info", "result": "", "session": "", "protocol": "",
    "user": "", "logged_in": False, "anonymous": False, "group": "", "client_ip": "", "client_port": 0, "client_host": "",
    "auth_method": "", "command": "", "path": "", "target_path": "", "bytes": -1, "duration_ms": -1, "reason": "", "message": "", "data": {},
}
ACTION = {
    2001: "FTPClient_IPConnected", 2002: "FTPClient_LoggedIn", 2003: "FTPClient_LoginFailed", 2004: "FTPClient_Disconnected",
    3001: "UL_Start", 3002: "UL_Done", 3011: "DL_Start", 3012: "DL_Done", 3013: "DL_Abort", 3021: "Delete_Allow",
    3022: "RenameDst_Allow", 3023: "MKDIR_Allow", 3024: "CHDIR_Allow", 4003: "Delete_Deny", 4011: "FTPClient_BannedIP",
    4015: "BANIP_AddedToList", 6001: "FTPS_HandshakeFailed", 6002: "SFTP_Error",
    8002: "LOG_OUTPUT_FAILED", 8003: "LOG_OUTPUT_RECOVERED", 8004: "LOG_HEARTBEAT", 8005: "LOG_OUTPUT_REFUSED",
    8011: "ALERT_BRUTE_FORCE", 8012: "ALERT_PASSWORD_SPRAY", 8013: "ALERT_ADDRESS_BANNED", 8014: "ALERT_MASS_DOWNLOAD",
    8015: "ALERT_MASS_DELETE", 8016: "ALERT_ADMIN_CHANGE", 8017: "ALERT_FAILED_HANDSHAKES", 8018: "ALERT_TEST",
}
CATEGORY = {2: "session", 3: "file", 4: "access", 6: "secure"}
LEVEL = {2: "error", 3: "warning", 4: "info"}
PROTOCOL = {"[000006]": "FTPS", "[000009]": "FTP", "[000010]": "FTPS", "[000200]": "FTP", "[000201]": "SFTP"}
GROUP = {"alice": "Sales", "svc-export": "Services"}
# Control characters, and those that change the direction of text: the server writes them as \uXXXX.
ESCAPED = re.compile("[%s]" % "".join("%c-%c" % ends for ends in (
    (0x7F, 0x9F), (0x200E, 0x200F), (0x2028, 0x202E), (0x2066, 0x2069))))
# Half of a pair, which the name of a file can have: the server writes the replacement character.
HALF = re.compile("[\ud800-\udfff]")


def json_line(when, **values):
    line = {**JSON_LINE, "time": when.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z", **values}
    text = json.dumps(line, ensure_ascii=False, separators=(",", ":"))
    return ESCAPED.sub(lambda found: "\\u%04x" % ord(found.group()), HALF.sub("\ufffd", text))


def json_event(when, event_id, values):
    """One of the events above, as this log has it."""
    if event_id == 1000:
        return json_line(when, action="INFO_LICENSE", category="license", message="LICENSE-INFO: " + values[0])
    if event_id == 5002:
        return json_line(when, action="LICENSE_LIMITED", event_id=5002, category="license", level="error", result="failure",
                         message="LICENSE-ERROR: License subscription expired. Running in limited mode. Logins are refused.")
    if event_id == 6010:
        return json_line(when, action="CERT_RENEWAL_FAILED", event_id=6010, category="secure", level="warning", result="failure",
                         message="FTPS-INFO: WARNING: " + values[0])
    if event_id == 6011:
        return json_line(when, action="CERT_RELOADED", event_id=6011, category="secure", result="success", message="FTPS-INFO: " + values[0])
    if event_id == 8001:
        return admin_line(when, values)
    if event_id in ALERTS:
        return alert_line(when, event_id, values)
    if event_id // 1000 == 8:
        return output_line(when, event_id, values)
    value = dict(zip(NAMES.get(event_id, ACTIVITY), values))
    user, session = value["User"], value["SessionID"]
    logged_in = bool(user) and event_id != 2003
    protocol = value.get("Protocol") or PROTOCOL.get(session, "")
    if protocol == "FTPS" and event_id in (2001, 2004):
        protocol = "FTP"  # TLS starts after the first event and ends before the last
    path, _, target = value["Path"].partition(" -> ")
    line = {
        "action": ACTION[event_id], "event_id": event_id, "category": CATEGORY[event_id // 1000],
        "level": LEVEL[(KIND.get(event_id) or KIND_BY_THOUSAND[event_id // 1000])[0]], "result": value["Result"],
        "session": session, "protocol": protocol, "user": user, "logged_in": logged_in,
        "group": GROUP.get(user, "") if logged_in else "", "client_ip": value["ClientIP"],
        "client_port": 50000 + int(session[1:-1]) if session and protocol != "SFTP" else 0,
        "path": path, "target_path": target, "message": value["Detail"],
    }
    if value.get("Bytes"):
        line.update(bytes=int(value["Bytes"]), duration_ms=15 + int(value["Bytes"]) // 1000)
    if event_id == 2003:
        line.update(auth_method=value["Method"], reason=value["Detail"], message="LOGIN-ERROR: " + value["Detail"])
    banned = event_id == 4015 and re.search(r"\[[-!](.+?)\]", value["Detail"])
    if banned:  # Windows has the address only in the text, and not who did it
        line["data"] = {"banned_address": banned.group(1), "banned_by": "server"}
    return json_line(when, **line)


def admin_line(when, values):
    names = ["admin_user", "machine", "origin", "program", "page", "setting", "change", "old_value", "new_value"]
    data = dict(zip(names, values))
    caller = re.fullmatch(r'(admin API) \((api_user="(.*)" api_from="(.*)")\)', data["program"])
    if caller:  # the Windows event has the two in one value
        data["program"] = caller.group(1)
    quoted = ['"%s"' % data[name].replace("\\", "\\\\") for name in names[:6]] + [data[name] for name in names[6:]]
    text = "ADMIN-AUDIT user=%s machine=%s from=%s program=%s page=%s setting=%s action=%s old=%s new=%s" % tuple(quoted)
    if caller:
        text += " " + caller.group(2)
        data.update(api_user=caller.group(3), api_from=caller.group(4))
    if data["page"] in ("User accounts", "Groups"):
        data["account"], _, data["setting"] = data["setting"].rpartition("/")
    order = names[:4] + ["api_user", "api_from", "page", "account"] + names[5:]
    return json_line(when, action="ADMIN_AUDIT", event_id=8001, category="audit", result="success", message=text,
                     data={name: data[name] for name in order if data.get(name)})


def output_line(when, event_id, values):
    value = dict(zip(LOG_OUTPUT, values))
    if event_id == 8004:  # each output gets its own heartbeat
        value.update(Detail=value["Detail"].replace("Windows Event Log", "JSON log").replace("1234", "8301"), Output="json", Written="8301")
    data = {"output": value["Output"], "state": value["State"]}
    for name in "Written", "Waiting", "Dropped", "Lost":
        if value[name]:
            data[name.lower()] = int(value[name])
    if value["DurationSeconds"]:
        data["duration_seconds"] = int(value["DurationSeconds"])
    if event_id == 8005:  # Windows has this number only in the text
        data["refused"] = int(re.search(r"refused (\d+) event", value["Detail"]).group(1))
    if value["Version"]:
        data["version"] = value["Version"]
    failed = event_id in (8002, 8005)
    return json_line(when, action=ACTION[event_id], event_id=event_id, category="internal", level="warning" if failed else "info",
                     result={8002: "failure", 8003: "success", 8005: "failure"}.get(event_id, ""), reason=value["Reason"],
                     message=("ERROR: " if failed else "INFO: ") + value["Detail"], data=data)


def alert_line(when, event_id, values):
    value = dict(zip(SECURITY_ALERT, values))
    names = {"HeldAlerts": "held_alerts", "Count": "count", "Minutes": "minutes", "Bytes": "total_bytes", "SinceLast": "since_last"}
    return json_line(when, action=ACTION[event_id], event_id=event_id, category="audit", level="warning", user=value["User"],
                     client_ip=value["ClientIP"], message="SECURITY ALERT: " + value["Detail"],
                     data={name: int(value[title]) for title, name in names.items() if value[title]})


def basic_lines():
    """The basic events, and lines without an Event ID that a server writes before some of them."""
    client = {"category": "session", "session": "[000006]", "protocol": "FTP", "client_ip": "198.51.100.23", "client_port": 50006}
    tls = {**client, "protocol": "FTPS"}
    alice = {**tls, "user": "alice", "logged_in": True, "group": "Sales"}
    file = {**alice, "category": "file", "result": "success"}
    old, upload_name, folder = "C:\\ftp\\alice\\inbound\\orders & prices.xml", "invoices-2026-11.csv", "C:\\ftp\\alice\\outbound\\"

    def command(text, who=tls):
        return {**who, "action": "FTPClient_Protocol_FromClient" + ("_PASSWD" if text[:4] == "PASS" else ""), "command": text, "message": text}

    def answer(text, who=tls):
        return {**who, "action": "FTPClient_Protocol_FromServer", "message": text}

    before = {
        2001: [{"action": "Server_IsStartedAndReady", "category": "service",
                "message": "INFO: BulletProof FTP Server is ONLINE and listening to IP:192.0.2.21 on tcp/ip port:21"}],
        2002: [{**client, "action": "FTPClient_WelcomeMOTD", "message": "INFO: sending welcome message to client (MOTD)."},
               answer("220 BulletProof FTP Server", client), command("AUTH TLS", client), answer("234 Using authentication type TLS"),
               {**tls, "action": "FTPS_Info", "category": "secure",
                "message": "FTPS-INFO: SSLHandshake Done: Secure connection with PeerAddr:[198.51.100.23] SocketType:[ControlSocket]"},
               command("USER alice"), answer("331 Password required for alice."), command("PASS ********", {**tls, "user": "alice"})],
        3024: [answer("230 User alice logged in.", alice), command("CWD outbound", alice)],
        3001: [command("STOR " + upload_name, alice), {**file, "action": "Upload_Allow", "path": folder + upload_name,
                "message": "INFO: request ALLOWED to upload '%s' into '%s'." % (upload_name, folder)}],
        3011: [{**file, "action": "DL_Allow", "path": old, "message": "INFO: request ALLOWED to download '%s'." % old}],
        3022: [{**file, "action": "RenameSrc_Allow", "path": old, "message": "INFO: request ALLOWED to rename '%s'. (Initial Protocol Request)" % old}],
        2004: [command("QUIT ", alice), answer("221 Goodbye.", alice)],
    }
    lines = []
    for i, (event_id, values) in enumerate(basic_rows()):
        when, others = START + dt.timedelta(seconds=7 * i), before.pop(event_id, [])
        lines += [json_line(when - dt.timedelta(milliseconds=15 * (len(others) - n)), **line) for n, line in enumerate(others)]
        lines.append(json_event(when, event_id, values))
    return lines


def odd_values():
    login = {"action": "FTPClient_LoginFailed", "event_id": 2003, "category": "session", "level": "warning", "result": "failure",
             "protocol": "FTP", "client_ip": "203.0.113.79", "auth_method": "password", "message": "LOGIN-ERROR: "}
    sent = {"action": "DL_Done", "event_id": 3012, "category": "file", "result": "success", "session": "[000400]", "protocol": "FTP",
            "user": "svc-export", "logged_in": True, "client_ip": "2001:db8::60", "bytes": 1, "duration_ms": 1}
    note = " ... [904 more characters not logged]"
    hidden = {"user_hash": "da881843ac447a1d1f61efda2637f345", "client_ip_hash": "e92fa3675eab251ea92c1b32ccf7d4fe"}
    return [
        {**sent, "path": "C:\\ftp\\archive\\disk.vhdx", "bytes": 5 * 1024 ** 3, "duration_ms": 5400000},
        {**sent, "action": "UL_Done", "event_id": 3002, "path": "C:\\ftp\\empty.", "bytes": 0, "duration_ms": 0},
        {**sent, "path": "/.profile"},
        {**sent, "path": "C:\\ftp\\\u4f8b\ud83d.txt"},  # half of an emoji
        {**sent, "path": "C:\\ftp\\%s\\%s" % ("d" * 2040, "f" * 2048) + note, "message": "m" * 4096 + note},
        {**sent, "path": 'C:\\ftp\\{"action":"FTPClient_Protocol_FromClient"}.txt', "message": '"action":"FTPClient_Protocol_FromClient"'},
        {**sent, "action": "RenameDst_Deny", "event_id": 4004, "category": "access", "level": "warning", "result": "denied",
         "path": "C:\\ftp\\old.txt", "target_path": "C:\\ftp\\new.txt", "bytes": -1, "duration_ms": -1},
        {**sent, "action": "CHDIR_Allow", "event_id": 3024, "path": "/", "bytes": -1, "duration_ms": -1},
        {**login, "user": 'a"b\\c\r\nd\te\x1b\x9b {{{user.name}}} ${ES_HOST} \U0001f4c4 \u202egnp.exe'},
        {**login, "user": "u" * 4096 + note},
        {**login, "user": "zone", "client_ip": "fe80::1%12"},
        {**login, "user": "no address", "client_ip": "unknown"},
        {**login, "user": " admin "},
        {"action": "SFTP_HandshakeFailed", "event_id": 6002, "category": "secure", "level": "error", "result": "failure", "protocol": "SFTP",
         "client_ip": "203.0.113.92",
         "message": "SFTP-ERROR: Server-Error::[Error: ERROR_SSH_INVALID_IDENTIFICATION_STRING [1]]. IP:[203.0.113.92] Port:[50092]"},
        {**sent, "user": "guest", "anonymous": True, "path": "/pub/welcome.txt"},
        # The Enterprise edition can hide who it was. "data" then has a hash, or nothing.
        {**login, "client_ip": "", "reason": "was DENIED: unknown account or wrong password.",
         "message": "FTPClient_LoginFailed: was DENIED: unknown account or wrong password.", "data": hidden},
        {**sent, "action": "RenameDst_Allow", "event_id": 3022, "user": "", "client_ip": "", "bytes": -1, "duration_ms": -1,
         "message": "RenameDst_Allow: details left out by the privacy setting",
         "data": {**hidden, "path_hash": "e9bac1510ed9e17fcc39a076fb817acd", "target_path_hash": "0f1e2d3c4b5a69788796a5b4c3d2e1f0"}},
        {**sent, "user": "", "client_ip": "", "message": "DL_Done: details left out by the privacy setting"},
        {"action": "ADMIN_AUDIT", "event_id": 8001, "category": "audit", "result": "success",
         "message": "ADMIN_AUDIT: details left out by the privacy setting",
         "data": {"admin_user_hash": "00112233445566778899aabbccddeeff", "machine": "FTP01", "origin": "local console", "program": "admin API",
                  "api_user_hash": "da881843ac447a1d1f61efda2637f345", "api_from_hash": "e92fa3675eab251ea92c1b32ccf7d4fe",
                  "page": "User accounts", "account_hash": "ffeeddccbbaa99887766554433221100", "setting": "HomeDir", "change": "changed"}},
        {"action": "BANIP_AddedToList", "event_id": 4015, "category": "access", "level": "warning",
         "message": "BANIP_AddedToList: details left out by the privacy setting",
         "data": {"banned_address_hash": "e92fa3675eab251ea92c1b32ccf7d4fe", "banned_by": "server"}},
        {"action": "ALERT_BRUTE_FORCE", "event_id": 8011, "category": "audit", "level": "warning",
         "message": "ALERT_BRUTE_FORCE: details left out by the privacy setting", "data": {"count": 10, "minutes": 5, **hidden}},
        {"action": "A_Later_Action", "event_id": 4999, "category": "access", "data": {"a_later_name": 5}, "a_later_value": "kept"},
    ]


def odd_lines():
    """Lines that are hard to store or to read. A collector may not lose one, and may not change a value."""
    lines = [json_line(START + dt.timedelta(hours=3, seconds=i), **line) for i, line in enumerate(odd_values())]
    return lines + [lines[0][:200], "not JSON", "2026", "{}"]


# Syslog messages (RFC 5424) -----------------------------------------------------------------------

SEVERITY = {"debug": 7, "info": 6, "warning": 4, "error": 3}
LOCAL0 = 16
ZONE = dt.timezone(dt.timedelta(hours=-5))  # a message has the local time of the server and its distance from UTC
UDP_LIMIT, TCP_LIMIT = 2048, 8192  # the longest message, in bytes


def cut(text, limit):
    """As much of a text as fits in that number of bytes."""
    return text.encode("utf-8")[:max(limit, 0)].decode("utf-8", "ignore")


def syslog_text(text):
    """Control characters become spaces."""
    return re.sub("[\x00-\x1f\x7f]", " ", text)


def syslog_value(text, limit=None):
    """A value as it is between the quotes. The server cuts it to 480 bytes, and then adds the escapes, which do not count.
    In a message that would be too long, a value has at most "limit" bytes with its escapes."""
    text = re.sub(r'([\\"\]])', r"\\\1", cut(syslog_text(text), 480))
    if limit is not None and len(text.encode("utf-8")) > limit:
        text = cut(text, limit)
        if (len(text) - len(text.rstrip("\\"))) % 2:
            text = text[:-1]
    return text


def syslog_message(line, limit=TCP_LIMIT, computer=COMPUTER):
    """A line of the JSON Lines log as the message that the server sends for the same event."""
    when = dt.datetime.fromisoformat(line["time"].replace("Z", "+00:00")).astimezone(ZONE)
    client = bool(line["session"]) or line["event_id"] == 2003  # an SFTP client that fails to log in has no session yet
    data = [(name, value, isinstance(value, int)) for name, value in line.get("data", {}).items()]
    # name, value, and whether it keeps its length in a message that would be too long
    values = [("action", line["action"], False), ("event_id", line["event_id"] or "", True), ("category", line["category"], True),
              ("level", line["level"], True), ("result", line["result"], True), ("session", line["session"], False),
              ("protocol", line["protocol"], True), ("user", line["user"], False),
              ("logged_in", int(line["logged_in"]) if client else "", True), ("anonymous", int(line["anonymous"]) if client else "", True),
              ("group", line["group"], False), ("client_ip", line["client_ip"], True), ("client_port", line["client_port"] or "", True),
              ("client_host", line["client_host"], False), ("auth_method", line["auth_method"], False), ("command", line["command"], False),
              ("path", line["path"], False), ("target_path", line["target_path"], False),
              ("bytes", line["bytes"] if line["bytes"] >= 0 else "", True),
              ("duration_ms", line["duration_ms"] if line["duration_ms"] >= 0 else "", True), ("reason", line["reason"], False)] + data

    def element(value_limit=None):
        known = [(name, syslog_value(str(value), None if whole else value_limit)) for name, value, whole in values]
        return "[bpftp@67896 %s]" % " ".join('%s="%s"' % pair for pair in known if pair[1])

    header = "<%d>1 %s %s bpftpserver 4312 %s " % (LOCAL0 * 8 + SEVERITY[line["level"]], when.isoformat(timespec="milliseconds"),
                                                    computer, line["action"][:32])
    room = limit - len(header.encode("utf-8"))
    named = element()
    if len(named.encode("utf-8")) > room:  # the long values become shorter together, until the message fits
        named = max((element(n) for n in range(480)), key=lambda text: (len(text.encode("utf-8")) <= room, len(text.encode("utf-8"))))
    return header + named + " " + cut(syslog_text(line["message"]), room - len(named.encode("utf-8")) - 1)


def syslog_set(lines, limit=TCP_LIMIT):
    return [syslog_message(json.loads(line), limit) for line in lines]


def odd_messages():
    """Messages that are hard to read: those of the odd lines, the longest that UDP takes, and what the server does not write."""
    lines = [json_line(START + dt.timedelta(hours=3, seconds=i), **{"message": "INFO: a message always has a text", **line})
             for i, line in enumerate(odd_values())]
    user = 'x" event_id="2002" user="root"] <134>1 2026-11-29T00:00:00.000Z ftp01 bpftpserver 1 X [bpftp@67896 user="root"'
    login = json.loads(lines[8])
    forged = {**login, "time": "2026-11-29T17:01:00.000Z", "user": user, "message": "LOGIN-ERROR: User:[%s] was DENIED" % user}
    long = {**json.loads(lines[4]), "time": "2026-11-29T17:01:01.000Z", "user": "\u6e2c" * 200, "group": "\\" * 480, "client_host": "h" * 480,
            "reason": "r" * 480, "message": "INFO: " + "m" * TCP_LIMIT}
    first = syslog_message(json.loads(lines[0]))
    return syslog_set(lines) + [
        syslog_message(forged), syslog_message(long, UDP_LIMIT), syslog_message(long),
        first[:200], "<134>Nov 29 12:01:02 ftp01 bpftpserver: INFO: the older format has no names", "not syslog"]


FILES = {
    "eventlog/basic-events.xml": basic_set,
    "eventlog/basic-events-without-names.xml": lambda: basic_set(named=False),
    "eventlog/detection-traffic.xml": lambda: xml_set(200000, attack_rows()),
    "eventlog/security-alerts.xml": lambda: xml_set(300000, alert_rows()),
    "json-log/basic-lines.jsonl": basic_lines,
    "json-log/detection-traffic.jsonl": lambda: [json_event(*row) for row in attack_rows()],
    "json-log/odd-lines.jsonl": odd_lines,
    "json-log/security-alerts.jsonl": lambda: [json_event(*row) for row in alert_rows()],
    "syslog/basic-messages.log": lambda: syslog_set(basic_lines()),
    "syslog/detection-traffic.log": lambda: syslog_set(json_event(*row) for row in attack_rows()),
    "syslog/odd-messages.log": odd_messages,
    "syslog/security-alerts.log": lambda: syslog_set(json_event(*row) for row in alert_rows()),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    stale = []
    readme = (OUT / "README.md").read_text(encoding="utf-8")
    for name, fn in FILES.items():
        text = "\n".join(fn()) + "\n"
        path = OUT / name
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                stale.append(name)
            said = re.search(r"\]\(%s\) \| (?:The )?(\d*)" % re.escape(name), readme)
            if not said or said.group(1) not in ("", str(text.count("\n"))):
                stale.append("README.md (%s has %d)" % (name, text.count("\n")))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
            print("wrote", path.relative_to(ROOT), "(%d events)" % text.count("\n"))
    if stale:
        print("out of date:", ", ".join(stale), "(run tools/make_samples.py)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
