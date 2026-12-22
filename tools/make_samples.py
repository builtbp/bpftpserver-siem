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
  Messages (0, 1000, 5002, 6010, 6011):
    Message

An event that an earlier build wrote has the same values in the same order, but no names.

Usage:
  python3 tools/make_samples.py            # rewrite samples/eventlog/*.xml
  python3 tools/make_samples.py --check    # fail if the files are out of date
"""

import argparse
import datetime as dt
import pathlib
import sys
from xml.sax.saxutils import escape

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "samples" / "eventlog"

GUID = "{e71c4e37-e0cd-40f1-8725-ea358d116367}"
COMPUTER = "ftp01.example.com"
START = dt.datetime(2026, 11, 29, 14, 0, 0, tzinfo=dt.timezone.utc)

ACTIVITY = ["User", "ClientIP", "SessionID", "Path", "Detail", "Bytes", "Result"]
LOGIN_FAILED = ["User", "ClientIP", "SessionID", "Path", "Detail", "Protocol", "Method", "Result"]
ADMIN_CHANGE = ["User", "Machine", "Origin", "Program", "Page", "Setting", "Action", "OldValue", "NewValue"]
MESSAGE = ["Message"]
NAMES = {0: MESSAGE, 1000: MESSAGE, 5002: MESSAGE, 6010: MESSAGE, 6011: MESSAGE, 2003: LOGIN_FAILED, 8001: ADMIN_CHANGE}

# Event ID -> level (2 error, 3 warning, 4 information), category, version. The rest follow from the ID.
KIND = {0: (3, 0, 0), 1000: (3, 5, 2), 2003: (3, 2, 0), 3003: (3, 3, 0), 3013: (3, 3, 0), 8001: (4, 9, 0)}
KIND_BY_THOUSAND = {2: (4, 2, 0), 3: (4, 3, 0), 4: (3, 4, 0), 5: (2, 5, 0), 6: (2, 6, 0)}


def event_xml(record_id, when, event_id, values, named=True):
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
        % (head, level, task, keywords, when.strftime("%Y-%m-%dT%H:%M:%S.%f"), record_id, execution, COMPUTER, security, data)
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
        (3024, who + [home + "\\outbound", "INFO: request ALLOWED to access the folder '%s -> %s\\outbound'." % (home, home), "", "success"]),
        *upload(*who, home + "\\outbound", "invoices-2026-11.csv", 482113),
        *download(*who, old, 90412),
        (3013, who + [home + "\\outbound\\backup.zip", "INFO: download aborted of '%s\\outbound\\backup.zip'. %s" % (home, stats(65536)), "65536", "aborted"]),
        (3022, who + ["%s -> %s" % (old, new), "INFO: request ALLOWED to rename file from '%s' to '%s'." % (old, new), "", "success"]),
        (3023, who + [home + "\\outbound\\2026-12", "INFO: request ALLOWED to create folder '%s\\outbound\\2026-12'." % home, "", "success"]),
        delete(*who, home + "\\outbound\\old.tmp"),
        (4003, who + ["C:\\ftp\\readonly\\terms.pdf", "INFO: request DENIED to delete the file 'C:\\ftp\\readonly\\terms.pdf'.", "", "denied"]),
        (2004, who + ["", "INFO: user disconnected gracefully.", "", ""]),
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
    ]


def basic_set(named=True):
    rows = basic_rows() + ([] if named else [(0, ["A general message of a release before these events"])])
    return [event_xml(100000 + i, START + dt.timedelta(seconds=7 * i), event_id, values, named)
            for i, (event_id, values) in enumerate(rows)]


def attack_set():
    """Traffic that the detection rules should fire on, and normal traffic that they should ignore."""
    rows = []

    def add(minutes, seconds, event):
        rows.append((START + dt.timedelta(hours=1, minutes=minutes, seconds=seconds),) + event)

    # Brute force: 12 failed logins for one account from one address in 2 minutes.
    for i in range(12):
        add(0, 10 * i, login_failed("admin", "203.0.113.50", "[%06d]" % (100 + i), "FTP"))
    # Password spray: one address tries 8 accounts in 4 minutes.
    for i, user in enumerate(["dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory"]):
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
    return [event_xml(200000 + i, when, event_id, values) for i, (when, event_id, values) in enumerate(rows)]


FILES = {
    "basic-events.xml": basic_set,
    "basic-events-without-names.xml": lambda: basic_set(named=False),
    "detection-traffic.xml": attack_set,
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    stale = []
    for name, fn in FILES.items():
        text = "\n".join(fn()) + "\n"
        path = OUT / name
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                stale.append(name)
        else:
            path.write_text(text, encoding="utf-8", newline="\n")
            print("wrote", path.relative_to(ROOT), "(%d events)" % text.count("\n"))
    if stale:
        print("out of date:", ", ".join(stale), "(run tools/make_samples.py)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
