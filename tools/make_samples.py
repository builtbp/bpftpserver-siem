#!/usr/bin/env python3
"""Generate synthetic BulletProof FTP Server Windows Event Log samples.

Every user name, address, host name and path here is made up. The layout
follows the Windows Event Log XML that a forwarder sends with XML rendering
turned on (one event per line), and the event IDs and positional insertion
strings follow the server's published event contract:

  Activity, access-control and error events:
    1 User, 2 Client address, 3 Session, 4 Path, 5 Detail
  Login failed (2003): 1-5 as above (4 empty, 5 is the reason),
    6 Protocol (FTP, FTPS, SFTP), 7 Method (password, keyboard-interactive, publickey)
  Direct writes (0, 1000, 5002, 6010, 6011): 1 Message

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

PROVIDER = "BulletProof FTP Server"
COMPUTER = "ftp01.example.com"

# Event ID -> (level, task/category). Levels: 2 error, 3 warning, 4 information.
EVENTS = {
    0: (3, 0),  # legacy general message: written by releases before structured logging, no category
    1000: (3, 1),
    2001: (4, 2), 2002: (4, 2), 2003: (3, 2), 2004: (4, 2),
    3001: (4, 3), 3002: (4, 3), 3003: (3, 3),
    3011: (4, 3), 3012: (4, 3), 3013: (3, 3),
    3021: (4, 3), 3022: (4, 3), 3023: (4, 3), 3024: (4, 3),
    4001: (3, 4), 4002: (3, 4), 4003: (3, 4), 4004: (3, 4), 4005: (3, 4), 4006: (3, 4),
    4010: (3, 4), 4011: (3, 4), 4012: (3, 4), 4013: (3, 4), 4014: (3, 4), 4015: (3, 4), 4016: (3, 4),
    5001: (2, 5), 5002: (2, 5),
    6001: (2, 6), 6002: (2, 6), 6010: (3, 6), 6011: (3, 6),
    7001: (2, 7), 7002: (2, 7), 7003: (2, 7),
    9001: (2, 8), 9002: (2, 8), 9003: (2, 8), 9004: (2, 8),
}

START = dt.datetime(2026, 11, 29, 14, 0, 0, tzinfo=dt.timezone.utc)


def data_xml(values):
    parts = []
    for v in values:
        parts.append("<Data></Data>" if v == "" else "<Data>%s</Data>" % escape(v))
    return "".join(parts)


def event_xml(record_id, when, event_id, values):
    level, task = EVENTS[event_id]
    ts = when.strftime("%Y-%m-%dT%H:%M:%S.") + "%07dZ" % (when.microsecond * 10)
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='%s'/>"
        "<EventID Qualifiers='0'>%d</EventID><Version>0</Version><Level>%d</Level>"
        "<Task>%d</Task><Opcode>0</Opcode><Keywords>0x80000000000000</Keywords>"
        "<TimeCreated SystemTime='%s'/><EventRecordID>%d</EventRecordID>"
        "<Correlation/><Execution ProcessID='0' ThreadID='0'/><Channel>Application</Channel>"
        "<Computer>%s</Computer><Security/></System>"
        "<EventData>%s</EventData></Event>"
        % (PROVIDER, event_id, level, task, ts, record_id, COMPUTER, data_xml(values))
    )


def activity(user, ip, session, path, detail):
    return [user, ip, session, path, detail]


def login_failed(user, ip, session, reason, protocol, method):
    return [user, ip, session, "", reason, protocol, method]


def basic_set():
    """One example of each common event, in a plausible order."""
    t = START
    s = "1042"
    ip = "198.51.100.23"
    rows = [
        (2001, activity("", ip, s, "", "Connected")),
        (2002, activity("alice", ip, s, "", "User alice logged in")),
        (3024, activity("alice", ip, s, "/outbound", "Changed folder to /outbound")),
        (3001, activity("alice", ip, s, "/outbound/invoices-2026-11.csv", "Started upload of /outbound/invoices-2026-11.csv")),
        (3002, activity("alice", ip, s, "/outbound/invoices-2026-11.csv", "Finished upload of /outbound/invoices-2026-11.csv (482113 bytes)")),
        (3011, activity("alice", ip, s, "/inbound/orders.xml", "Started download of /inbound/orders.xml")),
        (3012, activity("alice", ip, s, "/inbound/orders.xml", "Finished download of /inbound/orders.xml (90412 bytes)")),
        (3022, activity("alice", ip, s, "/inbound/orders.xml -> /inbound/archive/orders.xml", "Renamed /inbound/orders.xml to /inbound/archive/orders.xml")),
        (3021, activity("alice", ip, s, "/outbound/old.tmp", "Deleted /outbound/old.tmp")),
        (4003, activity("alice", ip, s, "/readonly/terms.pdf", "Delete denied: /readonly/terms.pdf")),
        (2004, activity("alice", ip, s, "", "User alice logged off")),
        (2003, login_failed("bob", "203.0.113.77", "1043", "Wrong password", "SFTP", "password")),
        (2003, login_failed("carol", "203.0.113.78", "1044", "Unknown public key", "SFTP", "publickey")),
        (4015, activity("", "192.0.2.200", "1045", "", "Address 192.0.2.200 added to the ban list after 5 failed logins")),
        (4011, activity("", "192.0.2.200", "1046", "", "Connection refused: address banned")),
        (6001, activity("", "198.51.100.90", "1047", "", "FTPS error: TLS handshake failed (no shared cipher)")),
        (1000, ["Service started"]),
        (5002, ["The license has expired. The server is running in limited mode."]),
        (6002, activity("", "203.0.113.91", "1048", "", "SFTP error: key exchange failed (no matching algorithm)")),
        (0, ["Legacy message from a release before structured logging"]),
    ]
    out = []
    for i, (eid, vals) in enumerate(rows):
        out.append(event_xml(100000 + i, t + dt.timedelta(seconds=7 * i), eid, vals))
    return out


def attack_set():
    """Traffic that the detection rules should fire on, plus normal traffic they should ignore."""
    t = START + dt.timedelta(hours=1)
    out = []
    rid = 200000
    # Brute force: 12 failed logins for one account from one address in 2 minutes.
    for i in range(12):
        out.append(event_xml(rid, t + dt.timedelta(seconds=10 * i), 2003,
                             login_failed("admin", "203.0.113.50", str(2000 + i), "Wrong password", "FTP", "password")))
        rid += 1
    # Password spray: one address tries 8 different accounts in 4 minutes.
    for i, user in enumerate(["dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory"]):
        out.append(event_xml(rid, t + dt.timedelta(minutes=5, seconds=30 * i), 2003,
                             login_failed(user, "203.0.113.51", str(2100 + i), "Unknown user", "SFTP", "password")))
        rid += 1
    # Mass download: 120 completed downloads by one user in 6 minutes.
    for i in range(120):
        p = "/archive/2026/file-%03d.pdf" % i
        out.append(event_xml(rid, t + dt.timedelta(minutes=12, seconds=3 * i), 3012,
                             activity("svc-export", "198.51.100.60", "2200", p, "Finished download of %s (24576 bytes)" % p)))
        rid += 1
    # Mass delete: 60 deletes by one user in 3 minutes.
    for i in range(60):
        p = "/shared/projects/doc-%03d.docx" % i
        out.append(event_xml(rid, t + dt.timedelta(minutes=20, seconds=3 * i), 3021,
                             activity("temp-contractor", "198.51.100.61", "2300", p, "Deleted %s" % p)))
        rid += 1
    # Normal traffic: 3 failed logins spread over 30 minutes from different addresses.
    for i in range(3):
        out.append(event_xml(rid, t + dt.timedelta(minutes=30 + 10 * i), 2003,
                             login_failed("alice", "198.51.100.%d" % (30 + i), str(2400 + i), "Wrong password", "FTPS", "password")))
        rid += 1
    return out


FILES = {
    "basic-events.xml": basic_set,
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
