"""An offline stand-in for a workspace, for the tests: the Event table, the functions in
sentinel/parsers, and small replacements for the Microsoft functions those parsers call.

Every user name, address, host name and path in the tests is made up.
"""

import datetime as dt
import pathlib
import re
import xml.etree.ElementTree as ElementTree
from xml.sax.saxutils import escape

import yaml

from build_azuredeploy import parameter_text
from kql_lite import INGESTED, UTC, Table, Workspace

ROOT = pathlib.Path(__file__).resolve().parents[2]
PARSERS = ROOT / "sentinel" / "parsers"
SAMPLES = ROOT / "samples" / "eventlog"
PROVIDER = "BulletProof FTP Server"
START = dt.datetime(2026, 11, 29, 14, 0, tzinfo=UTC)

# The Event table, without the billing and Operations Manager columns.
EVENT_COLUMNS = ("TimeGenerated", "Computer", "EventLog", "Source", "EventID", "EventLevel", "EventLevelName",
                 "EventCategory", "EventData", "RenderedDescription", "ParameterXml", "UserName", "Type",
                 "_ItemId", "_ResourceId", "_SubscriptionId")

# The names the server gives its values, in the fixed order of the event contract.
MESSAGE = ("Message",)
ACTIVITY = ("User", "ClientIP", "SessionID", "Path", "Detail", "Bytes", "Result")
LOGIN_FAILED = ("User", "ClientIP", "SessionID", "Path", "Detail", "Protocol", "Method", "Result")
ADMIN_CHANGE = ("User", "Machine", "Origin", "Program", "Page", "Setting", "Action", "OldValue", "NewValue")
LOG_OUTPUT = ("Detail", "Output", "State", "Written", "Waiting", "Dropped", "Lost", "DurationSeconds", "Reason", "Version")
MESSAGE_IDS = (0, 1000, 5002, 6010, 6011)
LEVELS = {2: "Error", 3: "Warning", 4: "Information"}


def names_for(event_id):
    return MESSAGE if event_id in MESSAGE_IDS else \
        {2003: LOGIN_FAILED, 8001: ADMIN_CHANGE, 8002: LOG_OUTPUT, 8003: LOG_OUTPUT, 8004: LOG_OUTPUT}.get(event_id, ACTIVITY)


def event_data(event_id, values, named=True, quote='"', closed=False, gap="", wrapper=("<EventData>", "</EventData>"),
               quotes_escaped=False):
    """The EventData text of an event, in one of the forms it can arrive in."""
    parts = []
    entities = {'"': "&quot;", "'": "&apos;"} if quotes_escaped else {}
    for name, value in zip(names_for(event_id), values):
        tag = "<Data Name=%s%s%s" % (quote, name, quote) if named else "<Data"
        parts.append(tag + "/>" if value == "" and closed else "%s>%s</Data>" % (tag, escape(value, entities)))
    return wrapper[0] + gap + gap.join(parts) + gap + wrapper[1]


def event(event_id, values, when=START, ingested=None, data=None, level=4, **form):
    """One row of the Event table. The values follow the event contract, in order."""
    row = dict.fromkeys(EVENT_COLUMNS, "")
    row.update({
        "TimeGenerated": when, "Computer": "ftp01.example.com", "EventLog": "Application", "Source": PROVIDER,
        "EventID": event_id, "EventLevel": level, "EventLevelName": LEVELS[level], "EventCategory": 0, "Type": "Event",
        "EventData": event_data(event_id, values, **form) if data is None else data,
        "RenderedDescription": "rendered text",
        INGESTED: ingested or when + dt.timedelta(minutes=1),
    })
    return row


def sample_events(name):
    """The rows for one file in samples/eventlog, and what an XML parser reads from the same events."""
    rows, expected = [], []
    space = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    for line in (SAMPLES / name).read_text(encoding="utf-8").splitlines():
        system, data = ElementTree.fromstring(line)
        event_id = int(system.find(space + "EventID").text)
        when = dt.datetime.fromisoformat(system.find(space + "TimeCreated").get("SystemTime")[:19] + "+00:00")
        row = event(event_id, [], when, data=re.search(r"<EventData>.*</EventData>", line).group(), level=int(system.find(space + "Level").text))
        row["Computer"] = system.find(space + "Computer").text
        rows.append(row)
        expected.append((event_id, [d.text or "" for d in data]))
    return rows, expected


def resolve_host(table, field):
    """Stands in for _ASIM_ResolveDvcFQDN: splits "host", "host.domain" or "DOMAIN\\host" as Microsoft describes."""
    rows = []
    for row in table.rows:
        full = row[field]
        slash, dot = full.split("\\", 1), full.split(".", 1)
        kind = "Windows" if len(slash) == 2 else "FQDN" if len(dot) == 2 else ""
        host, domain = (slash[1], slash[0]) if kind == "Windows" else (dot[0], dot[1]) if kind else (full, "")
        rows.append({**row, "DvcHostname": host, "DvcDomain": domain, "DvcDomainType": kind, "DvcFQDN": full if kind else ""})
    return Table(table.columns + ["DvcHostname", "DvcDomain", "DvcDomainType", "DvcFQDN"], rows)


def username_type(name):
    """Stands in for _ASIM_GetUsernameType."""
    return "" if not name else "UPN" if "@" in name else "Windows" if "\\" in name else "Simple"


def country(address):
    """Stands in for geo_info_from_ip_address. The countries are made up: the addresses in the tests are kept for
    documentation, and Microsoft knows no country for those, or for private ones."""
    if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", address):
        return None
    found = {"192.0.2": "Norway", "198.51.100": "Brazil", "203.0.113": "Japan"}.get(address.rsplit(".", 1)[0])
    return {"country": found} if found else {}


def load_parser(name):
    return yaml.safe_load((PARSERS / (name + ".yaml")).read_text(encoding="utf-8"))


def open_workspace(rows, now=None):
    """A workspace with these rows in the Event table. Row n gets the _ItemId "item-n", counted from 0."""
    rows = [{**row, "_ItemId": "item-%d" % number} for number, row in enumerate(rows)]
    workspace = Workspace({"Event": Table(EVENT_COLUMNS, rows)}, now=now)
    workspace.add_python("_ASIM_ResolveDvcFQDN", resolve_host)
    workspace.add_python("_ASIM_GetUsernameType", username_type)
    workspace.add_python("geo_info_from_ip_address", country)
    workspace.add_function("BPFTPEvents", "()", (PARSERS / "BPFTPEvents.kql").read_text(encoding="utf-8"))
    for path in sorted(PARSERS.glob("*.yaml")):
        parser = load_parser(path.stem)
        workspace.add_function(parser["ParserName"], "(%s)" % parameter_text(parser["ParserParams"]), parser["ParserQuery"])
    return workspace
