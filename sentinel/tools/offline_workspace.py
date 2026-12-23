"""An offline stand-in for a workspace, for the tests: the tables, the functions in
sentinel/parsers, and small replacements for the Microsoft functions those parsers call.

Every user name, address, host name and path in the tests is made up.
"""

import datetime as dt
import hmac
import itertools
import json
import pathlib
import re
import xml.etree.ElementTree as ElementTree
from xml.sax.saxutils import escape

import yaml

from build_azuredeploy import RECORD_FIELDS, TABLE_COLUMNS, parameter_text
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

# The table for the records that the server sends itself.
RECORD_COLUMNS = (*TABLE_COLUMNS, "Type", "_ItemId", "_ResourceId", "_SubscriptionId")
NUMBERS = itertools.count(1)

# The names the server gives its values, in the fixed order of the event contract.
MESSAGE = ("Message",)
ACTIVITY = ("User", "ClientIP", "SessionID", "Path", "Detail", "Bytes", "Result")
LOGIN_FAILED = ("User", "ClientIP", "SessionID", "Path", "Detail", "Protocol", "Method", "Result")
ADMIN_CHANGE = ("User", "Machine", "Origin", "Program", "Page", "Setting", "Action", "OldValue", "NewValue")
LOG_OUTPUT = ("Detail", "Output", "State", "Written", "Waiting", "Dropped", "Lost", "DurationSeconds", "Reason", "Version")
ALERT = ("User", "ClientIP", "Detail", "Count", "Minutes", "Bytes", "SinceLast", "HeldAlerts")
MESSAGE_IDS = (0, 1000, 5002, 6010, 6011)
LEVELS = {2: "Error", 3: "Warning", 4: "Information"}


def arrival(when, ingested=None):
    """TimeGenerated, and when the row arrived. Azure replaces a time that is more than two days old, or more than a day ahead."""
    ingested = ingested or when + dt.timedelta(minutes=1)
    return {"TimeGenerated": when if -dt.timedelta(days=1) <= ingested - when <= dt.timedelta(days=2) else ingested, INGESTED: ingested}


def names_for(event_id):
    return MESSAGE if event_id in MESSAGE_IDS else \
        {2003: LOGIN_FAILED, 8001: ADMIN_CHANGE, **dict.fromkeys(range(8002, 8007), LOG_OUTPUT), **dict.fromkeys(range(8011, 8019), ALERT)}.get(event_id, ACTIVITY)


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
        "Computer": "ftp01.example.com", "EventLog": "Application", "Source": PROVIDER,
        "EventID": event_id, "EventLevel": level, "EventLevelName": LEVELS[level], "EventCategory": 0, "Type": "Event",
        "EventData": event_data(event_id, values, **form) if data is None else data,
        "RenderedDescription": "rendered text", **arrival(when, ingested),
    })
    return row


# The server can be set to keep user names, addresses and paths out of the Windows Event Log. A hash then stands where the
# value was, or nothing. The rest of this block does the same to an event, as the server's source does it. It leaves out
# the admin change (8001).

# The server's name for what happened. An event whose text is left out starts with it.
ACTIONS = {2001: "FTPClient_IPConnected", 2002: "FTPClient_LoggedIn", 3001: "UL_Start", 3002: "UL_Done", 3003: "UL_Abort",
           3011: "DL_Start", 3012: "DL_Done", 3013: "DL_Abort", 3021: "Delete_Allow", 3022: "RenameDst_Allow", 3023: "MKDIR_Allow",
           3024: "CHDIR_Allow", 4001: "Upload_Deny", 4002: "DL_Deny", 4003: "Delete_Deny", 4004: "RenameDst_Deny", 4005: "MKDIR_Deny",
           4006: "CHDIR_Deny", 4011: "FTPClient_BannedIP", 4015: "BANIP_AddedToList", 6001: "FTPS_Error", 6002: "SFTP_Error",
           8011: "ALERT_BRUTE_FORCE", 8012: "ALERT_PASSWORD_SPRAY", 8013: "ALERT_ADDRESS_BANNED", 8014: "ALERT_MASS_DOWNLOAD",
           8015: "ALERT_MASS_DELETE", 8016: "ALERT_ADMIN_CHANGE", 8017: "ALERT_FAILED_HANDSHAKES", 8018: "ALERT_TEST"}
# What the text of an event can hold. It is left out when one of these is hidden. Any other event: all three.
TEXT_HOLDS = {2001: {"ip"}, 2002: {"user"}, 2003: {"user", "ip"}, 2004: set(), 4010: set(), 4011: {"ip"}, 4012: set(), 4013: set(),
              4015: {"ip"}, 4016: set(), **{n: {"path"} for n in (*range(3001, 3025), *range(4001, 4007))}}


def hash_of(kind, value):
    """The server's hash of a user name ("user"), an address ("ip") or a path ("path"), with the key of its documentation."""
    text = value.lower().replace("\\", "/") if kind == "path" else value.lower()
    return "hash:" + hmac.new(bytes(range(32)), ("%s:%s" % (kind, text)).encode(), "sha256").hexdigest()[:32] if value else ""


def own_words(reason, user):
    """What is left of the reason of a failed login: the server's own words, up to the first value of the client."""
    reason = reason.removeprefix("User:[%s]" % user)
    if "[" in reason:
        reason = reason[:reason.index("[")].rstrip()
        reason = reason[:reason.rfind(" ") + 1]
    return reason.strip()


def hide(event_id, values, user="keep", ip="keep", path="keep"):
    """The values of an event after the server hid some of them. Each kind is "keep", "hash" or "drop"."""
    modes = {"user": user, "ip": ip, "path": path}
    hidden = {kind for kind, mode in modes.items() if mode != "keep"}
    if not hidden or names_for(event_id) not in (ACTIVITY, LOGIN_FAILED, ALERT):
        return values

    def instead(kind, value):
        return value if kind not in hidden else hash_of(kind, value) if modes[kind] == "hash" else ""

    left_out = ": details left out by the privacy setting"
    if names_for(event_id) is ALERT:
        name, address, _, *rest = values
        return [instead("user", name), instead("ip", address), ACTIONS[event_id] + left_out, *rest]
    name, address, session, where, text, *rest = values
    # A rename holds two paths, except for a refusal of its first step.
    paths = where.split(" -> ", 1) if event_id in (3022, 4004) and "(Initial Protocol Request)" not in text else [where]
    if hidden & TEXT_HOLDS.get(event_id, set(modes)):
        action = "UL_Partial_Deleted" if "Partial file of" in text else ACTIONS.get(event_id, "Event")
        text = own_words(text, name) if event_id == 2003 else action + left_out
    return [instead("user", name), instead("ip", address), session, " -> ".join(filter(None, (instead("path", p) for p in paths))), text, *rest]


def record_row(fields, when=None, ingested=None):
    """One row of the table BPFTPServer_CL, from the fields of a record."""
    when = when or dt.datetime.fromisoformat(fields["time"].replace("Z", "+00:00"))
    fields = {name: value for name, value in fields.items() if name != "time"}
    return {**dict.fromkeys(RECORD_COLUMNS, ""), "computer": "ftp01.example.com", "record_id": "0123456789abcdef-%d" % next(NUMBERS), **fields,
            "event_time": when, "Type": "BPFTPServer_CL", **arrival(when, ingested)}


def record(event_id, values, when=START, ingested=None, level=4, protocol=""):
    """The record that the server sends itself for the same event. The values are those of the Windows event."""
    names, data = names_for(event_id), {}
    value = {**dict.fromkeys(names, ""), **dict(zip(names, values))}
    fields = {name: {"string": "", "boolean": False, "dynamic": data}.get(kind, -1) for name, kind in RECORD_FIELDS.items() if name not in ("computer", "record_id")}

    def put(field, text, place=fields):
        if re.fullmatch("hash:[0-9a-f]{32}", text):
            data[field + "_hash"] = text.removeprefix("hash:")
        elif text not in ("", "-"):  # "data" has no name for a value that is not known, or that is hidden without a hash.
            place[field] = text

    fields.update(action=ACTIONS.get(event_id, "Event"), event_id=event_id, client_port=0, level={2: "error", 3: "warning", 4: "info"}[level], protocol=protocol,
                  logged_in=event_id // 1000 == 3 or 4001 <= event_id <= 4006 or event_id == 2002)
    if names is MESSAGE:
        fields["message"] = "LICENSE-ERROR: " + value["Message"]
    elif names is ADMIN_CHANGE:
        caller = re.fullmatch(r'admin API \(api_user="(.*)" api_from="(.*)"\)', value["Program"])
        for field, text in zip(("api_user", "api_from"), caller.groups() if caller else ()):
            put(field, re.sub(r"\\(.)", r"\1", text), data)
        account, slash, setting = value["Setting"].rpartition("/") if value["Page"] in ("User accounts", "Groups") else ("", "", value["Setting"])
        for field, text in (("admin_user", value["User"]), ("machine", value["Machine"]), ("origin", value["Origin"]),
                            ("program", "admin API" if caller else value["Program"]), ("page", value["Page"]), ("account", account), ("setting", setting),
                            ("change", value["Action"]), ("old_value", value["OldValue"]), ("new_value", value["NewValue"])):
            put(field, text, data)
        fields.update(result="success", message="ADMIN-AUDIT " + value["Setting"])
    elif names is LOG_OUTPUT:
        fields.update(message={8002: "ERROR: ", 8005: "ERROR: ", 8006: ""}.get(event_id, "INFO: ") + value["Detail"], reason=value["Reason"])
        data.update({name: value[column] for name, column in (("output", "Output"), ("state", "State"), ("version", "Version")) if value[column]})
        data.update({name: int(value[column]) for name, column in (
            ("written", "Written"), ("waiting", "Waiting"), ("dropped", "Dropped"), ("lost", "Lost"), ("duration_seconds", "DurationSeconds")) if value[column]})
    elif names is ALERT:
        for field, text in (("user", value["User"]), ("client_ip", value["ClientIP"])):
            put(field, text)
        hidden = value["Detail"].startswith("ALERT_")
        fields["message"] = value["Detail"] if hidden else "SECURITY ALERT: " + value["Detail"]
        data.update({name: int(value[column]) for name, column in (
            ("count", "Count"), ("minutes", "Minutes"), ("total_bytes", "Bytes"), ("since_last", "SinceLast"), ("held_alerts", "HeldAlerts")) if value[column]})
    else:
        # A rename has two paths, except for a refusal of its first step.
        two = event_id in (3022, 4004) and "(Initial Protocol Request)" not in value["Detail"]
        source, _, target = value["Path"].partition(" -> ") if two else (value["Path"], "", "")
        for field, text in (("user", value["User"]), ("client_ip", value["ClientIP"]), ("path", source), ("target_path", target)):
            put(field, text)
        fields.update(session=value["SessionID"], message=value["Detail"], result=value["Result"], bytes=int(value.get("Bytes") or -1))
        if names is LOGIN_FAILED:
            fields.update(reason=value["Detail"], message="LOGIN-ERROR: " + value["Detail"], protocol=value["Protocol"], auth_method=value["Method"])
        if event_id == 2004:  # The time of the session is in the text only after a login.
            fields["logged_in"] = not value["Detail"].endswith("disconnected gracefully.")
        entry = re.search(r"\[[-!](.+?)\]", value["Detail"]) if event_id == 4015 else None
        if entry:  # A new entry in the ban list. One that lets an address in ("+") has no such values.
            data.update(banned_address=entry.group(1), banned_by="server")
        if "Partial file of" in value["Detail"] or value["Detail"].startswith("UL_Partial_"):
            fields["action"] = "UL_Partial_Deleted"
    return record_row(fields, when, ingested)


def sample_records(name):
    """The rows for one file in samples/json-log."""
    return [record_row(json.loads(line)) for line in (SAMPLES.parent / "json-log" / name).read_text(encoding="utf-8").splitlines()]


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


def resolve_host(prefix):
    """Stands in for _ASIM_ResolveDvcFQDN and _ASIM_ResolveSrcFQDN: splits "host", "host.domain" or "DOMAIN\\host" as Microsoft describes."""
    names = [prefix + name for name in ("Hostname", "Domain", "DomainType", "FQDN")]

    def resolve(table, field):
        rows = []
        for row in table.rows:
            full = row[field]
            slash, dot = full.split("\\", 1), full.split(".", 1)
            kind = "Windows" if len(slash) == 2 else "FQDN" if len(dot) == 2 else ""
            host, domain = (slash[1], slash[0]) if kind == "Windows" else (dot[0], dot[1]) if kind else (full, "")
            rows.append({**row, **dict(zip(names, (host, domain, kind, full if kind else "")))})
        return Table(table.columns + names, rows)
    return resolve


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


def open_workspace(rows, now=None, records=None):
    """A workspace with these rows in the Event table. Row n gets the _ItemId "item-n", counted from 0.

    The table BPFTPServer_CL is there only with a list of records, as in the workspace of a customer.
    """
    def numbered(rows):
        return [{**row, "_ItemId": "item-%d" % number} for number, row in enumerate(rows)]

    tables = {"Event": Table(EVENT_COLUMNS, numbered(rows))}
    if records is not None:
        tables["BPFTPServer_CL"] = Table(RECORD_COLUMNS, numbered(records))
    workspace = Workspace(tables, now=now)
    workspace.add_python("_ASIM_ResolveDvcFQDN", resolve_host("Dvc"))
    workspace.add_python("_ASIM_ResolveSrcFQDN", resolve_host("Src"))
    workspace.add_python("_ASIM_GetUsernameType", username_type)
    workspace.add_python("geo_info_from_ip_address", country)
    workspace.add_function("BPFTPEvents", "()", (PARSERS / "BPFTPEvents.kql").read_text(encoding="utf-8"))
    for path in sorted(PARSERS.glob("*.yaml")):
        parser = load_parser(path.stem)
        workspace.add_function(parser["ParserName"], "(%s)" % parameter_text(parser["ParserParams"]), parser["ParserQuery"])
    return workspace
