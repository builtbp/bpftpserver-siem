#!/usr/bin/env python3
"""Write the Microsoft Sentinel analytics rules from the Sigma rules.

    python sentinel/tools/build_analytics_rules.py          rewrite the generated files
    python sentinel/tools/build_analytics_rules.py --check  fail if they are out of date

The event IDs, exceptions, thresholds, time windows, group-by fields, severity and ATT&CK tags
come from sigma/rules. RULES below holds what Sigma does not say. The script stops at anything in a Sigma
rule that it cannot convert. sentinel/analytics-rules/README.md explains the queries.
Needs PyYAML (requirements-dev.txt).
"""

import pathlib
import re
import sys

import yaml

from generated_files import finish

ROOT = pathlib.Path(__file__).resolve().parents[2]
SIGMA = ROOT / "sigma" / "rules"
OUTPUT = ROOT / "sentinel" / "analytics-rules"

# The settings of each rule, by the ID of its Sigma rule:
#   file         name of the generated file
#   description  {threshold} and {window} are filled in from Sigma
#   every        how often the rule runs
#   by           for a rule on single events: one result for each of these
#   total        for a rule that counts: the name of the count
#   add          for a rule that counts: more columns
#   title        for a rule that counts: what follows the rule's name in the title of an alert
#   cut          for a rule that counts: names that clients send, made short enough for the details
#   details      shown in the alert: name -> column. The times of its events and the servers follow in every alert
# Sentinel takes the details of an alert in this order, up to 2 KB, and drops each one that does not fit as a whole.
# A text of 400 characters leaves room for the others, whatever a client sends: a character takes at most 4 bytes.
RULES = {
    "0b871cea-93bd-4d30-a82f-b4b035217a07": {
        "file": "BPFTPAddressBanned",
        "description": "Identifies addresses that the server banned, or blocked for a time, usually after repeated failed logins. "
                       "A user who mistyped a password can be banned too. Bans that an administrator adds also count.",
        "every": "5m",
        "by": ["Computer", "ClientIP"],
        "details": {"Details": "Details", "Events": "AllEvents"},
    },
    "1226f6bc-7957-4d92-bc35-db8645454a23": {
        "file": "BPFTPBruteForce",
        "description": "Identifies {threshold} or more failed logins for one account from one address in a {window} window. "
                       "Someone may be guessing the password. A scheduled job with an expired password looks the same.",
        "every": "5m",
        "total": "FailedLogins",
        "add": {"Protocols": "make_set(Protocol, 10)"},
        "cut": {"Account": "substring(User, 0, 100)"},
        # Sentinel leaves out account entities with names such as "admin" and "root", so show the name here too.
        "details": {"Account": "Account", "FailedLogins": "FailedLogins", "Protocols": "Protocols"},
        # The client chooses the user name, so keep it out of the title.
        "title": "from {{ClientIP}}",
    },
    "6a8954f0-8f9c-4eb8-b8e5-bdb6b381de4c": {
        "file": "BPFTPPasswordSpray",
        "description": "Identifies failed logins for {threshold} or more accounts from one address in a {window} window. "
                       "Someone may be trying common passwords on many accounts. Several users behind one address can look the same.",
        "every": "5m",
        "total": "AccountCount",
        # "Name" is "User" in lower case, so the list has one entry for each account that is counted.
        "add": {"FailedLogins": "count()", "Accounts": "make_set(substring(Name, 0, 100), 20)"},
        "cut": {"Accounts": "substring(strcat_array(Accounts, ', '), 0, 400)"},
        "details": {"Accounts": "Accounts", "AccountCount": "AccountCount", "FailedLogins": "FailedLogins"},
        "title": "from {{ClientIP}}",
    },
    "0e2c6fcd-21ed-4272-8a4a-498b6262767a": {
        "file": "BPFTPLimitedMode",
        "description": "Identifies a server that runs in limited mode because its license expired. File transfers can stop working.",
        "every": "5m",
        "by": ["Computer"],
        "details": {"Details": "Details", "Events": "AllEvents"},
    },
    "7b0f5a52-3c1e-4d1b-9a53-8f2f6d3c9e10": {
        "file": "BPFTPLogOutputStopped",
        "description": "Identifies a server that could not write one of its logs (text, JSON, Windows events, syslog or log shipping), "
                       "lost lines of it, or had some refused by a collector. "
                       "What happened in that time can be missing there.",
        "every": "5m",
        "by": ["Computer", "Output"],
        "details": {"Details": "Details", "Events": "AllEvents"},
    },
    "244e2c60-86fe-48cc-8e2b-d679c2e17754": {
        "file": "BPFTPMassDelete",
        "description": "Identifies an account that deleted {threshold} or more files in a {window} window. "
                       "This can be damage done with stolen credentials, or a cleanup job. "
                       "The server does not log deleted files until you turn that on.",
        "every": "5m",
        "total": "DeletedFiles",
        "add": {"ClientIP": "take_any(ClientIP)", "Addresses": "make_set(ClientIP, 20)"},
        "details": {"Account": "User", "DeletedFiles": "DeletedFiles", "Addresses": "Addresses"},
        "title": "({{User}})",
    },
    "5c10032e-bdd4-484d-b207-31d48645efbe": {
        "file": "BPFTPMassDownload",
        "description": "Identifies an account that finished {threshold} or more downloads in a {window} window. "
                       "This can be data theft with stolen credentials, or a scheduled bulk transfer. "
                       "The server does not log finished downloads until you turn that on.",
        "every": "5m",
        "total": "Downloads",
        "add": {"TotalBytes": "sum(Bytes)", "ClientIP": "take_any(ClientIP)", "Addresses": "make_set(ClientIP, 20)"},
        "details": {"Account": "User", "Downloads": "Downloads", "TotalBytes": "TotalBytes", "Addresses": "Addresses"},
        "title": "({{User}})",
    },
    "c2763f1d-6c05-4bee-946b-6d8a8d0f6645": {
        "file": "BPFTPSecureProtocolError",
        "description": "Identifies FTPS (TLS) and SFTP (SSH) errors, including a certificate that expires within 7 days and could not be renewed. "
                       "Many errors can mean a scan, an old client or a wrong setting.",
        "every": "1h",
        "by": ["Computer", "ClientIP", "Activity"],
        "details": {"Details": "Details", "Events": "AllEvents"},
    },
}

HEADER = """\
# GENERATED by sentinel/tools/build_analytics_rules.py from sigma/rules/%s.
# Do not edit; change the Sigma rule or the settings in that script.
# README.md in this folder says what was tested.
"""
LOOK_BACK = "1d"
SEVERITY = {"informational": "Informational", "low": "Low", "medium": "Medium", "high": "High", "critical": "High"}
COLUMNS = {"Path": "FilePath"}  # Sigma field -> BPFTPEvents column, where the two differ.
ANY_CASE = {"User": "Name"}  # Column -> the one with the same text in lower case, in a rule that counts.
UNLIKE = {"": "!~", "contains": "!contains"}  # Sigma modifier of an exception -> KQL operator. All ignore case.
PROPER_NAMES = {"BulletProof", "FTP", "Server", "FTPS", "SFTP"}
ENTITIES = (("Account", "FullName", "User"), ("IP", "Address", "ClientIP"), ("Host", "FullName", "Computer"))

# A rule on single events.
SINGLE_QUERY = """\
// BPFTPEvents is a function. Install it from sentinel/parsers first.
// Frequency and LookBack must match the rule's schedule. If you change one, change the other.
let Frequency = {every};
let LookBack = {look_back};
let NewEvents = BPFTPEvents
    | where TimeGenerated >= ago(LookBack) and {events}
    // An event belongs to one run only: the first run that can see it.
    | extend KnownTime = max_of(IngestionTime, TimeGenerated)
    | where KnownTime > ago(Frequency) and KnownTime <= now();
// One alert shows all results, and Sentinel drops a detail that does not fit into 2 KB. So all results share these details.
let Messages = toscalar(NewEvents | summarize Texts = make_set(substring(Detail, 0, 200), 5));
let Total = toscalar(NewEvents | summarize Number = count());
let First = toscalar(NewEvents | summarize Time = min(TimeGenerated));
let Last = toscalar(NewEvents | summarize Time = max(TimeGenerated));
NewEvents
| summarize
    {columns}
    by {by}
| extend Details = substring(strcat_array(Messages, ' | '), 0, 400), AllEvents = Total, FirstEvent = First, LastEvent = Last
"""

# A rule that counts events in a window.
COUNT_QUERY = """\
// BPFTPEvents is a function. Install it from sentinel/parsers first.
// Frequency and LookBack must match the rule's schedule. If you change one, change the other.
let Frequency = {every};
let LookBack = {look_back};
let Window = {window};
let Threshold = {threshold};
BPFTPEvents
| where TimeGenerated >= ago(LookBack) and {events}
| where {filled}
// KnownTime is when a run of this rule can first see the event.
| extend KnownTime = max_of(IngestionTime, TimeGenerated)
| where KnownTime <= now()
// Fixed windows, as in the Sigma rule. Leave out a window that began before the look-back.
| extend WindowStart = bin(TimeGenerated, Window)
| where WindowStart >= ago(LookBack)
// Count "Anna" and "ANNA" as one account, like the server's own alerts.
| extend Name = tolower(User)
| summarize
    {columns}
    by WindowStart, {by}
// One alert for each window: in the run where the count reaches the threshold.
| where {total} >= Threshold and SeenBefore < Threshold
| project-away {away}
{cut}"""
CUT = """\
// Sentinel drops a detail that does not fit into 2 KB, and a client can send very long names. So cut them.
| extend %s
"""


class Dumper(yaml.SafeDumper):
    """Writes YAML the way Microsoft's rules look: indented lists, and "|" for text with several lines."""

    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)


Dumper.add_representer(str, lambda dumper, text: dumper.represent_scalar(
    "tag:yaml.org,2002:str", text, style="|" if "\n" in text else None))


def stop(rule, why):
    raise SystemExit("%s: %s" % (rule["title"], why))


def events_filter(rule):
    """The KQL condition for the events that a Sigma rule selects: by EventID, less its exceptions."""
    exceptions = {name: part for name, part in rule["detection"].items() if name not in ("selection", "condition")}
    selection, condition = rule["detection"]["selection"], rule["detection"]["condition"]
    if set(selection) != {"EventID"} or condition != " and not ".join(["selection", *exceptions]):
        stop(rule, "this script can convert a selection on EventID, and exceptions to it, only")
    ids = selection["EventID"]
    parts = ["EventID in (%s)" % ", ".join(map(str, ids)) if isinstance(ids, list) else "EventID == %d" % ids]
    for name, part in exceptions.items():
        key, value = next(iter(part.items())) if isinstance(part, dict) and len(part) == 1 else ("", None)
        field, _, modifier = key.partition("|")
        # Other values need other KQL. An empty one, for example, means that the field is empty.
        if modifier not in UNLIKE or not isinstance(value, str) or not re.fullmatch(r"[^'*?\\]+", value):
            stop(rule, "this script can convert an exception with one plain text only: " + name)
        parts.append("%s %s '%s'" % (COLUMNS.get(field, field), UNLIKE[modifier], value))
    return " and ".join(parts)


def as_list(columns):
    return ",\n    ".join("%s = %s" % column for column in columns.items())


def single_query(rule, settings):
    """The query for a rule on single events, and the columns it returns."""
    columns = {"Events": "count()", "StartTime": "min(TimeGenerated)", "EndTime": "max(TimeGenerated)"}
    query = SINGLE_QUERY.format(every=settings["every"], look_back=LOOK_BACK, events=events_filter(rule),
                                columns=as_list(columns), by=", ".join(settings["by"]))
    return query, [*settings["by"], *columns, "Details", "AllEvents", "FirstEvent", "LastEvent"]


def count_query(rule, settings, named):
    """The query for a rule that counts events, and the columns it returns."""
    correlation, total = rule["correlation"], settings["total"]
    kind, condition = correlation["type"], dict(correlation["condition"])
    threshold, field = condition.pop("gte", None), condition.pop("field", None)
    if set(correlation) != {"type", "rules", "group-by", "timespan", "condition"} or condition or threshold is None \
            or (kind, field is None) not in (("event_count", True), ("value_count", False)) or len(correlation["rules"]) != 1:
        stop(rule, "this script can convert event_count and value_count of one rule, with gte only")
    window = correlation["timespan"]
    if not re.fullmatch(r"\d+[mh]", window) or int(window[:-1]) * {"m": 1, "h": 60}[window[-1]] > 12 * 60:
        stop(rule, "the window %s is not in minutes or hours, or too long for a look-back of %s" % (window, LOOK_BACK))
    by = [COLUMNS.get(name, name) for name in correlation["group-by"]]
    if "User" not in [*by, field]:
        stop(rule, "the query for a rule that counts expects an account in it")
    if field:
        field = COLUMNS.get(field, field)
        counted = ANY_CASE.get(field, field)
        columns = {total: "count_distinct(%s)" % counted, "SeenBefore": "count_distinctif(%s, KnownTime <= ago(Frequency))" % counted}
    else:
        columns = {total: "count()", "SeenBefore": "countif(KnownTime <= ago(Frequency))"}
    columns.update({"StartTime": "min(TimeGenerated)", "EndTime": "max(TimeGenerated)"}, **{name: "take_any(%s)" % name for name in by if name in ANY_CASE},
                   **settings["add"], Servers="make_set(Computer, 20)")
    cut = settings.get("cut", {})
    query = COUNT_QUERY.format(
        every=settings["every"], look_back=LOOK_BACK, window=window, threshold=threshold,
        events=events_filter(named[correlation["rules"][0]]),
        filled=" and ".join("isnotempty(%s)" % name for name in by + [field] * bool(field)),
        columns=as_list(columns), by=", ".join(ANY_CASE.get(name, name) for name in by), total=total,
        away=", ".join(["SeenBefore", *(ANY_CASE[name] for name in by if name in ANY_CASE)]), cut=CUT % as_list(cut) if cut else "")
    return query, ["WindowStart", *by, *columns, *cut]


def convert(rule, settings, named):
    """One Sigma rule as the content of an analytics rule."""
    correlation, fill = rule.get("correlation"), {}
    if correlation:
        query, columns = count_query(rule, settings, named)
        window = correlation["timespan"]
        fill = {"threshold": correlation["condition"]["gte"], "window": window[:-1] + {"m": "-minute", "h": "-hour"}[window[-1]]}
    else:
        query, columns = single_query(rule, settings)
    # The start and end time that Sentinel gives an alert are those of the look-back.
    more = {"FirstEvent": "StartTime", "LastEvent": "EndTime", "Servers": "Servers"} if correlation else \
        {"FirstEvent": "FirstEvent", "LastEvent": "LastEvent", "Servers": "Computer"}
    name = " ".join(word if word in PROPER_NAMES else word.lower() for word in rule["title"].split())
    tags = [tag.split(".", 1)[1] for tag in rule.get("tags", [])]
    result = {
        "id": rule["id"],
        "name": name,
        "description": settings["description"].format(**fill),
        "severity": SEVERITY[rule["level"]],
        "status": "Available",
        "requiredDataConnectors": [],
        "queryFrequency": settings["every"],
        "queryPeriod": LOOK_BACK,
        "triggerOperator": "gt",
        "triggerThreshold": 0,
        "tactics": ["".join(part.capitalize() for part in tag.split("-")) for tag in tags if not re.match(r"t\d", tag)],
        "relevantTechniques": [tag.upper() for tag in tags if re.match(r"t\d", tag)],
        "query": query,
        "entityMappings": [{"entityType": entity, "fieldMappings": [{"identifier": identifier, "columnName": column}]}
                           for entity, identifier, column in ENTITIES if column in columns],
        "customDetails": {**settings["details"], **more},
    }
    if correlation:
        result["alertDetailsOverride"] = {"alertDisplayNameFormat": "%s %s" % (name, settings["title"])}
    # A count gives one alert for each result. An alert about single events lists all of them.
    result["eventGroupingSettings"] = {"aggregationKind": "AlertPerResult" if correlation else "SingleAlert"}
    result["incidentConfiguration"] = {
        "createIncident": True,
        "groupingConfiguration": {
            "enabled": True,
            "reopenClosedIncident": False,
            "lookbackDuration": "PT5H" if correlation else "P1D",
            "matchingMethod": "AllEntities" if correlation else "AnyAlert",
        },
    }
    result["version"] = "0.2.0"
    result["kind"] = "Scheduled"
    return result


def outputs():
    """{path: text} for one file per Sigma correlation, and per Sigma rule that no correlation uses."""
    files, settings_left = {}, dict(RULES)
    for path in sorted(SIGMA.glob("*.yml")):
        rules = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        named = {rule["name"]: rule for rule in rules if "name" in rule}
        used = {name for rule in rules for name in rule.get("correlation", {}).get("rules", [])}
        for rule in rules:
            if rule.get("name") in used:
                continue
            if rule["id"] not in settings_left:
                stop(rule, "add its settings to RULES in sentinel/tools/build_analytics_rules.py")
            settings = settings_left.pop(rule["id"])
            text = yaml.dump(convert(rule, settings, named), Dumper=Dumper, sort_keys=False, width=1000)
            files[OUTPUT / (settings["file"] + ".yaml")] = HEADER % path.name + text
    if settings_left:
        raise SystemExit("RULES has settings for unknown Sigma rules: " + ", ".join(settings_left))
    return files


if __name__ == "__main__":
    sys.exit(finish(outputs(), "sentinel/tools/build_analytics_rules.py", sys.argv[1:]))
