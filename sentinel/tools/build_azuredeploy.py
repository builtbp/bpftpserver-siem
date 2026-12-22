#!/usr/bin/env python3
"""Write the Azure Resource Manager template that installs the Microsoft Sentinel content.

    python sentinel/tools/build_azuredeploy.py          rewrite the generated file
    python sentinel/tools/build_azuredeploy.py --check  fail if it is out of date

sentinel/azuredeploy.json holds a copy of the functions in sentinel/parsers, the rules in
sentinel/analytics-rules and the workbook, and the data collection rule that is defined here.
sentinel/DEPLOY.md explains how to use it. Needs PyYAML (requirements-dev.txt).
"""

import json
import pathlib
import sys

import yaml

from generated_files import finish

SENTINEL = pathlib.Path(__file__).resolve().parents[1]
OUTPUT = SENTINEL / "azuredeploy.json"
PRODUCT = "BulletProof FTP Server"
VERSION = "0.3.0.0"
WORKSPACE_TYPE = "Microsoft.OperationalInsights/workspaces"
WORKSPACE = "resourceId('%s', parameters('workspace'))" % WORKSPACE_TYPE
# The events to collect: only this server's, from the Windows Application log.
XPATH = "Application!*[System[Provider[@Name='BulletProof FTP Server']]]"
SCHEMA = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"
DURATIONS = {"m": "PT%sM", "h": "PT%sH", "d": "P%sD"}
# This rule needs the customer's working hours: the first lines of its query. The template fills them in.
HOURS_RULE = "fa8d8845-70bd-4a6e-94ad-b6289288b6ac"
HOURS_LINES = """// Your working hours. The time zone is a name from the IANA list, for example 'America/New_York' or 'Europe/Berlin'.
let TimeZone = 'Etc/UTC';
let Start = time(08:00);
let End = time(18:00);
// 0 is Sunday, 1 is Monday, 6 is Saturday.
let Days = dynamic([1, 2, 3, 4, 5]);
"""
# No quotes, no spaces around it, and no backslash: that would end the text in the query in the wrong place.
TIME_ZONE = r"[trim(replace(replace(parameters('workingTimeZone'), '''', ''), '\', '/'))]"
DAYS = {"Monday to Friday": "1, 2, 3, 4, 5", "Monday to Saturday": "1, 2, 3, 4, 5, 6", "Sunday to Thursday": "0, 1, 2, 3, 4", "Every day": "0, 1, 2, 3, 4, 5, 6"}
SAME_NAME = ("description", "severity", "query", "triggerThreshold", "tactics", "entityMappings", "customDetails",
             "alertDetailsOverride", "eventGroupingSettings", "incidentConfiguration")
OTHER_NAME = {"id", "name", "queryFrequency", "queryPeriod", "triggerOperator", "relevantTechniques", "kind"}
NOT_DEPLOYED = {"status", "requiredDataConnectors", "version"}


def duration(text):
    return DURATIONS[text[-1]] % text[:-1]


def parameter_text(parameters):
    """The ParserParams of a parser file, the way a saved function takes them."""
    def default(p):
        return "'%s'" % p["Default"] if p["Type"] == "string" else str(p["Default"]).lower()
    return ",".join("%s:%s=%s" % (p["Name"], p["Type"], default(p)) for p in parameters)


def function(name, query, parameters=()):
    """A saved function. The "eTag" lets a later deployment replace it. It works inside "properties" only."""
    return {
        "type": WORKSPACE_TYPE + "/savedSearches",
        "apiVersion": "2025-07-01",
        "name": "[concat(parameters('workspace'), '/%s')]" % name,
        "properties": {
            "eTag": "*",
            "category": PRODUCT,
            "displayName": name,
            "functionAlias": name,
            "functionParameters": parameter_text(parameters),
            "query": query,
            "version": 2,
        },
    }


def with_working_hours(resource):
    """Installs the rule only if there is a time zone, because nobody can guess the working hours of a customer.

    Without one, a later deployment leaves the customer's rule as it is. Switched off by default, it would switch that rule off.
    """
    query = resource["properties"]["query"]
    if not query.startswith(HOURS_LINES):
        raise SystemExit("the first lines of the rule about working hours are not the ones that this script replaces")
    parts = HOURS_LINES.replace("'", "''")
    for old, new in (("Etc/UTC", "variables('timeZone')"), ("08:00", "parameters('workingHoursStart')"),
                     ("18:00", "parameters('workingHoursEnd')"), ("1, 2, 3, 4, 5", "variables('dayNumbers')[parameters('workingDays')]")):
        parts = parts.replace(old, "', %s, '" % new)
    resource["properties"]["query"] = "[concat('%s', variables('restOfTheHoursQuery'))]" % parts
    resource["condition"] = "[not(empty(variables('timeZone')))]"
    return query[len(HOURS_LINES):]


def rule(content, depends_on):
    """An analytics rule. Its YAML file and the template name most settings the same."""
    unknown = set(content) - set(SAME_NAME) - OTHER_NAME - NOT_DEPLOYED
    if unknown or content["triggerOperator"] != "gt" or content["kind"] != "Scheduled":
        raise SystemExit("%s: this script cannot convert the rule. Unknown settings: %s" % (content["name"], sorted(unknown)))
    properties = {
        "displayName": content["name"],
        "enabled": "[parameters('enableRules')]",
        "queryFrequency": duration(content["queryFrequency"]),
        "queryPeriod": duration(content["queryPeriod"]),
        "triggerOperator": "GreaterThan",
        "suppressionEnabled": False,
        "suppressionDuration": "PT1H",
        # The API takes no sub-techniques here: T1110.001 becomes T1110.
        "techniques": sorted({technique.split(".")[0] for technique in content["relevantTechniques"]}),
        **{key: content[key] for key in SAME_NAME if key in content},
    }
    return {
        "type": "Microsoft.SecurityInsights/alertRules",
        "apiVersion": "2025-09-01",
        "scope": "[%s]" % WORKSPACE,
        "name": content["id"],
        "kind": "Scheduled",
        "dependsOn": depends_on,
        "properties": {key: value for key, value in properties.items() if value != []},
    }


def workbook(content):
    return {
        "type": "Microsoft.Insights/workbooks",
        "apiVersion": "2023-06-01",
        "name": "[guid(parameters('workspaceId'), '%s')]" % PRODUCT,
        "location": "[parameters('region')]",
        "kind": "shared",
        "properties": {
            "displayName": PRODUCT,
            "category": "sentinel",
            "sourceId": "[parameters('workspaceId')]",
            "version": content["version"],
            "serializedData": json.dumps(content, separators=(",", ":")),
        },
    }


def collection_rule():
    """Tells the Azure Monitor Agent what to collect. It collects nothing until a server is added to it.

    Every workspace needs its own rule. Otherwise a deployment to a second workspace in the same resource group sends the
    events of the first one there. The name of a rule can have 64 characters and the name of a workspace 63, so a long
    name is cut and gets a code that no other workspace has.
    """
    workspace = "parameters('workspace')"
    cut = "concat(take(%s, 31), '-', uniqueString(parameters('workspaceId')))" % workspace
    return {
        "type": "Microsoft.Insights/dataCollectionRules",
        "apiVersion": "2024-03-11",
        "name": "[concat('bpftpserver-events-', if(greater(length(%s), 45), %s, %s))]" % (workspace, cut, workspace),
        "location": "[parameters('region')]",
        "kind": "Windows",
        "properties": {
            "description": "%s events from the Windows Application log" % PRODUCT,
            "dataSources": {"windowsEventLogs": [{"name": "bpftpserver", "streams": ["Microsoft-Event"], "xPathQueries": [XPATH]}]},
            "destinations": {"logAnalytics": [{"name": "workspace", "workspaceResourceId": "[parameters('workspaceId')]"}]},
            "dataFlows": [{"streams": ["Microsoft-Event"], "destinations": ["workspace"]}],
        },
    }


def in_the_region_of_the_workspace(resources):
    """A collection rule must be in the region of its workspace. A template can read that region only for a nested deployment."""
    return {
        "type": "Microsoft.Resources/deployments",
        "apiVersion": "2025-04-01",
        "name": "[concat('bpftpserver-', uniqueString(%s))]" % WORKSPACE,
        "properties": {
            "mode": "Incremental",
            "expressionEvaluationOptions": {"scope": "inner"},
            "parameters": {
                "workspace": {"value": "[parameters('workspace')]"},
                "workspaceId": {"value": "[%s]" % WORKSPACE},
                "region": {"value": "[reference(%s, '2025-07-01', 'Full').location]" % WORKSPACE},
            },
            "template": {
                "$schema": SCHEMA,
                "contentVersion": VERSION,
                "parameters": {name: {"type": "string"} for name in ("workspace", "workspaceId", "region")},
                "resources": resources,
            },
        },
    }


def outputs():
    parsers = [yaml.safe_load(path.read_text(encoding="utf-8")) for path in sorted((SENTINEL / "parsers").glob("*.yaml"))]
    functions = [function("BPFTPEvents", (SENTINEL / "parsers" / "BPFTPEvents.kql").read_text(encoding="utf-8"))]
    functions += [function(p["ParserName"], p["ParserQuery"], p["ParserParams"]) for p in parsers]
    names = ["BPFTPEvents"] + [p["ParserName"] for p in parsers]
    after_functions = ["[resourceId('%s/savedSearches', parameters('workspace'), '%s')]" % (WORKSPACE_TYPE, name) for name in names]
    rules = [rule(yaml.safe_load(path.read_text(encoding="utf-8")), after_functions)
             for path in sorted((SENTINEL / "analytics-rules").glob("*.yaml"))]
    rest = with_working_hours(next(r for r in rules if r["name"] == HOURS_RULE))
    book = json.loads((SENTINEL / "workbooks" / "BulletProofFTPServer.json").read_text(encoding="utf-8"))
    times = ["%02d:%02d" % (hour, minute) for hour in range(24) for minute in (0, 30)]
    template = {
        "$schema": SCHEMA,
        "contentVersion": VERSION,
        "metadata": {
            "title": "%s for Microsoft Sentinel" % PRODUCT,
            "description": "Functions, analytics rules, a workbook and a data collection rule. sentinel/DEPLOY.md says how to use it and "
                           "what was tested. GENERATED by sentinel/tools/build_azuredeploy.py. Do not edit.",
        },
        "parameters": {
            "workspace": {"type": "string", "metadata": {
                "description": "The name of an existing Log Analytics workspace that has Microsoft Sentinel. It must be in the resource group you deploy to."}},
            "enableRules": {"type": "bool", "defaultValue": True, "metadata": {
                "description": "Switch the analytics rules on. With false they are installed but do not run."}},
            "workingTimeZone": {"type": "string", "defaultValue": "", "metadata": {
                "description": "For the rule about admin changes outside your working hours: the IANA name of your time zone, for example America/New_York. "
                               "Leave it empty if you do not want this rule."}},
            "workingHoursStart": {"type": "string", "defaultValue": "08:00", "allowedValues": times, "metadata": {
                "description": "When your working hours start. Only used with a time zone."}},
            "workingHoursEnd": {"type": "string", "defaultValue": "18:00", "allowedValues": times, "metadata": {
                "description": "When they end. An end before the start is on the next day. The same time as the start means the whole day."}},
            "workingDays": {"type": "string", "defaultValue": next(iter(DAYS)), "allowedValues": list(DAYS), "metadata": {
                "description": "The days on which your working hours start."}},
        },
        "variables": {"timeZone": TIME_ZONE, "dayNumbers": DAYS, "restOfTheHoursQuery": rest},
        "resources": functions + rules + [in_the_region_of_the_workspace([workbook(book), collection_rule()])],
    }
    return {OUTPUT: json.dumps(template, indent=2) + "\n"}


if __name__ == "__main__":
    sys.exit(finish(outputs(), "sentinel/tools/build_azuredeploy.py", sys.argv[1:]))
