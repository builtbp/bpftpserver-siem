#!/usr/bin/env python3
"""Write the Azure Resource Manager template that installs the Microsoft Sentinel content.

    python sentinel/tools/build_azuredeploy.py          rewrite the generated file
    python sentinel/tools/build_azuredeploy.py --check  fail if it is out of date

sentinel/azuredeploy.json holds a copy of the functions in sentinel/parsers, the rules in
sentinel/analytics-rules and the workbook. It creates them in that order. sentinel/DEPLOY.md
explains how to use it. Needs PyYAML (requirements-dev.txt).
"""

import json
import pathlib
import sys

import yaml

from generated_files import finish

SENTINEL = pathlib.Path(__file__).resolve().parents[1]
OUTPUT = SENTINEL / "azuredeploy.json"
PRODUCT = "BulletProof FTP Server"
WORKSPACE_TYPE = "Microsoft.OperationalInsights/workspaces"
WORKSPACE = "resourceId('%s', parameters('workspace'))" % WORKSPACE_TYPE
DURATIONS = {"m": "PT%sM", "h": "PT%sH", "d": "P%sD"}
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


def workbook(content, depends_on):
    return {
        "type": "Microsoft.Insights/workbooks",
        "apiVersion": "2023-06-01",
        "name": "[guid(%s, '%s')]" % (WORKSPACE, PRODUCT),
        "location": "[parameters('location')]",
        "kind": "shared",
        "dependsOn": depends_on,
        "properties": {
            "displayName": PRODUCT,
            "category": "sentinel",
            "sourceId": "[%s]" % WORKSPACE,
            "version": content["version"],
            "serializedData": json.dumps(content, separators=(",", ":")),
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
    after_rules = ["[extensionResourceId(%s, '%s', '%s')]" % (WORKSPACE, r["type"], r["name"]) for r in rules]
    book = json.loads((SENTINEL / "workbooks" / "BulletProofFTPServer.json").read_text(encoding="utf-8"))
    template = {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "0.1.0.0",
        "metadata": {
            "title": "%s for Microsoft Sentinel" % PRODUCT,
            "description": "NOT YET RUN IN MICROSOFT SENTINEL. Checked offline only: see sentinel/DEPLOY.md. "
                           "GENERATED by sentinel/tools/build_azuredeploy.py. Do not edit.",
        },
        "parameters": {
            "workspace": {"type": "string", "metadata": {
                "description": "The name of an existing Log Analytics workspace that has Microsoft Sentinel. It must be in the resource group you deploy to."}},
            "enableRules": {"type": "bool", "defaultValue": True, "metadata": {
                "description": "Switch the analytics rules on. With false they are installed but do not run."}},
            "location": {"type": "string", "defaultValue": "[resourceGroup().location]", "metadata": {
                "description": "The Azure region that stores the workbook."}},
        },
        "resources": functions + rules + [workbook(book, after_rules)],
    }
    return {OUTPUT: json.dumps(template, indent=2) + "\n"}


if __name__ == "__main__":
    sys.exit(finish(outputs(), "sentinel/tools/build_azuredeploy.py", sys.argv[1:]))
