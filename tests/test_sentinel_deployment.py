"""Check the template that installs the Microsoft Sentinel content. Nothing is deployed.

sentinel/DEPLOY.md lists what only a live workspace can prove.

Needs PyYAML. Run: python3 -m unittest discover -s tests
"""

import datetime as dt
import json
import pathlib
import re
import sys
import types
import unittest
import uuid

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
SENTINEL = ROOT / "sentinel"
sys.path.insert(0, str(SENTINEL / "tools"))

import build_azuredeploy  # noqa: E402

TEMPLATE = json.loads((SENTINEL / "azuredeploy.json").read_text(encoding="utf-8"))
GROUP = "/subscriptions/example/resourceGroups/example"
WORKSPACE_TYPE = "Microsoft.OperationalInsights/workspaces"
FUNCTION, RULE, WORKBOOK = WORKSPACE_TYPE + "/savedSearches", "Microsoft.SecurityInsights/alertRules", "Microsoft.Insights/workbooks"
# The names, order and defaults of Microsoft's own parsers.
PARAMETERS = {
    "Authentication": "starttime:datetime=datetime(null),endtime:datetime=datetime(null),username_has_any:dynamic=dynamic([]),"
                      "targetappname_has_any:dynamic=dynamic([]),srcipaddr_has_any_prefix:dynamic=dynamic([]),"
                      "srchostname_has_any:dynamic=dynamic([]),eventtype_in:dynamic=dynamic([]),eventresultdetails_in:dynamic=dynamic([]),"
                      "eventresult:string='*',disabled:bool=false,pack:bool=false",
    "FileEvent": "starttime:datetime=datetime(null),endtime:datetime=datetime(null),eventtype_in:dynamic=dynamic([]),"
                 "srcipaddr_has_any_prefix:dynamic=dynamic([]),actorusername_has_any:dynamic=dynamic([]),"
                 "targetfilepath_has_any:dynamic=dynamic([]),srcfilepath_has_any:dynamic=dynamic([]),hashes_has_any:dynamic=dynamic([]),"
                 "dvchostname_has_any:dynamic=dynamic([]),disabled:bool=false,pack:bool=false",
}


def resource_id(kind, *names):
    provider, *kinds = kind.split("/")
    return "%s/providers/%s/%s" % (GROUP, provider, "/".join("%s/%s" % pair for pair in zip(kinds, names, strict=True)))


def deployed(**given):
    """The resources as Azure would see them: every text in [square brackets] is an expression, which reads as a Python call."""
    functions = {
        "concat": lambda *parts: "".join(parts),
        "extensionResourceId": lambda scope, kind, name: "%s/providers/%s/%s" % (scope, kind, name),
        "guid": lambda *parts: str(uuid.uuid5(uuid.NAMESPACE_URL, "-".join(parts))),
        "parameters": lambda name: values[name],
        "resourceGroup": lambda: types.SimpleNamespace(location="westeurope"),
        "resourceId": resource_id,
    }

    def value(item):
        if isinstance(item, dict):
            return {key: value(inner) for key, inner in item.items()}
        if isinstance(item, list):
            return [value(inner) for inner in item]
        if isinstance(item, str) and item.startswith("[") and item.endswith("]"):
            return eval(item[1:-1], {"__builtins__": {}, **functions})
        return item

    values = {name: value(given.get(name, about.get("defaultValue"))) for name, about in TEMPLATE["parameters"].items()}
    return value(TEMPLATE["resources"])


def full_id(resource):
    if "scope" in resource:
        return "%s/providers/%s/%s" % (resource["scope"], resource["type"], resource["name"])
    return resource_id(resource["type"], *resource["name"].split("/"))


def span(text):
    """PT5M, PT1H and P1D as a time span."""
    days, hours, minutes = re.fullmatch(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?", text).groups(default=0)
    return dt.timedelta(days=int(days), hours=int(hours), minutes=int(minutes))


class Template(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.resources = deployed(workspace="example-workspace")
        cls.functions, cls.rules, cls.workbooks = ([r for r in cls.resources if r["type"] == kind] for kind in (FUNCTION, RULE, WORKBOOK))
        cls.workspace = resource_id(WORKSPACE_TYPE, "example-workspace")

    def test_generated_template_is_current(self):
        for path, text in build_azuredeploy.outputs().items():
            self.assertEqual(path.read_text(encoding="utf-8"), text, "run python sentinel/tools/build_azuredeploy.py")

    def test_marked_as_a_draft(self):
        self.assertIn("NOT YET RUN IN MICROSOFT SENTINEL", TEMPLATE["metadata"]["description"])

    def test_parameters(self):
        parameters = TEMPLATE["parameters"]
        self.assertEqual({name: (about["type"], about.get("defaultValue")) for name, about in parameters.items()}, {
            "workspace": ("string", None), "enableRules": ("bool", True), "location": ("string", "[resourceGroup().location]")})
        guide = (SENTINEL / "DEPLOY.md").read_text(encoding="utf-8")
        for name in parameters:
            self.assertIn("| `%s` |" % name, guide)

    def test_functions_then_rules_then_workbook(self):
        self.assertEqual(self.resources, self.functions + self.rules + self.workbooks)
        functions, rules = ([full_id(r) for r in found] for found in (self.functions, self.rules))
        self.assertEqual([r.get("dependsOn", []) for r in self.functions], [[]] * 5)
        self.assertEqual([r["dependsOn"] for r in self.rules], [functions] * 7)
        self.assertEqual([r["dependsOn"] for r in self.workbooks], [rules])

    def test_everything_goes_into_the_given_workspace(self):
        """The template must not list the workspace itself: a deployment would then change its settings."""
        for r in self.functions + self.rules:
            self.assertTrue(full_id(r).startswith(self.workspace + "/"), full_id(r))
        self.assertEqual(self.workbooks[0]["properties"]["sourceId"], self.workspace)

    def test_functions(self):
        sources = {"BPFTPEvents": ("", (SENTINEL / "parsers" / "BPFTPEvents.kql").read_text(encoding="utf-8"))}
        for path in (SENTINEL / "parsers").glob("*.yaml"):
            parser = yaml.safe_load(path.read_text(encoding="utf-8"))
            schema = parser["Normalization"]["Schema"]
            sources[path.stem] = (PARAMETERS[schema] if path.stem.startswith("vim") else "disabled:bool=false,pack:bool=false", parser["ParserQuery"])
        self.assertEqual(len(sources), 5)
        found = {r["name"].split("/")[1]: r["properties"] for r in self.functions}
        self.assertEqual(found, {name: {
            "eTag": "*", "category": "BulletProof FTP Server", "displayName": name, "functionAlias": name, "version": 2,
            "functionParameters": parameters, "query": query} for name, (parameters, query) in sources.items()})

    def test_rules(self):
        sources = {}
        for path in (SENTINEL / "analytics-rules").glob("*.yaml"):
            source = yaml.safe_load(path.read_text(encoding="utf-8"))
            sources[source["id"]] = source
        self.assertEqual({r["name"] for r in self.rules}, set(sources))
        for r in self.rules:
            source, found = sources[r["name"]], dict(r["properties"])
            self.assertEqual((r["kind"], found.pop("displayName"), found.pop("triggerOperator")), ("Scheduled", source["name"], "GreaterThan"))
            for key in ("queryFrequency", "queryPeriod"):
                unit = {"m": "minutes", "h": "hours", "d": "days"}[source[key][-1]]
                self.assertEqual(span(found.pop(key)), dt.timedelta(**{unit: int(source[key][:-1])}))
            self.assertEqual(found.pop("techniques", []), sorted({t[:5] for t in source["relevantTechniques"]}))
            self.assertEqual(found.pop("tactics", []), source["tactics"])
            self.assertEqual((found.pop("enabled"), found.pop("suppressionEnabled"), found.pop("suppressionDuration")), (True, False, "PT1H"))
            self.assertLessEqual({"description", "severity", "query", "triggerThreshold", "entityMappings", "incidentConfiguration"}, set(found))
            self.assertEqual(found, {key: source[key] for key in found})

    def test_rules_can_be_installed_switched_off(self):
        rules = [r for r in deployed(workspace="example-workspace", enableRules=False) if r["type"] == RULE]
        self.assertEqual([r["properties"]["enabled"] for r in rules], [False] * 7)

    def test_workbook(self):
        (book,) = self.workbooks
        about = book["properties"]
        self.assertEqual(json.loads(about["serializedData"]), json.loads((SENTINEL / "workbooks" / "BulletProofFTPServer.json").read_text(encoding="utf-8")))
        self.assertEqual((book["kind"], book["location"], about["displayName"], about["category"]), ("shared", "westeurope", "BulletProof FTP Server", "sentinel"))
        other = deployed(workspace="other-workspace")[-1]["name"]
        self.assertEqual(book["name"], str(uuid.UUID(book["name"])))
        self.assertNotEqual(book["name"], other, "two workspaces in one resource group need two workbooks")


if __name__ == "__main__":
    unittest.main()
