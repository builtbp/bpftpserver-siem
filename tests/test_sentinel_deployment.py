"""Check the template that installs the Microsoft Sentinel content. Nothing is deployed.

sentinel/DEPLOY.md says what was tested in Azure.

Needs PyYAML. Run: python3 -m unittest discover -s tests
"""

import datetime as dt
import hashlib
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
COLLECTION, NESTED = "Microsoft.Insights/dataCollectionRules", "Microsoft.Resources/deployments"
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


def evaluate(template, given):
    """The resources as Azure would see them: every text in [square brackets] is an expression, which reads as a Python call."""
    functions = {
        "concat": lambda *parts: "".join(parts),
        "empty": lambda text: text == "",
        "greater": lambda a, b: a > b,
        "guid": lambda *parts: str(uuid.uuid5(uuid.NAMESPACE_URL, "-".join(parts))),
        "if_": lambda condition, yes, no: yes if condition else no,
        "length": len,
        "parameters": lambda name: values[name],
        "reference": lambda name, version, full: types.SimpleNamespace(location="region of " + name.split("/")[-1]),
        "replace": lambda text, old, new: text.replace(old, new),
        "resourceId": resource_id,
        "take": lambda text, length: text[:length],
        "trim": str.strip,
        "uniqueString": lambda *parts: hashlib.sha256("-".join(parts).encode()).hexdigest()[:13],  # Azure's has 13 characters too.
        "variables": lambda name: value(template["variables"][name]),
    }

    def value(item):
        if isinstance(item, dict):
            # A template inside this one has its own parameters.
            return {key: inner if key == "template" else value(inner) for key, inner in item.items()}
        if isinstance(item, list):
            return [value(inner) for inner in item]
        if isinstance(item, str) and item.startswith("[") and item.endswith("]"):
            # Texts first. Two quotes in a text are one.
            parts = re.split(r"('(?:[^']|'')*')", item[1:-1])
            parts = [repr(part[1:-1].replace("''", "'")) if index % 2 else re.sub(r"\bif\(", "if_(", part) for index, part in enumerate(parts)]
            return eval("".join(parts), {"__builtins__": {}, **functions})
        return item

    values = {name: value(given.get(name, about.get("defaultValue"))) for name, about in template["parameters"].items()}
    for name, about in template["parameters"].items():
        assert values[name] in about.get("allowedValues", [values[name]]), name
    return [{key: inner for key, inner in resource.items() if key != "condition"} for resource in value(template["resources"]) if resource.get("condition", True)]


def deployed(**given):
    """All resources, with those of the nested deployment in its place."""
    found = []
    for resource in evaluate(TEMPLATE, given):
        if resource["type"] == NESTED:
            inner = resource["properties"]
            found += evaluate(inner["template"], {name: about["value"] for name, about in inner["parameters"].items()})
        else:
            found.append(resource)
    return found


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
        # With the time zone in the file, the rule about working hours is the same as the file.
        cls.resources = deployed(workspace="example-workspace", workingTimeZone="Etc/UTC")
        cls.functions, cls.rules, cls.workbooks, cls.collections = (
            [r for r in cls.resources if r["type"] == kind] for kind in (FUNCTION, RULE, WORKBOOK, COLLECTION))
        cls.workspace = resource_id(WORKSPACE_TYPE, "example-workspace")

    def test_generated_template_is_current(self):
        for path, text in build_azuredeploy.outputs().items():
            self.assertEqual(path.read_text(encoding="utf-8"), text, "run python sentinel/tools/build_azuredeploy.py")

    def test_parameters(self):
        parameters = TEMPLATE["parameters"]
        self.assertEqual({name: (about["type"], about.get("defaultValue")) for name, about in parameters.items()}, {
            "workspace": ("string", None), "enableRules": ("bool", True), "workingTimeZone": ("string", ""), "workingHoursStart": ("string", "08:00"),
            "workingHoursEnd": ("string", "18:00"), "workingDays": ("string", "Monday to Friday")})
        guide = (SENTINEL / "DEPLOY.md").read_text(encoding="utf-8")
        for name in parameters:
            self.assertIn("| `%s` |" % name, guide)

    def test_the_rules_wait_for_the_functions_and_nothing_else_waits(self):
        self.assertEqual(self.resources, self.functions + self.rules + self.workbooks + self.collections)
        self.assertEqual([len(found) for found in (self.functions, self.rules, self.workbooks, self.collections)], [5, 11, 1, 1])
        self.assertEqual([r["dependsOn"] for r in self.rules], [[full_id(r) for r in self.functions]] * 11)
        self.assertFalse([r for r in evaluate(TEMPLATE, {"workspace": "example-workspace"}) if r["type"] != RULE and "dependsOn" in r])

    def test_everything_goes_into_the_given_workspace(self):
        """The template must not list the workspace itself: a deployment would then change its settings."""
        for r in self.functions + self.rules:
            self.assertTrue(full_id(r).startswith(self.workspace + "/"), full_id(r))
        self.assertEqual(self.workbooks[0]["properties"]["sourceId"], self.workspace)
        self.assertEqual(self.collections[0]["properties"]["destinations"], {"logAnalytics": [{"name": "workspace", "workspaceResourceId": self.workspace}]})
        self.assertEqual([r["location"] for r in self.workbooks + self.collections], ["region of example-workspace"] * 2)

    def test_collection_rule_takes_only_this_servers_events(self):
        about = self.collections[0]["properties"]
        self.assertEqual(sorted(about), ["dataFlows", "dataSources", "description", "destinations"])
        self.assertEqual(about["dataSources"], {"windowsEventLogs": [{
            "name": "bpftpserver", "streams": ["Microsoft-Event"], "xPathQueries": ["Application!*[System[Provider[@Name='BulletProof FTP Server']]]"]}]})
        self.assertEqual(about["dataFlows"], [{"streams": ["Microsoft-Event"], "destinations": ["workspace"]}])
        self.assertIn(about["dataSources"]["windowsEventLogs"][0]["xPathQueries"][0], (SENTINEL / "parsers" / "README.md").read_text(encoding="utf-8"))

    def test_each_workspace_has_its_own_collection_rule_and_workbook(self):
        """Otherwise a deployment to a second workspace in the group would take over what the first one uses."""
        self.assertEqual(self.collections[0]["name"], "bpftpserver-events-example-workspace")
        self.assertEqual(deployed(workspace="w" * 45)[-1]["name"], "bpftpserver-events-" + "w" * 45)
        # A name can have 64 characters, so the long names of workspaces must differ in what is left of them.
        for pair in (("first-workspace", "second-workspace"), ("w" * 45 + "1", "w" * 45 + "2"), ("w" * 62 + "1", "w" * 62 + "2")):
            for index in (-1, -2):
                names = [deployed(workspace=name)[index]["name"] for name in pair]
                self.assertEqual(len(set(names)), 2, names)
                self.assertLessEqual(max(map(len, names)), 64)
            names = [evaluate(TEMPLATE, {"workspace": name})[-1]["name"] for name in pair]
            self.assertEqual((len(set(names)), max(map(len, names)) <= 64), (2, True), names)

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
        rules = [r for r in deployed(workspace="example-workspace", workingTimeZone="Etc/UTC", enableRules=False) if r["type"] == RULE]
        self.assertEqual([r["properties"]["enabled"] for r in rules], [False] * 11)

    def test_without_a_time_zone_the_rule_about_working_hours_is_left_alone(self):
        """It must not be in the deployment at all. Installed switched off, it would switch off the rule of a customer who has one."""
        for given in ({}, {"workingTimeZone": "  "}, {"workingTimeZone": "''"}):
            rules = [r["name"] for r in deployed(workspace="example-workspace", **given) if r["type"] == RULE]
            self.assertEqual({r["name"] for r in self.rules} - set(rules), {build_azuredeploy.HOURS_RULE}, given)
            self.assertEqual(len(rules), 10)

    def test_working_hours(self):
        def first_lines(**given):
            rule = next(r for r in deployed(workspace="example-workspace", **given) if r["name"] == build_azuredeploy.HOURS_RULE)
            query = rule["properties"]["query"]
            self.assertTrue(query.endswith("\n" + TEMPLATE["variables"]["restOfTheHoursQuery"]))
            return [line for line in query[:-len(TEMPLATE["variables"]["restOfTheHoursQuery"])].splitlines() if not line.startswith("//")]
        self.assertEqual(first_lines(workingTimeZone="America/New_York", workingHoursStart="22:00", workingHoursEnd="06:30", workingDays="Sunday to Thursday"), [
            "let TimeZone = 'America/New_York';", "let Start = time(22:00);", "let End = time(06:30);", "let Days = dynamic([0, 1, 2, 3, 4]);"])
        for typed in ("'Europe/Berlin'", " Europe/Berlin ", "Europe\\Berlin", "Europe/Berlin\\"):  # Somebody copies the quotes too.
            line = first_lines(workingTimeZone=typed)[0]
            self.assertEqual(line, "let TimeZone = 'Europe/Berlin%s';" % ("/" if typed.endswith("\\") else ""), typed)
        names = "Sunday Monday Tuesday Wednesday Thursday Friday Saturday".split()
        for days in TEMPLATE["parameters"]["workingDays"]["allowedValues"]:
            first, _, last = ("Sunday to Saturday" if days == "Every day" else days).partition(" to ")
            wanted = list(range(names.index(first), names.index(last) + 1))
            self.assertEqual(first_lines(workingTimeZone="Etc/UTC", workingDays=days)[3], "let Days = dynamic(%s);" % wanted)

    def test_workbook(self):
        (book,) = self.workbooks
        about = book["properties"]
        self.assertEqual(json.loads(about["serializedData"]), json.loads((SENTINEL / "workbooks" / "BulletProofFTPServer.json").read_text(encoding="utf-8")))
        self.assertEqual((book["kind"], about["displayName"], about["category"]), ("shared", "BulletProof FTP Server", "sentinel"))
        self.assertEqual(book["name"], str(uuid.UUID(book["name"])))


if __name__ == "__main__":
    unittest.main()
