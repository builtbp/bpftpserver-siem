"""Check the template that installs the Microsoft Sentinel content. Nothing is deployed.

sentinel/DEPLOY.md says what was tested in Azure.

Needs PyYAML. Run: python3 -m unittest discover -s tests
"""

import datetime as dt
import hashlib
import itertools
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
from kql_lite import Table, Workspace  # noqa: E402

TEMPLATE = json.loads((SENTINEL / "azuredeploy.json").read_text(encoding="utf-8"))
GROUP = "/subscriptions/example/resourceGroups/example"
WORKSPACE_TYPE = "Microsoft.OperationalInsights/workspaces"
FUNCTION, RULE, WORKBOOK = WORKSPACE_TYPE + "/savedSearches", "Microsoft.SecurityInsights/alertRules", "Microsoft.Insights/workbooks"
COLLECTION, NESTED, TABLE = "Microsoft.Insights/dataCollectionRules", "Microsoft.Resources/deployments", WORKSPACE_TYPE + "/tables"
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


def evaluate(template, given, made=None):
    """The resources and the outputs as Azure would see them: every text in [square brackets] is an expression, which reads as a Python call.

    "made" has the outputs of the deployments inside this one, by their names.
    """
    def reference(name, *_):
        """What Azure knows about something that exists."""
        name = name.split("/")[-1]
        results = {key: types.SimpleNamespace(value=text) for key, text in (made or {}).get(name, {}).items()}
        return types.SimpleNamespace(location="region of " + name, immutableId="ID of " + name, outputs=types.SimpleNamespace(**results),
                                     endpoints=types.SimpleNamespace(logsIngestion="address of " + name))

    functions = {
        "concat": lambda *parts: "".join(parts),
        "empty": lambda text: text == "",
        "greater": lambda a, b: a > b,
        "guid": lambda *parts: str(uuid.uuid5(uuid.NAMESPACE_URL, "-".join(parts))),
        "if_": lambda condition, yes, no: yes if condition else no,
        "length": len,
        "parameters": lambda name: values[name],
        "reference": reference,
        "replace": lambda text, old, new: text.replace(old, new),
        "resourceId": resource_id,
        "subscription": lambda: types.SimpleNamespace(tenantId="ID of the tenant"),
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
    resources = [value(resource) for resource in template["resources"] if value(resource.get("condition", True))]
    outputs = {name: value(about["value"]) for name, about in template["outputs"].items() if value(about.get("condition", True))}
    return [{key: inner for key, inner in resource.items() if key != "condition"} for resource in resources], outputs


def deploy(**given):
    """All resources, with those of the nested deployment in its place, and the outputs."""
    given = {"workspace": "example-workspace", **given}
    # The outputs of the whole deployment need those of the nested one.
    *found, nested = evaluate({**TEMPLATE, "outputs": {}}, given)[0]
    inner = nested["properties"]
    more, results = evaluate(inner["template"], {name: about["value"] for name, about in inner["parameters"].items()})
    return found + more, evaluate(TEMPLATE, given, {nested["name"]: results})[1]


def deployed(**given):
    return deploy(**given)[0]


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
        # Everything that the template can install. With the time zone in the file, the rule about working hours is the same as the file.
        cls.resources, cls.outputs = deploy(workingTimeZone="Etc/UTC", logShipping=True)
        cls.tables, cls.functions, cls.rules, cls.workbooks, cls.collections = (
            [r for r in cls.resources if r["type"] == kind] for kind in (TABLE, FUNCTION, RULE, WORKBOOK, COLLECTION))
        cls.workspace = resource_id(WORKSPACE_TYPE, "example-workspace")

    def test_generated_template_is_current(self):
        for path, text in build_azuredeploy.outputs().items():
            self.assertEqual(path.read_text(encoding="utf-8"), text, "run python sentinel/tools/build_azuredeploy.py")

    def test_parameters(self):
        parameters = TEMPLATE["parameters"]
        self.assertEqual({name: (about["type"], about.get("defaultValue")) for name, about in parameters.items()}, {
            "workspace": ("string", None), "enableRules": ("bool", True), "workingTimeZone": ("string", ""), "workingHoursStart": ("string", "08:00"),
            "workingHoursEnd": ("string", "18:00"), "workingDays": ("string", "Monday to Friday"), "logShipping": ("bool", False)})
        guide = (SENTINEL / "DEPLOY.md").read_text(encoding="utf-8")
        for name in parameters:
            self.assertIn("| `%s` |" % name, guide)

    def test_what_waits_for_what(self):
        self.assertEqual(self.resources, self.tables + self.functions + self.rules + self.workbooks + self.collections)
        self.assertEqual([len(found) for found in (self.tables, self.functions, self.rules, self.workbooks, self.collections)], [1, 9, 11, 1, 2])
        # The rules wait for the functions, but not for those that are there only with log shipping.
        functions = [full_id(r) for r in deployed() if r["type"] == FUNCTION]
        self.assertEqual([r["dependsOn"] for r in self.rules], [functions] * 11)
        # A collection rule cannot name a table that does not exist yet.
        self.assertEqual({r["type"]: r["dependsOn"] for r in evaluate(TEMPLATE, {"workspace": "example-workspace"})[0] if r["type"] != RULE and "dependsOn" in r},
                         {NESTED: [full_id(r) for r in self.tables]})

    def test_everything_goes_into_the_given_workspace(self):
        """The template must not list the workspace itself: a deployment would then change its settings."""
        for r in self.tables + self.functions + self.rules:
            self.assertTrue(full_id(r).startswith(self.workspace + "/"), full_id(r))
        self.assertEqual(self.workbooks[0]["properties"]["sourceId"], self.workspace)
        for r in self.collections:
            self.assertEqual(r["properties"]["destinations"], {"logAnalytics": [{"name": "workspace", "workspaceResourceId": self.workspace}]})
        self.assertEqual([r["location"] for r in self.workbooks + self.collections], ["region of example-workspace"] * 3)

    def test_collection_rule_takes_only_this_servers_events(self):
        about = self.collections[0]["properties"]
        self.assertEqual(sorted(about), ["dataFlows", "dataSources", "description", "destinations"])
        self.assertEqual(about["dataSources"], {"windowsEventLogs": [{
            "name": "bpftpserver", "streams": ["Microsoft-Event"], "xPathQueries": ["Application!*[System[Provider[@Name='BulletProof FTP Server']]]"]}]})
        self.assertEqual(about["dataFlows"], [{"streams": ["Microsoft-Event"], "destinations": ["workspace"]}])
        self.assertIn(about["dataSources"]["windowsEventLogs"][0]["xPathQueries"][0], (SENTINEL / "parsers" / "README.md").read_text(encoding="utf-8"))

    def test_each_workspace_has_its_own_collection_rule_and_workbook(self):
        """Otherwise a deployment to a second workspace in the group would take over what the first one uses."""
        def names(workspace):
            """The workbook, the two collection rules and the nested deployment."""
            return [r["name"] for r in deployed(workspace=workspace, logShipping=True)[-3:] + evaluate({**TEMPLATE, "outputs": {}}, {"workspace": workspace})[0][-1:]]
        self.assertEqual(names("example-workspace")[1], "bpftpserver-events-example-workspace")
        self.assertEqual(names("w" * 45)[1], "bpftpserver-events-" + "w" * 45)
        # A name can have 64 characters, so the long names of workspaces must differ in what is left of them.
        # Azure takes only 30 for a rule with an address of its own, and only letters, digits and "-".
        for start in ("workspace", "w" * 44, "w" * 45, "w" * 62):
            for first, second, most in zip(names(start + "1"), names(start + "2"), (64, 64, 30, 64)):
                self.assertNotEqual(first, second)
                self.assertLessEqual(len(first), most, first)
                self.assertRegex(first, "^[A-Za-z0-9][A-Za-z0-9-]+[A-Za-z0-9]$")

    def test_functions(self):
        sources = {"BPFTPEvents": ("", (SENTINEL / "parsers" / "BPFTPEvents.kql").read_text(encoding="utf-8"))}
        for path in (SENTINEL / "parsers").glob("*.yaml"):
            parser = yaml.safe_load(path.read_text(encoding="utf-8"))
            schema = parser["Normalization"]["Schema"]
            sources[path.stem] = (PARAMETERS[schema] if path.stem.startswith("vim") else "disabled:bool=false,pack:bool=false", parser["ParserQuery"])
        self.assertEqual(len(sources), 9)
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
        rules = [r for r in deployed(workingTimeZone="Etc/UTC", enableRules=False) if r["type"] == RULE]
        self.assertEqual([r["properties"]["enabled"] for r in rules], [False] * 11)

    def test_without_a_time_zone_the_rule_about_working_hours_is_left_alone(self):
        """It must not be in the deployment at all. Installed switched off, it would switch off the rule of a customer who has one."""
        for given in ({}, {"workingTimeZone": "  "}, {"workingTimeZone": "''"}):
            rules = [r["name"] for r in deployed(**given) if r["type"] == RULE]
            self.assertEqual({r["name"] for r in self.rules} - set(rules), {build_azuredeploy.HOURS_RULE}, given)
            self.assertEqual(len(rules), 10)

    def test_working_hours(self):
        def first_lines(**given):
            rule = next(r for r in deployed(**given) if r["name"] == build_azuredeploy.HOURS_RULE)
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

    # --- For a server that sends its log itself, without an agent ---

    def test_log_shipping_is_only_for_those_who_ask(self):
        """Its table needs a role that nothing else here needs."""
        without, outputs = deploy(workingTimeZone="Etc/UTC")
        self.assertEqual([r for r in self.resources if r in without], without)
        self.assertEqual([r["name"] for r in self.resources if r not in without], [
            "example-workspace/BPFTPServer_CL",
            *("example-workspace/%s%sBuiltBPBulletProofFTPServerLogShipping" % pair for pair in itertools.product(("ASim", "vim"), ("Authentication", "FileEvent"))),
            self.collections[1]["name"]])
        self.assertEqual(outputs, {})

    def test_the_table_has_a_column_for_every_field(self):
        (table,), rule = self.tables, self.collections[1]
        about = table["properties"]["schema"]
        self.assertEqual(table["name"].split("/")[1], about["name"])
        columns = {c["name"]: c["type"] for c in about["columns"]}
        self.assertEqual(len(columns), len(about["columns"]))
        # The server's JSON Lines log, and the two fields that it adds for a collector.
        lines = [json.loads(line) for name in ("basic-lines", "detection-traffic")
                 for line in (ROOT / "samples" / "json-log" / (name + ".jsonl")).read_text(encoding="utf-8").splitlines()]
        self.assertGreater(len(lines), 100)
        kinds = {"string": str, "int": int, "long": int, "boolean": bool, "dynamic": dict, "dateTime": str}
        self.assertEqual(set().union(*lines) | {"computer", "record_id"}, set(build_azuredeploy.RECORD_FIELDS))
        for line in lines:
            for name, value in line.items():
                self.assertIs(type(value), kinds[columns["event_time" if name == "time" else name]], name)
        for name, kind in columns.items():
            # Microsoft's rules for a name. "time" is not in its documentation, but Azure refuses it.
            self.assertRegex(name, "^[A-Za-z][A-Za-z0-9_]{0,44}$")
            self.assertNotIn(name.lower(), ("_resourceid", "id", "_subscriptionid", "tenantid", "type", "uniqueid", "title", "time"))
        # What the server sends. The table's API and the one of the rule write the type of a time in two ways.
        (stream,) = rule["properties"]["streamDeclarations"].values()
        sent = {c["name"]: c["type"].replace("datetime", "dateTime") for c in stream["columns"]}
        self.assertEqual({"TimeGenerated": "dateTime", "event_time": sent.pop("time"), **sent}, columns)

    def test_the_rule_for_log_shipping(self):
        rule = self.collections[1]
        self.assertEqual((rule["kind"], list(rule["properties"]["streamDeclarations"])), ("Direct", ["Custom-BPFTPServer"]))
        (flow,) = rule["properties"]["dataFlows"]
        query = flow["transformKql"]
        self.assertEqual(flow, {"streams": ["Custom-BPFTPServer"], "destinations": ["workspace"], "outputStream": "Custom-BPFTPServer_CL", "transformKql": query})
        # What the rule does with two records: one is a line of the log that has no event ID.
        names = [c["name"] for c in rule["properties"]["streamDeclarations"]["Custom-BPFTPServer"]["columns"]]
        rows = [{**dict.fromkeys(names, ""), "time": dt.datetime(2026, 12, 22, 9, number), "event_id": number} for number in (0, 7)]
        found = Workspace({"source": Table(names, rows)}).query(query)
        self.assertEqual(sorted(found.columns), sorted(c["name"] for c in self.tables[0]["properties"]["schema"]["columns"]))
        self.assertEqual([(r["event_id"], r["TimeGenerated"], r["event_time"]) for r in found.rows], [(7, rows[1]["time"], rows[1]["time"])])

    def test_the_outputs_are_what_the_server_asks_for(self):
        name = self.collections[1]["name"]
        self.assertEqual(self.outputs, {"ingestionAddress": "address of " + name, "dataCollectionRuleId": "ID of " + name, "dataCollectionRuleName": name,
                                        "tenantId": "ID of the tenant", "streamName": "Custom-BPFTPServer"})
        guide = (SENTINEL / "DEPLOY.md").read_text(encoding="utf-8")
        for name in self.outputs:
            self.assertIn("| `%s` |" % name, guide)


if __name__ == "__main__":
    unittest.main()
