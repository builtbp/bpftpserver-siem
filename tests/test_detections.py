"""Run the Sigma rules' logic against the synthetic detection traffic.

A small evaluator reads each rule's EventID selection and filters and, for correlation
rules, its group-by fields, time span and threshold, then applies them to the
events in samples/eventlog/detection-traffic.xml. Time windows are fixed
buckets, the same as the Splunk "bin _time span=..." and the ES|QL
date_trunc() that sigma-cli generates. The events' fields come from the Splunk
add-on's extraction patterns, so this also checks that the two agree.

This is not a SIEM test: it checks the rules' intent and thresholds. The
generated queries still need the lab run.

Needs PyYAML. Run: python3 -m unittest discover -s tests
"""

import datetime as dt
import pathlib
import re
import unittest
from collections import defaultdict

import yaml

from test_splunk_extractions import events, fields, load_extracts

ROOT = pathlib.Path(__file__).resolve().parent.parent
RULES = ROOT / "sigma" / "rules"
GENERATED = {"splunk": ROOT / "splunk" / "searches" / "detections.spl",
             "esql": ROOT / "elastic" / "esql" / "detections.esql",
             "json-log": ROOT / "elastic" / "json-log" / "detections.esql"}

# Sigma field -> extracted positional field, per the server's event contract.
POSITION = {"User": "bpftp_p1", "ClientIP": "bpftp_p2", "SessionID": "bpftp_p3",
            "Path": "bpftp_p4", "Detail": "bpftp_p5", "Protocol": "bpftp_p6", "Method": "bpftp_p7"}


def load_rules():
    base, corr = {}, []
    for path in sorted(RULES.glob("*.yml")):
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if "correlation" in doc:
                corr.append(doc)
            else:
                detection = doc["detection"]
                ids = detection["selection"]["EventID"]
                ids = ids if isinstance(ids, list) else [ids]
                filters = [name for name in detection if name.startswith("filter_")]
                assert detection["condition"] == " and not ".join(["selection"] + filters), path.name
                base[doc.get("name") or doc["title"]] = {"title": doc["title"], "ids": {str(i) for i in ids},
                                                         "filters": [detection[name] for name in filters], "file": path.name}
    return base, corr


def matches(rule, f):
    """True when a rule selects an event and none of its filters leaves it out."""
    def left_out(conditions):
        found = []
        for key, wanted in conditions.items():
            name, _, how = key.partition("|")
            # The events about log outputs (8002 to 8005) have values of their own, and the text comes first.
            about_output = f.get("bpftp_event_id") in ("8002", "8003", "8004", "8005")
            assert not about_output or name == "Detail", key
            value = f.get("bpftp_p1" if about_output else POSITION[name], "")
            assert how in ("", "contains"), key
            found.append(wanted in value if how else wanted == value)
        return all(found)
    return f.get("bpftp_event_id") in rule["ids"] and not any(left_out(c) for c in rule["filters"])


def parse_span(s):
    m = re.fullmatch(r"(\d+)([smhd])", s)
    n, unit = int(m.group(1)), m.group(2)
    return dt.timedelta(**{{"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}[unit]: n})


def event_time(ev):
    ts = re.search(r"SystemTime='([^']+)'", ev).group(1)
    return dt.datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)


def counted(f, field):
    """The value that a rule counts by. A failed login has the name as the client typed it, so the pipelines make it lower case."""
    value = f.get(POSITION[field], "")
    return value.lower() if field == "User" and f.get("bpftp_event_id") == "2003" else value


def fired(corr, base, evs):
    """Return the set of group-by keys for which a correlation rule fires."""
    span = parse_span(corr["correlation"]["timespan"])
    ctype = corr["correlation"]["type"]
    group_by = corr["correlation"].get("group-by", [])
    cond = corr["correlation"]["condition"]
    rules = [base[r] for r in corr["correlation"]["rules"]]
    buckets = defaultdict(list)
    epoch = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
    for t, f in evs:
        if not any(matches(rule, f) for rule in rules):
            continue
        bucket = (t - epoch) // span
        key = tuple(counted(f, g) for g in group_by)
        buckets[(bucket, key)].append(f)
    hits = set()
    for (_, key), fs in buckets.items():
        if ctype == "event_count":
            n = len(fs)
        elif ctype == "value_count":
            n = len({counted(f, cond["field"]) for f in fs})
        else:
            raise AssertionError("unsupported correlation type " + ctype)
        if n >= cond["gte"]:
            hits.add(key)
    return hits


class Detections(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pats = load_extracts()
        cls.evs = [(event_time(e), fields(pats, e)) for e in events("detection-traffic.xml")]
        cls.base, cls.corr = load_rules()
        cls.by_title = {c["title"]: c for c in cls.corr}

    def hits(self, title):
        return fired(self.by_title[title], self.base, self.evs)

    def test_rule_files_load(self):
        self.assertEqual(len(self.corr), 4)
        self.assertGreaterEqual(len(self.base), 6)

    def test_brute_force_fires_only_on_the_attack(self):
        self.assertEqual(self.hits("BulletProof FTP Server Brute Force Against One Account"),
                         {("203.0.113.50", "admin")})

    def test_password_spray_fires_only_on_the_attack(self):
        self.assertEqual(self.hits("BulletProof FTP Server Password Spray"), {("203.0.113.51",)})

    def test_mass_download_fires(self):
        self.assertEqual(self.hits("BulletProof FTP Server Mass Download by One User"), {("svc-export",)})

    def test_mass_delete_fires(self):
        self.assertEqual(self.hits("BulletProof FTP Server Mass Delete by One User"), {("temp-contractor",)})

    def test_normal_failed_logins_stay_quiet(self):
        # alice's three failed logins from different addresses fire nothing.
        for title in ("BulletProof FTP Server Brute Force Against One Account",
                      "BulletProof FTP Server Password Spray"):
            for key in self.hits(title):
                self.assertNotIn("alice", key)
                self.assertFalse(any(k.startswith("198.51.100.3") for k in key))

    def test_brute_force_needs_the_threshold(self):
        # Drop six of the fifteen attack events: 9 is below the threshold of 10.
        trimmed, dropped = [], 0
        for t, f in self.evs:
            if f.get("bpftp_p1") == "admin" and dropped < 6:
                dropped += 1
                continue
            trimmed.append((t, f))
        rule = self.by_title["BulletProof FTP Server Brute Force Against One Account"]
        self.assertEqual(fired(rule, self.base, trimmed), set())

    def test_a_name_in_several_spellings_is_one_account(self):
        """No spelling alone reaches the threshold of the brute force. Four accounts in two spellings are no password spray."""
        guesses = [(t, f) for t, f in self.evs if f.get("bpftp_p2") == "203.0.113.50"]
        for names, expected in ((("admin", "Admin", "ADMIN"), {("203.0.113.50", "admin")}),
                                (("dave", "Dave", "erin", "Erin", "frank", "Frank", "grace", "Grace"), set())):
            typed = [(t, {**f, "bpftp_p1": names[i % len(names)]}) for i, (t, f) in enumerate(guesses)]
            found = [fired(rule, self.base, typed) for rule in self.corr]
            self.assertEqual(set().union(*found), expected)

    def test_the_queries_count_failed_logins_in_lower_case(self):
        for target, step in (("splunk", "| eval bpftp_user=lower(bpftp_user)\n| bin "),
                             ("esql", "| eval winlog.event_data.User=to_lower(winlog.event_data.User)\n| eval timebucket="),
                             ("json-log", "| eval user.name=to_lower(user.name)\n| eval timebucket=")):
            self.assertEqual(generated_section(target, "bpftp_credential_attacks.yml").count(step), 2, target)

    def test_a_changed_rule_counts_in_lower_case_too(self):
        """Without the filter for SSH keys, the Event ID is the last word of its line."""
        for pipeline, query, step in (
                ("splunk-bpftpserver.yml", 'eventtype="bpftp_events" bpftp_event_id=2003\n\n| bin _time span=5m',
                 "\n| eval bpftp_user=lower(bpftp_user)\n"),
                ("elastic-winlogbeat-bpftpserver.yml", 'from * | where winlog.event_id=="2003"\n| eval timebucket=date_trunc(5minutes, @timestamp)',
                 "\n| eval winlog.event_data.User=to_lower(winlog.event_data.User)\n"),
                ("elastic-json-bpftpserver.yml", 'from * | where event.code=="2003"\n| eval timebucket=date_trunc(5minutes, @timestamp)',
                 "\n| eval user.name=to_lower(user.name)\n")):
            steps = yaml.safe_load((ROOT / "sigma/pipelines" / pipeline).read_text(encoding="utf-8"))["postprocessing"]
            for number, count in ("2003", 1), ("2002", 0):  # after a login that worked, the event has the account's own name
                changed = query.replace("2003", number)
                for item in steps:
                    changed = re.sub(item["pattern"], item["replacement"], changed)
                self.assertEqual(changed.count(step), count, (pipeline, number))


def generated_section(target, rule_file):
    """The generated query lines that follow a rule file's heading comment."""
    lines, out, inside = GENERATED[target].read_text(encoding="utf-8").splitlines(), [], False
    for line in lines:
        if line.startswith(("```", "//")):
            inside = ("(rules/%s)" % rule_file) in line
            continue
        if inside and line.strip():
            out.append(line)
    return "\n".join(out)


class StandaloneDetections(unittest.TestCase):
    """Rules that fire on a single event: 4015 address banned, 5002 limited mode,
    6001/6002 FTPS or SFTP errors, 8002/8003/8005 log output stopped, lost lines, or had some refused."""

    @classmethod
    def setUpClass(cls):
        pats = load_extracts()
        cls.evs = [fields(pats, e) for e in events("basic-events.xml")]
        base, corr = load_rules()
        used = {r for c in corr for r in c["correlation"]["rules"]}
        cls.rules = {k: v for k, v in base.items() if k not in used}

    def test_the_four_standalone_rules(self):
        self.assertEqual(sorted(tuple(sorted(r["ids"])) for r in self.rules.values()),
                         [("4015",), ("5002",), ("6001", "6002"), ("8002", "8003", "8005")])

    def test_each_event_id_matches_a_sample(self):
        seen = {f.get("bpftp_event_id") for f in self.evs}
        for rule in self.rules.values():
            for event_id in rule["ids"]:
                self.assertIn(event_id, seen, "%s: no sample event %s" % (rule["title"], event_id))

    def test_unrelated_samples_do_not_match(self):
        for rule in self.rules.values():
            hits = [f["bpftp_event_id"] for f in self.evs if matches(rule, f)]
            # The sample 8003 says that nothing was lost.
            self.assertEqual(sorted(hits), sorted(rule["ids"] - {"8003"}), rule["title"])

    def test_an_output_that_works_again(self):
        """An outage of less than a minute gives no 8002. The 8003 after it is the only sign that lines are missing."""
        rule = self.rules["BulletProof FTP Server Log Output Stopped"]
        (sample,) = [f for f in self.evs if f.get("bpftp_event_id") == "8003"]
        for text, expected in (("No record was lost.", False), ("1 record was lost.", True), ("12 records were lost.", True)):
            again = {**sample, "bpftp_p1": "JSON log works again. It had stopped at 2026-11-29 14:02:39 for 20 seconds. " + text}
            self.assertEqual(matches(rule, again), expected, text)

    def test_generated_queries_select_the_rule_ids(self):
        for rule in self.rules.values():
            spl = generated_section("splunk", rule["file"])
            esql = generated_section("esql", rule["file"])
            self.assertIn('eventtype="bpftp_events"', spl)
            self.assertIn('winlog.provider_name=="BulletProof FTP Server"', esql)
            for event_id in rule["ids"]:
                self.assertRegex(spl, r"bpftp_event_id(=| IN \().*\b%s\b" % event_id)
                self.assertIn('"%s"' % event_id, esql)
            self.assertNotIn("stats", spl)
            self.assertNotIn("stats", esql)


if __name__ == "__main__":
    unittest.main()
