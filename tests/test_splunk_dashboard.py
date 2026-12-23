"""Check the add-on's dashboard without Splunk: its parts fit together, and it uses only what the add-on defines.

tests/recipe/splunk.py runs its searches in Splunk and compares the rows.
"""

import configparser
import json
import pathlib
import re
import unittest
import xml.etree.ElementTree as ET

import spl_eval

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT = ROOT / "splunk" / "TA-bpftpserver" / "default"


class DashboardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.view = ET.parse(DEFAULT / "data" / "ui" / "views" / "bpftpserver.xml").getroot()
        cls.board = json.loads(cls.view.findtext("definition"))
        cls.panels = cls.board["visualizations"].values()
        cls.queries = {name: source["options"]["query"] for name, source in cls.board["dataSources"].items()}

    def query(self, panel):
        return self.queries[panel["dataSources"]["primary"]]

    def test_view_and_definition_have_the_same_name(self):
        self.assertEqual([self.view.findtext("label"), self.view.findtext("description")],
                         [self.board["title"], self.board["description"]])

    def test_every_panel_is_shown_and_every_search_is_used(self):
        self.assertCountEqual([block["item"] for block in self.board["layout"]["structure"]], self.board["visualizations"])
        self.assertEqual({panel["dataSources"]["primary"] for panel in self.panels}, set(self.queries))

    def test_searches_use_the_event_types_and_fields_of_the_add_on(self):
        event_types = configparser.ConfigParser(interpolation=None)
        event_types.read(DEFAULT / "eventtypes.conf", encoding="utf-8")
        readme = (ROOT / "splunk" / "README.md").read_text(encoding="utf-8")
        known = set(event_types.sections()) | set(re.findall(r"`(bpftp_\w+)`", readme.split("\n## Fields\n")[1]))
        for name, query in self.queries.items():
            with self.subTest(name):
                # Only the event type names the index, so a customer with another index changes one place.
                self.assertRegex(query, r"^eventtype=bpftp_(?!.*index=)")
                self.assertLessEqual(set(re.findall(r"\bbpftp_\w+", query)), known)

    def test_tiles_show_a_column_of_their_search(self):
        tiles = [panel for panel in self.panels if panel["type"] == "splunk.singlevalue"]
        self.assertEqual(len(tiles), 5)
        for panel in tiles:
            self.assertIn("seriesByName('%s')" % panel["title"], panel["options"]["majorValue"])
            self.assertIn('as "%s"' % panel["title"], self.query(panel))

    def test_only_a_refused_ssh_key_is_no_failed_login(self):
        searches = [self.queries["ds_" + name] for name in ("tiles", "logins", "addresses", "spray")]
        for query in searches[:2]:
            condition = re.search(r'count\(eval\(((?:(?!eval).)*)\)\) as "Failed logins"', query).group(1)
            tree = spl_eval.Parser(condition).tree
            for event_id, method, counts in ("2003", "password", True), ("2003", None, True), ("2003", "publickey", False), ("2002", None, False):
                self.assertEqual(spl_eval.evaluate(tree, {"bpftp_event_id": event_id, "bpftp_auth_method": method}), counts, query)
        for query in searches[2:]:
            self.assertRegex(query, r'^eventtype=bpftp_events bpftp_event_id=2003 NOT bpftp_auth_method="publickey" \|')
        # What the chart leaves out before it counts would be missing from the logins too.
        self.assertRegex(searches[1], r"^eventtype=bpftp_events bpftp_event_id IN \(2002, 2003\) \|")

    def test_a_name_in_several_spellings_is_one_account(self):
        """A failed login has the name as the client typed it."""
        for name in "addresses", "spray":
            self.assertIn(" dc(eval(lower(bpftp_user))) as Accounts ", self.queries["ds_" + name])

    def test_tables_fill_their_panel(self):
        # Splunk stretches the columns over the whole panel only when exactly one of them has no width.
        for panel in self.panels:
            if panel["type"] == "splunk.table":
                with self.subTest(panel["title"]):
                    columns = [quoted or word for quoted, word in re.findall(r'"([^"]+)"|(\S+)', self.query(panel).rsplit("| table ", 1)[1])]
                    widths = {name for name, form in panel["options"]["columnFormat"].items() if "width" in form}
                    self.assertLessEqual(widths, set(columns))
                    self.assertEqual(len(set(columns) - widths), 1)


if __name__ == "__main__":
    unittest.main()
