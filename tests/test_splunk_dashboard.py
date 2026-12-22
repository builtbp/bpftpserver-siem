"""Check the add-on's dashboard without Splunk: its parts fit together, and it uses only what the add-on defines.

tests/recipe/splunk.py runs its searches in Splunk and compares the rows.
"""

import configparser
import json
import pathlib
import re
import unittest
import xml.etree.ElementTree as ET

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
