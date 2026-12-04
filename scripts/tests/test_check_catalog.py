import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import check_catalog  # noqa: E402

CONTROL = """  - id: {id}
    title: t
    phase: inception
    level: baseline
    refs: ["SSDF:PO.1"]
    verified_by:
      tools: [sdlc-validate]
"""
HEADER = "schema: sdlc-catalog/v1\ndomain: {domain}\nversion: 0.1.0\ncontrols:\n"
CORE = HEADER.format(domain="CORE") + CONTROL.format(id="CORE-001") + CONTROL.format(id="CORE-002")
DOC = "| ID | Title |\n|---|---|\n| CORE-001 | t |\n| CORE-002 | t |\n"


class CheckCatalogTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.catalog = self.root / "catalog"
        self.catalog.mkdir()
        self.doc = self.root / "CONTROLS.md"

    def tearDown(self):
        self.tmp.cleanup()

    def run_check(self, files, doc=DOC):
        for name, text in files.items():
            (self.catalog / name).write_text(text, encoding="utf-8")
        self.doc.write_text(doc, encoding="utf-8")
        return check_catalog.check(self.catalog, self.doc)

    def test_consistent_catalog_passes(self):
        ids, problems = self.run_check({"core.yaml": CORE})
        self.assertEqual(problems, [])
        self.assertEqual(set(ids), {"CORE-001", "CORE-002"})

    def test_quoted_ids_are_read(self):
        """The regex-based version missed IDs written as quoted strings."""
        ids, problems = self.run_check({"core.yaml": CORE.replace("id: CORE-002", 'id: "CORE-002"')})
        self.assertEqual(problems, [])
        self.assertIn("CORE-002", ids)

    def test_wrong_prefix_fails(self):
        text = CORE.replace("CORE-002", "APPSEC-002")
        _, problems = self.run_check({"core.yaml": text}, DOC.replace("CORE-002", "APPSEC-002"))
        self.assertTrue(any("does not match domain" in p for p in problems), problems)

    def test_duplicate_id_across_files_fails(self):
        _, problems = self.run_check({"core.yaml": CORE, "more.yaml": CORE})
        self.assertTrue(any("defined in both" in p for p in problems), problems)

    def test_undocumented_control_fails(self):
        _, problems = self.run_check({"core.yaml": CORE}, "| CORE-001 | t |\n")
        self.assertEqual(problems, ["CORE-002 is in the catalog but not in CONTROLS.md"])

    def test_documented_control_missing_from_catalog_fails(self):
        _, problems = self.run_check({"core.yaml": CORE}, DOC + "| CORE-003 | t |\n")
        self.assertEqual(problems, ["CORE-003 is in CONTROLS.md but not in the catalog"])

    def test_schema_errors_fail(self):
        _, problems = self.run_check({"core.yaml": CORE.replace("level: baseline", "level: extreme", 1)})
        self.assertTrue(any('core.yaml: /controls/0/level: "extreme" is not one of' in p for p in problems), problems)

    def test_yaml_outside_the_subset_fails(self):
        _, problems = self.run_check({"core.yaml": CORE.replace("title: t", "title: &a t", 1)})
        self.assertTrue(any(p.startswith("core.yaml: line 6:") for p in problems), problems)

    def test_applies_when_is_checked_against_the_profile_schema(self):
        cases = {
            'exposure == "internt"': '"internt" is not a possible value of exposure',
            "app.type includes api or web": "unknown profile field 'api'",
            "data.pii and": "the expression ends too early",
        }
        for expression, message in cases.items():
            with self.subTest(expression=expression):
                text = CORE.replace("    level: baseline\n", f"    level: baseline\n    applies_when: '{expression}'\n", 1)
                _, problems = self.run_check({"core.yaml": text})
                self.assertTrue(any(f"CORE-001 applies_when: {message}" in p for p in problems), problems)


class RepositoryTest(unittest.TestCase):
    """The real catalog and docs/CONTROLS.md in this repository must agree."""

    def test_repository_catalog_is_consistent(self):
        root = Path(__file__).resolve().parents[2]
        ids, problems = check_catalog.check(root / "catalog", root / "docs" / "CONTROLS.md")
        self.assertEqual(problems, [])
        self.assertGreater(len(ids), 0)


if __name__ == "__main__":
    unittest.main()
