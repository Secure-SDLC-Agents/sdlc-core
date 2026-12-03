import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import check_catalog  # noqa: E402

CORE = "schema: sdlc-catalog/v1\ndomain: CORE\nversion: 0.1.0\ncontrols:\n  - id: CORE-001\n    title: t\n  - id: CORE-002\n    title: t\n"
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

    def test_wrong_prefix_fails(self):
        text = CORE.replace("CORE-002", "APPSEC-002")
        _, problems = self.run_check({"core.yaml": text}, DOC.replace("CORE-002", "APPSEC-002"))
        self.assertTrue(any("does not match domain" in p for p in problems))

    def test_duplicate_id_across_files_fails(self):
        _, problems = self.run_check({"core.yaml": CORE, "more.yaml": CORE})
        self.assertTrue(any("defined in both" in p for p in problems))

    def test_undocumented_control_fails(self):
        _, problems = self.run_check({"core.yaml": CORE}, "| CORE-001 | t |\n")
        self.assertEqual(problems, ["CORE-002 is in the catalog but not in CONTROLS.md"])

    def test_documented_control_missing_from_catalog_fails(self):
        _, problems = self.run_check({"core.yaml": CORE}, DOC + "| CORE-003 | t |\n")
        self.assertEqual(problems, ["CORE-003 is in CONTROLS.md but not in the catalog"])


class RepositoryTest(unittest.TestCase):
    """The real catalog and docs/CONTROLS.md in this repository must agree."""

    def test_repository_catalog_is_consistent(self):
        root = Path(__file__).resolve().parents[2]
        ids, problems = check_catalog.check(root / "catalog", root / "docs" / "CONTROLS.md")
        self.assertEqual(problems, [])
        self.assertGreater(len(ids), 0)


if __name__ == "__main__":
    unittest.main()
