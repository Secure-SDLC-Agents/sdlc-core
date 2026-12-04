import contextlib
import io
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import build_catalog  # noqa: E402

ROOT = SCRIPTS.parent


class BuildCatalogTest(unittest.TestCase):
    def test_repository_catalog_json_is_current(self):
        """CI runs build_catalog.py --check too; this keeps the local test run honest."""
        expected = build_catalog.render(build_catalog.build(ROOT / "catalog", ROOT / "schemas" / "catalog.schema.json"))
        self.assertEqual((ROOT / "catalog" / "catalog.json").read_text(encoding="utf-8"), expected)

    def test_check_and_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            catalog = Path(tmp)
            for path in (ROOT / "catalog").glob("*.yaml"):
                shutil.copy(path, catalog / path.name)
            args = ["--catalog", str(catalog)]
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(build_catalog.main(args + ["--check"]), 1)
                self.assertEqual(build_catalog.main(args), 0)
                self.assertEqual(build_catalog.main(args + ["--check"]), 0)
                core = catalog / "core.yaml"
                core.write_text(core.read_text(encoding="utf-8").replace("level: baseline", "level: extreme", 1), encoding="utf-8")
                self.assertEqual(build_catalog.main(args), 1)
                core.write_text("schema: sdlc-catalog/v1\ndomain: yes\n", encoding="utf-8")
                self.assertEqual(build_catalog.main(args), 1)
            self.assertIn("out of date", out.getvalue())
            self.assertIn('/controls/0/level: "extreme"', out.getvalue())

    def test_output_is_deterministic(self):
        first = build_catalog.render(build_catalog.build(ROOT / "catalog", ROOT / "schemas" / "catalog.schema.json"))
        second = build_catalog.render(build_catalog.build(ROOT / "catalog", ROOT / "schemas" / "catalog.schema.json"))
        self.assertEqual(first, second)
        self.assertTrue(first.endswith("}\n"))


if __name__ == "__main__":
    unittest.main()
