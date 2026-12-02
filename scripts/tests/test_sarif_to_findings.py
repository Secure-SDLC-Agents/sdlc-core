"""Tests for sarif_to_findings.py. Run: python3 -m unittest discover -s scripts/tests"""
from __future__ import annotations

import io
import json
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import sarif_to_findings as s2f  # noqa: E402

FIXTURE = HERE / "fixtures" / "sample.sarif"
ID_RE = re.compile(r"^[A-Z][A-Z0-9]*-F-[0-9a-f]{12}$")


def load_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


class ConvertTests(unittest.TestCase):
    def setUp(self) -> None:
        self.findings = s2f.merge(
            s2f.convert(
                load_fixture(),
                "APPSEC",
                {"javascript.express.*": "APPSEC-012"},
                base_dir=Path("/workspace/app"),
                today="2026-12-02",
            )
        )
        self.by_rule = {f["source"]["rule_id"]: f for f in self.findings}

    def test_duplicates_and_suppressed_results_are_dropped(self) -> None:
        self.assertEqual(len(self.findings), 3)

    def test_security_severity_score_wins_over_level(self) -> None:
        self.assertEqual(self.by_rule["javascript.express.security.audit.express-sqli"]["severity"], "high")

    def test_rule_default_level_is_used_when_result_has_none(self) -> None:
        self.assertEqual(self.by_rule["generic.style.todo"]["severity"], "low")

    def test_missing_level_defaults_to_warning(self) -> None:
        self.assertEqual(self.by_rule["generic-api-key"]["severity"], "medium")

    def test_snippets_never_leak(self) -> None:
        dumped = json.dumps(self.findings)
        self.assertNotIn("FAKE-SNIPPET-VALUE-MUST-NOT-LEAK", dumped)
        self.assertNotIn("SELECT * FROM users", dumped)

    def test_ids_are_stable_fingerprints(self) -> None:
        for finding in self.findings:
            self.assertRegex(finding["id"], ID_RE)
        again = s2f.merge(s2f.convert(load_fixture(), "APPSEC", base_dir=Path("/workspace/app")))
        self.assertEqual([f["id"] for f in again], [f["id"] for f in self.findings])

    def test_paths_are_relative_and_normalised(self) -> None:
        self.assertEqual(self.by_rule["generic-api-key"]["location"]["path"], "config/settings.ts")
        self.assertEqual(self.by_rule["generic.style.todo"]["location"]["path"], "src/app.ts")
        sqli = self.by_rule["javascript.express.security.audit.express-sqli"]["location"]
        self.assertEqual(sqli, {"path": "src/routes/users.ts", "line": 42, "end_line": 44})

    def test_cwe_help_uri_and_control_mapping(self) -> None:
        sqli = self.by_rule["javascript.express.security.audit.express-sqli"]
        self.assertIn("CWE-89", sqli["references"])
        self.assertIn("https://example.invalid/rules/express-sqli", sqli["references"])
        self.assertEqual(sqli["control"], "APPSEC-012")
        self.assertNotIn("control", self.by_rule["generic-api-key"])

    def test_confidence_and_tool_version(self) -> None:
        sqli = self.by_rule["javascript.express.security.audit.express-sqli"]
        self.assertEqual(sqli["confidence"], "high")
        self.assertEqual(sqli["source"]["version"], "1.99.0")
        self.assertEqual(self.by_rule["generic-api-key"]["confidence"], "medium")

    def test_sorted_by_severity(self) -> None:
        order = [s2f.SEVERITY_ORDER.index(f["severity"]) for f in self.findings]
        self.assertEqual(order, sorted(order))

    def test_rejects_non_sarif(self) -> None:
        with self.assertRaises(s2f.InputError):
            s2f.convert({"hello": "world"}, "APPSEC")

    def test_severity_bands(self) -> None:
        self.assertEqual(s2f.severity_from_score(9.0), "critical")
        self.assertEqual(s2f.severity_from_score(7.0), "high")
        self.assertEqual(s2f.severity_from_score(4.0), "medium")
        self.assertEqual(s2f.severity_from_score(0.1), "low")
        self.assertEqual(s2f.severity_from_score(0.0), "info")


class CliTests(unittest.TestCase):
    def run_cli(self, *args: str) -> tuple:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = s2f.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_document_shape(self) -> None:
        code, out, _ = self.run_cli("--domain", "APPSEC", "--producer", "appsec", str(FIXTURE))
        self.assertEqual(code, 0)
        doc = json.loads(out)
        self.assertEqual(doc["schema"], "sdlc-findings/v1")
        self.assertEqual(doc["producer"]["name"], "appsec")
        self.assertRegex(doc["generated_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(len(doc["findings"]), 3)

    def test_fail_on_threshold(self) -> None:
        self.assertEqual(self.run_cli("--domain", "APPSEC", "--fail-on", "high", str(FIXTURE))[0], 1)
        self.assertEqual(self.run_cli("--domain", "APPSEC", "--fail-on", "critical", str(FIXTURE))[0], 0)

    def test_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "nested" / "appsec.json"
            code, out, _ = self.run_cli("--domain", "APPSEC", "--output", str(target), str(FIXTURE))
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            self.assertEqual(json.loads(target.read_text())["schema"], "sdlc-findings/v1")

    def test_bad_inputs_exit_2(self) -> None:
        self.assertEqual(self.run_cli("--domain", "appsec", str(FIXTURE))[0], 2)
        self.assertEqual(self.run_cli("--domain", "APPSEC", "/nonexistent/report.sarif")[0], 2)
        with tempfile.TemporaryDirectory() as tmp:
            bad_map = Path(tmp) / "map.json"
            bad_map.write_text(json.dumps({"rules": {"*": "NOT-A-CONTROL"}}))
            code, _, err = self.run_cli("--domain", "APPSEC", "--control-map", str(bad_map), str(FIXTURE))
            self.assertEqual(code, 2)
            self.assertIn("invalid control id", err)


if __name__ == "__main__":
    unittest.main()
