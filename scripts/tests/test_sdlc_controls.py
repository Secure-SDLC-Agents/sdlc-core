import contextlib
import copy
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sdlc_fixtures import PROFILE, PROFILE_YAML, STATE_YAML, write_project

import sdlc_controls  # noqa: E402  (scripts/ is on sys.path via sdlc_fixtures)
from sdlc_files import CATALOG_JSON, load_catalog  # noqa: E402

BIN = Path(__file__).resolve().parents[2] / "bin" / "sdlc-controls"


def control(control_id, phase="implementation", level="baseline", applies_when=None):
    data = {"id": control_id, "title": "t", "phase": phase, "level": level, "refs": ["SSDF:PO.1"], "verified_by": {"tools": ["x"]}}
    if applies_when is not None:
        data["applies_when"] = applies_when
    return data


def catalog(*controls):
    return {"catalogs": [{"schema": "sdlc-catalog/v1", "domain": "CORE", "version": "0.1.0", "controls": list(controls)}]}


class ScopeTest(unittest.TestCase):
    def scopes(self, profile, phase, *controls):
        result = sdlc_controls.list_controls(catalog(*controls), profile, phase)
        return {item["id"]: (item["scope"], item["reason"]) for item in result["controls"]}, result

    def test_phases_accumulate(self):
        scopes, result = self.scopes(
            PROFILE, "design",
            control("CORE-001", phase="inception"), control("CORE-002", phase="design"), control("CORE-003", phase="build"),
        )
        self.assertEqual(scopes["CORE-001"][0], "in-scope")
        self.assertEqual(scopes["CORE-002"][0], "in-scope")
        self.assertEqual(scopes["CORE-003"], ("upcoming", "applies from the build phase"))
        self.assertEqual(result["summary"], {"in-scope": 2, "upcoming": 1, "not-applicable": 0})

    def test_core_005_is_in_scope_at_every_phase(self):
        for phase in ("inception", "design", "operate"):
            with self.subTest(phase=phase):
                scopes, _ = self.scopes(PROFILE, phase, control("CORE-005", phase="implementation"))
                self.assertEqual(scopes["CORE-005"], ("in-scope", "evaluated at every gate"))

    def test_assurance_level(self):
        cases = {"baseline": ("in-scope", "not-applicable", "not-applicable"),
                 "standard": ("in-scope", "in-scope", "not-applicable"),
                 "high": ("in-scope", "in-scope", "in-scope")}
        for level, expected in cases.items():
            with self.subTest(level=level):
                profile = dict(PROFILE, assurance_level=level)
                scopes, _ = self.scopes(
                    profile, "operate",
                    control("CORE-001", level="baseline"), control("CORE-002", level="standard"), control("CORE-003", level="high"),
                )
                self.assertEqual(tuple(scopes[f"CORE-00{i}"][0] for i in (1, 2, 3)), expected)
        scopes, _ = self.scopes(dict(PROFILE, assurance_level="baseline"), "operate", control("CORE-003", level="high"))
        self.assertEqual(scopes["CORE-003"][1], "needs assurance level 'high' or higher")

    def test_applies_when(self):
        scopes, _ = self.scopes(
            PROFILE, "operate",
            control("CORE-001", applies_when='stack.language == "typescript"'),
            control("CORE-002", applies_when='stack.language == "python"'),
            control("CORE-003", applies_when='"api" in app.type and data.pii'),
            control("CORE-004", applies_when=""),
        )
        self.assertEqual(scopes["CORE-001"][0], "in-scope")
        self.assertEqual(scopes["CORE-002"], ("not-applicable", 'applies_when is false: stack.language == "python"'))
        self.assertEqual(scopes["CORE-003"][0], "in-scope")
        self.assertEqual(scopes["CORE-004"][0], "in-scope")

    def test_broken_applies_when_fails_closed(self):
        # Unknown fields would read as null and make this silently false.
        scopes, result = self.scopes(PROFILE, "operate", control("CORE-001", applies_when="app.type includes api or web"))
        self.assertEqual(scopes["CORE-001"][0], "in-scope")
        self.assertIn("CORE-001: applies_when is invalid (unknown profile field 'api'", result["warnings"][0])
        scopes, result = self.scopes(PROFILE, "operate", control("CORE-002", applies_when="data.pii and"))
        self.assertEqual(scopes["CORE-002"][0], "in-scope")
        self.assertIn("ends too early", result["warnings"][0])

    def test_repository_catalog(self):
        result = sdlc_controls.list_controls(load_catalog(CATALOG_JSON), PROFILE, "implementation")
        scopes = {item["id"]: item["scope"] for item in result["controls"]}
        self.assertEqual(scopes["TEST-001"], "in-scope")  # the profile is TypeScript
        self.assertEqual(scopes["CICD-001"], "upcoming")
        python = copy.deepcopy(PROFILE)
        python["stack"]["language"] = "python"
        result = sdlc_controls.list_controls(load_catalog(CATALOG_JSON), python, "implementation")
        self.assertEqual({item["id"]: item["scope"] for item in result["controls"]}["TEST-001"], "not-applicable")
        self.assertEqual(result["warnings"], [])


class MainTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.project = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_main(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = sdlc_controls.main(["--project", str(self.project), *args])
        return code, json.loads(out.getvalue())

    def test_not_linked(self):
        code, result = self.run_main()
        self.assertEqual((code, result["linked"]), (2, False))

    def test_phase_sources(self):
        write_project(self.project)
        code, result = self.run_main()
        self.assertEqual((code, result["phase"], result["phase_source"]), (0, "design", "state"))
        code, result = self.run_main("--phase", "build")
        self.assertEqual((result["phase"], result["phase_source"]), ("build", "argument"))
        (self.project / ".sdlc" / "state.yaml").unlink()
        code, result = self.run_main()
        self.assertEqual((code, result["phase"], result["phase_source"]), (0, "inception", "default"))

    def test_invalid_profile_or_state(self):
        write_project(self.project, profile=PROFILE_YAML.replace("assurance_level: standard", "assurance_level: extreme"))
        code, result = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("/assurance_level", result["errors"][0])
        write_project(self.project, profile=PROFILE_YAML, state=STATE_YAML.replace("current_phase: design", "current_phase: planning"))
        code, result = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("/current_phase", result["errors"][0])

    def test_broken_catalog(self):
        write_project(self.project)
        bad = self.project / "catalog.json"
        bad.write_text(json.dumps(catalog(dict(control("CORE-001"), level="extreme"))), encoding="utf-8")
        code, result = self.run_main("--catalog", str(bad))
        self.assertEqual(code, 1)
        self.assertIn("is invalid", result["errors"][0])

    def test_bin_wrapper(self):
        write_project(self.project)
        result = subprocess.run([sys.executable, str(BIN), "--phase", "operate"], cwd=self.project,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(output["app"], "notes-app")
        self.assertEqual(output["summary"]["upcoming"], 0)


if __name__ == "__main__":
    unittest.main()
