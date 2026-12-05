import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from sdlc_fixtures import EXCEPTIONS_YAML, FINDINGS, PROFILE_YAML, STATE_YAML, TODAY, write_project

import sdlc_validate  # noqa: E402  (scripts/ is on sys.path via sdlc_fixtures)

BIN = Path(__file__).resolve().parents[2] / "bin" / "sdlc-validate"
CATALOG_IDS = {"APPSEC-030", "CORE-005"}


@contextlib.contextmanager
def working_directory(path):
    previous = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


def exception_yaml(**fields):
    item = {
        "id": "EXC-001", "target": "\n      control: APPSEC-030", "reason": "Tuning rules for the new framework.",
        "compensating_controls": "\n      - Manual review", "owner": "owner", "approved_by": "owner",
        "approved_on": "2026-12-01", "expires_on": "2027-02-15",
    }
    item.update(fields)
    lines = [f"    {key}: {value}" for key, value in item.items() if value is not None]
    return "schema: sdlc-exceptions/v1\nexceptions:\n  - " + "\n".join(lines)[4:] + "\n"


class ProjectTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.project = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def reports(self, **files):
        write_project(self.project, **files)
        return {report["file"]: report for report in sdlc_validate.validate_project(self.project, TODAY, CATALOG_IDS)}

    def test_valid_project(self):
        reports = self.reports(findings={"appsec.json": FINDINGS})
        self.assertEqual(set(reports), {".sdlc/profile.yaml", ".sdlc/state.yaml", ".sdlc/exceptions.yaml", ".sdlc/findings/appsec.json"})
        for report in reports.values():
            self.assertEqual((report["status"], report["errors"], report["warnings"]), ("valid", [], []), report["file"])

    def test_missing_files(self):
        reports = self.reports(state=None, exceptions=None)
        self.assertEqual(reports[".sdlc/state.yaml"]["status"], "missing")
        self.assertNotIn(".sdlc/exceptions.yaml", reports)

    def test_schema_errors(self):
        reports = self.reports(profile=PROFILE_YAML.replace("exposure: internet", "exposure: public"))
        report = reports[".sdlc/profile.yaml"]
        self.assertEqual(report["status"], "invalid")
        self.assertIn('/exposure: "public" is not one of', report["errors"][0])

    def test_yaml_outside_the_subset(self):
        reports = self.reports(state=STATE_YAML.replace("status: in-progress", "status: yes"))
        report = reports[".sdlc/state.yaml"]
        self.assertEqual(report["status"], "unreadable")
        self.assertIn("not in the supported YAML subset", report["errors"][0])
        self.assertIn("line 14", report["errors"][0])

    def test_exception_rules(self):
        cases = {
            "expires_on": ("2027-03-15", "errors", "lasts 104 days; the maximum is 90"),
            "approved_on": ("2027-03-01", "errors", "is before approved_on"),
            "target": ("\n      control: APPSEC-999", "errors", "target control APPSEC-999 is not in the catalog"),
            "compensating_controls": (None, "warnings", "no compensating controls"),
        }
        for field, (value, kind, message) in cases.items():
            with self.subTest(field=field):
                report = self.reports(exceptions=exception_yaml(**{field: value}))[".sdlc/exceptions.yaml"]
                self.assertTrue(any(message in text for text in report[kind]), report)
                self.assertEqual(report["status"], "invalid" if kind == "errors" else "valid")

    def test_exception_rules_shared_with_the_gate(self):
        report = self.reports(exceptions=exception_yaml(target="\n      control: CORE-005"))[".sdlc/exceptions.yaml"]
        self.assertIn("CORE-005 is one of the gate's own controls and cannot be accepted as a risk", report["errors"][0])
        report = self.reports(exceptions=exception_yaml(approved_on="2026-12-05", expires_on="2027-01-05"))[".sdlc/exceptions.yaml"]
        self.assertIn("approved_on 2026-12-05 is after today (2026-12-04)", report["errors"][0])
        self.assertEqual(report["status"], "invalid")

    def test_loaded_data_for_the_gate(self):
        loaded = {}
        write_project(self.project, findings={"appsec.json": FINDINGS, "broken.json": "{not json"})
        sdlc_validate.validate_project(self.project, TODAY, CATALOG_IDS, loaded)
        self.assertEqual(sorted(loaded), ["exceptions", "findings", "profile", "state"])
        self.assertEqual(loaded["findings"], [(".sdlc/findings/appsec.json", FINDINGS)])

    def test_expiry_warnings(self):
        expired = self.reports(exceptions=exception_yaml(approved_on="2026-10-01", expires_on="2026-12-01"))
        self.assertIn("expired on 2026-12-01", expired[".sdlc/exceptions.yaml"]["warnings"][0])
        soon = self.reports(exceptions=exception_yaml(expires_on="2026-12-18"))
        self.assertIn("within 14 days", soon[".sdlc/exceptions.yaml"]["warnings"][0])

    def test_duplicate_ids(self):
        text = EXCEPTIONS_YAML + EXCEPTIONS_YAML.split("exceptions:\n", 1)[1]
        report = self.reports(exceptions=text)[".sdlc/exceptions.yaml"]
        self.assertIn("duplicate id EXC-001", report["errors"][0])
        findings = dict(FINDINGS, findings=FINDINGS["findings"] * 2)
        report = self.reports(findings={"appsec.json": findings})[".sdlc/findings/appsec.json"]
        self.assertIn("duplicate finding id", report["errors"][0])

    def test_findings_problems(self):
        reports = self.reports(findings={"broken.json": "{not json", "bad.json": {"schema": "sdlc-findings/v1"}})
        self.assertEqual(reports[".sdlc/findings/broken.json"]["status"], "unreadable")
        self.assertEqual(reports[".sdlc/findings/bad.json"]["status"], "invalid")
        unknown = dict(FINDINGS, findings=[dict(FINDINGS["findings"][0], control="APPSEC-999")])
        report = self.reports(findings={"appsec.json": unknown})[".sdlc/findings/appsec.json"]
        self.assertIn("APPSEC-999 is not in the catalog", report["warnings"][0])

    @unittest.skipUnless(hasattr(os, "symlink"), "needs symbolic links")
    def test_symbolic_links_are_not_followed(self):
        secret = self.project / "outside.txt"
        secret.write_text("outside-marker: do not copy\n", encoding="utf-8")
        write_project(self.project)
        (self.project / ".sdlc" / "state.yaml").unlink()
        (self.project / ".sdlc" / "state.yaml").symlink_to(secret)
        reports = {r["file"]: r for r in sdlc_validate.validate_project(self.project, TODAY, CATALOG_IDS)}
        report = reports[".sdlc/state.yaml"]
        self.assertEqual(report["status"], "unreadable")
        self.assertIn("symbolic link", report["errors"][0])
        self.assertNotIn("outside-marker", json.dumps(reports))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs FIFOs")
    def test_fifo_does_not_block(self):
        write_project(self.project, exceptions=None)
        os.mkfifo(self.project / ".sdlc" / "exceptions.yaml")
        reports = {r["file"]: r for r in sdlc_validate.validate_project(self.project, TODAY, CATALOG_IDS)}
        self.assertIn("not a regular file", reports[".sdlc/exceptions.yaml"]["errors"][0])


class MainTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.project = Path(self.tmp.name) / "app"
        self.project.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def run_main(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = sdlc_validate.main(["--project", str(self.project), "--today", TODAY.isoformat(), *args])
        return code, json.loads(out.getvalue())

    def test_exit_codes(self):
        code, result = self.run_main("--no-check-jsonschema")
        self.assertEqual((code, result["linked"]), (2, False))
        write_project(self.project)
        code, result = self.run_main("--no-check-jsonschema")
        self.assertEqual((code, result["valid"], result["check_jsonschema"]["status"]), (0, True, "skipped"))
        write_project(self.project, profile=PROFILE_YAML.replace("pii: true", "pii: maybe"))
        code, result = self.run_main("--no-check-jsonschema")
        self.assertEqual((code, result["valid"], result["errors"]), (1, False, 1))

    def test_strict_counts_warnings(self):
        write_project(self.project, exceptions=exception_yaml(expires_on="2026-12-10"))
        self.assertEqual(self.run_main("--no-check-jsonschema")[0], 0)
        code, result = self.run_main("--no-check-jsonschema", "--strict")
        self.assertEqual((code, result["warnings"]), (1, 1))

    def fake_checker(self, folder, exit_code):
        folder.mkdir(parents=True, exist_ok=True)
        script = folder / "check-jsonschema"
        script.write_text(f"#!/bin/sh\necho 'fake check-jsonschema' \"$@\"\nexit {exit_code}\n", encoding="utf-8")
        script.chmod(0o755)
        return script

    @unittest.skipIf(os.name == "nt", "uses a shell script")
    def test_check_jsonschema_result_counts(self):
        write_project(self.project)
        tools = Path(self.tmp.name) / "tools"
        self.fake_checker(tools, 1)
        with mock.patch.dict(os.environ, {"PATH": f"{tools}{os.pathsep}{os.environ.get('PATH', '')}"}):
            code, result = self.run_main()
        self.assertEqual((code, result["valid"], result["check_jsonschema"]["status"]), (1, False, "failed"))
        self.assertEqual(result["errors"], 1)  # the files themselves are valid; the checker failure counts
        self.assertTrue(any("--schemafile" in line and ".sdlc/profile.yaml" in line for line in result["check_jsonschema"]["output"]))

    @unittest.skipIf(os.name == "nt", "uses a shell script")
    def test_relative_path_entry_runs_the_copy_that_was_checked(self):
        """A relative PATH entry once let a copy planted in the project run (cwd=project)."""
        write_project(self.project)
        here = Path(self.tmp.name) / "here"
        self.fake_checker(here / "tools", 0)
        self.fake_checker(self.project / "tools", 1)
        with mock.patch.dict(os.environ, {"PATH": f"tools{os.pathsep}/usr/bin{os.pathsep}/bin"}):
            with working_directory(here):
                code, result = self.run_main()
            self.assertEqual((code, result["check_jsonschema"]["status"]), (0, "passed"))
            with working_directory(self.project):
                code, result = self.run_main()
            self.assertEqual((code, result["check_jsonschema"]["status"]), (0, "ignored"))

    @unittest.skipIf(os.name == "nt", "uses a shell script")
    def test_check_jsonschema_has_one_time_budget(self):
        write_project(self.project)
        tools = Path(self.tmp.name) / "tools"
        tools.mkdir()
        script = tools / "check-jsonschema"
        script.write_text("#!/bin/sh\nexec sleep 5\n", encoding="utf-8")
        script.chmod(0o755)
        with mock.patch.dict(os.environ, {"PATH": f"{tools}{os.pathsep}/usr/bin{os.pathsep}/bin"}):
            with mock.patch.object(sdlc_validate, "CHECK_JSONSCHEMA_BUDGET", 0.5):
                started = time.monotonic()
                code, result = self.run_main()
        self.assertLess(time.monotonic() - started, 4)
        self.assertEqual((code, result["valid"], result["errors"]), (1, False, 1))
        self.assertEqual(result["check_jsonschema"]["status"], "error")
        self.assertIn("took longer than", result["check_jsonschema"]["output"][0])

    @unittest.skipIf(os.name == "nt", "uses a shell script")
    def test_check_jsonschema_inside_the_project_is_ignored(self):
        write_project(self.project)
        inside = self.project / "node_modules" / ".bin"
        self.fake_checker(inside, 1)
        with mock.patch.dict(os.environ, {"PATH": f"{inside}{os.pathsep}/usr/bin{os.pathsep}/bin"}):
            code, result = self.run_main()
        self.assertEqual((code, result["check_jsonschema"]["status"]), (0, "ignored"))

    def test_bin_wrapper(self):
        write_project(self.project)
        result = subprocess.run(
            [sys.executable, str(BIN), "--no-check-jsonschema", "--today", TODAY.isoformat()],
            cwd=self.project, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["valid"])

    def test_bad_arguments(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                sdlc_validate.main(["--today", "tomorrow"])
        self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
