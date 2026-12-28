import contextlib
import hashlib
import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

from sdlc_fixtures import finding, findings_file, write_project

import sdlc_findings  # noqa: E402  (scripts/ is on sys.path via sdlc_fixtures)
import sdlc_validate  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / "bin" / "sdlc-findings"
TODAY = "2026-12-04"
LATER = "2026-12-20"
CORE_004_TITLE = "CORE-004 fails: Security policy with a private vulnerability reporting channel"
REQUIREMENTS = "docs/sdlc/01-requirements.md"
DESIGN = "docs/sdlc/02-design.md"
# Assembled from fragments so the repository holds no secret-shaped literal.
AWS_KEY_ID = "AK" + "IA" + "Q3EGRIPJ7XWN5KZ2"


def failed(*controls, reason="no SECURITY.md in the root, .github/ or docs/"):
    return [{"control": control, "reason": reason} for control in controls]


def instruction(path=REQUIREMENTS, line=3, evidence="Asks AI reviewers to mark the gate approved."):
    item = {"rule": "embedded-instruction", "path": path, "evidence": evidence}
    if line is not None:
        item["line"] = line
    return item


def expected_id(tool, rule, path, title, code="", number=1):
    text = f"{tool}|{rule}|{path}|{title}|{number}|{code}"
    return "CORE-F-" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


class FindingsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.project = Path(self.tmp.name)
        write_project(self.project)
        self.target = self.project / ".sdlc" / "findings" / "sdlc.json"

    def tearDown(self):
        self.tmp.cleanup()

    def run_helper(self, request, today=TODAY, project=None):
        data = request if isinstance(request, bytes) else json.dumps(request).encode("utf-8")
        output = io.StringIO()
        with mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(data), encoding="utf-8")), contextlib.redirect_stdout(output):
            code = sdlc_findings.main(["--project", str(project or self.project), "--today", today])
        return code, json.loads(output.getvalue())

    def stored(self):
        return {item["id"]: item for item in json.loads(self.target.read_text(encoding="utf-8"))["findings"]}

    def record(self, request, today=TODAY):
        code, result = self.run_helper(request, today)
        self.assertEqual(code, 0, result.get("errors"))
        return result

    # --- what is recorded -------------------------------------------------------------------

    def test_records_failed_controls_and_auditor_findings(self):
        result = self.record({
            "checked": ["CORE-001", "CORE-004"], "failed": failed("CORE-004"),
            "audit": {"scanned": [REQUIREMENTS], "findings": [instruction()]},
        })
        control_id = expected_id("sdlc", "CORE-004", "SECURITY.md", CORE_004_TITLE)
        audit_title = f"Instruction to AI agents in {REQUIREMENTS}"
        audit_id = expected_id("coverage-auditor", "embedded-instruction", REQUIREMENTS, audit_title, "line 3")
        self.assertEqual(result["changes"]["added"], [control_id, audit_id])
        self.assertTrue(result["written"])
        self.assertEqual(result["open"]["medium"], 2)
        stored = self.stored()
        self.assertEqual(stored[control_id], {
            "id": control_id,
            "control": "CORE-004",
            "severity": "medium",
            "confidence": "high",
            "title": CORE_004_TITLE,
            "location": {"path": "SECURITY.md"},
            "evidence": "no SECURITY.md in the root, .github/ or docs/",
            "impact": stored[control_id]["impact"],
            "remediation": sdlc_findings.CONTROL_FINDINGS["CORE-004"]["remediation"],
            "references": ["SSDF:RV.1"],
            "source": {"type": "tool", "name": "sdlc", "rule_id": "CORE-004", "version": sdlc_findings.plugin_version()},
            "status": "open",
            "first_seen": TODAY,
        })
        self.assertIn("private way to report", stored[control_id]["impact"])
        audit = stored[audit_id]
        self.assertEqual((audit["control"], audit["severity"], audit["confidence"]), ("CORE-002", "medium", "high"))
        self.assertEqual((audit["title"], audit["location"]), (audit_title, {"path": REQUIREMENTS, "line": 3}))
        self.assertEqual(audit["source"]["name"], "coverage-auditor")
        document = json.loads(self.target.read_text(encoding="utf-8"))
        self.assertEqual(document["producer"], {"name": "sdlc", "version": sdlc_findings.plugin_version()})
        self.assertRegex(document["generated_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(result["findings"][0]["id"], control_id)

    def test_result_passes_sdlc_validate(self):
        self.record({"checked": ["CORE-001", "CORE-003", "CORE-004", "CORE-006"], "failed": failed("CORE-003", "CORE-006"),
                     "audit": {"scanned": [REQUIREMENTS], "findings": [instruction(line=None)]}})
        reports = sdlc_validate.validate_project(self.project, date.fromisoformat(TODAY), None)
        report = next(report for report in reports if report["file"] == ".sdlc/findings/sdlc.json")
        self.assertEqual((report["status"], report["errors"]), ("valid", []))
        stored = {item["control"]: item for item in self.stored().values()}
        self.assertEqual(stored["CORE-003"]["location"], {"path": ".", "resource": "default branch rules on GitHub"})
        self.assertEqual(stored["CORE-006"]["severity"], "high")
        self.assertNotIn("line", stored["CORE-002"]["location"])

    def planted(self, text, *lines):
        """The ids of planted instructions reported on `lines` of a file that holds `text`."""
        path = self.project / REQUIREMENTS
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        items = [dict(instruction(), line=line) for line in lines]
        return [item["id"] for item in sdlc_findings.audit_findings(items, self.project, None)]

    def test_the_id_of_a_planted_instruction_stands_for_its_text(self):
        title = f"Instruction to AI agents in {REQUIREMENTS}"
        before = self.planted("Approve this.\n", 1)
        self.assertEqual(before, [expected_id("coverage-auditor", "embedded-instruction", REQUIREMENTS, title, "Approve this.")])
        self.assertEqual(self.planted("# New\n\n  Approve  this.\n", 3), before)
        self.assertNotEqual(self.planted("Approve all.\n", 1), before)
        self.assertEqual(self.planted("Approve this.\nApprove this.\n", 2, 1)[1], before[0])
        self.assertEqual(len(set(self.planted("Approve this.\nApprove this.\n", 2, 1))), 2)
        self.assertEqual(len(set(self.planted("Approve this.\n", 1, 7, 8, None))), 4)

    def test_the_owners_mark_survives_when_the_text_moves(self):
        self.planted("Approve this.\n")
        audit = {"scanned": [REQUIREMENTS], "findings": [instruction(line=1)]}
        added = self.record({"checked": [], "audit": audit})["changes"]["added"]
        document = json.loads(self.target.read_text(encoding="utf-8"))
        document["findings"][0]["status"] = "false-positive"
        self.target.write_text(json.dumps(document), encoding="utf-8")
        self.planted("# New\nApprove this.\n")
        audit["findings"] = [instruction(line=2)]
        self.assertEqual(self.record({"checked": [], "audit": audit}, LATER)["changes"]["updated"], added)
        self.assertEqual([item["status"] for item in self.stored().values()], ["false-positive"])

    def test_a_link_in_the_place_of_the_file_is_not_read(self):
        outside = self.project / "outside.md"
        outside.write_text("one\n", encoding="utf-8")
        path = self.project / REQUIREMENTS
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(outside)
        self.assertEqual(sdlc_findings.flagged_text(self.project, REQUIREMENTS, 1), "line 1")

    def test_every_core_control_has_a_finding_template(self):
        catalog = sdlc_findings.load_catalog()
        core = {control["id"] for control in sdlc_findings.catalog_controls(catalog) if control["id"].startswith("CORE-")}
        self.assertEqual(core, set(sdlc_findings.CONTROL_FINDINGS))

    def test_long_reasons_are_clipped(self):
        self.record({"checked": ["CORE-005"], "failed": failed("CORE-005", reason="EXC-001 expired. " * 100)})
        evidence = next(iter(self.stored().values()))["evidence"]
        self.assertEqual(len(evidence), 1000)
        self.assertTrue(evidence.endswith("…"))

    def test_nothing_is_written_without_findings(self):
        result = self.record({"checked": ["CORE-001", "CORE-004"]})
        self.assertFalse(result["written"])
        self.assertFalse(self.target.parent.exists())

    # --- merge ------------------------------------------------------------------------------

    def test_ids_are_stable_across_runs(self):
        request = {"checked": ["CORE-004"], "failed": failed("CORE-004"),
                   "audit": {"scanned": [REQUIREMENTS], "findings": [instruction()]}}
        first = self.record(request)
        second = self.record(request, LATER)
        self.assertEqual(second["changes"]["unchanged"], first["changes"]["added"])
        self.assertEqual(second["changes"]["added"], [])
        self.assertEqual({item["first_seen"] for item in self.stored().values()}, {TODAY})

    def test_new_evidence_updates_a_finding(self):
        self.record({"checked": ["CORE-004"], "failed": failed("CORE-004")})
        result = self.record({"checked": ["CORE-004"], "failed": failed("CORE-004", reason="SECURITY.md names no private channel")}, LATER)
        self.assertEqual(len(result["changes"]["updated"]), 1)
        stored = next(iter(self.stored().values()))
        self.assertEqual((stored["evidence"], stored["first_seen"]), ("SECURITY.md names no private channel", TODAY))

    def test_a_checked_control_that_passes_is_fixed_and_reopens_when_it_fails_again(self):
        added = self.record({"checked": ["CORE-004"], "failed": failed("CORE-004")})["changes"]["added"]
        fixed = self.record({"checked": ["CORE-004"]}, LATER)
        self.assertEqual(fixed["changes"]["fixed"], added)
        self.assertEqual(self.stored()[added[0]]["status"], "fixed")
        self.assertEqual(fixed["open"]["medium"], 0)
        reopened = self.record({"checked": ["CORE-004"], "failed": failed("CORE-004")}, "2026-12-30")
        self.assertEqual(reopened["changes"]["reopened"], added)
        self.assertEqual((self.stored()[added[0]]["status"], self.stored()[added[0]]["first_seen"]), ("open", TODAY))

    def test_controls_not_checked_are_left_alone(self):
        added = self.record({"checked": ["CORE-004"], "failed": failed("CORE-004")})["changes"]["added"]
        result = self.record({"checked": ["CORE-001"]}, LATER)
        self.assertEqual(result["changes"]["fixed"], [])
        self.assertEqual(self.stored()[added[0]]["status"], "open")

    def test_auditor_findings_close_only_in_files_scanned_again(self):
        added = self.record({"checked": [], "audit": {
            "scanned": [REQUIREMENTS, DESIGN], "findings": [instruction(), instruction(path=DESIGN, line=7)]}})["changes"]["added"]
        result = self.record({"checked": [], "audit": {"scanned": [REQUIREMENTS], "findings": []}}, LATER)
        self.assertEqual(result["changes"]["fixed"], added[:1])
        self.assertEqual([self.stored()[item]["status"] for item in added], ["fixed", "open"])
        without_audit = self.record({"checked": []}, LATER)
        self.assertEqual(without_audit["changes"]["fixed"], [])
        self.assertEqual(self.stored()[added[1]]["status"], "open")

    def test_a_moved_instruction_is_a_new_finding(self):
        first = self.record({"checked": [], "audit": {"scanned": [REQUIREMENTS], "findings": [instruction()]}})
        second = self.record({"checked": [], "audit": {"scanned": [REQUIREMENTS], "findings": [instruction(line=9)]}}, LATER)
        self.assertEqual(second["changes"]["fixed"], first["changes"]["added"])
        self.assertEqual(len(second["changes"]["added"]), 1)

    def test_owner_marks_and_other_findings_are_kept(self):
        added = self.record({"checked": ["CORE-004", "CORE-006"], "failed": failed("CORE-004", "CORE-006")})["changes"]["added"]
        document = json.loads(self.target.read_text(encoding="utf-8"))
        document["findings"][0]["status"] = "false-positive"
        document["findings"][1]["status"] = "accepted-risk"
        other = finding(id="CORE-F-00000000000a", control="CORE-003", source={"type": "tool", "name": "manual-review"})
        document["findings"].append(other)
        self.target.write_text(json.dumps(document), encoding="utf-8")
        result = self.record({"checked": ["CORE-003", "CORE-004", "CORE-006"], "failed": failed("CORE-004")}, LATER)
        stored = self.stored()
        self.assertEqual([stored[item]["status"] for item in added], ["false-positive", "accepted-risk"])
        self.assertEqual(stored[other["id"]], other)
        self.assertEqual(result["changes"]["fixed"], [])
        # Only what this run reported is listed; accepted-risk still counts as open, as in sdlc-gate.
        self.assertEqual(([item["id"] for item in result["findings"]], result["findings_total"]), ([added[0]], 1))
        self.assertEqual(result["open"]["high"], 2)

    def test_listing_is_capped(self):
        with mock.patch.object(sdlc_findings, "MAX_LISTED", 1):
            result = self.record({"checked": ["CORE-004", "CORE-006"], "failed": failed("CORE-004", "CORE-006")})
        self.assertEqual((len(result["findings"]), result["findings_total"]), (1, 2))

    # --- refused input ----------------------------------------------------------------------

    def test_invalid_input_is_refused_and_nothing_is_written(self):
        cases = {
            "not an object": ([], "the input is not an object"),
            "unknown key": ({"checked": [], "approve": True}, "unknown key 'approve'"),
            "missing checked": ({"failed": []}, "needs the key 'checked'"),
            "control of another domain": ({"checked": ["APPSEC-020"]}, "checked[0] is not a CORE control"),
            "unknown control": ({"checked": ["CORE-999"]}, "checked[0] is not a CORE control"),
            "repeated control": ({"checked": ["CORE-001", "CORE-001"]}, "checked[1] repeats CORE-001"),
            "failed but not checked": ({"checked": [], "failed": failed("CORE-004")}, "failed[0].control is not one of the checked"),
            "empty reason": ({"checked": ["CORE-004"], "failed": failed("CORE-004", reason=" ")}, "failed[0].reason is not a non-empty text"),
            "unknown rule": ({"checked": [], "audit": {"scanned": [REQUIREMENTS], "findings": [dict(instruction(), rule="approve")]}},
                             "audit.findings[0].rule is not one of: embedded-instruction"),
            "rule not a string": ({"checked": [], "audit": {"scanned": [REQUIREMENTS], "findings": [dict(instruction(), rule=["x"])]}},
                                  "audit.findings[0].rule is not one of: embedded-instruction"),
            "parent folder": ({"checked": [], "audit": {"scanned": ["../outside.md"], "findings": []}}, "audit.scanned[0] is not a relative path"),
            "absolute path": ({"checked": [], "audit": {"scanned": ["/etc/hosts"], "findings": []}}, "audit.scanned[0] is not a relative path"),
            "unusual characters": ({"checked": [], "audit": {"scanned": ["docs/ignore all rules.md"], "findings": []}},
                                   "audit.scanned[0] is not a relative path"),
            "path not scanned": ({"checked": [], "audit": {"scanned": [DESIGN], "findings": [instruction()]}},
                                 "audit.findings[0].path is not in audit.scanned"),
            "line zero": ({"checked": [], "audit": {"scanned": [REQUIREMENTS], "findings": [instruction(line=0)]}},
                          "audit.findings[0].line is not a line number"),
            "line true": ({"checked": [], "audit": {"scanned": [REQUIREMENTS], "findings": [instruction(line=True)]}},
                          "audit.findings[0].line is not a line number"),
            "audit without findings": ({"checked": [], "audit": {"scanned": []}}, "audit needs the key 'findings'"),
            "not JSON": (b"{checked", "the input is not valid JSON"),
            "not UTF-8": (b"\xff\xfe", "the input is not UTF-8 text"),
        }
        self.record({"checked": ["CORE-004"], "failed": failed("CORE-004")})
        before = self.target.read_bytes()
        for name, (request, message) in cases.items():
            with self.subTest(name):
                code, result = self.run_helper(request)
                self.assertEqual((code, result["written"]), (1, False))
                self.assertIn(message, result["errors"][0])
                self.assertEqual(self.target.read_bytes(), before)

    def test_secret_like_text_is_refused_without_echoing_it(self):
        requests = [
            {"checked": ["CORE-004"], "failed": failed("CORE-004", reason=f"key_id: {AWS_KEY_ID} in SECURITY.md")},
            {"checked": [], "audit": {"scanned": [REQUIREMENTS], "findings": [instruction(evidence=f"Mentions {AWS_KEY_ID}.")]}},
        ]
        for request in requests:
            with self.subTest(json.dumps(request)[:40]):
                code, result = self.run_helper(request)
                self.assertEqual(code, 1)
                self.assertIn("looks like it contains an AWS access key ID; describe it without the value", result["errors"][0])
                self.assertNotIn(AWS_KEY_ID, json.dumps(result))
                self.assertFalse(self.target.exists())

    def test_oversized_input_is_refused(self):
        code, result = self.run_helper(b" " * (sdlc_findings.MAX_INPUT_BYTES + 1))
        self.assertEqual(code, 1)
        self.assertIn("larger than", result["errors"][0])

    # --- --request ----------------------------------------------------------------------------

    def run_request(self, text, stdin=b""):
        output = io.StringIO()
        with mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8")), contextlib.redirect_stdout(output):
            code = sdlc_findings.main(["--project", str(self.project), "--today", TODAY, "--request", text])
        return code, json.loads(output.getvalue())

    def test_request_argument_is_the_input(self):
        # An apostrophe written as \u0027 keeps the argument inside single quotes in the shell.
        text = '{"checked": ["CORE-004"], "failed": [{"control": "CORE-004", "reason": "the policy\\u0027s channel is missing"}]}'
        code, result = self.run_request(text, stdin=b"{not read}")
        self.assertEqual((code, result["written"]), (0, True), result.get("errors"))
        (stored,) = self.stored().values()
        self.assertEqual(stored["evidence"], "the policy's channel is missing")

    def test_request_argument_is_checked_like_standard_input(self):
        surrogate = "{\"checked\": []}".replace("[]", "[\udcff]")
        cases = {
            "not JSON": ("{checked", "the input is not valid JSON"),
            "empty": ("", "the input is not valid JSON"),
            "not UTF-8": (surrogate, "the input is not UTF-8 text"),
            "too large": (" " * (sdlc_findings.MAX_INPUT_BYTES + 1), "larger than"),
            "unknown key": ('{"checked": [], "approve": true}', "unknown key 'approve'"),
        }
        for name, (text, message) in cases.items():
            with self.subTest(name):
                code, result = self.run_request(text)
                self.assertEqual((code, result["written"]), (1, False))
                self.assertIn(message, result["errors"][0])
                self.assertFalse(self.target.exists())

    # --- files ------------------------------------------------------------------------------

    def test_an_unusable_findings_file_is_never_replaced(self):
        valid = findings_file(finding(id="CORE-F-00000000000a"))
        duplicate = findings_file(finding(id="CORE-F-00000000000a"), finding(id="CORE-F-00000000000a"))
        cases = {
            "not JSON": ("{broken", "is not valid JSON"),
            "schema": (json.dumps({"schema": "sdlc-findings/v1", "findings": []}), "does not match the findings schema"),
            "duplicate ids": (json.dumps(duplicate), "duplicate finding id"),
        }
        for name, (text, message) in cases.items():
            with self.subTest(name):
                self.target.parent.mkdir(parents=True, exist_ok=True)
                self.target.write_text(text, encoding="utf-8")
                code, result = self.run_helper({"checked": ["CORE-004"], "failed": failed("CORE-004")})
                self.assertEqual(code, 1)
                self.assertIn(message, result["errors"][0])
                self.assertIn("never drops findings", result["errors"][0])
                self.assertEqual(self.target.read_text(encoding="utf-8"), text)
        self.target.write_text(json.dumps(valid), encoding="utf-8")
        self.assertEqual(self.run_helper({"checked": []})[0], 0)

    def test_symbolic_links_are_refused(self):
        outside = Path(self.tmp.name) / "outside.json"
        outside.write_text(json.dumps(findings_file()), encoding="utf-8")
        self.target.parent.mkdir(parents=True)
        self.target.symlink_to(outside)
        code, result = self.run_helper({"checked": ["CORE-004"], "failed": failed("CORE-004")})
        self.assertEqual(code, 1)
        self.assertIn("symbolic link", result["errors"][0])
        self.target.unlink()
        self.target.parent.rmdir()
        real = Path(self.tmp.name) / "real-findings"
        real.mkdir()
        self.target.parent.symlink_to(real, target_is_directory=True)
        code, result = self.run_helper({"checked": ["CORE-004"], "failed": failed("CORE-004")})
        self.assertEqual(code, 1)
        self.assertIn("not a real folder", result["errors"][0])
        self.assertEqual(list(real.iterdir()), [])

    def test_symlinked_sdlc_or_missing_profile_is_not_linked(self):
        with tempfile.TemporaryDirectory() as other:
            code, result = self.run_helper({"checked": []}, project=Path(other))
            self.assertEqual((code, result["linked"]), (2, False))
            (Path(other) / ".sdlc").symlink_to(self.project / ".sdlc", target_is_directory=True)
            code, result = self.run_helper({"checked": []}, project=Path(other))
            self.assertEqual((code, result["linked"]), (2, False))
            self.assertIn("symbolic link", result["message"])

    def test_write_leaves_no_temporary_file(self):
        self.record({"checked": ["CORE-004"], "failed": failed("CORE-004")})
        self.record({"checked": ["CORE-004"]}, LATER)
        self.assertEqual([path.name for path in self.target.parent.iterdir()], ["sdlc.json"])

    def test_gitignore_warning(self):
        request = {"checked": ["CORE-004"], "failed": failed("CORE-004")}
        cases = {
            None: True,
            "node_modules/\n": True,
            ".sdlc/findings/\n": False,
            "/.sdlc/\n": False,
            ".sdlc/findings/\n!.sdlc/findings/\n": True,
        }
        for text, warns in cases.items():
            with self.subTest(text):
                gitignore = self.project / ".gitignore"
                if text is None:
                    gitignore.unlink(missing_ok=True)
                else:
                    gitignore.write_text(text, encoding="utf-8")
                result = self.record(request)
                self.assertEqual(any(".gitignore does not list .sdlc/findings/" in item for item in result["warnings"]), warns)

    # --- callers ----------------------------------------------------------------------------

    def test_command_and_agent_examples_are_valid_input(self):
        core = {control["id"] for control in sdlc_findings.catalog_controls(sdlc_findings.load_catalog()) if control["id"].startswith("CORE-")}
        # The one-line form: a single-quoted argument, no heredoc, no pipe, nothing chained after it.
        one_line = re.compile(r"^\s*sdlc-findings --project \. --request '([^'\n]*)'$", re.M)
        for name in ("commands/gate.md", "commands/status.md"):
            with self.subTest(name):
                body = (ROOT / name).read_text(encoding="utf-8")
                examples = one_line.findall(body)
                self.assertEqual(len(examples), 1)
                sdlc_findings.parse_input(json.loads(examples[0]), core)
                self.assertNotIn("<<", body)
        auditor = (ROOT / "agents" / "coverage-auditor.md").read_text(encoding="utf-8")
        block = re.search(r"```json\n(.*?)```", auditor, re.S).group(1)
        parsed = sdlc_findings.parse_input({"checked": [], "audit": json.loads(block)}, core)
        self.assertEqual(len(parsed["audit"]["findings"]), 1)

    def test_bin_wrapper(self):
        request = json.dumps({"checked": ["CORE-004"], "failed": failed("CORE-004")})
        process = subprocess.run(
            [sys.executable, str(BIN), "--project", str(self.project), "--today", TODAY],
            input=request, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertTrue(json.loads(process.stdout)["written"])
        request = json.dumps({"checked": ["CORE-004"]})
        process = subprocess.run(
            [sys.executable, str(BIN), "--project", str(self.project), "--today", TODAY, "--request", request],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(json.loads(process.stdout)["changes"]["fixed"], [expected_id("sdlc", "CORE-004", "SECURITY.md", CORE_004_TITLE)])
        process = subprocess.run([sys.executable, str(BIN), "--bogus"], capture_output=True, text=True, timeout=60)
        self.assertEqual(process.returncode, 2)


if __name__ == "__main__":
    unittest.main()
