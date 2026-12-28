"""sdlc-gate: deterministic gate verdict for one phase of an application.

Usage: sdlc-gate [--project DIR] [--phase PHASE] [--today YYYY-MM-DD] [--catalog FILE]

Combines findings, risk exceptions, controls and the assurance policy for one phase (default:
`current_phase` in .sdlc/state.yaml). It only reads; /sdlc:gate writes the gate report and records
the owner's approval.

Blocking findings, by assurance level (agent design standard section 7): `baseline` blocks
critical; `standard` blocks critical and high; `high` also blocks medium findings with high
confidence. A finding counts while its status is `open`, or `accepted-risk` (only
.sdlc/exceptions.yaml accepts a risk, so that status alone accepts nothing). `fixed` and
`false-positive` findings are counted but never block. Every blocking finding blocks the gate,
whatever its control's scope, unless a valid or expiring exception targets the finding or its
control.

Core's own findings (.sdlc/findings/sdlc.json, written by sdlc-findings) record the results of the
CORE controls and the coverage auditor. They are counted in `findings.core_open` (open and
accepted-risk, like `findings.open`) and never block: a control's own earlier failure must not keep
it failing. An exception for one of them accepts nothing; one for a finding of the gate's own
controls is invalid, as for any other findings file. A broken file still fails the gate. A finding in
that file whose id does not start with CORE-F- is not core's own: it counts, and can block, like any
other finding.

Control status (spec section 5):
- `not-applicable` and `pending`: the control's scope from sdlc-controls is `not-applicable` or
  `upcoming`;
- `fail`: a check below failed or the control has a blocking finding, and no exception accepts the
  control;
- `accepted`: an exception accepts the control, or accepts all of its blocking findings;
- `pass`: a check below passed;
- `unverified`: nothing here can prove it; the coverage auditor, CI results or the owner settle it.

Checks:
- CORE-001: the profile is valid, and the inception phase is approved (or this is its gate);
- CORE-002: every earlier phase is approved or not applicable, and every approved phase names a
  gate report that exists under docs/sdlc/reports/;
- CORE-004: never decided here. A local SECURITY.md (root, .github/ or docs/) still needs review of
  its reporting channel; without one, an organization-wide default policy may still apply, which
  only an online check can see;
- CORE-005: every exception is valid (rules in risk_exceptions.py); an error, an expired
  exception, one that expires within 14 days and one without compensating controls all fail it.
  So does an exception for a finding of one of the gate's own controls (CORE-001, CORE-002,
  CORE-005), which accepts nothing;
- CORE-006: fails when .claude/settings.json is missing; otherwise unverified.

Verdict: `fail` when a control fails, a blocking finding is not accepted, or an .sdlc file has an
error (fail closed: a broken findings file cannot prove that there are no blocking findings);
otherwise `incomplete` when an in-scope control is unverified; otherwise `pass`. Others may settle
unverified controls, but nothing overrides a `fail` from this helper.

Prints one JSON report. Exit codes: 0 pass, 1 fail (also for an invalid profile, state or
catalog), 2 not linked or usage error, 3 incomplete. Python 3.9+, standard library only.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Tuple

import risk_exceptions
import sdlc_controls
import sdlc_validate
from sdlc_files import (
    CATALOG_JSON, CORE_FINDING_PREFIX, CORE_FINDINGS_FILE, PHASES, FileProblem, catalog_controls, load_catalog,
    safe_path_text, sdlc_dir,
)

BLOCKING_SEVERITIES = {"baseline": ("critical",), "standard": ("critical", "high"), "high": ("critical", "high")}
SEVERITIES = ("critical", "high", "medium", "low", "info")
STATUSES = ("pass", "fail", "accepted", "unverified", "pending", "not-applicable")
REPORTS_DIR = "docs/sdlc/reports/"
SECURITY_POLICY_PATHS = ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md")
SETTINGS_PATH = ".claude/settings.json"
MAX_LISTED_FINDINGS = 100
MAX_LISTED_PROBLEMS = 5
EXIT_CODES = {"pass": 0, "fail": 1, "incomplete": 3}

Check = Tuple[str, str]  # (pass | fail | unverified, reason)


def blocks(finding: Dict[str, Any], level: str) -> bool:
    if finding["severity"] in BLOCKING_SEVERITIES[level]:
        return True
    return level == "high" and finding["severity"] == "medium" and finding["confidence"] == "high"


def policy(level: str) -> Dict[str, Any]:
    return {
        "assurance_level": level,
        "blocking_severities": list(BLOCKING_SEVERITIES[level]),
        "medium_blocks_when": "confidence is high" if level == "high" else None,
    }


def _summarise(problems: List[str]) -> str:
    text = "; ".join(problems[:MAX_LISTED_PROBLEMS])
    if len(problems) > MAX_LISTED_PROBLEMS:
        text += f" (and {len(problems) - MAX_LISTED_PROBLEMS} more)"
    return text


def regular_file(project: Path, relative: str) -> bool:
    """True when project/relative is a regular file reached without any symbolic link."""
    path = project
    for part in PurePosixPath(relative).parts:
        path = path / part
        if path.is_symlink():
            return False
    return path.is_file()


# --- deterministic checks -----------------------------------------------------------------


def check_profile(state: Dict[str, Any], phase: str) -> Check:
    """CORE-001. The caller has already checked the profile against its schema."""
    if phase == "inception":
        return "pass", "the profile is valid; the owner approves it with this gate"
    inception = state["phases"].get("inception", {})
    if inception.get("status") == "approved":
        return "pass", f"the profile is valid and was approved at the inception gate on {inception['date']}"
    return "fail", "the profile has no recorded approval, because the inception phase is not approved"


def _gate_report_problem(project: Path, name: str, entry: Dict[str, Any]) -> Optional[str]:
    report = entry.get("gate_report")
    if not report:
        return f"{name}: approved without a gate_report"
    if not safe_path_text(report) or not report.startswith(REPORTS_DIR) or ".." in PurePosixPath(report).parts:
        return f"{name}: gate_report must be a plain relative path under {REPORTS_DIR}"
    if not regular_file(project, report):
        return f"{name}: gate report {report} does not exist or is not a regular file"
    return None


def check_phases(project: Path, state: Dict[str, Any], phase: str) -> Check:
    """CORE-002: earlier phases are done, and every approved phase has its gate report."""
    problems: List[str] = []
    phases = state["phases"]
    earlier = PHASES[: PHASES.index(phase)]
    for name in earlier:
        status = phases[name]["status"] if name in phases else "not-started"
        if status not in ("approved", "not-applicable"):
            problems.append(f"{name}: status is {status}; approve its gate first, or mark it not-applicable with a reason")
    for name in PHASES:
        if name in phases and phases[name]["status"] == "approved":
            problem = _gate_report_problem(project, name, phases[name])
            if problem:
                problems.append(problem)
    if problems:
        return "fail", _summarise(problems)
    if not earlier:
        return "pass", "no earlier phase"
    return "pass", f"all {len(earlier)} earlier phases are approved or not applicable, and approved phases have gate reports"


def check_security_policy(project: Path) -> Check:
    """CORE-004: what the files say. Always unverified, because the rest needs an online check."""
    for path in SECURITY_POLICY_PATHS:
        if regular_file(project, path):
            return "unverified", (
                f"{path} exists; whether it names a private reporting channel, and for a public repository "
                "whether private vulnerability reporting is on, needs review"
            )
    return "unverified", (
        "no SECURITY.md in the root, .github/ or docs/; a default policy from the organization's .github "
        "repository would also count, which needs an online check (or add one: /sdlc:init writes it)"
    )


def check_agent_settings(project: Path) -> Check:
    """CORE-006, the part a file check can settle."""
    if regular_file(project, SETTINGS_PATH):
        return "unverified", f"{SETTINGS_PATH} exists; its deny rules for secret files and the enabled hooks need review"
    return "fail", f"{SETTINGS_PATH} is missing; /sdlc:init writes the deny rules for secret files there"


def check_exceptions(report: Optional[Dict[str, Any]], assessed: Optional[List[Dict[str, Any]]]) -> Check:
    """CORE-005."""
    if report is None:
        return "pass", "no risk exceptions"
    if assessed is None:
        first = report["errors"][0] if report["errors"] else report["status"]
        return "fail", f".sdlc/exceptions.yaml is {report['status']}: {first}"
    problems = [message for item in assessed for message in item["errors"] + item["warnings"]]
    if problems:
        return "fail", _summarise(problems)
    if not assessed:
        return "pass", "no risk exceptions"
    return "pass", f"{len(assessed)} risk exception(s), all valid"


# --- findings and controls ----------------------------------------------------------------


def _location(finding: Dict[str, Any]) -> Dict[str, Any]:
    location = finding["location"]
    path = location["path"]
    result: Dict[str, Any] = {"path": path if safe_path_text(path) else "(path with unusual characters)"}
    if "line" in location:
        result["line"] = location["line"]
    return result


def classify_findings(
    findings_files: List[Tuple[str, Dict[str, Any]]], level: str, accepting: List[Dict[str, Any]],
    core_findings: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Split findings into blocking, accepted (blocking but covered by an exception) and the rest.

    `core_findings` maps the ids in core's own findings file, which is left out of `findings_files`,
    to their findings. An exception that targets one of them accepts nothing: it is rejected like
    any other exception for a gate control's finding, and gets a warning otherwise.
    """
    core_findings = core_findings or {}
    by_finding: Dict[str, Dict[str, Any]] = {}
    by_control: Dict[str, Dict[str, Any]] = {}
    for item in accepting:
        target = item["target"]
        if "finding" in target:
            by_finding.setdefault(target["finding"], item)
        else:
            by_control.setdefault(target["control"], item)
    blocking: List[Dict[str, Any]] = []
    accepted: List[Dict[str, Any]] = []
    open_counts = {severity: 0 for severity in SEVERITIES}
    closed = {"fixed": 0, "false-positive": 0}
    warnings: List[str] = []
    rejected: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    seen_ids = set()
    for file, data in findings_files:
        for finding in data["findings"]:
            seen_ids.add(finding["id"])
            status = finding["status"]
            if status in closed:
                closed[status] += 1
                continue
            open_counts[finding["severity"]] += 1
            exception = by_finding.get(finding["id"]) or by_control.get(finding.get("control", ""))
            if exception is not None and finding.get("control") in risk_exceptions.GATE_CONTROLS:
                # Only reachable through a finding-level target: control-level ones are already invalid.
                rejected.append((exception, finding))
                exception = None
            if status == "accepted-risk" and exception is None:
                warnings.append(
                    f"{finding['id']} in {file} is marked accepted-risk, but no valid exception covers it; "
                    "only .sdlc/exceptions.yaml can accept a risk, so it counts as open"
                )
            if not blocks(finding, level):
                continue
            entry = {
                "id": finding["id"],
                "severity": finding["severity"],
                "confidence": finding["confidence"],
                "control": finding.get("control"),
                "title": finding["title"],
                "location": _location(finding),
                "file": file,
            }
            if exception is None:
                blocking.append(entry)
            else:
                entry["exception"] = exception["id"]
                accepted.append(entry)
    for target, item in by_finding.items():
        core = core_findings.get(target)
        if core is not None and core["status"] not in closed and core.get("control") in risk_exceptions.GATE_CONTROLS:
            rejected.append((item, core))
        elif core is not None:
            warnings.append(
                f"{item['id']} targets finding {target} in {CORE_FINDINGS_FILE}; core findings record control results "
                "and never block, so the exception accepts nothing. Target the control instead"
            )
        elif target not in seen_ids:
            warnings.append(f"{item['id']} targets finding {target}, which no findings file contains; remove it if the finding is fixed")
    order = {severity: index for index, severity in enumerate(SEVERITIES)}
    blocking.sort(key=lambda entry: (order[entry["severity"]], entry["id"]))
    accepted.sort(key=lambda entry: (order[entry["severity"]], entry["id"]))
    return {
        "blocking": blocking, "accepted": accepted, "open": open_counts, "closed": closed, "warnings": warnings,
        "by_control": by_control, "rejected": rejected,
    }


def _needs(verified_by: Dict[str, Any]) -> str:
    parts = []
    if verified_by.get("tools"):
        parts.append("tools " + ", ".join(verified_by["tools"]))
    if verified_by.get("tests"):
        parts.append("tests " + ", ".join(verified_by["tests"]))
    if verified_by.get("agent"):
        parts.append("agent " + verified_by["agent"])
    if verified_by.get("manual"):
        parts.append("a manual check")
    return "not checked by sdlc-gate; verified by " + "; ".join(parts)


def evaluate_control(item: Dict[str, Any], checks: Dict[str, Check], findings: Dict[str, Any]) -> Dict[str, Any]:
    control_id = item["id"]
    blocking = [entry["id"] for entry in findings["blocking"] if entry["control"] == control_id]
    accepted = [entry["id"] for entry in findings["accepted"] if entry["control"] == control_id]
    exception = findings["by_control"].get(control_id)
    result = {
        "id": control_id,
        "title": item["title"],
        "phase": item["phase"],
        "level": item["level"],
        "scope": item["scope"],
        "blocking_findings": blocking[:MAX_LISTED_FINDINGS],
        "accepted_findings": accepted[:MAX_LISTED_FINDINGS],
        "exception": exception["id"] if exception else None,
        "verified_by": item["verified_by"],
    }
    if item["scope"] == "not-applicable":
        return dict(result, status="not-applicable", reason=item["reason"])
    if item["scope"] == "upcoming":
        return dict(result, status="pending", reason=item["reason"])
    check = checks.get(control_id)
    problems = []
    if check and check[0] == "fail":
        problems.append(check[1])
    if blocking:
        problems.append(f"{len(blocking)} blocking finding(s) without a valid exception")
    if problems and exception:
        status, reason = "accepted", f"accepted by {exception['id']} until {exception['expires_on']}: {'; '.join(problems)}"
    elif problems:
        status, reason = "fail", "; ".join(problems)
    elif check and check[0] == "pass":
        status, reason = ("accepted" if accepted else "pass"), check[1]
    elif accepted:
        status, reason = "accepted", f"{len(accepted)} blocking finding(s) accepted by risk exceptions"
    elif exception:
        status, reason = "accepted", f"accepted by {exception['id']} until {exception['expires_on']}"
    else:
        status, reason = "unverified", check[1] if check else _needs(item["verified_by"])
    return dict(result, status=status, reason=reason)


def evaluate(
    project: Path, phase: str, today: date, catalog: Dict[str, Any], loaded: Dict[str, Any], reports: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """Return the gate result for a project whose profile and state are valid."""
    profile, state = loaded["profile"], loaded["state"]
    level = profile["assurance_level"]
    catalog_ids = {control["id"] for control in catalog_controls(catalog)}
    exceptions_report = next((report for report in reports if report["file"] == ".sdlc/exceptions.yaml"), None)
    assessed = risk_exceptions.assess(loaded["exceptions"], today, catalog_ids) if "exceptions" in loaded else None
    accepting = [item for item in assessed or [] if item["status"] in ("valid", "expiring")]

    # Core's own findings repeat control results; letting them block would keep a fixed control failing.
    # Core's own means the id, not only the file: another tool's finding in that file counts like any other.
    core_findings: Dict[str, Dict[str, Any]] = {}
    others: List[Tuple[str, Dict[str, Any]]] = []
    foreign: List[str] = []
    for file, data in loaded["findings"]:
        if file == CORE_FINDINGS_FILE:
            own = {finding["id"]: finding for finding in data["findings"] if finding["id"].startswith(CORE_FINDING_PREFIX)}
            core_findings.update(own)
            data = dict(data, findings=[finding for finding in data["findings"] if finding["id"] not in own])
            foreign += [finding["id"] for finding in data["findings"]]
        others.append((file, data))
    findings = classify_findings(others, level, accepting, core_findings)
    # Counted like findings.open: accepted-risk accepts nothing by itself, so it stays open.
    core_open = {severity: 0 for severity in SEVERITIES}
    for finding in core_findings.values():
        if finding["status"] in ("open", "accepted-risk"):
            core_open[finding["severity"]] += 1
    for item, finding in findings["rejected"]:
        item["status"] = "invalid"
        item["errors"].append(
            f"{item['id']}: finding {finding['id']} belongs to {finding['control']}, one of the gate's own controls, "
            "which cannot be accepted as a risk"
        )
    checks: Dict[str, Check] = {
        "CORE-001": check_profile(state, phase),
        "CORE-002": check_phases(project, state, phase),
        "CORE-004": check_security_policy(project),
        "CORE-005": check_exceptions(exceptions_report, assessed),
        "CORE-006": check_agent_settings(project),
    }
    scoped = sdlc_controls.list_controls(catalog, profile, phase)
    controls = [evaluate_control(item, checks, findings) for item in scoped["controls"]]
    in_scope = {control["id"] for control in controls if control["scope"] == "in-scope"}

    reasons = [f"{control['id']} fails: {control['reason']}" for control in controls if control["status"] == "fail"]
    elsewhere = [entry for entry in findings["blocking"] if entry["control"] not in in_scope]
    if elsewhere:
        ids = ", ".join(entry["id"] for entry in elsewhere[:MAX_LISTED_PROBLEMS])
        reasons.append(f"{len(elsewhere)} blocking finding(s) without a valid exception outside the in-scope controls: {ids}")
    for report in reports:
        if report["file"] == ".sdlc/exceptions.yaml" and "CORE-005" in in_scope:
            continue  # CORE-005 already fails on these errors
        if report["errors"]:
            reasons.append(f"{report['file']} has errors, so the gate cannot rely on it: {report['errors'][0]}")
    unverified = [control["id"] for control in controls if control["status"] == "unverified"]
    if reasons:
        verdict = "fail"
    elif unverified:
        verdict = "incomplete"
        reasons = [f"no control fails, but {len(unverified)} in-scope control(s) need evidence: {', '.join(unverified)}"]
    else:
        verdict = "pass"
        reasons = ["every in-scope control passes or is accepted, and no blocking finding is open"]

    warnings = list(scoped["warnings"]) + findings["warnings"]
    warnings += [warning for report in reports if report["file"].startswith(".sdlc/findings") for warning in report["warnings"]]
    if foreign:
        warnings.append(
            f"{CORE_FINDINGS_FILE} holds {len(foreign)} finding(s) that are not core's own, for example {foreign[0]}; "
            "they count like any other finding. Each plugin writes a file of its own"
        )
    current = state["current_phase"]
    if PHASES.index(phase) > PHASES.index(current):
        warnings.append(f"the gate is for the {phase} phase, but the current phase is {current}")
    phase_status = state["phases"].get(phase, {}).get("status", "not-started")
    if phase_status == "not-applicable":
        warnings.append(f"the {phase} phase is marked not-applicable in .sdlc/state.yaml")

    return {
        "app": profile["app"]["name"],
        "phase": phase,
        "phase_status": phase_status,
        "today": today.isoformat(),
        "catalog": scoped["catalog"],
        "policy": policy(level),
        "verdict": verdict,
        "reasons": reasons,
        "summary": {status: sum(1 for control in controls if control["status"] == status) for status in STATUSES},
        "controls": controls,
        "findings": {
            "open": findings["open"],
            "closed": findings["closed"],
            "blocking_total": len(findings["blocking"]),
            "blocking": findings["blocking"][:MAX_LISTED_FINDINGS],
            "accepted_total": len(findings["accepted"]),
            "accepted": findings["accepted"][:MAX_LISTED_FINDINGS],
            "core_open": core_open,
        },
        "exceptions": [
            {"id": item["id"], "target": item["target"], "expires_on": item["expires_on"], "status": item["status"],
             "problems": item["errors"] + item["warnings"]}
            for item in assessed or []
        ],
        # Safety rule 8: a report written into a public repository shows counts and control status only.
        "report_detail": "counts-only" if profile["repository"]["visibility"] == "public" else "full",
        "warnings": warnings,
    }


def _finish(result: Dict[str, Any], code: int) -> int:
    print(json.dumps(result, indent=2))
    return code


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="sdlc-gate", description="Deterministic gate verdict for one phase.")
    parser.add_argument("--project", type=Path, default=Path("."), help="application repository (default: current folder)")
    parser.add_argument("--phase", choices=PHASES, help="phase whose gate to check (default: current_phase in state.yaml)")
    parser.add_argument("--today", type=date.fromisoformat, default=None, help="date for expiry checks (default: today)")
    parser.add_argument("--catalog", type=Path, default=CATALOG_JSON, help="catalog.json to use (default: the plugin's)")
    args = parser.parse_args(argv)
    project = args.project
    result: Dict[str, Any] = {"tool": "sdlc-gate", "project": str(project.resolve())}
    try:
        profile_path = sdlc_dir(project) / "profile.yaml"
    except FileProblem as problem:
        return _finish(dict(result, linked=False, verdict="fail", message=str(problem)), 2)
    if not profile_path.exists() and not profile_path.is_symlink():
        return _finish(dict(result, linked=False, verdict="fail", message="not linked: .sdlc/profile.yaml not found; run /sdlc:init"), 2)
    try:
        catalog = load_catalog(args.catalog)
    except FileProblem as problem:
        return _finish(dict(result, linked=True, verdict="fail", errors=[str(problem)]), 1)
    today = args.today or date.today()
    catalog_ids = {control["id"] for control in catalog_controls(catalog)}
    loaded: Dict[str, Any] = {}
    reports = sdlc_validate.validate_project(project, today, catalog_ids, loaded)
    broken = [report for report in reports if report["file"] in (".sdlc/profile.yaml", ".sdlc/state.yaml") and report["errors"]]
    if broken:
        errors = [error if error.startswith(report["file"]) else f"{report['file']} {error}" for report in broken for error in report["errors"]]
        return _finish(dict(result, linked=True, verdict="fail", errors=errors + ["run sdlc-validate and fix these files first"]), 1)
    phase = args.phase or loaded["state"]["current_phase"]
    result.update(linked=True, phase_source="argument" if args.phase else "state")
    result.update(evaluate(project, phase, today, catalog, loaded, reports))
    return _finish(result, EXIT_CODES[result["verdict"]])


if __name__ == "__main__":
    sys.exit(main())
