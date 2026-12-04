"""sdlc-validate: check an application's .sdlc files against the vendored schemas.

Usage: sdlc-validate [--project DIR] [--strict] [--no-check-jsonschema] [--today YYYY-MM-DD]

Checks, in the project (default: the current folder):
- .sdlc/profile.yaml and .sdlc/state.yaml (required) and .sdlc/exceptions.yaml (optional)
  against the profile, state and exceptions schemas;
- .sdlc/findings/*.json against the findings schema, with unique finding IDs;
- risk exceptions: unique IDs, expires_on not before approved_on and at most 90 days later
  (errors); a target control that is not in the catalog (error); expired, expiring within 14 days,
  or without compensating controls (warnings; sdlc-gate fails CORE-005 on them);
- with check-jsonschema installed, the same files again with it (the authoritative validator).
  A copy inside the project folder is never run, and all its runs share one 60-second budget,
  so the helper finishes well inside an agent's 2-minute command limit.

Prints one JSON report. `errors` counts every file error, plus one when check-jsonschema fails
or does not finish; `valid` is true only when `errors` is 0. --strict counts warnings as errors.
Exit codes: 0 valid, 1 invalid, 2 not linked (no .sdlc/profile.yaml) or usage error.
Python 3.9+, standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import schema_check
from sdlc_files import CATALOG_JSON, SCHEMA_DIR, FileProblem, catalog_controls, load_catalog, load_schema, read_json, read_yaml, sdlc_dir

MAX_EXCEPTION_DAYS = 90
EXPIRY_WARNING_DAYS = 14
MAX_FINDINGS_FILES = 200
CHECK_JSONSCHEMA_BUDGET = 60.0  # seconds for all check-jsonschema runs together
YAML_FILES = (("profile.yaml", "profile", True), ("state.yaml", "state", True), ("exceptions.yaml", "exceptions", False))


def _report(name: str, schema: str) -> Dict[str, Any]:
    return {"file": f".sdlc/{name}", "schema": f"sdlc-{schema}/v1", "status": "valid", "errors": [], "warnings": []}


def exception_checks(data: Dict[str, Any], today: date, catalog_ids: Optional[Set[str]]) -> Dict[str, List[str]]:
    """Semantic checks of a schema-valid exceptions file."""
    errors: List[str] = []
    warnings: List[str] = []
    seen: Set[str] = set()
    for index, item in enumerate(data["exceptions"]):
        where = f"/exceptions/{index} ({item['id']})"
        if item["id"] in seen:
            errors.append(f"{where}: duplicate id {item['id']}")
        seen.add(item["id"])
        approved = date.fromisoformat(item["approved_on"])
        expires = date.fromisoformat(item["expires_on"])
        if expires < approved:
            errors.append(f"{where}: expires_on {expires} is before approved_on {approved}")
        elif (expires - approved).days > MAX_EXCEPTION_DAYS:
            errors.append(
                f"{where}: lasts {(expires - approved).days} days; the maximum is {MAX_EXCEPTION_DAYS}, "
                "so renew it with a new approval instead"
            )
        if expires < today:
            warnings.append(f"{where}: expired on {expires}; fix the finding or renew the exception with a new approval")
        elif (expires - today).days <= EXPIRY_WARNING_DAYS:
            warnings.append(f"{where}: expires on {expires}, within {EXPIRY_WARNING_DAYS} days")
        if not item.get("compensating_controls"):
            warnings.append(f"{where}: no compensating controls (CORE-005 requires them)")
        control = item["target"].get("control")
        if control and catalog_ids is not None and control not in catalog_ids:
            errors.append(f"{where}: target control {control} is not in the catalog")
    return {"errors": errors, "warnings": warnings}


def findings_checks(data: Dict[str, Any], catalog_ids: Optional[Set[str]]) -> Dict[str, List[str]]:
    errors: List[str] = []
    warnings: List[str] = []
    seen: Set[str] = set()
    for index, finding in enumerate(data["findings"]):
        if finding["id"] in seen:
            errors.append(f"/findings/{index}: duplicate finding id {finding['id']}")
        seen.add(finding["id"])
        control = finding.get("control")
        if control and catalog_ids is not None and control not in catalog_ids:
            warnings.append(f"/findings/{index}: control {control} is not in the catalog")
    return {"errors": errors, "warnings": warnings}


def _check_file(report: Dict[str, Any], data: Any, schema_name: str) -> bool:
    errors = schema_check.validate(data, load_schema(schema_name))
    if errors:
        report["status"] = "invalid"
        report["errors"].extend(errors)
        return False
    return True


def validate_project(project: Path, today: date, catalog_ids: Optional[Set[str]]) -> List[Dict[str, Any]]:
    """Return one report per file; the caller has checked that .sdlc/profile.yaml exists."""
    reports: List[Dict[str, Any]] = []
    folder = sdlc_dir(project)
    for name, schema_name, required in YAML_FILES:
        path = folder / name
        report = _report(name, schema_name)
        if not path.exists() and not path.is_symlink():
            if required:
                report["status"] = "missing"
                report["errors"].append("required file is missing; /sdlc:init creates it")
                reports.append(report)
            continue
        reports.append(report)
        try:
            data = read_yaml(path)
        except FileProblem as problem:
            report["status"] = "unreadable"
            report["errors"].append(f"{report['file']} {problem}")
            continue
        if _check_file(report, data, schema_name) and schema_name == "exceptions":
            result = exception_checks(data, today, catalog_ids)
            report["errors"].extend(result["errors"])
            report["warnings"].extend(result["warnings"])
            if result["errors"]:
                report["status"] = "invalid"
    findings = folder / "findings"
    if findings.is_symlink():
        reports.append({**_report("findings", "findings"), "status": "unreadable",
                        "errors": [".sdlc/findings is a symbolic link; the helpers read only a real folder"]})
    elif findings.is_dir():
        paths = sorted(findings.glob("*.json"))
        if len(paths) > MAX_FINDINGS_FILES:
            reports.append({**_report("findings", "findings"), "status": "invalid",
                            "errors": [f"more than {MAX_FINDINGS_FILES} findings files"]})
            paths = paths[:MAX_FINDINGS_FILES]
        for path in paths:
            report = _report(f"findings/{path.name}", "findings")
            reports.append(report)
            try:
                data = read_json(path)
            except FileProblem as problem:
                report["status"] = "unreadable"
                report["errors"].append(f"{report['file']} {problem}")
                continue
            if _check_file(report, data, "findings"):
                result = findings_checks(data, catalog_ids)
                report["errors"].extend(result["errors"])
                report["warnings"].extend(result["warnings"])
                if result["errors"]:
                    report["status"] = "invalid"
    return reports


def _inside(path: Path, folder: Path) -> bool:
    try:
        path.resolve().relative_to(folder.resolve())
        return True
    except ValueError:
        return False


def run_check_jsonschema(project: Path, reports: List[Dict[str, Any]]) -> Dict[str, Any]:
    found = shutil.which("check-jsonschema")
    if not found:
        return {"status": "not installed", "hint": "optional: pipx install check-jsonschema"}
    # which() returns a relative path for a relative PATH entry such as node_modules/.bin. It is
    # relative to the current folder, but subprocess would look it up from cwd=project, so the
    # check and the run must both use the same absolute path.
    executable = os.path.abspath(found)
    if _inside(Path(executable), project):
        return {"status": "ignored", "detail": "the check-jsonschema found on PATH is inside the project folder"}
    groups: Dict[str, List[str]] = {}
    for report in reports:
        if report["status"] not in ("missing", "unreadable") and report["file"].endswith((".yaml", ".json")):
            name = report["schema"].split("-", 1)[1].split("/", 1)[0]
            groups.setdefault(name, []).append(report["file"])
    output: List[str] = []
    status = "passed"
    deadline = time.monotonic() + CHECK_JSONSCHEMA_BUDGET
    for name, files in sorted(groups.items()):
        command = [executable, "--schemafile", str(SCHEMA_DIR / f"{name}.schema.json"), "--", *files]
        remaining = deadline - time.monotonic()
        try:
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, CHECK_JSONSCHEMA_BUDGET)
            result = subprocess.run(command, cwd=project, capture_output=True, text=True, timeout=remaining)
        except (OSError, subprocess.TimeoutExpired) as error:
            reason = f"took longer than {CHECK_JSONSCHEMA_BUDGET:.0f} s" if isinstance(error, subprocess.TimeoutExpired) else type(error).__name__
            return {"status": "error", "output": [f"check-jsonschema did not finish: {reason}"]}
        if result.returncode != 0:
            status = "failed"
            lines = (result.stdout + result.stderr).splitlines()
            output.extend(line[:300] for line in lines[:20])
    return {"status": status, "output": output} if output else {"status": status}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="sdlc-validate", description="Check the .sdlc files of an application.")
    parser.add_argument("--project", type=Path, default=Path("."), help="application repository (default: current folder)")
    parser.add_argument("--strict", action="store_true", help="count warnings as errors")
    parser.add_argument("--no-check-jsonschema", action="store_true", help="do not run check-jsonschema even when installed")
    parser.add_argument("--today", type=date.fromisoformat, default=None, help="date for expiry checks (default: today)")
    args = parser.parse_args(argv)
    project = args.project
    result: Dict[str, Any] = {"tool": "sdlc-validate", "project": str(project.resolve())}
    try:
        linked = (sdlc_dir(project) / "profile.yaml").exists() or (sdlc_dir(project) / "profile.yaml").is_symlink()
    except FileProblem as problem:
        result.update(valid=False, linked=False, message=str(problem))
        print(json.dumps(result, indent=2))
        return 2
    if not linked:
        result.update(valid=False, linked=False, message="not linked: .sdlc/profile.yaml not found; run /sdlc:init")
        print(json.dumps(result, indent=2))
        return 2
    catalog_ids: Optional[Set[str]] = None
    notes: List[str] = []
    try:
        catalog_ids = {control["id"] for control in catalog_controls(load_catalog(CATALOG_JSON))}
    except FileProblem as problem:
        notes.append(f"control IDs not checked: {problem}")
    reports = validate_project(project, args.today or date.today(), catalog_ids)
    checker = {"status": "skipped"} if args.no_check_jsonschema else run_check_jsonschema(project, reports)
    errors = sum(len(report["errors"]) for report in reports)
    if checker["status"] in ("failed", "error"):
        errors += 1
    warnings = sum(len(report["warnings"]) for report in reports)
    valid = errors == 0 and not (args.strict and warnings)
    result.update(valid=valid, linked=True, errors=errors, warnings=warnings, files=reports, check_jsonschema=checker)
    if notes:
        result["notes"] = notes
    print(json.dumps(result, indent=2))
    return 0 if valid else 1


if __name__ == "__main__":
    sys.exit(main())
