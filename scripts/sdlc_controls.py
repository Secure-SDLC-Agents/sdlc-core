"""sdlc-controls: list the catalog controls for an application and a phase.

Usage: sdlc-controls [--project DIR] [--phase PHASE] [--catalog FILE]

Reads .sdlc/profile.yaml (it must be valid against the profile schema) and the phase from
--phase, else .sdlc/state.yaml `current_phase`, else `inception`. Each control gets a scope:
- `not-applicable`: the app's assurance level is below the control's level, or its
  `applies_when` expression is false for the profile;
- `in-scope`: the control's phase is the given phase or an earlier one (controls accumulate);
  CORE-005 (risk exceptions) is in scope at every phase, because every gate evaluates it;
- `upcoming`: the control starts in a later phase.
An `applies_when` expression that does not fit the profile schema (for example an unknown field,
which would read as null) or cannot be evaluated counts as applicable (fail closed) and is
reported in `warnings`.

Prints one JSON report. Exit codes: 0 done, 1 invalid profile, state or catalog, 2 not linked or
usage error. Python 3.9+, standard library only.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import applies_when
import schema_check
from sdlc_files import CATALOG_JSON, LEVELS, PHASES, FileProblem, load_catalog, load_schema, read_yaml, sdlc_dir

EVERY_GATE = {"CORE-005"}
SCOPES = ("in-scope", "upcoming", "not-applicable")


def scope_of(
    control: Dict[str, Any], profile: Dict[str, Any], phase: str, profile_schema: Dict[str, Any]
) -> Tuple[str, str, Optional[str]]:
    """Return (scope, reason, warning or None) for one control."""
    level = control["level"]
    if LEVELS.index(level) > LEVELS.index(profile["assurance_level"]):
        return "not-applicable", f"needs assurance level '{level}' or higher", None
    expression = control.get("applies_when")
    warning = None
    # An unknown field would read as null and could silently make a control not applicable, so the
    # expression is checked against the profile schema before it is evaluated.
    problems = applies_when.check(expression, profile_schema)
    if problems:
        warning = f"{control['id']}: applies_when is invalid ({'; '.join(problems)}); treated as applicable"
    else:
        try:
            if not applies_when.applies(expression, profile):
                return "not-applicable", f"applies_when is false: {expression}", None
        except applies_when.AppliesWhenError as error:
            warning = f"{control['id']}: applies_when could not be evaluated ({error}); treated as applicable"
    if control["id"] in EVERY_GATE:
        return "in-scope", "evaluated at every gate", warning
    if PHASES.index(control["phase"]) <= PHASES.index(phase):
        return "in-scope", f"applies from the {control['phase']} phase", warning
    return "upcoming", f"applies from the {control['phase']} phase", warning


def list_controls(catalog: Dict[str, Any], profile: Dict[str, Any], phase: str) -> Dict[str, Any]:
    controls: List[Dict[str, Any]] = []
    warnings: List[str] = []
    profile_schema = load_schema("profile")
    for entry in catalog["catalogs"]:
        for control in entry["controls"]:
            scope, reason, warning = scope_of(control, profile, phase, profile_schema)
            if warning:
                warnings.append(warning)
            controls.append({
                "id": control["id"],
                "title": control["title"],
                "phase": control["phase"],
                "level": control["level"],
                "scope": scope,
                "reason": reason,
                "applies_when": control.get("applies_when") or None,
                "verified_by": control["verified_by"],
                "enforced_in": control.get("enforced_in", []),
            })
    summary = {scope: sum(1 for control in controls if control["scope"] == scope) for scope in SCOPES}
    return {
        "catalog": {entry["domain"]: entry["version"] for entry in catalog["catalogs"]},
        "summary": summary,
        "controls": controls,
        "warnings": warnings,
    }


def _fail(result: Dict[str, Any], code: int, **fields: Any) -> int:
    result.update(fields)
    print(json.dumps(result, indent=2))
    return code


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="sdlc-controls", description="List the controls for an application and a phase.")
    parser.add_argument("--project", type=Path, default=Path("."), help="application repository (default: current folder)")
    parser.add_argument("--phase", choices=PHASES, help="phase to list controls for (default: current_phase in state.yaml)")
    parser.add_argument("--catalog", type=Path, default=CATALOG_JSON, help="catalog.json to use (default: the plugin's)")
    args = parser.parse_args(argv)
    result: Dict[str, Any] = {"tool": "sdlc-controls", "project": str(args.project.resolve())}
    try:
        folder = sdlc_dir(args.project)
    except FileProblem as problem:
        return _fail(result, 2, linked=False, message=str(problem))
    profile_path = folder / "profile.yaml"
    if not profile_path.exists() and not profile_path.is_symlink():
        return _fail(result, 2, linked=False, message="not linked: .sdlc/profile.yaml not found; run /sdlc:init")
    try:
        profile = read_yaml(profile_path)
    except FileProblem as problem:
        return _fail(result, 1, linked=True, errors=[f".sdlc/profile.yaml {problem}"])
    errors = [f".sdlc/profile.yaml {error}" for error in schema_check.validate(profile, load_schema("profile"))]
    if errors:
        return _fail(result, 1, linked=True, errors=errors + ["run sdlc-validate and fix the profile first"])

    phase, source = args.phase, "argument"
    state_path = folder / "state.yaml"
    if phase is None and (state_path.exists() or state_path.is_symlink()):
        try:
            state = read_yaml(state_path)
        except FileProblem as problem:
            return _fail(result, 1, linked=True, errors=[f".sdlc/state.yaml {problem}"])
        errors = [f".sdlc/state.yaml {error}" for error in schema_check.validate(state, load_schema("state"))]
        if errors:
            return _fail(result, 1, linked=True, errors=errors)
        phase, source = state["current_phase"], "state"
    if phase is None:
        phase, source = PHASES[0], "default"

    try:
        catalog = load_catalog(args.catalog)
    except FileProblem as problem:
        return _fail(result, 1, linked=True, errors=[str(problem)])
    result.update(
        linked=True,
        app=profile["app"]["name"],
        assurance_level=profile["assurance_level"],
        phase=phase,
        phase_source=source,
    )
    result.update(list_controls(catalog, profile, phase))
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
