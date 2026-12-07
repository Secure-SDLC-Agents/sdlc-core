#!/usr/bin/env python3
"""SessionStart hook session-context.

In a repository linked to SDLC Agents (one with .sdlc/profile.yaml) it adds one line to the
session context: app, assurance level, current phase, open critical and high findings, and
risk exceptions that have expired or expire within 14 days. The line ends with a fixed routing
sentence: domain work, such as a code review, belongs to its domain plugin, and when that plugin
is not installed the model says so and records nothing for it. In any other repository it prints
nothing (decision 2 of the sdlc-core spec).

A convenience hook, so it fails open: any problem means no context. Values from the
repository are checked against the schema's patterns and enums before they enter the
context, so a crafted profile cannot inject text. Python 3.9+, standard library only; the
YAML files are read with narrow regular expressions.
"""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import date, timedelta
from pathlib import Path
from typing import Optional

APP_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")  # profile.schema.json app.name
LEVELS = {"baseline", "standard", "high"}
PHASES = {"inception", "requirements", "design", "implementation", "build", "infrastructure", "verification", "release", "operate"}
EXPIRY_WINDOW_DAYS = 14
# sdlc-core links, gates and tracks; domain work belongs to the domain plugins (spec section 9).
ROUTING = (
    "Domain work belongs to its SDLC Agents plugin: code review and vulnerability triage to appsec (sdlc-appsec), "
    "threat models to architect (sdlc-architect), tests to testing (sdlc-testing), pipelines to cicd (sdlc-cicd), "
    "infrastructure code to iac (sdlc-iac). "
    "If that plugin is not installed, say so first, present any help as a general review rather than an "
    "SDLC Agents check, and record no findings for that domain."
)
MAX_FILE_BYTES = 2_000_000


def _read(path: Path) -> str:
    if not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def _scalar(text: str, pattern: str) -> str:
    match = re.search(pattern, text, flags=re.M)
    return match.group(1).strip().strip("'\"") if match else ""


def _app_name(profile: str) -> str:
    """Return app.name, reading the indented lines under the top-level `app:` key one by one.

    A single regular expression over several lines backtracks exponentially when the key is
    missing, which would stall the session start until the hook times out.
    """
    in_app = False
    for line in profile.splitlines():
        if not in_app:
            in_app = re.match(r"app:[ \t]*$", line) is not None
            continue
        if line and not line[0].isspace():
            break  # the next top-level key
        match = re.match(r"[ \t]+name:[ \t]*(\S+)", line)
        if match:
            return match.group(1).strip("'\"")
    return ""


def _checked(value: str, allowed, fallback: str) -> str:
    valid = bool(allowed.match(value)) if hasattr(allowed, "match") else value in allowed
    return value if valid else fallback


def summary(project: Path, today: date) -> Optional[str]:
    sdlc = project / ".sdlc"
    profile = _read(sdlc / "profile.yaml")
    if not profile:
        return None
    state = _read(sdlc / "state.yaml")

    name = _checked(_app_name(profile), APP_NAME, "unnamed")
    level = _checked(_scalar(profile, r"^assurance_level:[ \t]*(\S+)"), LEVELS, "unknown")
    phase = _checked(_scalar(state, r"^current_phase:[ \t]*(\S+)"), PHASES, "unknown")

    open_findings = {"critical": 0, "high": 0}
    findings_dir = sdlc / "findings"
    for path in sorted(findings_dir.glob("*.json")) if findings_dir.is_dir() else []:
        try:
            data = json.loads(_read(path) or "{}")
        except ValueError:
            continue
        findings = data.get("findings") if isinstance(data, dict) else None
        for finding in findings if isinstance(findings, list) else []:
            if isinstance(finding, dict) and finding.get("status") == "open" and finding.get("severity") in open_findings:
                open_findings[finding["severity"]] += 1

    expired = expiring = 0
    horizon = today + timedelta(days=EXPIRY_WINDOW_DAYS)
    exceptions = _read(sdlc / "exceptions.yaml")
    for raw in re.findall(r"^[ \t]*(?:-[ \t]*)?expires_on:[ \t]*[\"']?(\d{4}-\d{2}-\d{2})[\"']?[ \t]*$", exceptions, flags=re.M):
        try:
            expires = date.fromisoformat(raw)
        except ValueError:
            continue
        if expires < today:
            expired += 1
        elif expires <= horizon:
            expiring += 1

    return (
        f"SDLC Agents: app '{name}', assurance level '{level}', current phase '{phase}'. "
        f"Open findings: {open_findings['critical']} critical, {open_findings['high']} high. "
        f"Risk exceptions: {expired} expired, {expiring} expiring within {EXPIRY_WINDOW_DAYS} days. "
        "Use /sdlc:status for details and /sdlc:next for the next step. "
        f"{ROUTING}"
    )


def main() -> int:
    try:
        project = Path(os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
        context = summary(project, date.today())
    except Exception:  # noqa: BLE001 - fail open: context is a convenience
        return 0
    if context:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": context}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
