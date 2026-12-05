"""Valid sample .sdlc files for the helper tests (not a test module itself).

The YAML texts are what /sdlc:init would write; the dictionaries are the same data parsed with the
YAML-subset parser. TODAY is the fixed date the tests evaluate expiry against.
"""
import json
import sys
from datetime import date
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import yaml_subset  # noqa: E402

TODAY = date(2026, 12, 4)

PROFILE_YAML = """schema: sdlc-profile/v1
app:
  name: notes-app
  description: Personal notes with sharing
  type: [web, api]
repository:
  visibility: public
stack:
  language: typescript
  databases: [postgresql]
  package_manager: pnpm
hosting:
  cloud: aws
  runtime: ec2-docker-compose
  iac: terraform
  environments: [staging, production]
exposure: internet
data:
  classification: confidential
  pii: true
  payments: false
  health: false
ai:
  uses_llm: false
assurance_level: standard
"""

STATE_YAML = """schema: sdlc-state/v1
current_phase: design
phases:
  inception:
    status: approved
    approved_by: owner
    date: 2026-12-01
    gate_report: docs/sdlc/reports/inception-2026-12-01.md
    evidence: [.sdlc/profile.yaml]
  requirements:
    status: not-applicable
    reason: Requirements are covered by the design document.
  design:
    status: in-progress
versions:
  sdlc: 0.1.0
"""

EXCEPTIONS_YAML = """schema: sdlc-exceptions/v1
exceptions:
  - id: EXC-001
    target:
      control: APPSEC-030
    reason: The static analysis rules for the new framework are still being tuned.
    compensating_controls:
      - Manual review of every pull request
    owner: owner
    approved_by: owner
    approved_on: 2026-12-01
    expires_on: 2027-02-15
"""

FINDINGS = {
    "schema": "sdlc-findings/v1",
    "generated_at": "2026-12-04T10:00:00Z",
    "producer": {"name": "appsec", "version": "0.1.0"},
    "findings": [
        {
            "id": "APPSEC-F-0123456789ab",
            "control": "APPSEC-030",
            "severity": "high",
            "confidence": "medium",
            "title": "Unvalidated redirect",
            "location": {"path": "src/redirect.ts", "line": 12},
            "evidence": "The redirect target comes from a query parameter without an allow list.",
            "source": {"type": "tool", "name": "semgrep", "rule_id": "open-redirect"},
            "status": "open",
            "first_seen": "2026-12-03",
        }
    ],
}

PROFILE = yaml_subset.loads(PROFILE_YAML)
STATE = yaml_subset.loads(STATE_YAML)
EXCEPTIONS = yaml_subset.loads(EXCEPTIONS_YAML)


def write_project(root, profile=PROFILE_YAML, state=STATE_YAML, exceptions=EXCEPTIONS_YAML, findings=None, files=None):
    """Write .sdlc files under root; pass None to leave a file out. findings: {file name: data}.

    files: {relative path: text} for other files of the project, such as a gate report.
    """
    sdlc = Path(root) / ".sdlc"
    sdlc.mkdir(parents=True, exist_ok=True)
    for name, text in (("profile.yaml", profile), ("state.yaml", state), ("exceptions.yaml", exceptions)):
        if text is not None:
            (sdlc / name).write_text(text, encoding="utf-8")
    if findings:
        (sdlc / "findings").mkdir(exist_ok=True)
        for name, data in findings.items():
            text = data if isinstance(data, str) else json.dumps(data)
            (sdlc / "findings" / name).write_text(text, encoding="utf-8")
    for relative, text in (files or {}).items():
        path = Path(root) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return sdlc


def finding(**fields):
    """One finding like FINDINGS' first, with fields replaced."""
    return dict(FINDINGS["findings"][0], **fields)


def findings_file(*items):
    return dict(FINDINGS, findings=list(items))
