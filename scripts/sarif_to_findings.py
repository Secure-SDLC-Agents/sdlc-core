#!/usr/bin/env python3
"""Convert SARIF 2.1.0 scanner output into SDLC findings (schema sdlc-findings/v1).

Usage:
  sarif_to_findings.py --domain APPSEC [--producer NAME] [--control-map MAP.json]
                       [--base-dir DIR] [--output FILE] [--fail-on SEVERITY]
                       REPORT.sarif [REPORT.sarif ...]

Design rules (ADR-0003):
  * Python 3.9+, standard library only.
  * Never copies code snippets out of SARIF: secret scanners such as gitleaks put the
    secret value in the snippet. Evidence is built from the rule id and message only.
  * Finding ids are stable fingerprints, so the same issue keeps its id across runs.

The control map is a JSON object {"rules": {"<rule-id glob>": "<CONTROL-ID>"}}; the first
matching glob wins.

Exit codes: 0 = converted (and nothing at or above --fail-on), 1 = findings at or above
--fail-on, 2 = usage or input error.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import unquote, urlparse

SCHEMA = "sdlc-findings/v1"
PRODUCER_VERSION = "0.1.0"
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
LEVEL_TO_SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
PRECISION_TO_CONFIDENCE = {"very-high": "high", "high": "high", "medium": "medium", "low": "low"}
CONTROL_RE = re.compile(r"^(CORE|ARCH|APPSEC|TEST|CICD|IAC|CLOUD|NET|HARD|QA|REL|SRE|AI|GRC)-[0-9]{3}$")
DOMAIN_RE = re.compile(r"^[A-Z][A-Z0-9]*$")
CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
MAX_TITLE = 200
MAX_EVIDENCE = 1000
MAX_REMEDIATION = 2000


class InputError(Exception):
    """Raised for unreadable or invalid input."""


def severity_from_score(score: float) -> str:
    """Map a CVSS-style score (SARIF security-severity) to a qualitative band."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def _text(value: Any) -> str:
    if isinstance(value, dict):
        value = value.get("text") or value.get("markdown") or ""
    return " ".join(str(value or "").split())


def _truncate(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[: limit - 1].rstrip() + "…"


def _rules_by_id(run: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    tool = run.get("tool") or {}
    components = [tool.get("driver") or {}] + list(tool.get("extensions") or [])
    rules: Dict[str, Dict[str, Any]] = {}
    for component in components:
        for rule in component.get("rules") or []:
            if isinstance(rule, dict) and rule.get("id"):
                rules[rule["id"]] = rule
    return rules


def _rule_for(result: Dict[str, Any], run: Dict[str, Any], rules: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    rule_id = result.get("ruleId") or (result.get("rule") or {}).get("id")
    if rule_id and rule_id in rules:
        return rules[rule_id]
    index = result.get("ruleIndex")
    driver_rules = ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
    if isinstance(index, int) and 0 <= index < len(driver_rules):
        return driver_rules[index]
    return {"id": rule_id} if rule_id else {}


def _severity(result: Dict[str, Any], rule: Dict[str, Any]) -> str:
    props: Dict[str, Any] = {}
    props.update(rule.get("properties") or {})
    props.update(result.get("properties") or {})
    score = props.get("security-severity")
    if score is not None:
        try:
            return severity_from_score(float(score))
        except (TypeError, ValueError):
            pass
    level = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
    return LEVEL_TO_SEVERITY.get(level, "medium")


def _confidence(rule: Dict[str, Any]) -> str:
    precision = str((rule.get("properties") or {}).get("precision", "")).lower()
    return PRECISION_TO_CONFIDENCE.get(precision, "medium")


def _relative_path(uri: str, base_dir: Path) -> str:
    if not uri:
        return "(unknown)"
    parsed = urlparse(uri)
    path = unquote(parsed.path) if parsed.scheme == "file" else unquote(uri)
    candidate = Path(path)
    if candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(base_dir.resolve()).as_posix()
        except ValueError:
            return candidate.as_posix()
    relative = candidate.as_posix()  # pathlib already drops a leading "./"
    return relative if relative not in ("", ".") else "(unknown)"


def _location(result: Dict[str, Any], base_dir: Path) -> Dict[str, Any]:
    locations = result.get("locations") or []
    physical = (locations[0].get("physicalLocation") or {}) if locations else {}
    artifact = physical.get("artifactLocation") or {}
    region = physical.get("region") or {}
    location: Dict[str, Any] = {"path": _relative_path(str(artifact.get("uri") or ""), base_dir)}
    start = region.get("startLine")
    end = region.get("endLine")
    if isinstance(start, int) and start >= 1:
        location["line"] = start
        if isinstance(end, int) and end >= start:
            location["end_line"] = end
    return location


def _references(rule: Dict[str, Any], message: str) -> List[str]:
    refs: List[str] = []
    tags = (rule.get("properties") or {}).get("tags") or []
    for text in [*map(str, tags), _text(rule.get("fullDescription")), message]:
        for match in CWE_RE.findall(text):
            ref = match.upper()
            if ref not in refs:
                refs.append(ref)
    help_uri = rule.get("helpUri")
    if help_uri and help_uri not in refs:
        refs.append(str(help_uri))
    return refs


def _control(rule_id: str, control_map: Dict[str, str]) -> Optional[str]:
    for pattern, control in control_map.items():
        if fnmatch.fnmatchcase(rule_id, pattern):
            return control
    return None


def fingerprint(domain: str, tool: str, rule_id: str, location: Dict[str, Any], title: str) -> str:
    key = "|".join([tool, rule_id, location.get("path", ""), str(location.get("line", "")), title])
    return f"{domain}-F-{hashlib.sha256(key.encode('utf-8')).hexdigest()[:12]}"


def convert(
    sarif: Dict[str, Any],
    domain: str,
    control_map: Optional[Dict[str, str]] = None,
    base_dir: Optional[Path] = None,
    today: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Return findings (dicts in sdlc-findings/v1 shape) for one SARIF document."""
    if not isinstance(sarif, dict) or not isinstance(sarif.get("runs"), list):
        raise InputError("not a SARIF document: missing 'runs' array")
    control_map = control_map or {}
    base_dir = base_dir or Path.cwd()
    today = today or dt.date.today().isoformat()
    findings: List[Dict[str, Any]] = []
    for run in sarif["runs"]:
        driver = ((run.get("tool") or {}).get("driver") or {})
        tool_name = str(driver.get("name") or "unknown-tool")
        tool_version = driver.get("semanticVersion") or driver.get("version")
        rules = _rules_by_id(run)
        for result in run.get("results") or []:
            if (result.get("suppressions") or []) or result.get("baselineState") == "absent":
                continue
            rule = _rule_for(result, run, rules)
            rule_id = str(rule.get("id") or result.get("ruleId") or "unknown-rule")
            message = _text(result.get("message"))
            title = _truncate(
                _text(rule.get("shortDescription")) or str(rule.get("name") or "") or message or rule_id,
                MAX_TITLE,
            )
            location = _location(result, base_dir)
            finding: Dict[str, Any] = {
                "id": fingerprint(domain, tool_name, rule_id, location, title),
                "severity": _severity(result, rule),
                "confidence": _confidence(rule),
                "title": title,
                "location": location,
                "evidence": _truncate(f"{tool_name} rule {rule_id}: {message or title}", MAX_EVIDENCE),
                "references": _references(rule, message),
                "source": {"type": "tool", "name": tool_name, "rule_id": rule_id},
                "status": "open",
                "first_seen": today,
            }
            if tool_version:
                finding["source"]["version"] = str(tool_version)
            control = _control(rule_id, control_map)
            if control:
                finding["control"] = control
            remediation = _text(rule.get("help")) or _text(rule.get("fullDescription"))
            if remediation:
                finding["remediation"] = _truncate(remediation, MAX_REMEDIATION)
            findings.append(finding)
    return findings


def merge(findings: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """De-duplicate by id and sort by severity, then path, then line."""
    unique: Dict[str, Dict[str, Any]] = {}
    for finding in findings:
        unique.setdefault(finding["id"], finding)
    return sorted(
        unique.values(),
        key=lambda f: (
            SEVERITY_ORDER.index(f["severity"]),
            f["location"].get("path", ""),
            f["location"].get("line", 0),
        ),
    )


def document(findings: List[Dict[str, Any]], producer: str) -> Dict[str, Any]:
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    return {
        "schema": SCHEMA,
        "generated_at": now.isoformat().replace("+00:00", "Z"),
        "producer": {"name": producer, "version": PRODUCER_VERSION},
        "findings": findings,
    }


def _load_json(path: Path, what: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise InputError(f"cannot read {what} {path}: {exc.strerror or exc}") from exc
    except json.JSONDecodeError as exc:
        raise InputError(f"{what} {path} is not valid JSON: {exc.msg} (line {exc.lineno})") from exc


def _load_control_map(path: Optional[Path]) -> Dict[str, str]:
    if path is None:
        return {}
    data = _load_json(path, "control map")
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, dict):
        raise InputError(f"control map {path} must be an object with a 'rules' object")
    for pattern, control in rules.items():
        if not isinstance(control, str) or not CONTROL_RE.match(control):
            raise InputError(f"control map {path}: '{pattern}' maps to invalid control id {control!r}")
    return rules


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Convert SARIF 2.1.0 to SDLC findings (sdlc-findings/v1).")
    parser.add_argument("reports", nargs="+", type=Path, help="SARIF files")
    parser.add_argument("--domain", required=True, help="finding id prefix, e.g. APPSEC")
    parser.add_argument("--producer", default="sarif-to-findings", help="producer name written to the output")
    parser.add_argument("--control-map", type=Path, help='JSON: {"rules": {"<glob>": "<CONTROL-ID>"}}')
    parser.add_argument("--base-dir", type=Path, default=Path.cwd(), help="make absolute paths relative to this")
    parser.add_argument("--output", type=Path, help="write here instead of stdout")
    parser.add_argument("--fail-on", choices=SEVERITY_ORDER, help="exit 1 if any finding is at or above this")
    args = parser.parse_args(argv)

    if not DOMAIN_RE.match(args.domain):
        print(f"error: --domain must be upper-case letters/digits, got {args.domain!r}", file=sys.stderr)
        return 2
    try:
        control_map = _load_control_map(args.control_map)
        collected: List[Dict[str, Any]] = []
        for report in args.reports:
            collected.extend(convert(_load_json(report, "SARIF report"), args.domain, control_map, args.base_dir))
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings = merge(collected)
    text = json.dumps(document(findings, args.producer), indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)

    if args.fail_on:
        threshold = SEVERITY_ORDER.index(args.fail_on)
        if any(SEVERITY_ORDER.index(f["severity"]) <= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
