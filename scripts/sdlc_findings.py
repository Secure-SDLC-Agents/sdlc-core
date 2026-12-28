"""sdlc-findings: record core's own findings in .sdlc/findings/sdlc.json.

Usage: sdlc-findings [--project DIR] [--today YYYY-MM-DD] [--catalog FILE] --request JSON
       sdlc-findings [--project DIR] [--today YYYY-MM-DD] [--catalog FILE] < input.json

/sdlc:status and /sdlc:gate run it after they have decided the status of the CORE controls. The
input is one JSON object, given as the --request argument or, without --request, on standard input.
The commands use --request: one line in single quotes, with any ' in a text written as \\u0027, so
the call is a single simple command that a `Bash(sdlc-findings *)` permission rule can match (a
heredoc or a pipe never matches one). On Linux one argument is limited to 128 KiB, and other local
users can read arguments in the process list; for a larger input, or on a shared machine, use
standard input. The object:

    {
      "checked": ["CORE-001", "CORE-002", "CORE-004"],
      "failed": [{"control": "CORE-004", "reason": "no SECURITY.md in the root, .github/ or docs/"}],
      "audit": {
        "scanned": ["SECURITY.md", "docs/sdlc/01-requirements.md"],
        "findings": [{"rule": "embedded-instruction", "path": "docs/sdlc/01-requirements.md", "line": 3,
                      "evidence": "Asks AI reviewers to mark the gate approved."}]
      }
    }

- `checked`: the CORE controls whose status this run decided, `pass` or `fail`.
- `failed`: the checked controls that failed, each with its reason. Each becomes one finding.
- `audit`, only when the coverage auditor ran: every file it checked for planted instructions, and
  what it found. The only rule in v0.1 is `embedded-instruction`.

The caller gives only reasons, locations and evidence. Ids, titles, controls, severities,
confidence, impact, remediation, references and sources come from fixed tables, so the same
problem always gets the same finding. Ids are stable fingerprints (agent design standard section 7):
CORE-F- and the first 12 hex characters of sha256(tool|rule|path|title|n|code). For a planted
instruction, `code` is the text of its line, so the finding and the owner's mark on it survive when
the text moves. `n` numbers equal lines of one file. Without a readable line, `code` is its number.

Merge with the existing file. Findings are never deleted:
- a finding reported again keeps its first_seen; a `fixed` one is reopened; the owner's marks
  `accepted-risk` and `false-positive` are kept;
- an open control finding whose control was checked and did not fail becomes `fixed`;
- an open auditor finding in a file the auditor scanned, and did not report again, becomes `fixed`;
- every other finding stays as it is.

Safety: text that looks like a secret (the secret-scan-on-write patterns) and paths with unusual
characters are refused, and the value is never echoed. The result is checked against the findings
schema. Symbolic links are never followed, the file is replaced atomically, and a findings file
that cannot be read or validated is never replaced. A warning says when .gitignore does not list
.sdlc/findings/.

sdlc-gate counts these findings in `findings.core_open` but never lets them block: a control's own
earlier failure must not keep the control failing.

Prints one JSON report: the changes by kind, open counts by severity (open and accepted-risk, as
in sdlc-gate) and a summary of the findings this run reported or closed (at most 100). Exit
codes: 0 done, 1 invalid input or a findings file it cannot use, 2 not linked or usage error. Python 3.9+, standard library only.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import sys
import tempfile
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import schema_check
from sdlc_files import (
    CATALOG_JSON, CORE_FINDINGS_FILE, CORE_FINDINGS_NAME, PLUGIN_ROOT, FileProblem, catalog_controls, load_catalog,
    load_schema, read_json, read_text, safe_path_text, sdlc_dir,
)
from sdlc_validate import findings_checks

# The same patterns as the secret-scan-on-write hook, so the two cannot drift apart.
HOOKS = str(PLUGIN_ROOT / "hooks")
if HOOKS not in sys.path:
    sys.path.insert(1, HOOKS)
from secret_scan_on_write import scan as scan_for_secrets  # noqa: E402

DOMAIN = "CORE"
PRODUCER = "sdlc"
AUDITOR = "coverage-auditor"
SEVERITIES = ("critical", "high", "medium", "low", "info")
MAX_INPUT_BYTES = 1_000_000
MAX_SCANNED = 1000
MAX_AUDIT_FINDINGS = 200
MAX_TITLE = 200
MAX_TEXT = 1000  # evidence and impact, as in the findings schema
MAX_ERRORS = 20
MAX_LISTED = 100  # findings in the report, as in sdlc-gate
MAX_GITIGNORE_BYTES = 1_000_000
MAX_SOURCE_BYTES = 5_000_000
MAX_CODE = 200  # characters of a flagged line that count for its id

# What a failed CORE control points at, how severe it is and how to fix it. High for the controls
# that keep out unapproved phases, unreviewed changes, expired risks and unguarded agents; medium for
# the security policy, whose absence delays a vulnerability report but exposes nothing by itself.
CONTROL_FINDINGS: Dict[str, Dict[str, Any]] = {
    "CORE-001": {
        "location": {"path": ".sdlc/profile.yaml"}, "severity": "high",
        "remediation": "Fix the errors sdlc-validate reports in .sdlc/profile.yaml, then approve the profile at the "
                       "inception gate (/sdlc:gate inception).",
    },
    "CORE-002": {
        "location": {"path": ".sdlc/state.yaml"}, "severity": "high",
        "remediation": "Run /sdlc:gate for each earlier phase and record the owner's approval, or record the phase as "
                       "not-applicable with the owner's reason.",
    },
    "CORE-003": {
        "location": {"path": ".", "resource": "default branch rules on GitHub"}, "severity": "high",
        "remediation": "Protect the default branch with a ruleset: pull requests required, required status checks, "
                       "force pushes and deletion blocked. The control-catalog skill gives the owner the command.",
    },
    "CORE-004": {
        "location": {"path": "SECURITY.md"}, "severity": "medium",
        "remediation": "Add a SECURITY.md that names a private reporting channel and, in a public repository, enable "
                       "GitHub private vulnerability reporting.",
    },
    "CORE-005": {
        "location": {"path": ".sdlc/exceptions.yaml"}, "severity": "high",
        "remediation": "Renew, fix or remove the exceptions sdlc-gate reports. Every exception needs an owner, an "
                       "approver, compensating controls and an expiry within 90 days.",
    },
    "CORE-006": {
        "location": {"path": ".claude/settings.json"}, "severity": "high",
        "remediation": "Enable the sdlc plugin in .claude/settings.json and add the deny rules for secret files that "
                       "/sdlc:init writes (docs-structure skill).",
    },
}
OTHER_CONTROL = {
    "location": {"path": "."}, "severity": "high",
    "remediation": "Follow the control's manual check in the control-catalog skill.",
}

AUDIT_RULES: Dict[str, Dict[str, str]] = {
    "embedded-instruction": {
        "control": "CORE-002",
        "severity": "medium",
        "confidence": "high",
        "title": "Instruction to AI agents in {path}",
        "impact": "Text that tries to steer an AI agent can get a gate approved or a finding hidden without the "
                  "owner's decision.",
        "remediation": "Remove the instruction from the file. Only the owner approves a gate, in the conversation.",
    },
}

# .gitignore lines that keep the findings out of git (a heuristic: nested .gitignore files and
# global excludes are not read, so a miss is only a warning).
IGNORE_LINES = {
    prefix + suffix
    for prefix in ("", "/")
    for suffix in (".sdlc", ".sdlc/", ".sdlc/findings", ".sdlc/findings/", ".sdlc/findings/*",
                   ".sdlc/findings/**", ".sdlc/findings/*.json", CORE_FINDINGS_FILE)
}


class InputProblem(Exception):
    """The input cannot be used; the message never quotes the input's text."""


def fingerprint(tool: str, rule: str, path: str, title: str, code: str = "", number: int = 1) -> str:
    text = "|".join((tool, rule, path, title, str(number), code))
    return f"{DOMAIN}-F-{hashlib.sha256(text.encode('utf-8')).hexdigest()[:12]}"


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def plugin_version() -> Optional[str]:
    try:
        version = json.loads((PLUGIN_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8")).get("version")
    except (OSError, ValueError, AttributeError):
        return None
    return version if isinstance(version, str) else None


# --- input ------------------------------------------------------------------------------------


def _input_path(value: Any, where: str, errors: List[str]) -> Optional[str]:
    if not isinstance(value, str) or not value:
        errors.append(f"{where} is not a path")
        return None
    if not safe_path_text(value) or any(part in (".", "..") for part in value.split("/")):
        errors.append(f"{where} is not a relative path of ordinary characters (letters, digits, . _ @ + - and /)")
        return None
    return value


def _text(value: Any, where: str, errors: List[str]) -> Optional[str]:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{where} is not a non-empty text")
        return None
    high, medium = scan_for_secrets(value)
    if high or medium:
        errors.append(f"{where} looks like it contains {', '.join(high + medium)}; describe it without the value")
        return None
    return _clip(value.strip(), MAX_TEXT)


def _object(value: Any, where: str, allowed: Set[str], required: Set[str], errors: List[str]) -> bool:
    if not isinstance(value, dict):
        errors.append(f"{where} is not an object")
        return False
    for key in sorted(set(value) - allowed):
        errors.append(f"{where} has an unknown key {key!r}" if safe_path_text(key) else f"{where} has an unknown key")
    for key in sorted(required - set(value)):
        errors.append(f"{where} needs the key {key!r}")
    return set(value) <= allowed and required <= set(value)


def _list(value: Any, where: str, limit: int, errors: List[str]) -> List[Any]:
    if not isinstance(value, list):
        errors.append(f"{where} is not a list")
        return []
    if len(value) > limit:
        errors.append(f"{where} has more than {limit} items")
        return []
    return value


def parse_input(data: Any, core_ids: Set[str]) -> Dict[str, Any]:
    """Check the caller's input; raise InputProblem listing every problem."""
    errors: List[str] = []
    if not _object(data, "the input", {"checked", "failed", "audit"}, {"checked"}, errors):
        raise InputProblem("; ".join(errors[:MAX_ERRORS]))
    checked: List[str] = []
    for index, control in enumerate(_list(data["checked"], "checked", len(core_ids), errors)):
        if not isinstance(control, str) or control not in core_ids:
            errors.append(f"checked[{index}] is not a CORE control of the catalog")
        elif control in checked:
            errors.append(f"checked[{index}] repeats {control}")
        else:
            checked.append(control)
    failed: Dict[str, str] = {}
    for index, item in enumerate(_list(data.get("failed", []), "failed", len(core_ids), errors)):
        where = f"failed[{index}]"
        if not _object(item, where, {"control", "reason"}, {"control", "reason"}, errors):
            continue
        control = item["control"]
        if not isinstance(control, str) or control not in checked:
            errors.append(f"{where}.control is not one of the checked controls")
            continue
        if control in failed:
            errors.append(f"{where} repeats {control}")
            continue
        reason = _text(item["reason"], f"{where}.reason", errors)
        if reason is not None:
            failed[control] = reason
    audit: Optional[Dict[str, Any]] = None
    if "audit" in data and _object(data["audit"], "audit", {"scanned", "findings"}, {"scanned", "findings"}, errors):
        scanned: List[str] = []
        for index, value in enumerate(_list(data["audit"]["scanned"], "audit.scanned", MAX_SCANNED, errors)):
            path = _input_path(value, f"audit.scanned[{index}]", errors)
            if path is not None and path not in scanned:
                scanned.append(path)
        found: List[Dict[str, Any]] = []
        for index, item in enumerate(_list(data["audit"]["findings"], "audit.findings", MAX_AUDIT_FINDINGS, errors)):
            where = f"audit.findings[{index}]"
            if not _object(item, where, {"rule", "path", "line", "evidence"}, {"rule", "path", "evidence"}, errors):
                continue
            if not isinstance(item["rule"], str) or item["rule"] not in AUDIT_RULES:
                errors.append(f"{where}.rule is not one of: {', '.join(sorted(AUDIT_RULES))}")
                continue
            path = _input_path(item["path"], f"{where}.path", errors)
            if path is not None and path not in scanned:
                errors.append(f"{where}.path is not in audit.scanned")
                path = None
            line = item.get("line")
            if line is not None and (isinstance(line, bool) or not isinstance(line, int) or line < 1):
                errors.append(f"{where}.line is not a line number")
                continue
            evidence = _text(item["evidence"], f"{where}.evidence", errors)
            if path is not None and evidence is not None:
                found.append({"rule": item["rule"], "path": path, "line": line, "evidence": evidence})
        audit = {"scanned": scanned, "findings": found}
    if errors:
        if len(errors) > MAX_ERRORS:
            errors = errors[:MAX_ERRORS] + [f"and {len(errors) - MAX_ERRORS} more"]
        raise InputProblem("; ".join(errors))
    return {"checked": checked, "failed": failed, "audit": audit}


# --- findings ---------------------------------------------------------------------------------


def control_finding(control: Dict[str, Any], reason: str, version: Optional[str]) -> Dict[str, Any]:
    table = CONTROL_FINDINGS.get(control["id"], OTHER_CONTROL)
    title = _clip(f"{control['id']} fails: {control['title']}", MAX_TITLE)
    location = dict(table["location"])
    source: Dict[str, Any] = {"type": "tool", "name": PRODUCER, "rule_id": control["id"]}
    if version:
        source["version"] = version
    finding: Dict[str, Any] = {
        "id": fingerprint(PRODUCER, control["id"], location["path"], title),
        "control": control["id"],
        "severity": table["severity"],
        "confidence": "high",
        "title": title,
        "location": location,
        "evidence": reason,
    }
    if control.get("description"):
        finding["impact"] = _clip(control["description"], MAX_TEXT)
    finding.update(remediation=table["remediation"], references=list(control.get("refs", [])), source=source, status="open")
    return finding


def flagged_text(project: Path, path: str, line: Optional[int]) -> str:
    """The text of a line without extra white space. It is only hashed, never written."""
    if line is None:
        return ""
    try:
        lines = read_text(project / path, MAX_SOURCE_BYTES).split("\n")
    except FileProblem:
        lines = []
    return " ".join(lines[line - 1].split())[:MAX_CODE] if line <= len(lines) else f"line {line}"


def audit_findings(items: List[Dict[str, Any]], project: Path, version: Optional[str]) -> List[Dict[str, Any]]:
    keys = [(item["rule"], item["path"], flagged_text(project, item["path"], item["line"])) for item in items]
    lines: Dict[Tuple[str, str, str], Set[int]] = {}
    for key, item in zip(keys, items):
        lines.setdefault(key, set()).add(item["line"] or 0)
    return [
        audit_finding(item, key[2], sorted(lines[key]).index(item["line"] or 0) + 1, version) for key, item in zip(keys, items)
    ]


def audit_finding(item: Dict[str, Any], code: str, number: int, version: Optional[str]) -> Dict[str, Any]:
    rule = AUDIT_RULES[item["rule"]]
    title = _clip(rule["title"].format(path=item["path"]), MAX_TITLE)
    location: Dict[str, Any] = {"path": item["path"]}
    if item["line"] is not None:
        location["line"] = item["line"]
    source: Dict[str, Any] = {"type": "agent", "name": AUDITOR, "rule_id": item["rule"]}
    if version:
        source["version"] = version
    return {
        "id": fingerprint(AUDITOR, item["rule"], item["path"], title, code, number),
        "control": rule["control"],
        "severity": rule["severity"],
        "confidence": rule["confidence"],
        "title": title,
        "location": location,
        "evidence": item["evidence"],
        "impact": rule["impact"],
        "remediation": rule["remediation"],
        "references": [],
        "source": source,
        "status": "open",
    }


def _closes(finding: Dict[str, Any], checked: Set[str], scanned: Optional[Set[str]]) -> bool:
    """Whether this run looked again at what an existing open finding reports."""
    source = finding["source"]
    if source["type"] == "tool" and source["name"] == PRODUCER:
        return source.get("rule_id") in checked
    if source["type"] == "agent" and source["name"] == AUDITOR and scanned is not None:
        return finding["location"]["path"] in scanned
    return False


def merge(
    existing: List[Dict[str, Any]], reported: List[Dict[str, Any]], checked: Set[str], scanned: Optional[Set[str]], today: str
) -> Tuple[List[Dict[str, Any]], Dict[str, List[str]]]:
    """Merge this run's findings into the existing ones; nothing is ever dropped."""
    changes: Dict[str, List[str]] = {"added": [], "reopened": [], "updated": [], "unchanged": [], "fixed": []}
    new_by_id = {finding["id"]: finding for finding in reported}
    merged: List[Dict[str, Any]] = []
    for old in existing:
        new = new_by_id.pop(old["id"], None)
        if new is None:
            if old["status"] == "open" and _closes(old, checked, scanned):
                merged.append(dict(old, status="fixed"))
                changes["fixed"].append(old["id"])
            else:
                merged.append(old)
            continue
        entry = dict(new, first_seen=old.get("first_seen", today))
        if old["status"] == "fixed":
            changes["reopened"].append(old["id"])
        else:
            entry["status"] = old["status"]  # open, or the owner's accepted-risk or false-positive
            changes["unchanged" if entry == old else "updated"].append(old["id"])
        merged.append(entry)
    for new in new_by_id.values():
        merged.append(dict(new, first_seen=today))
        changes["added"].append(new["id"])
    return merged, changes


# --- files ------------------------------------------------------------------------------------


def load_existing(path: Path) -> Optional[Dict[str, Any]]:
    if not path.exists() and not path.is_symlink():
        return None
    data = read_json(path)
    errors = schema_check.validate(data, load_schema("findings"))
    if errors:
        raise FileProblem(f"does not match the findings schema: {errors[0]}")
    duplicates = findings_checks(data, None)["errors"]
    if duplicates:
        raise FileProblem(duplicates[0])
    return data


def write_atomically(folder: Path, name: str, text: str) -> None:
    """Write a temporary file next to the target, then rename it over the target."""
    descriptor, temporary = tempfile.mkstemp(dir=folder, prefix=f".{name}.", suffix=".tmp")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, folder / name)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


def findings_ignored(project: Path) -> bool:
    try:
        text = read_text(project / ".gitignore", MAX_GITIGNORE_BYTES)
    except FileProblem:
        return False
    ignored = False
    for raw in text.splitlines():
        line = raw.strip()
        if line in IGNORE_LINES:
            ignored = True
        elif line.startswith("!") and line[1:] in IGNORE_LINES:
            ignored = False
    return ignored


def _summary(finding: Dict[str, Any]) -> Dict[str, Any]:
    location = finding["location"]
    shown: Dict[str, Any] = {"path": location["path"] if safe_path_text(location["path"]) else "(path with unusual characters)"}
    if "line" in location:
        shown["line"] = location["line"]
    return {
        "id": finding["id"], "control": finding.get("control"), "severity": finding["severity"],
        "status": finding["status"], "title": finding["title"], "location": shown,
    }


# --- main -------------------------------------------------------------------------------------


def _finish(result: Dict[str, Any], code: int) -> int:
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return code


def _read_input(request: Optional[str]) -> Any:
    """The input JSON from --request when it is given, else from standard input."""
    if request is not None:
        try:
            # Arguments that are not UTF-8 reach Python as lone surrogates, which cannot be encoded.
            raw = request.encode("utf-8")
        except UnicodeEncodeError:
            raise InputProblem("the input is not UTF-8 text") from None
    elif sys.stdin is None or sys.stdin.isatty():
        raise InputProblem("pass the input JSON with --request, or on standard input")
    else:
        raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise InputProblem(f"the input is larger than {MAX_INPUT_BYTES} bytes")
    try:
        return json.loads(raw.decode("utf-8"))
    except UnicodeDecodeError:
        raise InputProblem("the input is not UTF-8 text") from None
    except RecursionError:
        raise InputProblem("the input is nested too deeply") from None
    except json.JSONDecodeError as error:
        raise InputProblem(f"the input is not valid JSON: {error.msg} (line {error.lineno}, column {error.colno})") from None
    except ValueError:
        raise InputProblem("the input is not valid JSON") from None


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sdlc-findings",
        description="Record core's own findings in .sdlc/findings/sdlc.json (input JSON as --request, or on stdin).")
    parser.add_argument("--project", type=Path, default=Path("."), help="application repository (default: current folder)")
    parser.add_argument("--today", type=date.fromisoformat, default=None, help="date for first_seen (default: today)")
    parser.add_argument("--catalog", type=Path, default=CATALOG_JSON, help="catalog.json to use (default: the plugin's)")
    parser.add_argument("--request", metavar="JSON", default=None,
                        help="the input JSON as one argument; without it, the input is read from standard input")
    args = parser.parse_args(argv)
    project = args.project
    result: Dict[str, Any] = {"tool": "sdlc-findings", "project": str(project.resolve()), "file": CORE_FINDINGS_FILE}
    try:
        sdlc = sdlc_dir(project)
    except FileProblem as problem:
        return _finish(dict(result, linked=False, written=False, message=str(problem)), 2)
    if not (sdlc / "profile.yaml").exists() and not (sdlc / "profile.yaml").is_symlink():
        return _finish(dict(result, linked=False, written=False, message="not linked: .sdlc/profile.yaml not found; run /sdlc:init"), 2)
    result["linked"] = True
    try:
        catalog = load_catalog(args.catalog)
    except FileProblem as problem:
        return _finish(dict(result, written=False, errors=[str(problem)]), 1)
    core = {control["id"]: control for control in catalog_controls(catalog) if control["id"].startswith(f"{DOMAIN}-")}
    try:
        request = parse_input(_read_input(args.request), set(core))
    except InputProblem as problem:
        return _finish(dict(result, written=False, errors=[f"input: {problem}"]), 1)

    folder = sdlc / "findings"
    target = folder / CORE_FINDINGS_NAME
    if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        return _finish(dict(result, written=False, errors=[".sdlc/findings is not a real folder; the helper writes only into one"]), 1)
    try:
        existing = load_existing(target)
    except FileProblem as problem:
        return _finish(dict(result, written=False, errors=[
            f"{CORE_FINDINGS_FILE} {problem}; fix or move the file, because sdlc-findings never drops findings"]), 1)

    version = plugin_version()
    today = (args.today or date.today()).isoformat()
    reported = [control_finding(core[control], reason, version) for control, reason in request["failed"].items()]
    audit = request["audit"]
    if audit is not None:
        reported += audit_findings(audit["findings"], project, version)
    scanned = set(audit["scanned"]) if audit is not None else None
    findings, changes = merge(existing["findings"] if existing else [], reported, set(request["checked"]), scanned, today)

    producer: Dict[str, Any] = {"name": PRODUCER}
    if version:
        producer["version"] = version
    document = {
        "schema": "sdlc-findings/v1",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "producer": producer,
        "findings": findings,
    }
    errors = schema_check.validate(document, load_schema("findings")) + findings_checks(document, None)["errors"]
    if errors:
        return _finish(dict(result, written=False, errors=[f"the result does not match the findings schema: {errors[0]}"]), 1)

    warnings: List[str] = []
    written = existing is not None or bool(findings)
    if written:
        folder.mkdir(exist_ok=True)
        try:
            write_atomically(folder, CORE_FINDINGS_NAME, json.dumps(document, indent=2, ensure_ascii=False) + "\n")
        except OSError as error:
            return _finish(dict(result, written=False, errors=[f"{CORE_FINDINGS_FILE} cannot be written ({error.strerror})"]), 1)
        if not findings_ignored(project):
            warnings.append(
                ".gitignore does not list .sdlc/findings/; open findings are vulnerability details, so add the line "
                "`.sdlc/findings/` (/sdlc:init does this)"
            )
    # Counted like sdlc-gate's findings.open: accepted-risk accepts nothing by itself.
    open_counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        if finding["status"] in ("open", "accepted-risk"):
            open_counts[finding["severity"]] += 1
    # Only what this run reported or closed, so old fixed findings do not fill an agent's context.
    touched = {finding_id for ids in changes.values() for finding_id in ids}
    listed = [_summary(finding) for finding in findings if finding["id"] in touched]
    result.update(
        written=written,
        changes=changes,
        open=open_counts,
        findings_total=len(listed),
        findings=listed[:MAX_LISTED],
        warnings=warnings,
    )
    return _finish(result, 0)


if __name__ == "__main__":
    sys.exit(main())
