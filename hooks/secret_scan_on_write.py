#!/usr/bin/env python3
"""PreToolUse hook secret-scan-on-write (controls CORE-006 and APPSEC-020).

Matcher: Write, Edit, MultiEdit, NotebookEdit. Scans the text about to be written:
- high-confidence formats (private key blocks, cloud and platform tokens) -> "deny";
- medium-confidence patterns (a password or key assigned a literal, a URL with a password,
  a JSON Web Token) -> "ask".
Documentation placeholders (values containing EXAMPLE, ${VAR}, <your-token>, xxxx …) are allowed.

The reason names the file and the kind of secret, never the value. Fails closed: unreadable
input or text too large to scan in time gets "ask". Python 3.9+, standard library only.
"""
from __future__ import annotations

import re
import sys
from typing import Any, Dict, List, Optional, Pattern, Tuple

from _common import Verdict, run_guard, tool_input

LABEL = "SDLC secret scan"
MAX_CHARS = 1_000_000  # larger writes get "ask": scanning them could exceed the time budget

# Every repetition is bounded and every pattern starts at a literal prefix or a token boundary,
# so a scan stays linear in the text size even on minified or adversarial content: a hook that
# runs into its timeout would let the write through.
_HIGH: List[Tuple[str, str]] = [
    ("a private key", r"-----BEGIN (?:[A-Z0-9]{1,20} ){0,3}PRIVATE KEY(?: BLOCK)?-----\s{0,8}(?:[A-Za-z-]{1,40}:[^\n]{0,200}\n\s{0,8}){0,4}(?P<value>[A-Za-z0-9+/=]{40,4096})"),
    ("an AWS access key ID", r"\b(?P<value>(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
    ("an AWS secret access key", r"(?i)aws_?secret_?access_?key[\"']?[ \t]{0,16}[:=][ \t]{0,16}[\"']?(?P<value>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"),
    ("a GitHub token", r"\b(?P<value>gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
    ("a GitLab token", r"\b(?P<value>glpat-[A-Za-z0-9_-]{20,512})"),
    ("a Slack token", r"\b(?P<value>xox[abposr]-[A-Za-z0-9-]{10,512})"),
    ("a Slack webhook URL", r"(?P<value>https://hooks\.slack\.com/services/T[A-Za-z0-9_]{1,32}/B[A-Za-z0-9_]{1,32}/[A-Za-z0-9_]{20,128})"),
    ("a Stripe live key", r"\b(?P<value>(?:sk|rk)_live_[A-Za-z0-9]{20,512})"),
    ("a Google API key", r"\b(?P<value>AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])"),
    ("an Anthropic API key", r"\b(?P<value>sk-ant-[A-Za-z0-9_-]{20,512})"),
    ("an OpenAI API key", r"\b(?P<value>sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,512}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})"),
    ("an npm token", r"\b(?P<value>npm_[A-Za-z0-9]{36})\b"),
    ("a PyPI token", r"\b(?P<value>pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,512})"),
    ("a SendGrid API key", r"\b(?P<value>SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])"),
    ("a Docker Hub token", r"\b(?P<value>dckr_pat_[A-Za-z0-9_-]{20,512})"),
    ("a Hugging Face token", r"\b(?P<value>hf_[A-Za-z0-9]{34,512})\b"),
    ("a DigitalOcean token", r"\b(?P<value>do[opr]_v1_[a-f0-9]{64})\b"),
]

_KEYWORDS = r"(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|access[_-]?token|client[_-]?secret|private[_-]?key|token)"
_KEY = r"(?P<key>[\w.-]{0,64}" + _KEYWORDS + r"[\w.-]{0,64})"
_MEDIUM: List[Tuple[str, str]] = [
    ("a hard-coded credential",
     r"(?i)(?<![\w.-])" + _KEY + r"[\"']?[ \t]{0,16}(?::=|=>|[:=])[ \t]{0,16}[\"'](?P<value>[^\"'\s]{8,512})[\"']"),
    ("a hard-coded credential",
     r"(?im)^[ \t]{0,64}(?:-[ \t]{0,8})?(?:export[ \t]{1,8})?" + _KEY + r"[ \t]{0,16}[:=][ \t]{0,16}(?P<value>[^\s#\"']{8,4096})[ \t]*$"),
    ("a URL with an embedded password",
     r"(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]{0,30}://[^\s:/@\"'<>]{0,256}:(?P<value>[^\s@/\"'<>]{1,256})@"),
    ("a JSON Web Token",
     r"(?<![A-Za-z0-9_-])(?P<value>eyJ[A-Za-z0-9_-]{10,4096}\.eyJ[A-Za-z0-9_-]{10,4096}\.[A-Za-z0-9_-]{10,4096})"),
]

HIGH: List[Tuple[str, Pattern[str]]] = [(kind, re.compile(pattern)) for kind, pattern in _HIGH]
MEDIUM: List[Tuple[str, Pattern[str]]] = [(kind, re.compile(pattern)) for kind, pattern in _MEDIUM]

PLACEHOLDER_WORDS = (
    "example", "sample", "placeholder", "changeme", "change-me", "change_me", "replace", "dummy", "redacted",
    "your-", "your_", "fake", "notreal", "not-a-real", "xxxx", "****", "....", "todo", "test-only",
)
KEYWORD_VALUES = {"password", "passwd", "secret", "secrets", "token", "apikey", "api_key", "undefined", "null", "none", "required"}
# Keys that name or point to a secret instead of holding it (secretName: app-secrets, token_file: /run/…).
REFERENCE_KEY_SUFFIXES = ("name", "ref", "file", "path", "arn", "id", "env", "url", "uri", "length", "type", "field", "policy", "header", "prefix")


def is_placeholder(value: str) -> bool:
    """Documentation values: EXAMPLE, changeme, your-token, xxxx, 0000 …"""
    lowered = value.lower()
    if any(word in lowered for word in PLACEHOLDER_WORDS) or lowered in KEYWORD_VALUES:
        return True
    distinct = set(re.sub(r"[^a-z0-9]", "", lowered[-16:]))
    return len(distinct) <= 2


def is_reference(value: str) -> bool:
    """Values that point to a secret instead of holding it; used only for the medium-confidence rules."""
    if re.search(r"[${}()\[\]<>%]", value):  # ${VAR}, {{ secrets.X }}, <token>, %(name)s, function calls
        return True
    # Code that reads a value (process.env.API_KEY, settings.SECRET, a trailing comma), not a literal.
    return value.endswith((",", ";")) or bool(re.fullmatch(r"[A-Za-z_][\w$]*(\.[A-Za-z_][\w$]*)+", value))


def _is_reference_key(key: Optional[str]) -> bool:
    if not key:
        return False
    lowered = key.lower().rstrip("\"'")
    return lowered.endswith(REFERENCE_KEY_SUFFIXES) or "tokeniz" in lowered


def scan(text: str) -> Tuple[List[str], List[str]]:
    """Return (high-confidence kinds, medium-confidence kinds) found in the text."""
    high: List[str] = []
    medium: List[str] = []
    for kind, pattern in HIGH:
        for match in pattern.finditer(text):
            if not is_placeholder(match.group("value")):
                high.append(kind)
                break
    for kind, pattern in MEDIUM:
        for match in pattern.finditer(text):
            value = match.group("value")
            if _is_reference_key(match.groupdict().get("key")) or is_placeholder(value):
                continue
            if kind != "a JSON Web Token" and is_reference(value):
                continue
            medium.append(kind)
            break
    return list(dict.fromkeys(high)), list(dict.fromkeys(medium))


def written_text(arguments: Dict[str, Any]) -> List[str]:
    texts: List[str] = []
    for key in ("content", "new_string", "new_source"):
        value = arguments.get(key)
        if isinstance(value, str):
            texts.append(value)
        elif value is not None:
            raise ValueError(f"{key} is not text")
    edits = arguments.get("edits")
    if edits is not None:
        if not isinstance(edits, list):
            raise ValueError("edits is not a list")
        for edit in edits:
            value = edit.get("new_string") if isinstance(edit, dict) else None
            if not isinstance(value, str):
                raise ValueError("an edit has no new_string")
            texts.append(value)
    return texts


def evaluate(event: Dict[str, Any]) -> Verdict:
    arguments = tool_input(event)
    target = arguments.get("file_path") or arguments.get("notebook_path") or "the file"
    texts = written_text(arguments)
    if sum(len(text) for text in texts) > MAX_CHARS:
        return "ask", f"{LABEL}: the content for {target} is too large to scan for secrets in time. Check it before approving."
    high, medium = scan("\n".join(texts))
    if high:
        return "deny", (
            f"{LABEL}: the content for {target} contains what looks like {', '.join(high)}. The write was blocked. "
            "Never write secrets into files: read them from the environment or a secret manager, tell the owner which "
            "value is needed, and never repeat the value (safety rules 3 and 9)."
        )
    if medium:
        return "ask", (
            f"{LABEL}: the content for {target} contains what looks like {', '.join(medium)}. Approve only if it is a "
            "placeholder or a test value; real secrets belong in the environment or a secret manager."
        )
    return None


def main() -> int:
    return run_guard(evaluate, LABEL)


if __name__ == "__main__":
    sys.exit(main())
