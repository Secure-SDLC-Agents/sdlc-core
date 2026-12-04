#!/usr/bin/env python3
"""PreToolUse hook protect-secret-files (control CORE-006).

Matcher: Read, Edit, Write, MultiEdit, Grep, NotebookEdit. Denies reading or writing files that
usually hold secrets: .env files (not .env.example, .env.sample or .env.template), private keys
and certificate stores, credential files, Terraform variables and state. A Grep whose path or
glob selects such files is denied too; a broad Grep over a folder is left to the permission
deny rules that /sdlc:init writes into the project settings.

Defense in depth, not a sandbox (ADR-0001). Fails closed: unreadable input gets "ask".
Python 3.9+, standard library only.
"""
from __future__ import annotations

import sys
from typing import Any, Dict

from _common import Verdict, glob_targets_secret_files, run_guard, secret_file_kind, tool_input

LABEL = "SDLC secret files"
PATH_KEYS = ("file_path", "notebook_path", "path")
ADVICE = (
    "Agents never read or write secret files. Tell the owner which value is needed and where it is used; "
    "the owner edits the file. Do not reach it another way (safety rule 9)."
)


def evaluate(event: Dict[str, Any]) -> Verdict:
    arguments = tool_input(event)
    for key in PATH_KEYS:
        value = arguments.get(key)
        if isinstance(value, str) and value:
            kind = secret_file_kind(value)
            if kind:
                return "deny", f"{LABEL}: {value} is {kind}. {ADVICE}"
    glob = arguments.get("glob")
    if isinstance(glob, str) and glob:
        kind = glob_targets_secret_files(glob)
        if kind:
            return "deny", f"{LABEL}: the glob {glob} selects {kind}. {ADVICE}"
    return None


def main() -> int:
    return run_guard(evaluate, LABEL)


if __name__ == "__main__":
    sys.exit(main())
