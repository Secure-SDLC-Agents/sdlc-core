"""Shared helpers for the hook tests (not a test module itself).

Secret-like sample values are assembled from fragments at run time, so this repository never
contains a complete token or key, even a fake one: GitHub push protection and the gitleaks job
would block it (spec section 9).
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOOKS = ROOT / "hooks"
if str(HOOKS) not in sys.path:
    sys.path.insert(0, str(HOOKS))

# Mixed-case letters and digits, so samples do not look like placeholders.
MIXED = "aB3dE6gH9kLmN2pQ5rStUvWx7yZ1c4F8jK0"


def body(length, alphabet=MIXED):
    return (alphabet * (length // len(alphabet) + 1))[:length]


def run_hook(script, payload, env=None):
    """Run a hook script as Claude Code does; return (parsed stdout or {}, seconds)."""
    started = time.monotonic()
    result = subprocess.run(
        [sys.executable, str(HOOKS / script)],
        input=payload, capture_output=True, text=True, timeout=10,
        env={**os.environ, **(env or {})},
    )
    elapsed = time.monotonic() - started
    if result.returncode != 0:
        raise AssertionError(f"{script} exited {result.returncode}: {result.stderr}")
    return (json.loads(result.stdout) if result.stdout.strip() else {}), elapsed


def event(tool, **tool_input):
    return json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input})


def decision_of(output):
    return output.get("hookSpecificOutput", {}).get("permissionDecision", "none")
