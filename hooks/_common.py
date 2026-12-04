"""Shared helpers for the sdlc hooks (control CORE-006).

Python 3.9+, standard library only. Imported by the hook scripts in this folder; Python puts
the script's own folder on sys.path, so no installation is needed.
"""
from __future__ import annotations

import json
import re
import sys
from fnmatch import fnmatch
from typing import Any, Callable, Dict, List, Optional, Tuple

Verdict = Optional[Tuple[str, str]]

# Committed look-alikes of secret files: templates that hold no real values.
TEMPLATE_MARKERS = ("example", "sample", "template")

SSH_PRIVATE_KEYS = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}
KEY_STORE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")
CREDENTIAL_FILES = {"credentials", ".git-credentials", ".netrc", ".pgpass", ".pypirc"}

# Representative secret file names, used to tell whether a Grep glob targets secret files.
# Names with a generic extension (credentials.json, accessKeys.csv) are left out on purpose:
# otherwise every "*.json" or "*.csv" search would be denied.
SECRET_NAME_SAMPLES = (
    ".env", ".env.local", ".env.production", "prod.env",
    "id_rsa", "id_ed25519", "server.key", "server.pem", "cert.p12", "cert.pfx",
    "terraform.tfvars", "prod.auto.tfvars", "terraform.tfstate", "terraform.tfstate.backup",
    "credentials", ".git-credentials", ".netrc", ".pgpass", ".pypirc",
)


# Folders whose files are secrets (or that hold credentials when searched as a whole).
SECRET_FOLDERS = {".ssh": "a folder of SSH keys", ".gnupg": "a GnuPG keyring", ".aws": "a folder with cloud credentials"}
SSH_PUBLIC_FILES = {"known_hosts", "known_hosts.old", "config", "authorized_keys"}


def secret_file_kind(path: str) -> Optional[str]:
    """Return a short description when the path names a file that usually holds secrets."""
    parts = [part.strip().lower() for part in path.replace("\\", "/").split("/") if part.strip()]
    name = parts[-1] if parts else ""
    parent = parts[-2] if len(parts) > 1 else ""
    if not name or any(marker in name for marker in TEMPLATE_MARKERS):
        return None
    if name in SECRET_FOLDERS:
        return SECRET_FOLDERS[name]
    if ".gnupg" in parts[:-1]:
        return "a GnuPG keyring file"
    if parent == ".ssh" and name not in SSH_PUBLIC_FILES and not name.endswith(".pub"):
        return "a private SSH key"
    if parent == ".kube" and name == "config":
        return "a Kubernetes credentials file"
    if parent == ".docker" and name == "config.json":
        return "a Docker credentials file"
    if name == ".env" or name.startswith(".env.") or name.endswith(".env"):
        return "an environment file"
    if name in SSH_PRIVATE_KEYS:
        return "a private SSH key"
    if name.endswith(KEY_STORE_SUFFIXES):
        return "a private key or certificate store"
    if name.endswith((".tfvars", ".tfvars.json")):
        return "a Terraform variables file"
    if name.endswith((".tfstate", ".tfstate.backup")):
        return "a Terraform state file"
    if name in CREDENTIAL_FILES:
        return "a credentials file"
    if name.endswith((".csv", ".json")) and ("credentials" in name or "accesskeys" in name or name.startswith("client_secret")):
        return "a credentials file"
    return None


def _expand_braces(pattern: str, depth: int = 0) -> List[str]:
    match = re.search(r"\{([^{}]*)\}", pattern)
    if not match or depth > 4:
        return [pattern]
    head, tail = pattern[: match.start()], pattern[match.end():]
    expanded: List[str] = []
    for option in match.group(1).split(","):
        expanded.extend(_expand_braces(head + option + tail, depth + 1))
    return expanded


def glob_targets_secret_files(glob: str) -> Optional[str]:
    """Return a description when a file glob selects secret files on purpose.

    A glob without literal characters (``*``, ``**/*``) selects everything; it is treated like no
    glob at all, because blocking every broad search would make the hook useless.
    """
    for option in _expand_braces(glob):
        name = option.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
        if any(marker in name for marker in TEMPLATE_MARKERS):
            continue
        literals = re.sub(r"[*?.\[\]!]", "", name)
        if len(literals) < 3:
            continue
        for sample in SECRET_NAME_SAMPLES:
            if fnmatch(sample, name):
                return secret_file_kind(sample)
    return None


def read_event(stream: Any = None) -> Dict[str, Any]:
    """Return the hook event; raise ValueError when stdin is not a JSON object."""
    event = json.loads((stream or sys.stdin).read())
    if not isinstance(event, dict):
        raise ValueError("the hook event is not a JSON object")
    return event


def tool_input(event: Dict[str, Any]) -> Dict[str, Any]:
    value = event.get("tool_input")
    if not isinstance(value, dict):
        raise ValueError("the hook event has no tool_input object")
    return value


def pre_tool_use(decision: str, reason: str) -> str:
    return json.dumps(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": decision,
                "permissionDecisionReason": reason,
            }
        }
    )


def run_guard(evaluate: Callable[[Dict[str, Any]], Verdict], label: str) -> int:
    """Run a PreToolUse safety guard. It fails closed: any error becomes "ask".

    The guard prints nothing when the call needs no extra approval, so Claude Code's normal
    permission flow decides.
    """
    try:
        verdict = evaluate(read_event())
    except Exception:  # noqa: BLE001 - a safety guard must never fail open
        verdict = ("ask", f"{label}: the hook could not read this tool call, so it asks instead of allowing.")
    if verdict:
        print(pre_tool_use(*verdict))
    return 0
