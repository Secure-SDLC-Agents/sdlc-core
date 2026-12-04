#!/usr/bin/env python3
"""PreToolUse hook guard-dangerous-commands (control CORE-006), matcher: Bash.

Asks the owner before commands that change infrastructure, GitHub state, shared git history,
clusters, databases or published packages, or that print secrets; denies piping a download
into an interpreter. Prints nothing for every other command, so the normal permission flow
continues.

It is a safety net against honest mistakes, not a security boundary: another command can
reach the same result, and agents must not look for one (agent design standard, safety
rule 9). Fails closed: unreadable input gets "ask". Python 3.9+, standard library only.
"""
from __future__ import annotations

import re
import shlex
import sys
from typing import Any, Dict, List, Optional, Tuple

from _common import Verdict, run_guard, secret_file_kind, tool_input

LABEL = "SDLC guard"
# The rest of the same simple command, bounded so that a long command with many repeated words
# is still checked in well under a second (a hook that times out lets the command through).
# Dangerous arguments sit within 300 characters of the command word in practice.
SEG = r"[^|;&]{0,300}"
# `aws [global options] <service> [options] <operation>`: matched token by token, not with SEG.
AWS_OPT = r"(?:--?[a-z0-9-]+(?:[ =](?!-)[^\s|;&]+)?\s+){0,8}"
AWS = r"\baws\s+" + AWS_OPT
MAX_COMMAND_CHARS = 100_000

_RULES: List[Tuple[str, str, str]] = [
    # Never acceptable from an agent.
    ("deny", r"\b(curl|wget)\b" + SEG + r"\|\s*(sudo\s+(-\S+\s+)*)?(env\s+(\S+=\S*\s+)*)?((ba|z|da|k|fi)?sh|python[0-9.]*|node|perl|ruby|php)\b",
     "Piping a download straight into an interpreter is never allowed. Download the file, inspect it, then run it."),
    ("deny", r"(\b((ba|z|da|k|fi)?sh|source|eval|python[0-9.]*|node|perl|ruby|php)\b|(^|\s)\.)\s+(-[a-zA-Z]+\s+){0,4}(<\(|[\"']?\$\()\s*(curl|wget)\b",
     "Running a downloaded script without saving and inspecting it is never allowed."),
    # Infrastructure.
    ("ask", r"\b(terraform|tofu|terragrunt)\b" + SEG + r"\s-auto-approve\b",
     "-auto-approve skips the plan review. Infrastructure changes go through the pipeline with approval."),
    ("ask", r"\b(terraform|tofu|terragrunt)\b" + SEG + r"\s(apply|destroy|import|force-unlock|taint|untaint|state\s+(rm|mv|push|replace-provider)|workspace\s+delete)\b",
     "Terraform changes real infrastructure. Infrastructure changes go through the pipeline with approval."),
    # Git history and the default branch.
    ("ask", r"\bgit\s+push\b" + SEG + r"(\s--force(-with-lease|-if-includes)?\b|\s-[a-zA-Z]*f[a-zA-Z]*\b|\s\+\S)",
     "A force push rewrites shared history."),
    ("ask", r"\bgit\s+push\b" + SEG + r"(\s|:|\+|refs/heads/)[\"']?(main|master)[\"']?(\s|$)",
     "Changes reach the default branch only through a pull request."),
    ("ask", r"\bgit\s+push\b" + SEG + r"(\s--delete\b|\s-d\b|\s:\S)",
     "This deletes a remote branch or tag."),
    ("ask", r"\bgit\s+(reset\s" + SEG + r"--hard\b|clean\s+(-[a-zA-Z]*\s+)*-[a-zA-Z]*f)",
     "This discards local work that cannot be recovered."),
    # GitHub state.
    ("ask", r"\bgh\s+(pr\s+(merge|close)|pr\s+review\b" + SEG + r"--approve|workflow\s+(run|enable|disable)|run\s+(rerun|cancel|delete)"
            r"|release\s+(create|delete|delete-asset|edit|upload)|repo\s+(create|delete|edit|rename|archive|unarchive|fork|sync)"
            r"|secret\s+(set|delete|remove)|variable\s+(set|delete)|cache\s+delete)\b",
     "This changes GitHub state (merge, approval, workflow run, release, repository, secret or variable)."),
    ("ask", r"\bgh\s+api\b" + SEG + r"\s(-X|--method)[\s=]*[\"']?(?i:post|put|patch|delete)\b",
     "A write call to the GitHub API changes GitHub state."),
    ("ask", r"\bgh\s+api\s+(?!graphql\b)(?!(?:" + SEG + r"\s)?(-X|--method)[\s=]*[\"']?(?i:get)\b)" + SEG + r"\s(-f|-F|--field|--raw-field|--input)(\s|=)",
     "gh api sends a POST when fields are given, which changes GitHub state."),
    ("ask", r"\bgh\s+api\s+graphql\b" + SEG + r"\bmutation\b",
     "A GraphQL mutation changes GitHub state."),
    ("ask", r"\bgh\s+auth\s+token\b",
     "This prints a GitHub token. Agents never print secrets."),
    # Cloud.
    ("ask", AWS + r"s3\s+" + AWS_OPT + r"(rm|rb|mv)\b|" + AWS + r"s3\s+" + AWS_OPT + r"sync\b" + SEG + r"\s--delete\b",
     "This deletes or moves objects in S3."),
    ("ask", AWS + r"(secretsmanager\s+" + AWS_OPT + r"get-secret-value|ssm\s+" + AWS_OPT + r"get-parameters?(-by-path)?\b" + SEG + r"--with-decryption|sts\s+" + AWS_OPT + r"get-session-token)\b",
     "This prints a secret. Agents report where secrets are, never their values."),
    ("ask", AWS + r"[a-z0-9-]+\s+" + AWS_OPT + r"([a-z0-9-]*(delete|terminate|remove|deregister|disable|detach|revoke|stop|reboot|purge)[a-z0-9-]*"
            r"|put-[a-z0-9-]*(policy|acl|permission)[a-z0-9-]*|attach-[a-z0-9-]*policy|create-access-key|create-login-profile"
            r"|update-function-code|update-assume-role-policy|send-command|start-automation-execution|start-session|run-instances"
            r"|update-service|create-stack|update-stack|deploy|create-deployment|modify-db-instance|modify-db-cluster"
            r"|set-desired-capacity|update-auto-scaling-group)\b",
     "This AWS call deploys, changes or deletes cloud resources, permissions or running hosts."),
    # Clusters and containers.
    ("ask", r"\bkubectl\b" + SEG + r"\sget\s+secrets?\b" + SEG + r"\s(-o|--output)[\s=]*(yaml|json|jsonpath|go-template)",
     "This prints Kubernetes secret values."),
    ("ask", r"\bkubectl\b" + SEG + r"\s(delete|apply|create|replace|patch|scale|drain|cordon|uncordon|taint|edit|set|label|annotate|rollout\s+(restart|undo))\b",
     "This changes a Kubernetes cluster."),
    ("ask", r"\bhelm\b" + SEG + r"\s(install|upgrade|uninstall|rollback|delete)\b",
     "This changes a Kubernetes release."),
    ("ask", r"\bdocker\s+((system|volume|image|container|network|builder|buildx)\s+prune|volume\s+rm|(image\s+)?push)\b|\bdocker\s+buildx\s+build\b" + SEG + r"\s--push\b",
     "This deletes Docker data or publishes an image."),
    ("ask", r"\bdocker[- ]compose\b" + SEG + r"\sdown\b" + SEG + r"(\s-v\b|\s--volumes\b)",
     "docker compose down -v deletes the volumes, including database data."),
    # Databases and disks.
    ("ask", r"\b(psql|mysql|mariadb|sqlite3|sqlcmd|mongosh|redis-cli)\b" + SEG + r"(?i:\b(drop\s+(database|table|schema|user|role)|truncate|flushall|flushdb|dropdatabase)\b)|\bdropdb\b",
     "This deletes database data."),
    ("ask", r"\bmkfs(\.\w+)?\b|\bdd\b" + SEG + r"\sof=/dev/",
     "This overwrites a disk or file system."),
    # Publishing and deletes.
    ("ask", r"\b(npm|pnpm|yarn)\s+publish\b|\btwine\s+upload\b|\bcargo\s+publish\b|\bgem\s+push\b",
     "Publishing a package is a public, hard-to-undo action."),
    ("ask", r"\brm\s+(?=(?:" + SEG + r"\s)?(-[a-zA-Z]*[rR]|--recursive))((-{1,2}[a-zA-Z-]+)\s+)*[\"']?(/\*?|~(/\*?)?|\$\{?HOME\}?(/\*?)?)[\"']?(\s|$)",
     "Recursive delete of the root or home directory."),
]

RULES = [(decision, re.compile(pattern), reason) for decision, pattern, reason in _RULES]

# Commands that print, search or encode a file's content.
PRINTERS = {
    "cat", "less", "more", "head", "tail", "bat", "batcat", "strings", "xxd", "od", "hexdump", "base64",
    "nl", "tac", "grep", "egrep", "fgrep", "rg", "awk", "gawk", "sed", "cut", "sort", "uniq", "diff", "jq", "yq",
}
PREFIXES = {"sudo", "env", "command", "builtin", "time", "nice", "nohup"}
# Commands that send a local file somewhere else. curl-style tools read a file only through
# @file, -T/--upload-file; the others take plain paths.
HTTP_SENDERS = {"curl", "wget", "http", "https", "xh"}
FILE_SENDERS = {"scp", "rsync", "sftp", "nc", "ncat", "gh", "aws", "gsutil", "az", "rclone"}


def _normalise(command: str) -> str:
    command = re.sub(r"\s*\n\s*", " ; ", command)
    return " ".join(command.split())


def _words(segment: str) -> List[str]:
    try:
        return shlex.split(segment)
    except ValueError:  # unbalanced quotes: fall back to a plain split
        return [word.strip("'\"") for word in segment.split()]


def _candidates(program: str, arguments: List[str]) -> List[str]:
    """Paths a command reads from its arguments, for the programs this guard knows."""
    if program in PRINTERS:
        # Options such as --exclude=.env are not read; "<.env" is.
        return [word.lstrip("<") for word in arguments if not word.startswith("-")]
    if program in HTTP_SENDERS:
        found = []
        for index, word in enumerate(arguments):
            if "@" in word and (word.startswith("@") or "=@" in word):
                found.append(word.split("@", 1)[1])
            elif word in ("-T", "--upload-file") and index + 1 < len(arguments):
                found.append(arguments[index + 1])
        return found
    if program in FILE_SENDERS:
        return [word for word in arguments if not word.startswith("-") and "://" not in word]
    return []


def secret_file_access(command: str) -> Optional[Tuple[str, str]]:
    """Return (verb, kind) when a segment prints, searches, encodes or sends a secret file."""
    for segment in re.split(r"\|\|?|&&?|;|\$\(|`|\)", command):
        words = _words(segment)
        while words and (words[0] in PREFIXES or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0])):
            words = words[1:]
        if not words:
            continue
        program = words[0].rsplit("/", 1)[-1]
        for candidate in _candidates(program, words[1:]):
            kind = secret_file_kind(candidate) if candidate else None
            if kind:
                return ("prints" if program in PRINTERS else "sends"), kind
    return None


def decide(command: str) -> Verdict:
    """Return (decision, reason) for a command, or None when it needs no extra approval."""
    if len(command) > MAX_COMMAND_CHARS:
        return "ask", f"{LABEL}: the command is too long to check in time. Read it before approving."
    normalised = _normalise(command)
    verdict: Verdict = None
    for decision, pattern, reason in RULES:
        if pattern.search(normalised):
            if decision == "deny":
                verdict = (decision, f"{LABEL}: {reason}")
                break
            verdict = verdict or (decision, f"{LABEL}: {reason}")
    if verdict is None:
        access = secret_file_access(normalised)
        if access:
            verb, kind = access
            verdict = ("ask", f"{LABEL}: this {verb} {kind}, which usually holds secrets. Agents report where secrets are, never their values.")
    if verdict:
        decision, reason = verdict
        return decision, reason + " If the owner declines, report it; do not try another command that does the same (safety rule 9)."
    return None


def evaluate(event: Dict[str, Any]) -> Verdict:
    if event.get("tool_name", "Bash") != "Bash":
        return None
    command = tool_input(event).get("command")
    if not isinstance(command, str):
        raise ValueError("the Bash tool call has no command")
    return decide(command)


def main() -> int:
    return run_guard(evaluate, LABEL)


if __name__ == "__main__":
    sys.exit(main())
