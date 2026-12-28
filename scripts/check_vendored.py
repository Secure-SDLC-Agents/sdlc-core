#!/usr/bin/env python3
"""Check that the vendored schemas are identical to sdlc-hub at the commit in schemas/SOURCE.

Every *.json file in the schemas folder must be listed in SOURCE, so none escapes the comparison.

Usage:
  check_vendored.py [--source schemas/SOURCE] [--hub-dir PATH]

Without --hub-dir the files are fetched from GitHub at the recorded commit. A network error or a
server error is tried again, so a short GitHub outage does not fail the check.
With --hub-dir a local sdlc-hub checkout is used instead (offline, for development).

Exit codes: 0 all files match, 1 at least one file differs or is missing, 2 input error.
Standard library only (Python 3.9+).
"""
import argparse
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HUB_RAW = "https://raw.githubusercontent.com/Secure-SDLC-Agents/sdlc-hub/{commit}/schemas/{name}"
COMMIT_RE = re.compile(r"^hub_commit:\s*([0-9a-f]{40})\s*$", re.M)
WAIT_SECONDS = (2, 5)  # before the second and the third attempt
FILE_RE = re.compile(r"^\s*-\s*([A-Za-z0-9._-]+\.json)\s*$", re.M)


def parse_source(text):
    """Return (commit, [file names]) from a SOURCE file, or raise ValueError."""
    commit = COMMIT_RE.search(text)
    if not commit:
        raise ValueError("SOURCE needs 'hub_commit: <40-character commit SHA>'")
    files = FILE_RE.findall(text)
    if not files:
        raise ValueError("SOURCE lists no schema files under 'files:'")
    return commit.group(1), files


def fetch_from_github(commit, name):
    url = HUB_RAW.format(commit=commit, name=name)
    for wait in (*WAIT_SECONDS, None):
        try:
            with urllib.request.urlopen(url, timeout=30) as response:  # noqa: S310 - fixed https host
                return response.read()
        except OSError as error:  # HTTPError and URLError too
            wrong_address = isinstance(error, urllib.error.HTTPError) and error.code < 500 and error.code != 429
            if wait is None or wrong_address:
                raise
            time.sleep(wait)


def unlisted(schema_dir, files):
    """Return the names of *.json files in schema_dir that SOURCE does not list."""
    listed = set(files)
    return sorted(path.name for path in schema_dir.glob("*.json") if path.name not in listed)


def compare(schema_dir, commit, files, fetch):
    """Return a list of problem strings; empty when every file matches.

    A schema file that SOURCE does not list is a problem too: it would never be
    compared with the hub, so it could drift without CI noticing.
    """
    problems = []
    for name in files:
        local = schema_dir / name
        if not local.is_file():
            problems.append(f"{name}: missing locally")
            continue
        try:
            upstream = fetch(commit, name)
        except Exception as exc:  # network errors, 404 for a wrong name or commit
            problems.append(f"{name}: cannot read sdlc-hub copy ({exc})")
            continue
        if local.read_bytes() != upstream:
            problems.append(f"{name}: differs from sdlc-hub at {commit[:12]}")
    for name in unlisted(schema_dir, files):
        problems.append(f"{name}: not listed in SOURCE; vendor it from sdlc-hub and list it, or remove it")
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", default="schemas/SOURCE", type=Path)
    parser.add_argument("--hub-dir", type=Path, help="local sdlc-hub checkout to compare with instead of GitHub")
    args = parser.parse_args(argv)

    try:
        commit, files = parse_source(args.source.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.hub_dir:
        def fetch(_commit, name):
            return (args.hub_dir / "schemas" / name).read_bytes()
    else:
        fetch = fetch_from_github

    problems = compare(args.source.parent, commit, files, fetch)
    for problem in problems:
        print(f"FAIL {problem}")
    if problems:
        return 1
    print(f"ok: {len(files)} vendored schema(s) match sdlc-hub at {commit[:12]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
