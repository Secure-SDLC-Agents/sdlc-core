#!/usr/bin/env python3
"""Consistency checks for the control catalog that need no YAML parser.

Checks:
  - each catalog/<domain>.yaml declares its domain, and every control ID in it uses that prefix;
  - control IDs are unique across the catalog;
  - docs/CONTROLS.md lists exactly the IDs in the catalog.

Schema validation of the catalog is done separately with check-jsonschema.
Exit codes: 0 consistent, 1 problems found, 2 input error. Standard library only (Python 3.9+).
"""
import argparse
import re
import sys
from pathlib import Path

DOMAIN_RE = re.compile(r"^domain:\s*([A-Z]+)\s*$", re.M)
ID_RE = re.compile(r"^\s*-\s*id:\s*([A-Z]+-[0-9]{3})\s*$", re.M)
DOC_ID_RE = re.compile(r"^\|\s*([A-Z]+-[0-9]{3})\s*\|", re.M)


def catalog_ids(catalog_dir):
    """Return ({id: file name}, [problems]) for every catalog/*.yaml file."""
    ids, problems = {}, []
    files = sorted(catalog_dir.glob("*.yaml"))
    if not files:
        problems.append(f"no catalog files in {catalog_dir}")
    for path in files:
        text = path.read_text(encoding="utf-8")
        domain = DOMAIN_RE.search(text)
        if not domain:
            problems.append(f"{path.name}: no 'domain:' line")
            continue
        found = ID_RE.findall(text)
        if not found:
            problems.append(f"{path.name}: no controls")
        for control_id in found:
            if not control_id.startswith(domain.group(1) + "-"):
                problems.append(f"{path.name}: {control_id} does not match domain {domain.group(1)}")
            if control_id in ids:
                problems.append(f"{control_id} is defined in both {ids[control_id]} and {path.name}")
            ids[control_id] = path.name
    return ids, problems


def check(catalog_dir, controls_doc):
    ids, problems = catalog_ids(catalog_dir)
    documented = set(DOC_ID_RE.findall(controls_doc.read_text(encoding="utf-8")))
    for missing in sorted(set(ids) - documented):
        problems.append(f"{missing} is in the catalog but not in {controls_doc.name}")
    for extra in sorted(documented - set(ids)):
        problems.append(f"{extra} is in {controls_doc.name} but not in the catalog")
    return ids, problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--catalog", default="catalog", type=Path)
    parser.add_argument("--controls-doc", default="docs/CONTROLS.md", type=Path)
    args = parser.parse_args(argv)
    if not args.catalog.is_dir() or not args.controls_doc.is_file():
        print("error: catalog directory or controls document not found", file=sys.stderr)
        return 2
    ids, problems = check(args.catalog, args.controls_doc)
    for problem in problems:
        print(f"FAIL {problem}")
    if problems:
        return 1
    print(f"ok: {len(ids)} controls, unique, documented in {args.controls_doc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
