#!/usr/bin/env python3
"""Consistency checks for the control catalog.

Checks:
  - every catalog/<domain>.yaml parses with the YAML-subset parser and is valid against
    schemas/catalog.schema.json;
  - every control ID uses its file's domain prefix, and IDs are unique across the catalog;
  - every `applies_when` expression parses and fits the profile schema (known fields, the right
    kind of field for each operator, and enum values that exist);
  - docs/CONTROLS.md lists exactly the IDs in the catalog.

CI also validates the catalog with check-jsonschema and compares the parser with PyYAML.
Exit codes: 0 consistent, 1 problems found, 2 input error. Standard library only (Python 3.9+).
"""
import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import applies_when  # noqa: E402
import schema_check  # noqa: E402
import yaml_subset  # noqa: E402

DOC_ID_RE = re.compile(r"^\|\s*([A-Z]+-[0-9]{3})\s*\|", re.M)
SCHEMAS = ROOT / "schemas"


def catalog_ids(catalog_dir, schema_dir=SCHEMAS):
    """Return ({id: file name}, [problems]) for every catalog/*.yaml file."""
    ids, problems = {}, []
    catalog_schema = schema_check.load_schema(schema_dir / "catalog.schema.json")
    profile_schema = schema_check.load_schema(schema_dir / "profile.schema.json")
    files = sorted(catalog_dir.glob("*.yaml"))
    if not files:
        problems.append(f"no catalog files in {catalog_dir}")
    for path in files:
        try:
            data = yaml_subset.load_file(path)
        except yaml_subset.YAMLSubsetError as error:
            problems.append(f"{path.name}: {str(error).split(': ', 1)[1]}")
            continue
        errors = schema_check.validate(data, catalog_schema)
        if errors:
            problems.extend(f"{path.name}: {error}" for error in errors)
            continue
        domain = data["domain"]
        for control in data["controls"]:
            control_id = control["id"]
            if not control_id.startswith(domain + "-"):
                problems.append(f"{path.name}: {control_id} does not match domain {domain}")
            if control_id in ids:
                problems.append(f"{control_id} is defined in both {ids[control_id]} and {path.name}")
            ids[control_id] = path.name
            for problem in applies_when.check(control.get("applies_when"), profile_schema):
                problems.append(f"{path.name}: {control_id} applies_when: {problem}")
    return ids, problems


def check(catalog_dir, controls_doc, schema_dir=SCHEMAS):
    ids, problems = catalog_ids(catalog_dir, schema_dir)
    documented = set(DOC_ID_RE.findall(controls_doc.read_text(encoding="utf-8")))
    for missing in sorted(set(ids) - documented):
        problems.append(f"{missing} is in the catalog but not in {controls_doc.name}")
    for extra in sorted(documented - set(ids)):
        problems.append(f"{extra} is in {controls_doc.name} but not in the catalog")
    return ids, problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--catalog", default=ROOT / "catalog", type=Path)
    parser.add_argument("--controls-doc", default=ROOT / "docs" / "CONTROLS.md", type=Path)
    args = parser.parse_args(argv)
    if not args.catalog.is_dir() or not args.controls_doc.is_file():
        print("error: catalog directory or controls document not found", file=sys.stderr)
        return 2
    ids, problems = check(args.catalog, args.controls_doc)
    for problem in problems:
        print(f"FAIL {problem}")
    if problems:
        return 1
    print(f"ok: {len(ids)} controls, valid, unique, documented in {args.controls_doc.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
