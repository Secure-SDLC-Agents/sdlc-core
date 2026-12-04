#!/usr/bin/env python3
"""Cross-check the YAML-subset parser against PyYAML (CI only; spec decision 1).

Usage: python scripts/compare_with_pyyaml.py [FILE ...] [--fuzz COUNT] [--seed N]

For every file given (default: catalog/*.yaml and scripts/tests/fixtures/yaml/*.yaml), both
parsers must return the same data. PyYAML turns unquoted dates into date objects while the subset
parser keeps them as strings, so dates are compared as ISO strings.

--fuzz also generates COUNT random documents from valid and invalid YAML fragments. Whenever the
subset parser accepts one, PyYAML must accept it and return the same data, and the parser may only
ever fail with YAMLSubsetError. This is what "fails closed" means: the subset parser may reject
YAML that PyYAML reads, but never read it differently. The seed makes a failure reproducible: CI
runs a fixed seed as a required check and a new seed per run as a non-blocking step, and a failure
prints the command that reproduces it.

This is a CI-only development check, not a plugin helper: it is the one script that imports a
package outside the standard library. PyYAML is installed in CI from scripts/requirements-ci.txt
with pinned hashes; the plugin and its bin/ helpers never need it. Exit codes: 0 all equal, 1 a difference or a parse error, 2 PyYAML missing.
"""
import argparse
import datetime
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import yaml_subset  # noqa: E402

DEFAULT_GLOBS = ("catalog/*.yaml", "scripts/tests/fixtures/yaml/*.yaml")


def normalise(value):
    if isinstance(value, dict):
        return {str(key): normalise(item) for key, item in value.items()}
    if isinstance(value, list):
        return [normalise(item) for item in value]
    if isinstance(value, (datetime.date, datetime.datetime)):
        return value.isoformat()
    return value


def compare(path, yaml_module):
    text = path.read_text(encoding="utf-8")
    try:
        ours = yaml_subset.loads(text)
    except yaml_subset.YAMLSubsetError as error:
        return f"{path}: the subset parser rejected it: {error}"
    theirs = normalise(yaml_module.safe_load(text))
    if ours != theirs:
        return (
            f"{path}: the parsers disagree\n  subset: {json.dumps(ours, sort_keys=True)[:2000]}\n"
            f"  pyyaml: {json.dumps(theirs, sort_keys=True, default=str)[:2000]}"
        )
    return None


# --- random documents ---------------------------------------------------------------------

VALID_SCALARS = [
    "a", "hello world", "x#y", "x #y", "'q'", '"d"', '"e\\tf"', "'it''s'", "1", "-1", "+2", "0", "1.5", "true",
    "False", "null", "~", "", "2026-12-04", "a:b", ":x", "-x", "a[0]", "a, b", "[a, b]", "[ ]", "['x', \"y\"]",
    "{}", "a # c", '"a" # c', "http://x.y/z?q=1#f", "1.10", "-0", "+0.5", "''", "'a: b'", '"#"', '"\\x41\\u00e9"',
    "a #\tc",
]
# Fragments outside the subset or read differently by YAML 1.1: the parser must reject them.
EDGE_SCALARS = [
    "01", ".5", "1.", "1e3", "1_0", "0x1f", "0b1", "1:30", "yes", "on", "n", "2026-02-30", "2026-12-04 10:00:00",
    "a: b", "- x", "-", "?x", "[a,b,]", "[a, [b]]", "[a #b]", "{a: 1}", "&a x", "*a", "!t x", "@x", "%x", "|2",
    "\"a\"b", "<<", "=", "a\tb", "x\t", "'q'\t", "[a]\t", "|\t", "'open", '"\\N"', ".inf", "1.5E+3", "a\\b",
]
BLOCK_HEADERS = ["|", "|-", "|+", ">", ">-", "| # c"]
VALID_KEYS = ["a", "b", "key", "k-1", '"q k"', "'s'", "a b", "x#y", "-k", '"1"', "k.x", "k/y"]
EDGE_KEYS = ["1", "true", "on", "null", "1.5", "<<", "?k", "k:", "a\tb"]
EDGE_SHARE = 0.03
BLOCK_LINES = ["text", "  more", "", "# not a comment", "x: y", "- z"]


def _block(rng, indent):
    pad = " " * (indent + rng.choice([1, 2, 2, 3]))
    lines = [rng.choice(BLOCK_LINES) for _ in range(rng.randint(0, 4))]
    return "".join("\n" + (pad + line if line else rng.choice(["", pad, pad + " "])) for line in lines)


def _value(rng, depth, indent):
    roll = rng.random()
    if depth > 3 or roll < 0.45:
        if rng.random() < 0.12:
            return " " + rng.choice(BLOCK_HEADERS) + _block(rng, indent)
        scalar = rng.choice(EDGE_SCALARS if rng.random() < EDGE_SHARE else VALID_SCALARS)
        return " " + scalar if scalar else ""
    if roll < 0.75:
        return "\n" + _mapping(rng, depth + 1, indent + rng.choice([1, 2, 2, 4]))
    return "\n" + _sequence(rng, depth + 1, indent + rng.choice([0, 2, 2, 4]))


def _mapping(rng, depth, indent):
    lines = []
    for _ in range(rng.randint(1, 4)):
        key = rng.choice(EDGE_KEYS if rng.random() < EDGE_SHARE else VALID_KEYS)
        separator = ":\t" if rng.random() < EDGE_SHARE else rng.choice([":", " :"])
        lines.append(" " * indent + key + separator + _value(rng, depth, indent))
        if rng.random() < 0.1:
            lines.append(" " * rng.randint(0, indent + 2) + "# comment")
    return "\n".join(lines)


def _sequence(rng, depth, indent):
    lines = []
    for _ in range(rng.randint(1, 4)):
        roll = rng.random()
        if roll < 0.5:
            lines.append(" " * indent + "-" + _value(rng, 4, indent))
        elif roll < 0.8:
            nested = _mapping(rng, depth + 1, indent + 2)
            lines.append(" " * indent + ("- " + nested.lstrip(" ") if rng.random() < 0.7 else "-\n" + nested))
        else:
            nested = _sequence(rng, depth + 1, indent + 2)
            lines.append(" " * indent + ("- " + nested.lstrip(" ") if rng.random() < 0.7 else "-\n" + nested))
    return "\n".join(lines)


def random_document(rng):
    text = _mapping(rng, 0, 0) if rng.random() < 0.7 else _sequence(rng, 0, 0)
    if rng.random() < 0.1:
        text = "---\n" + text
    return text + ("\n" if rng.random() < 0.7 else "")


def fuzz(count, seed, yaml_module):
    """Return (accepted, problems) for count random documents."""
    rng = random.Random(seed)
    accepted, problems = 0, []
    for _ in range(count):
        text = random_document(rng)
        try:
            ours = yaml_subset.loads(text)
        except yaml_subset.YAMLSubsetError:
            continue
        except Exception as error:  # noqa: BLE001  (any other exception is a parser bug)
            problems.append(f"the subset parser crashed with {type(error).__name__}: {error}\n{text}")
            continue
        accepted += 1
        try:
            theirs = normalise(yaml_module.safe_load(text))
        except yaml_module.YAMLError as error:
            problems.append(f"the subset parser accepted what PyYAML rejects ({type(error).__name__}):\n{text}")
            continue
        if ours != theirs or json.dumps(ours, sort_keys=True) != json.dumps(theirs, sort_keys=True):
            problems.append(f"the parsers disagree\n  subset: {ours!r}\n  pyyaml: {theirs!r}\n{text}")
    return accepted, problems


def main(argv=None):
    parser = argparse.ArgumentParser(description="Cross-check the YAML-subset parser against PyYAML.")
    parser.add_argument("files", nargs="*", type=Path)
    parser.add_argument("--fuzz", type=int, default=0, metavar="COUNT", help="also compare COUNT random documents")
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args(argv)
    try:
        import yaml
    except ImportError:
        print("PyYAML is not installed; run: pip install --require-hashes --no-deps -r scripts/requirements-ci.txt")
        return 2
    paths = args.files or sorted(path for pattern in DEFAULT_GLOBS for path in ROOT.glob(pattern))
    if not paths:
        print("no YAML files to compare")
        return 1
    errors = [error for error in (compare(path, yaml) for path in paths) if error]
    accepted = 0
    if args.fuzz:
        accepted, problems = fuzz(args.fuzz, args.seed, yaml)
        errors.extend(problems[:10])
    for error in errors:
        print(error)
    if errors:
        if args.fuzz:
            print(f"reproduce: python scripts/compare_with_pyyaml.py --fuzz {args.fuzz} --seed {args.seed}")
        return 1
    print(f"OK: the subset parser and PyYAML {yaml.__version__} agree on {len(paths)} files")
    if args.fuzz:
        print(f"OK: {args.fuzz} random documents (seed {args.seed}); {accepted} accepted, all read like PyYAML")
    return 0


if __name__ == "__main__":
    sys.exit(main())
