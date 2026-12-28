"""Shared paths and safe file reading for the bin/ helpers.

The helpers read files from an application repository, which may be untrusted. They read only
regular files under `.sdlc/`, refuse symbolic links (a link could point at a secret file whose
first bytes would end up in an error message) and cap file sizes.
Python 3.9+, standard library only.
"""
from __future__ import annotations

import errno
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Dict, List

import schema_check
import yaml_subset

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = PLUGIN_ROOT / "schemas"
CATALOG_JSON = PLUGIN_ROOT / "catalog" / "catalog.json"
MAX_JSON_BYTES = 5_000_000
# Core's own findings, written by sdlc-findings. sdlc-gate counts them but never lets them block.
CORE_FINDINGS_NAME = "sdlc.json"
CORE_FINDINGS_FILE = f".sdlc/findings/{CORE_FINDINGS_NAME}"
CORE_FINDING_PREFIX = "CORE-F-"  # every id that sdlc-findings writes starts with it

LEVELS = ("baseline", "standard", "high")
PHASES = (
    "inception", "requirements", "design", "implementation", "build",
    "infrastructure", "verification", "release", "operate",
)


# A relative path made of ordinary characters. Paths from an untrusted repository are reported
# only when they match, so a crafted file name cannot put sentences into an agent's context.
# The segments are separated by "/", which the character class excludes, so matching is linear.
SAFE_PATH = re.compile(r"[A-Za-z0-9._@+-]+(?:/[A-Za-z0-9._@+-]+)*")
MAX_PATH_TEXT = 200


class FileProblem(Exception):
    """A file could not be read or parsed; the message never quotes more than a short snippet."""


def safe_path_text(text: str) -> bool:
    return len(text) <= MAX_PATH_TEXT and SAFE_PATH.fullmatch(text) is not None


def sdlc_dir(project: Path) -> Path:
    path = project / ".sdlc"
    if path.is_symlink():
        raise FileProblem(".sdlc is a symbolic link; the helpers read only a real .sdlc folder")
    return path


def _text(path: Path, limit: int) -> str:
    """Read a regular file without following a symbolic link or blocking on a FIFO."""
    if path.is_symlink():
        raise FileProblem("is a symbolic link; the helpers read only regular files")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise FileProblem("is a symbolic link; the helpers read only regular files") from None
        raise FileProblem(f"cannot be read ({error.strerror})") from None
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise FileProblem("is not a regular file")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise FileProblem(f"is larger than {limit} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise FileProblem("is not UTF-8 text") from None


def read_text(path: Path, limit: int) -> str:
    """Read a regular UTF-8 file of at most `limit` bytes; raise FileProblem otherwise."""
    return _text(path, limit)


def read_yaml(path: Path) -> Any:
    try:
        return yaml_subset.loads(_text(path, yaml_subset.MAX_BYTES))
    except yaml_subset.YAMLSubsetError as error:
        raise FileProblem(f"is not in the supported YAML subset: {error}") from None


def read_json(path: Path) -> Any:
    try:
        return json.loads(_text(path, MAX_JSON_BYTES))
    except RecursionError:
        raise FileProblem("is nested too deeply") from None
    except ValueError as error:
        raise FileProblem(f"is not valid JSON: {error}") from None


def load_schema(name: str) -> Dict[str, Any]:
    return schema_check.load_schema(SCHEMA_DIR / f"{name}.schema.json")


def catalog_controls(catalog: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [control for entry in catalog.get("catalogs", []) for control in entry.get("controls", [])]


def load_catalog(path: Path = CATALOG_JSON) -> Dict[str, Any]:
    """Read catalog.json (built by scripts/build_catalog.py) and check every entry against its schema."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise FileProblem(f"{path.name} cannot be read: {error}") from None
    if not isinstance(data, dict) or not isinstance(data.get("catalogs"), list) or not data["catalogs"]:
        raise FileProblem(f"{path.name} has no 'catalogs' list")
    schema = load_schema("catalog")
    for index, entry in enumerate(data["catalogs"]):
        errors = schema_check.validate(entry, schema)
        if errors:
            raise FileProblem(f"{path.name} catalog {index} is invalid: {errors[0]}")
    return data
