"""Validate data against the vendored JSON Schemas with the standard library only.

It implements exactly the JSON Schema 2020-12 keywords that the vendored schemas use. A schema
with any other keyword raises SchemaError instead of being half-checked (fail closed), and a test
checks that every vendored schema stays inside SUPPORTED. check-jsonschema, when installed, stays
the authoritative validator (spec decision 1); sdlc-validate runs it as well.

Differences from a full validator, all on the strict side or irrelevant to these schemas:
- `format` is asserted, and only `date` and `date-time` (RFC 3339) are known;
- `pattern` uses Python's `re` with `$` meaning end of text; the schemas use only plain
  character classes, so ECMA-262 and Python agree on them;
- `$ref` must point inside the same schema (`#/...`).
Python 3.9+, standard library only.
"""
from __future__ import annotations

import datetime
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Union

ANNOTATIONS = {"$schema", "$id", "$defs", "title", "description", "default", "examples"}
ASSERTIONS = {
    "$ref", "type", "enum", "const", "format", "pattern", "minLength", "maxLength", "minimum",
    "properties", "required", "additionalProperties", "propertyNames", "minProperties",
    "maxProperties", "items", "minItems", "uniqueItems", "allOf", "if", "then", "else",
}
SUPPORTED = ANNOTATIONS | ASSERTIONS
FORMATS = {"date", "date-time"}
MAX_ERRORS = 50

DATE_RE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})", re.ASCII)
DATE_TIME_RE = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?([Zz]|[+-]([0-9]{2}):([0-9]{2}))",
    re.ASCII,
)


class SchemaError(ValueError):
    """The schema itself uses something this validator does not implement."""


def load_schema(path: Union[str, Path]) -> Dict[str, Any]:
    schema = json.loads(Path(path).read_text(encoding="utf-8"))
    unknown = unsupported_keywords(schema)
    if unknown:
        raise SchemaError(f"{path}: unsupported keywords {sorted(unknown)}")
    return schema


def unsupported_keywords(schema: Any) -> set:
    """Keywords in a schema (at any depth) that this validator does not implement."""
    found = set()
    for node in _subschemas(schema):
        found |= {key for key in node if key not in SUPPORTED}
        if "format" in node and node["format"] not in FORMATS:
            found.add(f"format:{node['format']}")
    return found


def _subschemas(schema: Any) -> Iterator[Dict[str, Any]]:
    if not isinstance(schema, dict):
        return
    yield schema
    for key in ("properties", "$defs"):
        for child in schema.get(key, {}).values():
            yield from _subschemas(child)
    for key in ("additionalProperties", "propertyNames", "items", "if", "then", "else"):
        if isinstance(schema.get(key), dict):
            yield from _subschemas(schema[key])
    for child in schema.get("allOf", []):
        yield from _subschemas(child)


def validate(instance: Any, schema: Dict[str, Any]) -> List[str]:
    """Return error messages ("<JSON pointer>: <problem>"), empty when the instance is valid."""
    errors: List[str] = []
    _validate(instance, schema, schema, "", errors)
    return errors[:MAX_ERRORS]


def _pointer(path: str) -> str:
    return path or "/"


def _child(path: str, key: Union[str, int]) -> str:
    return f"{path}/{str(key).replace('~', '~0').replace('/', '~1')}"


def _type_ok(instance: Any, name: str) -> bool:
    if name == "object":
        return isinstance(instance, dict)
    if name == "array":
        return isinstance(instance, list)
    if name == "string":
        return isinstance(instance, str)
    if name == "boolean":
        return isinstance(instance, bool)
    if name == "null":
        return instance is None
    if isinstance(instance, bool):
        return False
    if name == "integer":
        return isinstance(instance, int) or (isinstance(instance, float) and instance.is_integer())
    if name == "number":
        return isinstance(instance, (int, float))
    raise SchemaError(f"unknown type {name!r}")


def _json_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left is right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(_json_equal(a, b) for a, b in zip(left, right))
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(_json_equal(left[key], right[key]) for key in left)
    return type(left) is type(right) and left == right


def _show(value: Any) -> str:
    text = json.dumps(value, ensure_ascii=False, default=str)
    return text if len(text) <= 60 else text[:57] + "..."


@lru_cache(maxsize=256)
def _compile(pattern: str) -> "re.Pattern[str]":
    """Compile an ECMA-262 style pattern: an unescaped `$` outside a class means end of text."""
    out: List[str] = []
    escaped = in_class = False
    for char in pattern:
        if escaped:
            out.append(char)
            escaped = False
        elif char == "\\":
            out.append(char)
            escaped = True
        elif char == "[" and not in_class:
            in_class = True
            out.append(char)
        elif char == "]" and in_class:
            in_class = False
            out.append(char)
        elif char == "$" and not in_class:
            out.append(r"\Z")
        else:
            out.append(char)
    return re.compile("".join(out))


def _format_ok(value: str, name: str) -> bool:
    if name == "date":
        match = DATE_RE.fullmatch(value)
        parts = match.groups() if match else None
    elif name == "date-time":
        match = DATE_TIME_RE.fullmatch(value)
        if not match:
            return False
        parts = match.groups()[:3]
        hour, minute, second = (int(part) for part in match.groups()[3:6])
        offset_hours, offset_minutes = match.group(9), match.group(10)
        if hour > 23 or minute > 59 or second > 60:
            return False
        if offset_hours is not None and (int(offset_hours) > 23 or int(offset_minutes) > 59):
            return False
    else:
        raise SchemaError(f"unsupported format {name!r}")
    if not parts:
        return False
    try:
        datetime.date(*(int(part) for part in parts))
    except ValueError:
        return False
    return True


def _resolve(root: Dict[str, Any], ref: str) -> Dict[str, Any]:
    if not ref.startswith("#"):
        raise SchemaError(f"only local $ref values are supported, not {ref!r}")
    node: Any = root
    for part in ref[1:].split("/")[1:] if ref != "#" else []:
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            raise SchemaError(f"$ref {ref!r} does not resolve")
        node = node[part]
    return node


def _validate(instance: Any, schema: Any, root: Dict[str, Any], path: str, errors: List[str]) -> None:
    if len(errors) >= MAX_ERRORS:
        return
    if schema is True:
        return
    if schema is False:
        errors.append(f"{_pointer(path)}: not allowed")
        return
    unknown = [key for key in schema if key not in SUPPORTED]
    if unknown:
        raise SchemaError(f"unsupported keywords {sorted(unknown)}")
    where = _pointer(path)

    if "$ref" in schema:
        _validate(instance, _resolve(root, schema["$ref"]), root, path, errors)

    if "type" in schema:
        names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_type_ok(instance, name) for name in names):
            errors.append(f"{where}: expected {' or '.join(names)}, got {_show(instance)}")
            return

    if "const" in schema and not _json_equal(instance, schema["const"]):
        errors.append(f"{where}: must be {_show(schema['const'])}, got {_show(instance)}")
    if "enum" in schema and not any(_json_equal(instance, option) for option in schema["enum"]):
        options = ", ".join(_show(option) for option in schema["enum"])
        errors.append(f"{where}: {_show(instance)} is not one of {options}")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{where}: shorter than {schema['minLength']} characters")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(f"{where}: longer than {schema['maxLength']} characters")
        if "pattern" in schema and not _compile(schema["pattern"]).search(instance):
            errors.append(f"{where}: {_show(instance)} does not match {schema['pattern']}")
        if "format" in schema and not _format_ok(instance, schema["format"]):
            errors.append(f"{where}: {_show(instance)} is not a valid {schema['format']}")
    elif "format" in schema and schema["format"] not in FORMATS:
        raise SchemaError(f"unsupported format {schema['format']!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{where}: {instance} is less than {schema['minimum']}")

    if isinstance(instance, dict):
        _validate_object(instance, schema, root, path, errors)

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{where}: needs at least {schema['minItems']} items")
        if schema.get("uniqueItems"):
            for index, item in enumerate(instance):
                if any(_json_equal(item, earlier) for earlier in instance[:index]):
                    errors.append(f"{where}: {_show(item)} is listed more than once")
                    break
        if "items" in schema:
            for index, item in enumerate(instance):
                _validate(item, schema["items"], root, _child(path, index), errors)

    for sub in schema.get("allOf", []):
        _validate(instance, sub, root, path, errors)
    if "if" in schema:
        probe: List[str] = []
        _validate(instance, schema["if"], root, path, probe)
        branch = schema.get("then") if not probe else schema.get("else")
        if branch is not None:
            _validate(instance, branch, root, path, errors)


def _validate_object(instance: Dict[str, Any], schema: Dict[str, Any], root: Dict[str, Any], path: str, errors: List[str]) -> None:
    where = _pointer(path)
    for name in schema.get("required", []):
        if name not in instance:
            errors.append(f"{where}: missing required property {name!r}")
    if "minProperties" in schema and len(instance) < schema["minProperties"]:
        errors.append(f"{where}: needs at least {schema['minProperties']} properties")
    if "maxProperties" in schema and len(instance) > schema["maxProperties"]:
        errors.append(f"{where}: allows at most {schema['maxProperties']} properties")
    properties = schema.get("properties", {})
    extra = schema.get("additionalProperties", True)
    for key, value in instance.items():
        if "propertyNames" in schema:
            _validate(key, schema["propertyNames"], root, _child(path, key), errors)
        if key in properties:
            _validate(value, properties[key], root, _child(path, key), errors)
        elif extra is False:
            errors.append(f"{where}: unexpected property {key!r}")
        elif isinstance(extra, dict):
            _validate(value, extra, root, _child(path, key), errors)


def schema_for(name: str, schema_dir: Path) -> Optional[Dict[str, Any]]:
    """Return the vendored schema whose file is <name>.schema.json, or None."""
    path = schema_dir / f"{name}.schema.json"
    return load_schema(path) if path.is_file() else None
