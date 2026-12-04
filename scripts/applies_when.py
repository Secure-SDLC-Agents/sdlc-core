"""Parse, check and evaluate a control's `applies_when` expression (ADR-0003).

Grammar (lowest precedence first):

    expression := or
    or         := and ("or" and)*
    and        := not ("and" not)*
    not        := "not" not | comparison
    comparison := operand (("==" | "!=" | "in" | "includes") operand)?
    operand    := literal | path | "(" expression ")"
    literal    := "..." | '...' | number | true | false
    path       := name ("." name)*        name: [a-z_][a-z0-9_]*

Meaning:
- An empty or absent expression means the control always applies.
- A path reads a profile field; a missing optional field reads as null.
- `a in b` is true when the list b contains a; `a includes b` is true when the list a contains b.
  A missing list counts as empty.
- `==` and `!=` compare scalars; true never equals 1.
- A path or literal used on its own (for example `data.pii`) must be a boolean; null counts as false.

check() compares an expression with the profile schema before any profile exists: every path
must be a profile field, each operator must get the kind of field it needs, and a string compared
with an enum field must be one of the enum's values, so a typo such as "internt" is caught in CI.
Python 3.9+, standard library only.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

MAX_LENGTH = 1000
MAX_DEPTH = 32
KEYWORDS = {"and", "or", "not", "in", "includes", "true", "false"}
COMPARISONS = ("==", "!=", "in", "includes")
TOKEN_RE = re.compile(
    r"""\s*(?:
        (?P<string>"[^"\\\n]*"|'[^'\\\n]*')
      | (?P<number>-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?![\w.]))
      | (?P<op>==|!=|\(|\))
      | (?P<word>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)
    )""",
    re.VERBOSE,
)
NAME_RE = re.compile(r"[a-z_][a-z0-9_]*")

Node = Tuple[Any, ...]


class AppliesWhenError(ValueError):
    """The expression is invalid, or does not fit the profile."""


def _tokens(expr: str) -> List[Tuple[str, Any]]:
    if len(expr) > MAX_LENGTH:
        raise AppliesWhenError(f"expression is longer than {MAX_LENGTH} characters")
    tokens: List[Tuple[str, Any]] = []
    pos = 0
    end = len(expr.rstrip())
    while pos < end:
        match = TOKEN_RE.match(expr, pos)
        if not match or match.end() == pos:
            raise AppliesWhenError(f"unexpected text at {expr[pos:].strip()[:20]!r}")
        pos = match.end()
        if match.group("string") is not None:
            tokens.append(("lit", match.group("string")[1:-1]))
        elif match.group("number") is not None:
            text = match.group("number")
            tokens.append(("lit", float(text) if "." in text else int(text)))
        elif match.group("op") is not None:
            tokens.append(("op", match.group("op")))
        else:
            word = match.group("word")
            if word in ("true", "false"):
                tokens.append(("lit", word == "true"))
            elif word in KEYWORDS:
                tokens.append(("op", word))
            else:
                names = word.split(".")
                for name in names:
                    if not NAME_RE.fullmatch(name):
                        raise AppliesWhenError(f"invalid field path {word!r}: use lowercase names")
                    if name in KEYWORDS:
                        raise AppliesWhenError(f"invalid field path {word!r}: {name!r} is a keyword")
                tokens.append(("path", word))
    return tokens


class _Parser:
    def __init__(self, tokens: List[Tuple[str, Any]]):
        self.tokens = tokens
        self.pos = 0
        self.depth = 0

    def peek(self) -> Optional[Tuple[str, Any]]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take_op(self, *ops: str) -> Optional[str]:
        token = self.peek()
        if token and token[0] == "op" and token[1] in ops:
            self.pos += 1
            return token[1]
        return None

    def expression(self) -> Node:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise AppliesWhenError(f"expression nests deeper than {MAX_DEPTH} levels")
        node = self.and_()
        while self.take_op("or"):
            node = ("or", node, self.and_())
        self.depth -= 1
        return node

    def and_(self) -> Node:
        node = self.not_()
        while self.take_op("and"):
            node = ("and", node, self.not_())
        return node

    def not_(self) -> Node:
        if self.take_op("not"):
            self.depth += 1
            if self.depth > MAX_DEPTH:
                raise AppliesWhenError(f"expression nests deeper than {MAX_DEPTH} levels")
            node = ("not", self.not_())
            self.depth -= 1
            return node
        return self.comparison()

    def comparison(self) -> Node:
        left = self.operand()
        op = self.take_op(*COMPARISONS)
        if not op:
            return left
        right = self.operand()
        if self.take_op(*COMPARISONS):
            raise AppliesWhenError("comparisons cannot be chained; use 'and'")
        return ("cmp", op, left, right)

    def operand(self) -> Node:
        token = self.peek()
        if token is None:
            raise AppliesWhenError("the expression ends too early")
        if token[0] in ("lit", "path"):
            self.pos += 1
            return token
        if self.take_op("("):
            node = self.expression()
            if not self.take_op(")"):
                raise AppliesWhenError("missing ')'")
            return node
        raise AppliesWhenError(f"expected a field, a value or '(' but found {token[1]!r}")


def parse(expr: Optional[str]) -> Optional[Node]:
    """Return the expression tree, or None when the expression is empty (always applies)."""
    if expr is None:
        return None
    if not isinstance(expr, str):
        raise AppliesWhenError("applies_when must be a string")
    if not expr.strip():
        return None
    parser = _Parser(_tokens(expr))
    node = parser.expression()
    if parser.peek() is not None:
        raise AppliesWhenError(f"unexpected {parser.peek()[1]!r}")
    return node


def paths(node: Optional[Node]) -> Set[str]:
    """Every profile field path the expression reads."""
    if node is None or node[0] == "lit":
        return set()
    if node[0] == "path":
        return {node[1]}
    if node[0] == "cmp":
        return paths(node[2]) | paths(node[3])
    return set().union(*(paths(child) for child in node[1:]))


# --- evaluation -------------------------------------------------------------------------------


def _read(profile: Dict[str, Any], path: str) -> Any:
    value: Any = profile
    for name in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(name)
    return value


def _value(node: Node, profile: Dict[str, Any]) -> Any:
    if node[0] == "lit":
        return node[1]
    if node[0] == "path":
        return _read(profile, node[1])
    raise AppliesWhenError("a comparison needs a field or a value on each side")


def _equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left is right
    return left == right


def _scalar(value: Any, node: Node) -> Any:
    if isinstance(value, (list, dict)):
        raise AppliesWhenError(f"{_describe(node)} is a {'list' if isinstance(value, list) else 'mapping'}, not a single value")
    return value


def _list(value: Any, node: Node) -> List[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise AppliesWhenError(f"{_describe(node)} is not a list")
    return value


def _describe(node: Node) -> str:
    if node[0] == "path":
        return node[1]
    return json.dumps(node[1]) if node[0] == "lit" else "a sub-expression"


KIND_NAMES = {"array": "list", "object": "mapping", "boolean": "boolean", "scalar": "single value"}


def _truth(node: Node, profile: Dict[str, Any]) -> bool:
    kind = node[0]
    if kind == "or":
        return _truth(node[1], profile) or _truth(node[2], profile)
    if kind == "and":
        return _truth(node[1], profile) and _truth(node[2], profile)
    if kind == "not":
        return not _truth(node[1], profile)
    if kind == "cmp":
        op, left_node, right_node = node[1], node[2], node[3]
        left, right = _value(left_node, profile), _value(right_node, profile)
        if op in ("==", "!="):
            equal = _equal(_scalar(left, left_node), _scalar(right, right_node))
            return equal if op == "==" else not equal
        if op == "in":
            needle = _scalar(left, left_node)
            return any(_equal(needle, item) for item in _list(right, right_node))
        needle = _scalar(right, right_node)
        return any(_equal(needle, item) for item in _list(left, left_node))
    value = _value(node, profile)
    if value is None:
        return False
    if not isinstance(value, bool):
        raise AppliesWhenError(f"{_describe(node)} is used as a condition but is not true or false")
    return value


def evaluate(node: Optional[Node], profile: Dict[str, Any]) -> bool:
    return True if node is None else _truth(node, profile)


def applies(expr: Optional[str], profile: Dict[str, Any]) -> bool:
    """True when the control applies to the profile; raise AppliesWhenError on a bad expression."""
    return evaluate(parse(expr), profile)


# --- static check against the profile schema --------------------------------------------------


def _field(schema: Dict[str, Any], path: str) -> Optional[Dict[str, Any]]:
    node: Any = schema
    for name in path.split("."):
        if not isinstance(node, dict):
            return None
        node = node.get("properties", {}).get(name)
        if node is None:
            return None
    return node


def _kind(field: Dict[str, Any]) -> str:
    declared = field.get("type")
    if declared in ("array", "object", "boolean"):
        return declared
    values = field.get("enum", [field["const"]] if "const" in field else None)
    if values is not None and values and all(isinstance(value, bool) for value in values):
        return "boolean"
    return "scalar"


def _enum(field: Optional[Dict[str, Any]]) -> Optional[Sequence[Any]]:
    if field is None:
        return None
    if "enum" in field:
        return field["enum"]
    if "const" in field:
        return [field["const"]]
    return None


def check(expr: Optional[str], schema: Dict[str, Any]) -> List[str]:
    """Return the problems of an expression against the profile schema (empty when it is fine)."""
    try:
        node = parse(expr)
    except AppliesWhenError as error:
        return [str(error)]
    if node is None:
        return []
    problems: List[str] = []
    fields: Dict[str, Dict[str, Any]] = {}
    for path in sorted(paths(node)):
        field = _field(schema, path)
        if field is None:
            problems.append(f"unknown profile field {path!r}")
        else:
            fields[path] = field
    if problems:
        return problems
    _check_node(node, fields, problems)
    return problems


def _kind_of(node: Node, fields: Dict[str, Dict[str, Any]]) -> str:
    if node[0] == "path":
        return _kind(fields[node[1]])
    if node[0] == "lit":
        return "boolean" if isinstance(node[1], bool) else "scalar"
    return "boolean"


def _literal_fits(field: Dict[str, Any], value: Any) -> bool:
    allowed = _enum(field)
    if allowed is not None:
        return any(_equal(value, item) for item in allowed)
    declared = field.get("type")
    if declared == "boolean":
        return isinstance(value, bool)
    if declared == "string":
        return isinstance(value, str)
    if declared in ("integer", "number"):
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return True


def _check_member(value_node: Node, field: Dict[str, Any], problems: List[str], where: str) -> None:
    if value_node[0] == "lit" and not _literal_fits(field, value_node[1]):
        problems.append(f"{json.dumps(value_node[1])} is not a possible value of {where}")


def _check_node(node: Node, fields: Dict[str, Dict[str, Any]], problems: List[str]) -> None:
    kind = node[0]
    if kind in ("or", "and", "not"):
        for child in node[1:]:
            _check_node(child, fields, problems)
        return
    if kind != "cmp":
        if _kind_of(node, fields) != "boolean":
            problems.append(f"{_describe(node)} is used as a condition but is not a boolean field")
        return
    op, left, right = node[1], node[2], node[3]
    for side in (left, right):
        if side[0] not in ("path", "lit"):
            problems.append(f"'{op}' needs a field or a value on each side, not a sub-expression")
            return
    left_kind, right_kind = _kind_of(left, fields), _kind_of(right, fields)
    if op in ("==", "!="):
        for side, side_kind in ((left, left_kind), (right, right_kind)):
            if side_kind in ("array", "object"):
                problems.append(f"{_describe(side)} is a {KIND_NAMES[side_kind]}; use 'in' or 'includes' for lists")
        if left[0] == "path" and right[0] == "lit":
            _check_member(right, fields[left[1]], problems, left[1])
        if right[0] == "path" and left[0] == "lit":
            _check_member(left, fields[right[1]], problems, right[1])
        return
    collection, member = (right, left) if op == "in" else (left, right)
    if collection[0] != "path" or _kind_of(collection, fields) != "array":
        side = "right" if op == "in" else "left"
        problems.append(f"'{op}' needs a list field on its {side} side, not {_describe(collection)}")
        return
    if _kind_of(member, fields) in ("array", "object"):
        problems.append(f"{_describe(member)} is a {KIND_NAMES[_kind_of(member, fields)]}, not a single value")
        return
    _check_member(member, fields[collection[1]].get("items", {}), problems, f"{collection[1]} items")
