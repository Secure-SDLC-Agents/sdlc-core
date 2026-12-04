"""Strict parser for the YAML subset that SDLC Agents files use (spec decision 1).

The standard library has no YAML parser, and the helpers must run without installing packages
(ADR-0003). This module reads the profile, state, exceptions and catalog files and **fails
closed**: anything outside the subset raises YAMLSubsetError with a line number instead of being
guessed. It may reject YAML that other parsers read, but whatever it accepts, PyYAML's safe_load
reads the same way, except that dates stay strings. CI checks this on the catalog, the test
fixtures and random documents (scripts/compare_with_pyyaml.py --fuzz).

Supported:
- block mappings and block sequences, indented with spaces;
- plain, single-quoted and double-quoted scalars on one line;
- `|` and `>` block scalars with `-` or `+` chomping;
- one-line flow sequences of scalars (`[web, api]`) and the empty flow mapping `{}`;
- comments, and one leading `---` document marker.

Scalars resolve like YAML 1.2 core, with these deliberate differences:
- dates such as 2026-12-14 stay strings (the schemas expect strings); an impossible date such as
  2026-02-30, or a date with a time, must be quoted;
- values that YAML 1.1 parsers (PyYAML) read differently must be quoted, or they are rejected:
  yes/no/on/off/y/n, and numbers with leading zeros, underscores, exponents, a leading or
  trailing dot, hex, octal, binary or sexagesimal forms;
- mapping keys are always strings: a plain key that would read as a number, boolean or null
  must be quoted.

Rejected: tabs outside quoted strings, comments and block scalars; anchors, aliases and tags;
the `<<` merge key; multi-line plain or quoted scalars; flow mappings with content and nested
flow collections; complex (`?`) keys; directives; several documents; duplicate keys; and nesting
deeper than MAX_DEPTH. Every regular expression runs in linear time on untrusted input.
Python 3.9+, standard library only.
"""
from __future__ import annotations

import datetime
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

MAX_BYTES = 2_000_000
MAX_DEPTH = 64

NULLS = {"null", "Null", "NULL", "~"}
TRUES = {"true", "True", "TRUE"}
FALSES = {"false", "False", "FALSE"}
AMBIGUOUS_WORDS = {
    "yes", "Yes", "YES", "no", "No", "NO", "on", "On", "ON", "off", "Off", "OFF",
    "y", "Y", "n", "N", "=", "<<",
}
INT_RE = re.compile(r"[-+]?(?:0|[1-9][0-9]*)")
FLOAT_RE = re.compile(r"[-+]?(?:0|[1-9][0-9]*)\.[0-9]+")
# Numbers that YAML 1.1 (PyYAML) and YAML 1.2 read differently, or read as non-strings.
# No two neighbouring quantifiers can match the same text, so a long value is checked in linear
# time; the lookaheads say "contains an underscore" and "contains a digit".
AMBIGUOUS_NUMBER_RE = re.compile(
    r"[-+]?(?:"
    r"0[0-9_]+"                                    # leading zero: octal in YAML 1.1
    r"|[0-9](?=[0-9_.]*_)[0-9_.]*"                 # underscores
    r"|0[xXoObB][0-9a-fA-F_]+"                     # hex, octal, binary
    r"|(?=[0-9_.]*[0-9])[0-9_.]+[eE][-+]?[0-9]+"   # exponent
    r"|[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?"  # sexagesimal
    r"|\.[0-9][0-9_]*|[0-9][0-9_]*\."              # leading or trailing dot
    r"|\.(?:inf|Inf|INF|nan|NaN|NAN)"
    r")"
)
INDICATORS = set("[]{}&*!|>'\"%@`?,#")
ESCAPES = {
    "\\": "\\", '"': '"', "/": "/", "n": "\n", "t": "\t", "r": "\r", "0": "\0",
    "b": "\b", "f": "\f", "e": "\x1b", " ": " ",
}
HEX_WIDTH = {"x": 2, "u": 4, "U": 8}
BLOCK_HEADER_RE = re.compile(r"([|>])([-+]?)")
KEY_COLON_RE = re.compile(r":(?= |$)")
COMMENT_RE = re.compile(r"(?:^|[ \t])#")
FLOW_PLAIN_RE = re.compile(r"[^,\[\]{}]*")
SPACES_RE = re.compile(r" *")
HEX_RE = re.compile(r"[0-9a-fA-F]+")
DATE_RE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})")
TIMESTAMP_RE = re.compile(r"[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[Tt]|[ \t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}.*")


class YAMLSubsetError(ValueError):
    """The text is not in the supported YAML subset. The message names the line."""

    def __init__(self, message: str, line: Optional[int] = None):
        self.line = line
        super().__init__(f"line {line}: {message}" if line else message)


class _Line:
    __slots__ = ("number", "indent", "text")

    def __init__(self, number: int, indent: int, text: str):
        self.number = number
        self.indent = indent
        self.text = text


def _strip_comment(text: str) -> str:
    """Remove a trailing comment from text that holds no quoted scalar."""
    match = COMMENT_RE.search(text)
    # Spaces only: a tab left at the end is an error later, as in PyYAML.
    return (text[: match.start()] if match else text).rstrip(" ")


def _parse_quoted(text: str, line: int) -> Tuple[str, str]:
    """Parse the quoted scalar at the start of text; return (value, rest of the text)."""
    value, end = _parse_quoted_at(text, 0, line)
    return value, text[end:]


def _parse_quoted_at(text: str, start: int, line: int) -> Tuple[str, int]:
    """Parse the quoted scalar that starts at text[start]; return (value, index after it)."""
    quote = text[start]
    out: List[str] = []
    i = start + 1
    end = len(text)
    while i < end:
        char = text[i]
        if quote == "'":
            if char == "'":
                if i + 1 < end and text[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                return "".join(out), i + 1
            out.append(char)
            i += 1
            continue
        if char == '"':
            return "".join(out), i + 1
        if char == "\\" and i + 1 < end:
            code = text[i + 1]
            if code in ESCAPES:
                out.append(ESCAPES[code])
                i += 2
                continue
            width = HEX_WIDTH.get(code, 0)
            digits = text[i + 2: i + 2 + width]
            if width and len(digits) == width and HEX_RE.fullmatch(digits):
                out.append(chr(int(digits, 16)))
                i += 2 + width
                continue
            raise YAMLSubsetError(f"unsupported escape sequence \\{code} in a double-quoted string", line)
        out.append(char)
        i += 1
    raise YAMLSubsetError("unterminated quoted string (a quoted string must end on the same line)", line)


def _after_value(rest: str, line: int) -> None:
    """Only spaces and a comment may follow a quoted scalar or a flow collection."""
    stripped = rest.lstrip(" ")
    if not stripped:
        return
    if not stripped.startswith("#"):
        raise YAMLSubsetError(f"unexpected text after the value: {stripped[:40]!r}", line)
    if not rest.startswith(" "):
        raise YAMLSubsetError("a comment needs a space before '#'", line)


def _resolve_plain(text: str, line: int) -> Any:
    if text in NULLS:
        return None
    if text in TRUES:
        return True
    if text in FALSES:
        return False
    if text in AMBIGUOUS_WORDS:
        raise YAMLSubsetError(f"{text!r} is read differently by YAML parsers; quote it (or use true/false)", line)
    if INT_RE.fullmatch(text):
        return int(text)
    if FLOAT_RE.fullmatch(text):
        return float(text)
    if AMBIGUOUS_NUMBER_RE.fullmatch(text) or TIMESTAMP_RE.fullmatch(text):
        raise YAMLSubsetError(f"{text!r} is read differently by YAML parsers; quote it", line)
    date = DATE_RE.fullmatch(text)
    if date:
        try:
            datetime.date(*(int(part) for part in date.groups()))
        except ValueError:
            raise YAMLSubsetError(f"{text!r} is not a valid date; fix it or quote it", line) from None
    return text


def _parse_plain(text: str, line: int) -> Any:
    """Resolve a plain scalar; text has no comment and no surrounding spaces."""
    if not text:
        return None
    if "\t" in text:
        raise YAMLSubsetError("tabs are only allowed inside quoted strings, comments and block scalars", line)
    if text[0] in INDICATORS or _is_sequence_item(text):
        raise YAMLSubsetError(f"unsupported YAML syntax at {text[:20]!r}; quote the value", line)
    if KEY_COLON_RE.search(text):
        raise YAMLSubsetError("a plain value cannot contain ': ' or end with ':'; quote it", line)
    return _resolve_plain(text, line)


def _parse_flow_sequence(text: str, line: int) -> List[Any]:
    """Parse a one-line flow sequence of scalars, for example [web, "api"].

    It walks the line by index: slicing off the rest after every item would be quadratic.
    """
    items: List[Any] = []
    end = len(text)
    pos = SPACES_RE.match(text, 1).end()
    if pos < end and text[pos] == "]":
        _after_value(text[pos + 1:], line)
        return items
    while True:
        if pos >= end:
            raise YAMLSubsetError("unterminated flow sequence (it must close on the same line)", line)
        char = text[pos]
        if char in "'\"":
            value, pos = _parse_quoted_at(text, pos, line)
            items.append(value)
        elif char in "[{":
            raise YAMLSubsetError("nested flow collections are not supported", line)
        else:
            match = FLOW_PLAIN_RE.match(text, pos)
            raw = match.group(0).strip(" ")
            if not raw:
                raise YAMLSubsetError("empty item in a flow sequence", line)
            if COMMENT_RE.search(raw):
                raise YAMLSubsetError("comments inside a flow sequence are not supported", line)
            items.append(_parse_plain(raw, line))
            pos = match.end()
        pos = SPACES_RE.match(text, pos).end()
        if pos >= end:
            raise YAMLSubsetError("unterminated flow sequence (it must close on the same line)", line)
        if text[pos] == ",":
            pos = SPACES_RE.match(text, pos + 1).end()
            continue
        if text[pos] == "]":
            _after_value(text[pos + 1:], line)
            return items
        raise YAMLSubsetError("expected ',' or ']' in a flow sequence", line)


def _parse_inline(text: str, line: int) -> Any:
    """Parse a value written on the same line as its key or dash (comments included)."""
    if text[0] in "'\"":
        value, rest = _parse_quoted(text, line)
        _after_value(rest, line)
        return value
    if text[0] == "[":
        return _parse_flow_sequence(text, line)
    if text[0] == "{":
        match = re.match(r"\{ *\}", text)
        if match:
            _after_value(text[match.end():], line)
            return {}
        raise YAMLSubsetError("flow mappings are not supported; use a block mapping", line)
    comment = COMMENT_RE.search(text)
    if comment and "\t" in text[: comment.end()]:
        raise YAMLSubsetError("tabs are only allowed inside quoted strings, comments and block scalars", line)
    return _parse_plain(_strip_comment(text), line)


def _plain_key(key: str, line: int) -> str:
    if "\t" in key:
        raise YAMLSubsetError("tabs are only allowed inside quoted strings, comments and block scalars", line)
    if key[0] in INDICATORS or _is_sequence_item(key):
        raise YAMLSubsetError(f"unsupported mapping key {key[:20]!r}; quote it", line)
    if not isinstance(_resolve_plain(key, line), str):
        raise YAMLSubsetError(f"mapping key {key!r} is not read as a string by every parser; quote it", line)
    return key


def _split_key(text: str, line: int) -> Optional[Tuple[str, str]]:
    """Return (key, rest of the line) when the text is a mapping entry, otherwise None."""
    if text[0] in "'\"":
        key, rest = _parse_quoted(text, line)
        stripped = rest.lstrip(" ")
        if stripped.startswith(":") and (len(stripped) == 1 or stripped[1] == " "):
            return key, stripped[1:]
        return None
    match = KEY_COLON_RE.search(text)
    if not match:
        return None
    comment = COMMENT_RE.search(text)
    if comment and comment.start() < match.start():
        return None
    key = text[: match.start()].rstrip(" ")
    if not key:
        raise YAMLSubsetError("empty mapping key", line)
    return _plain_key(key, line), text[match.end():]


def _is_sequence_item(text: str) -> bool:
    return text == "-" or text.startswith("- ")


def _block_header(rest: str) -> Optional[Tuple[str, str]]:
    """Return (style, chomping) when an inline value is a block scalar header such as `|-`."""
    match = BLOCK_HEADER_RE.match(rest)
    if match and not _strip_comment(rest[match.end():]):
        if rest[match.end():] and rest[match.end()] != " ":
            return None
        return match.group(1), match.group(2)
    return None


class _Parser:
    def __init__(self, text: str):
        # The last line has a line break only when the text ends with one.
        self.final_break = text.endswith("\n")
        self.raw = text.split("\n")
        if self.final_break:
            self.raw.pop()
        self.lines: List[_Line] = []
        for number, raw in enumerate(self.raw, start=1):
            stripped = raw.lstrip(" ")
            if not stripped.strip() or stripped.startswith("#"):
                continue
            indent = len(raw) - len(stripped)
            if stripped.startswith("\t"):
                raise YAMLSubsetError("tabs are not allowed at the start of a line", number)
            # Only spaces are trimmed: PyYAML rejects a tab at the end of a line outside a comment.
            content = stripped.rstrip(" ")
            if indent == 0 and (content in ("---", "...") or content.startswith(("--- ", "... "))):
                if content == "---" and not self.lines:
                    continue
                raise YAMLSubsetError("only one YAML document is supported, with nothing after '---'", number)
            if indent == 0 and content.startswith("%"):
                raise YAMLSubsetError("YAML directives are not supported", number)
            self.lines.append(_Line(number, indent, content))

    def parse(self) -> Any:
        if not self.lines:
            return None
        first = self.lines[0]
        if first.indent != 0:
            raise YAMLSubsetError("the document must start at column 1", first.number)
        if not _is_sequence_item(first.text) and _split_key(first.text, first.number) is None:
            if len(self.lines) > 1:
                raise YAMLSubsetError("a scalar document must be a single line", self.lines[1].number)
            return _parse_inline(first.text, first.number)
        value, index = self._block(0, 0, 1)
        if index < len(self.lines):
            raise YAMLSubsetError("unexpected indentation or structure", self.lines[index].number)
        return value

    def _block(self, index: int, indent: int, depth: int) -> Tuple[Any, int]:
        if depth > MAX_DEPTH:
            raise YAMLSubsetError(f"nesting deeper than {MAX_DEPTH} levels", self.lines[index].number)
        if _is_sequence_item(self.lines[index].text):
            return self._sequence(index, indent, depth)
        return self._mapping(index, indent, depth)

    def _nested(self, index: int, parent_indent: int, same_indent_sequence: bool, depth: int) -> Tuple[Any, int]:
        """Parse the block that follows a key or dash that has no value on its own line."""
        nxt = index + 1
        if nxt < len(self.lines):
            line = self.lines[nxt]
            if line.indent > parent_indent or (
                same_indent_sequence and line.indent == parent_indent and _is_sequence_item(line.text)
            ):
                return self._block(nxt, line.indent, depth + 1)
        return None, nxt

    def _value(self, index: int, indent: int, rest: str, same_indent_sequence: bool, depth: int) -> Tuple[Any, int]:
        """Parse the value after `key:` or `- `: nested block, block scalar or inline value."""
        line = self.lines[index]
        rest = rest.strip(" ")
        if rest[:1] not in ("'", '"') and not _strip_comment(rest):
            return self._nested(index, indent, same_indent_sequence, depth)
        header = _block_header(rest)
        if header:
            return self._block_scalar(index, indent, header)
        return _parse_inline(rest, line.number), index + 1

    def _mapping(self, index: int, indent: int, depth: int) -> Tuple[Dict[str, Any], int]:
        result: Dict[str, Any] = {}
        while index < len(self.lines):
            line = self.lines[index]
            if line.indent < indent:
                break
            if line.indent > indent:
                raise YAMLSubsetError("unexpected indentation", line.number)
            if _is_sequence_item(line.text):
                break
            entry = _split_key(line.text, line.number)
            if entry is None:
                raise YAMLSubsetError("expected 'key: value'", line.number)
            key, rest = entry
            if key in result:
                raise YAMLSubsetError(f"duplicate key {key!r}", line.number)
            result[key], index = self._value(index, indent, rest, True, depth)
        return result, index

    def _sequence(self, index: int, indent: int, depth: int) -> Tuple[List[Any], int]:
        items: List[Any] = []
        while index < len(self.lines):
            line = self.lines[index]
            if line.indent < indent or (line.indent == indent and not _is_sequence_item(line.text)):
                break
            if line.indent > indent:
                raise YAMLSubsetError("unexpected indentation", line.number)
            content = line.text[1:].lstrip(" ")
            if content and (_is_sequence_item(content) or _split_key(content, line.number)):
                # "- key: value" or "- - item": the rest of the line starts a nested block.
                line.indent += len(line.text) - len(content)
                line.text = content
                value, index = self._block(index, line.indent, depth + 1)
            else:
                value, index = self._value(index, indent, content, False, depth)
            items.append(value)
        return items, index

    def _block_scalar(self, index: int, parent_indent: int, header: Tuple[str, str]) -> Tuple[str, int]:
        style, chomp = header
        number = self.lines[index].number  # 0-based index of the first line after the header
        body: List[str] = []
        block_indent: Optional[int] = None
        while number < len(self.raw):
            raw = self.raw[number]
            if raw.strip(" "):
                indent = len(raw) - len(raw.lstrip(" "))
                if indent <= parent_indent:
                    break
                if block_indent is None:
                    block_indent = indent
                    if any(len(blank) > block_indent for blank in body):
                        raise YAMLSubsetError("a leading blank line has more spaces than the block", number + 1)
                if indent < block_indent:
                    raise YAMLSubsetError("block scalar lines must keep the indentation of the first line", number + 1)
                body.append(raw[block_indent:])
            else:
                if block_indent is not None and len(raw) > block_indent:
                    raise YAMLSubsetError("a blank line in a block scalar has trailing spaces; remove them", number + 1)
                body.append(raw)
            number += 1
        # Lines that hold only spaces carry no content. Every line ends with a line break, except
        # the last line of a text that does not end with one.
        lines = [line if line.strip(" ") else "" for line in body]
        breaks = [True] * len(lines)
        if lines and number == len(self.raw) and not self.final_break:
            breaks[-1] = False
        next_index = index + 1
        while next_index < len(self.lines) and self.lines[next_index].number <= number:
            next_index += 1
        content_end = len(lines)
        while content_end and not lines[content_end - 1]:
            content_end -= 1
        if not content_end:
            return ("\n" * sum(breaks) if chomp == "+" else ""), next_index
        content = lines[:content_end]
        text = "\n".join(content) if style == "|" else _fold(content, self.lines[index].number)
        if chomp == "-":
            return text, next_index
        if chomp == "+":
            return text + "\n" * sum(breaks[content_end - 1:]), next_index
        return text + ("\n" if breaks[content_end - 1] else ""), next_index


def _fold(lines: List[str], line: int) -> str:
    """Fold a `>` block: single line breaks become spaces, each blank line stays a line break."""
    out: List[str] = []
    previous_blank = True
    for text in lines:
        if not text:
            out.append("\n")
            previous_blank = True
            continue
        if text[0] in " \t":
            raise YAMLSubsetError("more-indented lines in a folded block are not supported; use '|'", line)
        out.append(text if previous_blank else " " + text)
        previous_blank = False
    return "".join(out)


def loads(text: str) -> Any:
    """Parse YAML text in the supported subset; raise YAMLSubsetError otherwise."""
    if text.startswith("\ufeff"):
        text = text[1:]
    text = text.replace("\r\n", "\n")
    if "\r" in text:
        line = text.count("\n", 0, text.index("\r")) + 1
        raise YAMLSubsetError("a carriage return without a line feed; use LF or CRLF line endings", line)
    return _Parser(text).parse()


def load_file(path: Union[str, Path]) -> Any:
    """Read and parse a UTF-8 YAML file of at most MAX_BYTES bytes."""
    path = Path(path)
    if path.stat().st_size > MAX_BYTES:
        raise YAMLSubsetError(f"{path}: larger than {MAX_BYTES} bytes")
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as error:
        raise YAMLSubsetError(f"{path}: not UTF-8 text ({error.reason})") from None
    try:
        return loads(text)
    except YAMLSubsetError as error:
        raise YAMLSubsetError(f"{path}: {error}") from None
