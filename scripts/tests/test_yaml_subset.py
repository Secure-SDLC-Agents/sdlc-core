import sys
import tempfile
import time
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import yaml_subset  # noqa: E402
from yaml_subset import YAMLSubsetError, loads  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "yaml"
ROOT = SCRIPTS.parent


class FixtureTest(unittest.TestCase):
    """The fixtures are also compared with PyYAML in CI (scripts/compare_with_pyyaml.py)."""

    def test_profile(self):
        data = yaml_subset.load_file(FIXTURES / "profile.yaml")
        self.assertEqual(data["app"]["type"], ["web", "api"])
        self.assertEqual(data["stack"]["frameworks"], ["nestjs", "next.js"])
        self.assertEqual(data["hosting"]["environments"], ["staging", "production"])
        self.assertIs(data["data"]["pii"], True)
        self.assertIs(data["data"]["health"], False)
        self.assertEqual(data["ai"]["provider"], "bedrock")
        self.assertEqual(data["compliance"], [])
        self.assertEqual(data["assurance_level"], "standard")

    def test_state(self):
        data = yaml_subset.load_file(FIXTURES / "state.yaml")
        phases = data["phases"]
        self.assertEqual(phases["inception"]["date"], "2026-12-01")
        self.assertEqual(phases["inception"]["evidence"], ["docs/sdlc/inception.md", "docs/sdlc/risk-profile.md"])
        self.assertEqual(
            phases["requirements"]["reason"],
            "The requirements were written before the app was linked, and they are reviewed in the design gate.",
        )
        self.assertEqual(
            phases["design"]["notes"],
            "Threat model drafted.\n  Indented detail line.\n\nOpen: rate limits.\n",
        )
        self.assertEqual(data["versions"], {"sdlc": "0.1.0", "sdlc-guardrails": None})

    def test_exceptions(self):
        data = yaml_subset.load_file(FIXTURES / "exceptions.yaml")
        first, second = data["exceptions"]
        self.assertEqual(first["target"], {"control": "APPSEC-002"})
        self.assertEqual(first["compensating_controls"][1], 'WAF rule "body-size" is on')
        self.assertEqual(first["expires_on"], "2027-02-28")
        self.assertEqual(first["ticket"], "#42")
        self.assertEqual(second["reason"], "Kept trailing lines.\n\n")

    def test_catalog_files(self):
        for path in sorted((ROOT / "catalog").glob("*.yaml")):
            with self.subTest(path=path.name):
                data = yaml_subset.load_file(path)
                self.assertEqual(data["schema"], "sdlc-catalog/v1")
                self.assertTrue(data["controls"])


class ScalarTest(unittest.TestCase):
    def value(self, text):
        return loads(f"k: {text}\n")["k"]

    def test_resolution(self):
        cases = {
            "": None, "~": None, "null": None, "NULL": None,
            "true": True, "True": True, "FALSE": False,
            "0": 0, "-3": -3, "+12": 12, "1024": 1024, "0.5": 0.5, "-2.25": -2.25, "1.10": 1.1,
            "hello world": "hello world", "issue#12": "issue#12", "a:b": "a:b", ":x": ":x",
            "-x": "-x", "a[0]": "a[0]", "2026-12-04": "2026-12-04", "2026-1-4": "2026-1-4",
            "1.5.2": "1.5.2", "NaN": "NaN", "nULL": "nULL",
            "https://example.com/a?b=c#frag": "https://example.com/a?b=c#frag",
            "value # comment": "value",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(self.value(text), expected)
                self.assertIs(type(self.value(text)), type(expected))

    def test_quoted(self):
        cases = {
            "'it''s'": "it's", "''": "", '""': "", "'a: b'": "a: b", '"#"': "#", "'yes'": "yes",
            '"tab\\there"': "tab\there", '"q\\"q"': 'q"q', '"a\\/b"': "a/b", '"\\x41\\u00e9"': "A\u00e9",
            '"\\\\"': "\\", "'\\n'": "\\n", '"  kept  "': "  kept  ", '"a" # comment': "a",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(self.value(text), expected)

    def test_flow_sequences(self):
        self.assertEqual(self.value("[web, api]"), ["web", "api"])
        self.assertEqual(self.value("[ ]"), [])
        self.assertEqual(self.value("['x', \"y, z\", 1, true, ~]"), ["x", "y, z", 1, True, None])
        self.assertEqual(self.value("[a, b]   # comment"), ["a", "b"])
        self.assertEqual(self.value('["a #b"]'), ["a #b"])
        self.assertEqual(self.value("{}"), {})


class StructureTest(unittest.TestCase):
    def test_sequence_at_the_same_indent_as_its_key(self):
        self.assertEqual(loads("a:\n- x\n- z\nb: 1\n"), {"a": ["x", "z"], "b": 1})

    def test_mappings_in_sequences(self):
        text = "- id: 1\n  tags:\n  - x\n  more: true\n- id: 2\n"
        self.assertEqual(loads(text), [{"id": 1, "tags": ["x"], "more": True}, {"id": 2}])

    def test_nested_sequences(self):
        self.assertEqual(loads("- - a\n  - b\n- - c\n"), [["a", "b"], ["c"]])

    def test_empty_values(self):
        self.assertEqual(loads("a:\nb:\n  c:\n"), {"a": None, "b": {"c": None}})
        self.assertEqual(loads("-\n- x\n"), [None, "x"])

    def test_quoted_keys(self):
        self.assertEqual(loads('"key with spaces": 1\n\'single\': 2\n"1": 3\n'), {"key with spaces": 1, "single": 2, "1": 3})

    def test_comments_and_document_marker(self):
        text = "# header\n---\na: 1 # one\n  # indented comment\nb: '#2'\n"
        self.assertEqual(loads(text), {"a": 1, "b": "#2"})

    def test_empty_and_scalar_documents(self):
        self.assertIsNone(loads(""))
        self.assertIsNone(loads("# only a comment\n"))
        self.assertEqual(loads("hello\n"), "hello")
        self.assertEqual(loads("[a, b]\n"), ["a", "b"])

    def test_bom_and_crlf(self):
        self.assertEqual(loads("\ufeffa: 1\r\nb:\r\n  - x\r\n"), {"a": 1, "b": ["x"]})


class BlockScalarTest(unittest.TestCase):
    def test_chomping(self):
        cases = {
            "k: |\n  a\n  b\n": "a\nb\n",
            "k: |-\n  a\n  b\n": "a\nb",
            "k: |+\n  a\n\n\nnext: 1\n": "a\n\n\n",
            "k: >\n  one\n  two\n\n  three\n": "one two\nthree\n",
            "k: >-\n  one\n  two\n": "one two",
            "k: | # comment\n  a\n": "a\n",
            "k: |\n\n  a\n": "\na\n",
            "k: |\n  # not a comment\n  a: b\n": "# not a comment\na: b\n",
            "k: |\n  a\n    b\n  c\n": "a\n  b\nc\n",
            "k: |\nnext: 1\n": "",
            "k: |+\n\n": "\n",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(loads(text)["k"], expected)

    def test_text_without_a_final_line_break(self):
        self.assertEqual(loads("k: |\n  a"), {"k": "a"})
        self.assertEqual(loads("k: |+\n  a"), {"k": "a"})
        self.assertEqual(loads("- |\n  a\n  b"), ["a\nb"])

    def test_block_in_sequence(self):
        self.assertEqual(loads("- |\n  a\n- b\n"), ["a\n", "b"])
        self.assertEqual(loads("- k: |\n    a\n  j: 1\n"), [{"k": "a\n", "j": 1}])


class RejectTest(unittest.TestCase):
    """Anything outside the subset, or read differently by YAML 1.1 parsers, fails closed."""

    CASES = {
        "k: yes\n": "read differently",
        "k: off\n": "read differently",
        "k: y\n": "read differently",
        "k: 012\n": "read differently",
        "k: 1_000\n": "read differently",
        "k: 1.5_0\n": "read differently",
        "k: 1e3\n": "read differently",
        "k: 1.5E+3\n": "read differently",
        "k: 0x1f\n": "read differently",
        "k: 0b101\n": "read differently",
        "k: 1:30\n": "read differently",
        "k: .5\n": "read differently",
        "k: 1.\n": "read differently",
        "k: .inf\n": "read differently",
        "k: =\n": "read differently",
        "k: 2026-12-04 10:00:00\n": "read differently",
        "k: 2026-12-04T10:00:00Z\n": "read differently",
        "k: 2026-02-30\n": "not a valid date",
        "on: push\n": "quote it",
        "1: one\n": "not read as a string",
        "true: x\n": "not read as a string",
        "<<:\n  a: 1\n": "read differently",
        "k: &anchor x\n": "unsupported YAML syntax",
        "k: *alias\n": "unsupported YAML syntax",
        "k: !tag x\n": "unsupported YAML syntax",
        "k: @x\n": "unsupported YAML syntax",
        "? complex: x\n": "unsupported mapping key",
        "k: [a, b] c\n": "unexpected text after the value",
        "k: [a b c\n": "unterminated flow",
        "k: {a: 1}\n": "flow mappings",
        "k: [a, [b]]\n": "nested flow",
        "k: [a, b,]\n": "empty item",
        "k: [a, b\n": "unterminated flow",
        "k: [a #b]\n": "comments inside a flow",
        "k: 'open\n": "unterminated quoted",
        'k: "a\\qb"\n': "unsupported escape",
        'k: "a" b\n': "unexpected text after the value",
        'k: "a"# c\n': "a comment needs a space",
        "k: a: b\n": "cannot contain ': '",
        "k: a:\n": "cannot contain ': '",
        "k: - x\n": "unsupported YAML syntax",
        "k: first\n  second\n": "unexpected indentation",
        "k: |2\n  x\n": "unsupported YAML syntax",
        "k: >\n  a\n    b\n": "more-indented lines",
        "k: |\n    a\n  b\n": "keep the indentation",
        "k: |\n  a\n    \n  b\n": "trailing spaces",
        "a: 1\na: 2\n": "duplicate key",
        "a: 1\n- b\n": "unexpected indentation or structure",
        "a: 1\n   b: 2\n": "unexpected indentation",
        " a: 1\n": "must start at column 1",
        "a\nb\n": "single line",
        "just text\nk: v\n": "single line",
        "a: 1\n---\nb: 2\n": "only one YAML document",
        "%YAML 1.2\n---\na: 1\n": "directives",
        "\ta: 1\n": "tabs",
        "a:\n\t- x\n": "tabs",
        "k:\tv\n": "tabs",
        "k: a\tb\n": "tabs",
        "k: a\t# c\n": "tabs",
        "- a\tb\n": "tabs",
        "k:\t\n": "tabs",
        "a: 1\nk:\t\n": "expected 'key: value'",
        "k: [a]\t\n": "unexpected text after the value",
        "k: 'a'\t\n": "unexpected text after the value",
        "a: 1\nk: v\t\n": "tabs",
        "a: 1\rb: 2\n": "carriage return",
        "k: x\n-k\n": "expected 'key: value'",
        "a:\n  hello\n": "expected 'key: value'",
    }

    def test_rejected(self):
        for text, message in self.CASES.items():
            with self.subTest(text=text):
                with self.assertRaises(YAMLSubsetError) as caught:
                    loads(text)
                self.assertIn(message, str(caught.exception))

    def test_error_names_the_line(self):
        with self.assertRaises(YAMLSubsetError) as caught:
            loads("a: 1\nb:\n  c: yes\n")
        self.assertEqual(caught.exception.line, 3)
        self.assertTrue(str(caught.exception).startswith("line 3: "))

    def test_nesting_depth_is_limited(self):
        with self.assertRaises(YAMLSubsetError) as caught:
            loads("- " * 10_000 + "x\n")
        self.assertIn("nesting deeper", str(caught.exception))
        value = loads("- " * 50 + "x\n")
        for _ in range(50):
            value = value[0]
        self.assertEqual(value, "x")

    def test_only_subset_errors_escape(self):
        """Odd input raises YAMLSubsetError, never another exception (callers catch only that)."""
        samples = ['"', "'", "[", "- [", "k: [\"", 'k: "\\', "k: \"\\u12\"", "- - - ", ":", ": x", "-", "- -", "k: |", "k: >-\n\n\n"]
        for text in samples:
            with self.subTest(text=text):
                try:
                    loads(text)
                except YAMLSubsetError:
                    pass


class FileTest(unittest.TestCase):
    def test_size_limit_and_encoding(self):
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp, "big.yaml")
            big.write_text("a: " + "x" * yaml_subset.MAX_BYTES + "\n", encoding="utf-8")
            with self.assertRaises(YAMLSubsetError) as caught:
                yaml_subset.load_file(big)
            self.assertIn("larger than", str(caught.exception))
            latin = Path(tmp, "latin.yaml")
            latin.write_bytes(b"a: caf\xe9\n")
            with self.assertRaises(YAMLSubsetError) as caught:
                yaml_subset.load_file(latin)
            self.assertIn("not UTF-8", str(caught.exception))

    def test_error_names_the_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "bad.yaml")
            path.write_text("a: yes\n", encoding="utf-8")
            with self.assertRaises(YAMLSubsetError) as caught:
                yaml_subset.load_file(path)
            self.assertIn("bad.yaml: line 1:", str(caught.exception))


class SpeedTest(unittest.TestCase):
    """The parser walks lines and flow sequences by index; slicing made long inputs quadratic."""

    BUDGET = 2.0

    def timed(self, text):
        started = time.monotonic()
        try:
            loads(text)
        except YAMLSubsetError:
            pass
        return time.monotonic() - started

    def test_long_inputs_are_fast(self):
        cases = {
            "flow": "k: [" + "a, " * 100_000 + "b]\n",
            "quoted flow": "k: [" + '"a", ' * 100_000 + '"b"]\n',
            "keys": "".join(f"k{i}: v\n" for i in range(50_000)),
            "block": "k: |\n" + "  line\n" * 100_000,
            "colons": "k: " + "a:" * 200_000 + "b\n",
            "spaces": "k" + " " * 500_000 + ":x\n",
            # Number-like values that made the number pattern backtrack quadratically.
            "digits": "k: " + "1" * 200_000 + "x\n",
            "underscores": "k: " + "1_" * 100_000 + "x\n",
            "dots": "k: " + "1." * 100_000 + "x\n",
            "sexagesimal": "k: " + "1:" * 100_000 + "x\n",
        }
        for name, text in cases.items():
            with self.subTest(case=name):
                self.assertLess(self.timed(text), self.BUDGET)


if __name__ == "__main__":
    unittest.main()
