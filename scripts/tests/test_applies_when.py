import json
import sys
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import applies_when  # noqa: E402
from applies_when import AppliesWhenError, applies, check, parse, paths  # noqa: E402

SCHEMA = json.loads((SCRIPTS.parent / "schemas" / "profile.schema.json").read_text(encoding="utf-8"))
PROFILE = {
    "app": {"name": "notes-app", "type": ["web", "api"]},
    "stack": {"language": "typescript", "databases": ["postgresql"]},
    "hosting": {"cloud": "aws", "runtime": "ec2-docker-compose", "environments": ["production"]},
    "exposure": "internet",
    "data": {"classification": "confidential", "pii": True, "payments": False, "health": False},
    "ai": {"uses_llm": False},
    "assurance_level": "standard",
}


class EvaluateTest(unittest.TestCase):
    def test_empty_means_always(self):
        for expr in (None, "", "   "):
            with self.subTest(expr=expr):
                self.assertTrue(applies(expr, {}))

    def test_expressions(self):
        cases = {
            '"api" in app.type or "web" in app.type': True,
            '"cli" in app.type': False,
            'app.type includes "web"': True,
            'stack.databases includes "mysql"': False,
            'exposure == "internet" and data.pii': True,
            'exposure != "internet"': False,
            "not data.payments": True,
            "not not data.pii": True,
            'stack.language == "typescript" or stack.language == "javascript"': True,
            'data.pii and (exposure == "internal" or "api" in app.type)': True,
            'not data.pii or exposure == "internal"': False,
            "data.pii == true": True,
            "data.payments == false": True,
            "true": True,
            "false or data.health": False,
            "'web' in app.type": True,
        }
        for expr, expected in cases.items():
            with self.subTest(expr=expr):
                self.assertIs(applies(expr, PROFILE), expected)

    def test_precedence(self):
        # not > and > or: "not a and b or c" is "((not a) and b) or c".
        self.assertEqual(
            parse("not a and b or c"),
            ("or", ("and", ("not", ("path", "a")), ("path", "b")), ("path", "c")),
        )

    def test_missing_fields(self):
        self.assertFalse(applies("ai.agentic_actions", PROFILE))
        self.assertTrue(applies("not ai.agentic_actions", PROFILE))
        self.assertFalse(applies('hosting.iac == "terraform"', PROFILE))
        self.assertTrue(applies('hosting.iac != "terraform"', PROFILE))
        self.assertFalse(applies('"gdpr" in compliance', PROFILE))
        self.assertFalse(applies('compliance includes "gdpr"', PROFILE))
        self.assertFalse(applies("app.name.first", PROFILE))

    def test_booleans_never_equal_numbers(self):
        self.assertFalse(applies("count == true", {"count": 1}))
        self.assertTrue(applies("count == 1", {"count": 1}))
        self.assertTrue(applies("ratio == 0.5", {"ratio": 0.5}))
        self.assertTrue(applies("-1 in levels", {"levels": [-1, 0]}))

    def test_type_errors_at_run_time(self):
        cases = {
            "exposure": {"exposure": "internet"},
            'app.type == "web"': PROFILE,
            '"web" in exposure': PROFILE,
            'exposure includes "x"': PROFILE,
            "app == app": PROFILE,
            "(data.pii and data.health) == false": PROFILE,
        }
        for expr, profile in cases.items():
            with self.subTest(expr=expr):
                with self.assertRaises(AppliesWhenError):
                    applies(expr, profile)

    def test_paths(self):
        node = parse('data.pii and ("api" in app.type or not ai.uses_llm) and exposure == "internet"')
        self.assertEqual(paths(node), {"data.pii", "app.type", "ai.uses_llm", "exposure"})
        self.assertEqual(paths(parse("")), set())


class SyntaxTest(unittest.TestCase):
    CASES = {
        "app.type includes api or web": None,  # valid syntax, unknown fields (see CheckTest)
        "a == b == c": "cannot be chained",
        "(a": "missing ')'",
        "a)": "unexpected ')'",
        "data.pii and": "ends too early",
        "and data.pii": "expected a field",
        "Exposure == 'x'": "use lowercase names",
        "data.in": "is a keyword",
        '"x" in ["a"]': "unexpected text",
        "1.5.2 == x": "unexpected text",
        'a == "unterminated': "unexpected text",
        'a == "back\\\\slash"': "unexpected text",
        "a = 1": "unexpected text",
        "a && b": "unexpected text",
        "()": "expected a field",
    }

    def test_errors(self):
        for expr, message in self.CASES.items():
            with self.subTest(expr=expr):
                if message is None:
                    parse(expr)
                    continue
                with self.assertRaises(AppliesWhenError) as caught:
                    parse(expr)
                self.assertIn(message, str(caught.exception))

    def test_limits(self):
        with self.assertRaises(AppliesWhenError):
            parse("a or " * 300 + "b")
        with self.assertRaises(AppliesWhenError) as caught:
            parse("(" * 40 + "a" + ")" * 40)
        self.assertIn("nests deeper", str(caught.exception))
        with self.assertRaises(AppliesWhenError) as caught:
            parse("not " * 40 + "a")
        self.assertIn("nests deeper", str(caught.exception))
        self.assertTrue(applies("(" * 20 + "a" + ")" * 20, {"a": True}))

    def test_non_string(self):
        with self.assertRaises(AppliesWhenError):
            parse(["a"])


class CheckTest(unittest.TestCase):
    """check() catches typos and kind mistakes against the profile schema, before any profile exists."""

    def test_valid(self):
        for expr in (
            '"api" in app.type or "web" in app.type',
            'exposure == "internet" and data.pii',
            'stack.language == "typescript" or stack.language == "javascript"',
            'compliance includes "gdpr"',
            "ai.uses_llm and ai.agentic_actions",
            'hosting.cloud == "aws" and hosting.iac == "terraform"',
            'repository.default_branch == "main"',
            "",
        ):
            with self.subTest(expr=expr):
                self.assertEqual(check(expr, SCHEMA), [])

    def test_problems(self):
        cases = {
            'exposure == "internt"': '"internt" is not a possible value of exposure',
            "exposure == true": "true is not a possible value of exposure",
            'data.pii == "yes"': '"yes" is not a possible value of data.pii',
            'app.type includes "desktop"': '"desktop" is not a possible value of app.type items',
            '"desktop" in app.type': '"desktop" is not a possible value of app.type items',
            'app.type == "web"': "app.type is a list; use 'in' or 'includes'",
            '"api" in app.name': "'in' needs a list field on its right side",
            'app.name includes "x"': "'includes' needs a list field on its left side",
            "app.type includes app.type": "app.type is a list, not a single value",
            "exposure": "exposure is used as a condition but is not a boolean field",
            '"web"': '"web" is used as a condition',
            "app.type includes api or web": "unknown profile field 'api'",
            "data.ssn": "unknown profile field 'data.ssn'",
            "(data.pii or data.health) == true": "not a sub-expression",
            "a ==": "ends too early",
            'repository.default_branch == 3': "3 is not a possible value of repository.default_branch",
        }
        for expr, message in cases.items():
            with self.subTest(expr=expr):
                problems = check(expr, SCHEMA)
                self.assertTrue(any(message in problem for problem in problems), problems)


if __name__ == "__main__":
    unittest.main()
