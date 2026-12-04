import copy
import sys
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import schema_check  # noqa: E402
from schema_check import SchemaError, validate  # noqa: E402
from sdlc_fixtures import EXCEPTIONS, FINDINGS, PROFILE, STATE  # noqa: E402

SCHEMAS = SCRIPTS.parent / "schemas"


def schema(name):
    return schema_check.load_schema(SCHEMAS / f"{name}.schema.json")


class VendoredSchemaTest(unittest.TestCase):
    def test_vendored_schemas_use_only_supported_keywords(self):
        """A hub schema change that needs a new keyword must fail here, not be skipped silently."""
        for path in sorted(SCHEMAS.glob("*.schema.json")):
            with self.subTest(schema=path.name):
                self.assertEqual(schema_check.unsupported_keywords(schema_check.load_schema(path)), set())

    def test_sample_documents_are_valid(self):
        for name, document in (("profile", PROFILE), ("state", STATE), ("exceptions", EXCEPTIONS), ("findings", FINDINGS)):
            with self.subTest(schema=name):
                self.assertEqual(validate(document, schema(name)), [])


class ErrorTest(unittest.TestCase):
    def errors(self, name, change):
        document = copy.deepcopy({"profile": PROFILE, "state": STATE, "exceptions": EXCEPTIONS, "findings": FINDINGS}[name])
        change(document)
        return validate(document, schema(name))

    def assertError(self, name, change, expected):
        errors = self.errors(name, change)
        self.assertTrue(any(expected in error for error in errors), errors)

    def test_required_and_additional_properties(self):
        self.assertError("profile", lambda d: d.pop("exposure"), "/: missing required property 'exposure'")
        self.assertError("profile", lambda d: d["app"].update(owner="x"), "/app: unexpected property 'owner'")

    def test_const_enum_and_type(self):
        self.assertError("profile", lambda d: d.update(schema="sdlc-profile/v2"), '/schema: must be "sdlc-profile/v1"')
        self.assertError("profile", lambda d: d.update(exposure="public"), '/exposure: "public" is not one of')
        self.assertError("profile", lambda d: d["data"].update(pii="yes"), '/data/pii: expected boolean, got "yes"')
        self.assertError("profile", lambda d: d["data"].update(pii=1), "/data/pii: expected boolean, got 1")

    def test_patterns_follow_ecma_end_of_text(self):
        self.assertError("profile", lambda d: d["app"].update(name="Notes"), "does not match")
        # Python's "$" also matches before a final newline; JSON Schema's does not.
        self.assertError("profile", lambda d: d["app"].update(name="notes\n"), "does not match")
        self.assertError("exceptions", lambda d: d["exceptions"][0].update(id="EXC-001\n"), "does not match")

    def test_string_and_number_bounds(self):
        self.assertError("profile", lambda d: d["app"].update(description="x" * 301), "longer than 300 characters")
        self.assertError("exceptions", lambda d: d["exceptions"][0].update(reason="short"), "shorter than 10 characters")
        self.assertError("findings", lambda d: d["findings"][0]["location"].update(line=0), "0 is less than 1")

    def test_arrays(self):
        self.assertError("profile", lambda d: d["app"].update(type=[]), "/app/type: needs at least 1 items")
        self.assertError("profile", lambda d: d["app"].update(type=["web", "web"]), '"web" is listed more than once')
        self.assertError("profile", lambda d: d["app"].update(type=["web", "desktop"]), '/app/type/1: "desktop" is not one of')

    def test_formats(self):
        self.assertError("exceptions", lambda d: d["exceptions"][0].update(expires_on="2027-02-30"), "is not a valid date")
        self.assertError("exceptions", lambda d: d["exceptions"][0].update(expires_on="27-02-01"), "is not a valid date")
        self.assertError("findings", lambda d: d.update(generated_at="2026-12-04 10:00:00"), "is not a valid date-time")
        self.assertError("findings", lambda d: d.update(generated_at="2026-12-04T24:00:00Z"), "is not a valid date-time")
        for value in ("2026-12-04T10:00:00Z", "2026-12-04t10:00:00.123+05:30", "2026-12-31T23:59:60z"):
            with self.subTest(value=value):
                self.assertEqual(self.errors("findings", lambda d: d.update(generated_at=value)), [])

    def test_conditionals(self):
        def llm_without_provider(document):
            document["ai"] = {"uses_llm": True}

        self.assertError("profile", llm_without_provider, "/ai: missing required property 'provider'")

        def approved_without_approver(document):
            document["phases"]["design"] = {"status": "approved", "date": "2026-12-04", "evidence": []}

        self.assertError("state", approved_without_approver, "/phases/design: missing required property 'approved_by'")

    def test_property_names_and_refs(self):
        self.assertError("state", lambda d: d["phases"].update(planning={"status": "in-progress"}), '/phases/planning: "planning" is not one of')
        self.assertError("state", lambda d: d.update(current_phase="planning"), '/current_phase: "planning" is not one of')

    def test_property_counts(self):
        self.assertError("exceptions", lambda d: d["exceptions"][0].update(target={}), "needs at least 1 properties")
        self.assertError(
            "exceptions",
            lambda d: d["exceptions"][0].update(target={"control": "CORE-001", "finding": "APPSEC-F-0123456789ab"}),
            "allows at most 1 properties",
        )

    def test_error_count_is_bounded(self):
        document = {"schema": "sdlc-findings/v1", "generated_at": "2026-12-04T10:00:00Z", "producer": {"name": "x"}, "findings": [{}] * 500}
        self.assertEqual(len(validate(document, schema("findings"))), schema_check.MAX_ERRORS)


class SemanticsTest(unittest.TestCase):
    def test_booleans_are_not_numbers(self):
        self.assertTrue(validate(True, {"type": "integer"}))
        self.assertTrue(validate(True, {"enum": [1]}))
        self.assertTrue(validate(1, {"const": True}))
        self.assertEqual(validate(2.0, {"type": "integer"}), [])
        self.assertEqual(validate(1, {"enum": [1.0]}), [])

    def test_fail_closed_on_unknown_schema_features(self):
        with self.assertRaises(SchemaError):
            validate("x", {"type": "string", "contentEncoding": "base64"})
        with self.assertRaises(SchemaError):
            validate("x", {"format": "email"})
        with self.assertRaises(SchemaError):
            validate("x", {"$ref": "https://example.com/schema.json"})
        with self.assertRaises(SchemaError):
            validate("x", {"$ref": "#/$defs/missing"})
        self.assertIn("format:email", schema_check.unsupported_keywords({"properties": {"a": {"format": "email"}}}))


if __name__ == "__main__":
    unittest.main()
