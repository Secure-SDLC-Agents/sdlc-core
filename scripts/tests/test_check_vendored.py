import io
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import check_vendored  # noqa: E402

COMMIT = "716ddbfe417cea845e2e7b2aadc26a6d22ce46f4"


class ParseSourceTest(unittest.TestCase):
    def test_reads_commit_and_files(self):
        text = f"# comment\nhub_commit: {COMMIT}\nfiles:\n  - a.schema.json\n  - b.schema.json\n"
        self.assertEqual(check_vendored.parse_source(text), (COMMIT, ["a.schema.json", "b.schema.json"]))

    def test_rejects_unreleased_placeholder(self):
        with self.assertRaises(ValueError):
            check_vendored.parse_source("hub_commit: unreleased\nfiles:\n  - a.schema.json\n")

    def test_rejects_short_sha(self):
        with self.assertRaises(ValueError):
            check_vendored.parse_source("hub_commit: 716ddbf\nfiles:\n  - a.schema.json\n")

    def test_rejects_empty_file_list(self):
        with self.assertRaises(ValueError):
            check_vendored.parse_source(f"hub_commit: {COMMIT}\nfiles:\n")


class FetchTest(unittest.TestCase):
    def fetch(self, *answers):
        """Fetch with a server that gives `answers` one after the other; return (result, waits)."""
        waits = []
        with mock.patch("urllib.request.urlopen", side_effect=list(answers)), mock.patch("time.sleep", waits.append):
            try:
                return check_vendored.fetch_from_github(COMMIT, "a.json"), waits
            except OSError as error:
                return error, waits

    @staticmethod
    def http(code):
        return urllib.error.HTTPError("https://example.invalid", code, "x", None, io.BytesIO())

    def test_a_short_outage_is_tried_again(self):
        for failure in (self.http(503), self.http(429), urllib.error.URLError("reset"), TimeoutError()):
            with self.subTest(failure):
                self.assertEqual(self.fetch(failure, failure, io.BytesIO(b"ok")), (b"ok", [2, 5]))

    def test_a_long_outage_is_an_error(self):
        result, waits = self.fetch(*[self.http(503)] * 3)
        self.assertEqual((result.code, waits), (503, [2, 5]))

    def test_a_wrong_address_is_not_tried_again(self):
        result, waits = self.fetch(self.http(404))
        self.assertEqual((result.code, waits), (404, []))


class CompareTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        (self.dir / "a.schema.json").write_bytes(b'{"a": 1}\n')

    def tearDown(self):
        self.tmp.cleanup()

    def test_identical_file_passes(self):
        problems = check_vendored.compare(self.dir, COMMIT, ["a.schema.json"], lambda c, n: b'{"a": 1}\n')
        self.assertEqual(problems, [])

    def test_changed_file_fails(self):
        problems = check_vendored.compare(self.dir, COMMIT, ["a.schema.json"], lambda c, n: b'{"a": 2}\n')
        self.assertEqual(len(problems), 1)
        self.assertIn("differs", problems[0])

    def test_missing_local_file_fails(self):
        problems = check_vendored.compare(self.dir, COMMIT, ["b.schema.json"], lambda c, n: b"")
        self.assertIn("missing locally", problems[0])

    def test_fetch_error_fails_closed(self):
        def broken(_commit, _name):
            raise OSError("network down")

        problems = check_vendored.compare(self.dir, COMMIT, ["a.schema.json"], broken)
        self.assertIn("cannot read", problems[0])

    def test_unlisted_schema_fails(self):
        (self.dir / "extra.schema.json").write_bytes(b"{}\n")
        problems = check_vendored.compare(self.dir, COMMIT, ["a.schema.json"], lambda c, n: b'{"a": 1}\n')
        self.assertEqual(len(problems), 1)
        self.assertIn("extra.schema.json: not listed in SOURCE", problems[0])

    def test_non_json_files_are_ignored(self):
        (self.dir / "SOURCE").write_text(f"hub_commit: {COMMIT}\n", encoding="utf-8")
        self.assertEqual(check_vendored.unlisted(self.dir, ["a.schema.json"]), [])


class RepositoryTest(unittest.TestCase):
    """The real SOURCE file in this repository must be well formed."""

    def test_source_file_is_valid(self):
        source = Path(__file__).resolve().parents[2] / "schemas" / "SOURCE"
        commit, files = check_vendored.parse_source(source.read_text(encoding="utf-8"))
        self.assertEqual(len(commit), 40)
        for name in files:
            self.assertTrue((source.parent / name).is_file(), name)
        self.assertEqual(check_vendored.unlisted(source.parent, files), [])


if __name__ == "__main__":
    unittest.main()
