import copy
import unittest

from sdlc_fixtures import EXCEPTIONS, TODAY

import risk_exceptions  # noqa: E402  (scripts/ is on sys.path via sdlc_fixtures)

CATALOG_IDS = {"APPSEC-030", "CORE-002", "CORE-003", "CORE-005"}


def assess(**fields):
    data = copy.deepcopy(EXCEPTIONS)
    data["exceptions"][0].update(fields)
    return risk_exceptions.assess(data, TODAY, CATALOG_IDS)[0]


class AssessTest(unittest.TestCase):
    def test_statuses(self):
        cases = {
            "valid": ({}, "valid"),
            "expires today": ({"expires_on": "2026-12-04"}, "expiring"),
            "expires in 14 days": ({"expires_on": "2026-12-18"}, "expiring"),
            "expires in 15 days": ({"expires_on": "2026-12-19"}, "valid"),
            "expired": ({"approved_on": "2026-10-01", "expires_on": "2026-12-03"}, "invalid"),
            "no compensating controls": ({"compensating_controls": []}, "invalid"),
            "longer than 90 days": ({"expires_on": "2027-03-02"}, "invalid"),
            "exactly 90 days": ({"expires_on": "2027-03-01"}, "valid"),
            "approved in the future": ({"approved_on": "2026-12-05", "expires_on": "2027-01-05"}, "invalid"),
            "unknown control": ({"target": {"control": "APPSEC-999"}}, "invalid"),
            "gate control": ({"target": {"control": "CORE-005"}}, "invalid"),
            "control still allowed": ({"target": {"control": "CORE-003"}}, "valid"),
            "finding target": ({"target": {"finding": "APPSEC-F-0123456789ab"}}, "valid"),
        }
        for name, (fields, status) in cases.items():
            with self.subTest(name):
                self.assertEqual(assess(**fields)["status"], status)

    def test_messages(self):
        result = assess(target={"control": "CORE-002"})
        self.assertEqual(result["errors"], ["/exceptions/0 (EXC-001): CORE-002 is one of the gate's own controls and cannot be accepted as a risk"])
        result = assess(approved_on="2026-12-05", expires_on="2027-01-05")
        self.assertIn("approved_on 2026-12-05 is after today (2026-12-04)", result["errors"][0])

    def test_unknown_catalog_skips_the_control_check(self):
        data = copy.deepcopy(EXCEPTIONS)
        data["exceptions"][0]["target"] = {"control": "APPSEC-999"}
        self.assertEqual(risk_exceptions.assess(data, TODAY, None)[0]["status"], "valid")

    def test_duplicate_id_invalidates_the_second(self):
        data = copy.deepcopy(EXCEPTIONS)
        data["exceptions"].append(copy.deepcopy(data["exceptions"][0]))
        results = risk_exceptions.assess(data, TODAY, CATALOG_IDS)
        self.assertEqual([result["status"] for result in results], ["valid", "invalid"])


if __name__ == "__main__":
    unittest.main()
