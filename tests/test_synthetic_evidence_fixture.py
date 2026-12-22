"""Offline fixture checks only. This is not an application or network evaluator."""
import itertools
import json
from pathlib import Path
import unittest

FIXTURE = Path(__file__).resolve().parents[1] / "docs" / "synthetic-evidence-verdict-cases.json"
REQUIRED = tuple(f"observation-{i}" for i in range(1, 5))


def reference_verdict(records):
    """Adjudicate four abstract claims. No network inputs or operations."""
    current = {name: set() for name in REQUIRED}
    for row in records:
        if (set(row) != {"id", "current", "value"}
                or row["id"] not in current
                or type(row["current"]) is not bool
                or row["value"] not in ("supported", "failed")):
            raise ValueError("invalid synthetic claim")
        if row["current"]:
            current[row["id"]].add(row["value"])
    failures = sum(values == {"failed"} for values in current.values())
    supported = sum(values == {"supported"} for values in current.values())
    return {
        "verdict": "Block" if failures else "Supported" if supported == len(REQUIRED) else "Hold",
        "resolved": supported + failures,
    }


class SyntheticEvidenceFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def test_frozen_structure(self):
        self.assertEqual(self.data["schema"], "synthetic-evidence-verdict-cases-v1")
        self.assertEqual(tuple(self.data["required"]), REQUIRED)
        self.assertEqual(len(self.data["cases"]), 18)
        ids = [case["id"] for case in self.data["cases"]]
        self.assertEqual(len(ids), len(set(ids)))
        for case in self.data["cases"]:
            self.assertIn(case["expected"]["verdict"], ("Supported", "Hold", "Block"))
            self.assertIs(type(case["expected"]["resolved"]), int)
            self.assertIn(case["expected"]["resolved"], range(5))

    def test_every_positional_ordering(self):
        checked = 0
        for case in self.data["cases"]:
            with self.subTest(case=case["id"]):
                for order in itertools.permutations(case["evidence"]):
                    self.assertEqual(reference_verdict(order), case["expected"])
                    checked += 1
        self.assertEqual(checked, 1600)

    def test_bad_fixture_records_refused(self):
        valid = {"id": REQUIRED[0], "current": True, "value": "supported"}
        mutations = (
            {**valid, "id": "unlisted"},
            {**valid, "current": 1},
            {**valid, "value": "other"},
            {**valid, "extra": True},
        )
        for row in mutations:
            with self.subTest(row=row):
                with self.assertRaises(ValueError):
                    reference_verdict([row])


if __name__ == "__main__":
    unittest.main()
