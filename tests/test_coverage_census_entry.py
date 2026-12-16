"""Closed-scope census through the operator entry point."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import encode
from relaymap.inventory import read_json
from tests.test_route_evidence import LAB, cli


class CensusEntryTests(TestCase):
    def test_explicit_denominator_and_distinct_current_coverage(self):
        with TemporaryDirectory() as td, patch("socket.socket", side_effect=AssertionError("offline only")):
            root = Path(td)
            lab = root / "Coverage Lab"
            code, lab_info, err = cli("evidence-lab", "--out", lab)
            self.assertEqual((code, err), (0, ""))
            request = LAB / "coverage-census.json"
            data = read_json(request)
            pin = lab_info["stages"]["before"]["sha256"]
            code, ready, err = cli("coverage-census", lab / "before", request, "--expected", pin)
            self.assertEqual((code, err, ready["status"]), (0, "", "recorded_scope_complete"))
            self.assertEqual(ready["counts"]["covered_inputs"], 6)
            self.assertEqual(ready["counts"]["required_inputs"], 6)

            reordered = root / "Reordered requirements.json"
            reordered.write_bytes(encode({"schema": 1, "requirements": list(reversed(data["requirements"]))}))
            for stage, covered, state in (("after", 5, "missing"), ("selective", 0, "retained")):
                with self.subTest(stage=stage):
                    code, result, err = cli("coverage-census", lab / stage, reordered,
                                             "--expected-requirements", ready["requirements_sha256"])
                    self.assertEqual((code, err, result["status"]), (2, "", "inconclusive"))
                    self.assertTrue(result["expected_requirements_checked"])
                    self.assertNotEqual(result["requirements_file_sha256"], ready["requirements_file_sha256"])
                    self.assertEqual(result["counts"]["required_inputs"], 6)
                    self.assertEqual(result["counts"]["covered_inputs"], covered)
                    self.assertIn(state, result["counts"]["by_state"])
            code, report, msg = cli("coverage-census", lab / "before", request,
                                    "--expected-requirements", "0" * 64)
            self.assertEqual((code, report), (1, None))
            self.assertIn("requirements digest mismatch", msg)

            data["requirements"].append({"device": "not-listed", "scope": None, "goal": "endpoint"})
            reordered.write_bytes(encode(data))
            code, scoped, _ = cli("coverage-census", lab / "before", reordered)
            self.assertEqual(code, 2)
            self.assertEqual(scoped["counts"]["required_inputs"], 8)
            self.assertEqual(scoped["counts"]["covered_inputs"], 6)
            self.assertEqual(scoped["counts"]["by_state"]["absent_device"], 2)
