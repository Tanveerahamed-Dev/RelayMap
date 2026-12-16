"""Closed mapped inputs through the local two-snapshot coverage entry point."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import digest
from tests.test_route_evidence import cli


LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"


class CoverageComparisonEntryTests(TestCase):
    @classmethod
    def setUpClass(cls):
        folder = cls.enterClassContext(TemporaryDirectory())
        cls.lab = Path(folder) / "Inputs already saved"
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            code, result, err = cli("evidence-lab", "--out", cls.lab)
        if code != 0:
            raise AssertionError(err)
        cls.seals = {key: stage["sha256"] for key, stage in result["stages"].items()}
        cls.required = LAB / "coverage-census.json"

    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("local file compare only")))

    def compare(self, before="before", after="after", *, manifest=None, extras=()):
        return cli("coverage-compare", self.lab / before, self.lab / after, manifest or self.required,
                   "--before-expected", self.seals[before], "--after-expected", self.seals[after], *extras)

    def test_preserved_denominator_and_two_distinct_transitions(self):
        code, report, err = self.compare()
        self.assertEqual((code, err, report["status"]), (0, "", "recorded_availability_comparison"))
        self.assertEqual(report["counts"]["required_inputs"], 6)
        self.assertEqual(report["before"]["counts"]["covered_inputs"], 6)
        self.assertEqual(report["after"]["counts"]["covered_inputs"], 5)
        issue, = [row for row in report["requirements"] if row["device"] == "floor-03"]
        missing, = [slot for slot in issue["inputs"] if slot["after"]["state"] == "missing"]
        self.assertEqual((missing["role"], missing["after"]["dataset"]), ("address_resolution", "arp"))
        self.assertEqual(missing["availability_transition"], "current_only_before")
        self.assertEqual(missing["attribution"]["status"], "covered_input_no_longer_recorded")
        self.assertIn("No device", report["statement_scope"])
        code, selected, _ = self.compare(after="selective")
        self.assertEqual((code, selected["after"]["counts"]["required_inputs"],
                          selected["after"]["counts"]["covered_inputs"]), (0, 6, 0))
        counts = selected["counts"]
        self.assertEqual(counts["by_input_availability_transition"]["current_only_before"], 6)
        self.assertEqual(counts["by_input_attribution"]["unattributed"], 6)

    def test_order_pin_is_separate_from_exact_file_pin(self):
        import json
        data = self.required.read_bytes()
        code, first, _ = self.compare(extras=("--expected-requirements-file", digest(data)))
        self.assertEqual(code, 0)
        old_pin = first["requirements_sha256"]
        value = json.loads(data)
        value["requirements"].reverse()
        with TemporaryDirectory() as tmp:
            another = Path(tmp) / "explicit scope.json"
            another.write_text(json.dumps(value, indent=2), encoding="utf-8")
            code, result, _ = self.compare(manifest=another, extras=("--expected-requirements", old_pin))
            self.assertEqual((code, result["requirements"]), (0, first["requirements"]))
            self.assertNotEqual(result["input_pins"]["requirements_file_sha256"], digest(data))
            self.assertTrue(result["input_pins"]["expected_requirements_checked"])
            code, result, _ = self.compare(manifest=another, extras=("--expected-requirements-file", digest(data)))
            self.assertEqual((code, result), (1, None))
            another.write_text('{"schema":1,"requirements":[{"device":"a","goal":"endpoint","scope":NaN}]}',
                               encoding="utf-8")
            self.assertEqual(self.compare(manifest=another)[0], 1)

    def test_private_report_is_same_comparison_and_refuses_original_input_paths(self):
        initial = self.compare()
        with TemporaryDirectory() as path:
            target=Path(path)/"One comparison.html"
            got = self.compare(extras=("--report", target))
            self.assertEqual(got, initial)
            page = target.read_bytes()
            if os.name == "posix":
                self.assertEqual(target.stat().st_mode & 0o077, 0)
            for value in (b"6 / 6", b"5 / 6", b"floor-03", b"current only before", b"covered input no longer recorded",
                          b"Same denominator", self.seals["before"].encode()):
                self.assertIn(value, page)
            self.assertNotIn(b"<script", page)
            self.assertNotIn(str(self.lab).encode(), page)
            self.assertEqual(self.compare(extras=("--report", target))[0], 1)
            self.assertEqual(target.read_bytes(), page)
            for key in ("before", "after"):
                output = self.lab / key / "new report.html"
                self.assertEqual(self.compare(extras=("--report", output))[0], 1)
                self.assertFalse(output.exists())

    def test_wrong_snapshot_refused_and_same_run_not_a_transition(self):
        code, result, _ = self.compare(after="before")
        self.assertEqual((code, result["reason"]), (2, "same_snapshot_id"))
        code, result, err = cli("coverage-compare", self.lab / "before", self.lab / "after", self.required,
                                "--before-expected", self.seals["after"], "--after-expected", self.seals["after"])
        self.assertEqual((code, result), (1, None))
        self.assertIn("snapshot digest mismatch", err)
