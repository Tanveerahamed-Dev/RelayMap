"""Compare only compatible observations at the same reviewed endpoint."""

import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from relaymap.analysis import compare
from relaymap.changes import changes
from relaymap.cli import main
from relaymap.engine import Files, run
from relaymap.inventory import inventory


LAB = Path(__file__).resolve().parents[1] / "examples" / "lab" / "before"
LEFT = "floor-01"
RIGHT = "floor-02"
DEVICES = inventory({"devices": [
    {"name": LEFT, "host": "192.0.2.11", "platform": "cisco_ios",
     "datasets": ["version", "interfaces"]},
    {"name": RIGHT, "host": "192.0.2.12", "platform": "cisco_ios",
     "datasets": ["version", "interfaces"]},
]})


def version(snapshot, index=0):
    return snapshot["devices"][index]["results"][0]


def cli(*argv):
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        status = main(list(map(str, argv)))
    if not out.getvalue():
        raise AssertionError(err.getvalue())
    return status, json.loads(out.getvalue())


class SerialContinuityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.root = Path(folder.name)
        responses = cls.root / "responses"
        for name in (LEFT, RIGHT):
            target = responses / name
            target.mkdir(parents=True)
            for file in ("version.txt", "interfaces.txt"):
                data = (LAB / name / file).read_bytes()
                if file == "version.txt" and name == LEFT:
                    assert b"SIMFLR00001" in data
                    data = data.replace(b"SIMFLR00001", b"SIMREPLACED1")
                if file == "interfaces.txt" and name == LEFT:
                    data = data.replace(b"192.0.2.11", b"192.0.2.31")
                (target / file).write_bytes(data)
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            cls.before = run(DEVICES, Files(LAB), cls.root / "before")
            cls.after = run(DEVICES, Files(responses), cls.root / "after")

    def test_cli_uses_same_handoff_boundary_for_exact_and_evidence_views(self):
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            exact_code, exact = cli("compare", self.root / "before", self.root / "after")
            diff_code, diff = cli("changes", self.root / "before", self.root / "after")
        self.assertEqual((exact_code, diff_code), (2, 2))
        self.assertEqual(exact["not_comparable"], [{"device": LEFT, "reason": "serial_set_changed"}])
        self.assertEqual(exact["changed"], [])
        self.assertEqual(exact["unchanged_datasets"], 2)
        self.assertEqual(diff["inventory"][0]["kind"], "serial_set_changed")
        self.assertEqual(diff["inventory"][0]["before_serials"], ["SIMFLR00001"])
        self.assertEqual(diff["inventory"][0]["after_serials"], ["SIMREPLACED1"])
        self.assertTrue(diff["inventory"][0]["before_evidence"])
        self.assertTrue(diff["inventory"][0]["after_evidence"])
        self.assertEqual({row["device"] for row in diff["datasets"]}, {RIGHT})

    def test_known_sets_ignore_order_and_duplicates_but_not_changed_members(self):
        before = copy.deepcopy(self.before)
        after = copy.deepcopy(self.after)
        version(before)["rows"][0]["serial"] = ["SIM-A", "SIM-B"]
        for serials, conflict in [
            (["SIM-B", "SIM-A", "SIM-A"], False),
            (["SIM-A"], True),
            (["SIM-A", "SIM-C"], True),
        ]:
            with self.subTest(serials=serials):
                version(after)["rows"][0]["serial"] = serials
                exact = compare(before, after)
                diff = changes(before, after)
                self.assertEqual(bool(exact["not_comparable"]), conflict)
                self.assertEqual(bool(diff["inventory"]), conflict)
                if not conflict:
                    self.assertIn("interfaces", {row["dataset"] for row in exact["changed"]})

    def test_missing_or_placeholder_serial_never_claims_replacement(self):
        for value in (None, "", "unknown", "N/A", "00-00"):
            for first_missing in (False, True):
                with self.subTest(value=value, first_missing=first_missing):
                    before = copy.deepcopy(self.before)
                    after = copy.deepcopy(self.after)
                    version(before if first_missing else after)["rows"][0]["serial"] = value
                    exact = compare(before, after)
                    self.assertEqual(exact["not_comparable"], [])
                    self.assertIn("interfaces", {row["dataset"] for row in exact["changed"]})
                    self.assertEqual(changes(before, after)["inventory"], [])

    def test_failed_version_remains_a_coverage_gap(self):
        after = copy.deepcopy(self.after)
        version(after).update(status="failed", error="unrecognized_output", rows=[])
        exact = compare(self.before, after)
        self.assertEqual(exact["not_comparable"], [
            {"device": LEFT, "dataset": "version", "before": "ok", "after": "unrecognized_output"}
        ])
        self.assertEqual(changes(self.before, after)["inventory"], [])

    def test_changed_inventory_binding_takes_precedence_over_serial_conflict(self):
        after = copy.deepcopy(self.after)
        after["devices"][0]["port"] = 2222
        self.assertEqual(compare(self.before, after)["not_comparable"], [
            {"device": LEFT, "reason": "binding_changed"}
        ])
        self.assertEqual(changes(self.before, after)["inventory"][0]["kind"], "binding_changed")
