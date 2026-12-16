"""Bounded receipt tests in the already-declared offline campus lab."""

from copy import deepcopy
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from relaymap.cli import main
from relaymap.engine import Files, digest, encode, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.paths import route_candidates
from relaymap.route_evidence import explain_route_evidence


LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
DESTINATION = "198.51.100.55"
EDGE = "border-01"
NEXT = "core-01"


def result(snapshot, device, dataset):
    selected = next(d for d in snapshot["devices"] if d["name"] == device)
    return next(r for r in selected["results"] if r["dataset"] == dataset)


def cli(*args):
    with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
        code = main([str(arg) for arg in args])
    return code, json.loads(stdout.getvalue()) if stdout.getvalue() else None, stderr.getvalue()


class RouteEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        cls.root = Path(work.name)
        cls.parent = cls.root / "original"
        cls.refresh = cls.root / "refresh"
        cls.devices = inventory(read_json(LAB / "inventory.json"))
        with patch("socket.socket", side_effect=AssertionError("offline lab must not connect")):
            cls.current = run(cls.devices, Files(LAB / "before"), cls.parent)
            cls.anchor = digest(encode(cls.current))
            cls.mixed = run(
                cls.devices,
                Files(LAB / "before"),
                cls.refresh,
                refresh=cls.parent,
                selected=(EDGE,),
                allow_retained=True,
                expected=cls.anchor,
            )
            if verify(cls.parent, expected=cls.anchor) != cls.current:
                raise AssertionError("baseline replay differs")
            if verify(cls.refresh, expected=digest(encode(cls.mixed))) != cls.mixed:
                raise AssertionError("refresh replay differs")

    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("no network")))

    def test_cli_exact_digest_and_receipts_match_verified_rows(self):
        o_code, old, err = cli("explain", self.parent, EDGE, DESTINATION)
        self.assertEqual((o_code, err), (0, ""))
        self.assertEqual(old, route_candidates(self.current, EDGE, DESTINATION))
        code, report, err = cli(
            "explain", self.parent, EDGE, DESTINATION, "--expected", self.anchor, "--evidence"
        )
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(report["expected_digest_checked"])
        self.assertEqual(report["status"], "candidate")
        self.assertFalse(report["evidence_gaps"])
        (branch,) = report["branches"]
        self.assertEqual(branch["evidence_status"], "recorded_candidate")
        self.assertEqual([s["device"] for s in branch["steps"]], [EDGE, NEXT])
        locators = [s["route_receipt"] for s in branch["steps"]]
        locators.extend(o["receipt"] for o in branch["steps"][0]["owners"])
        self.assertGreaterEqual(len(locators), 3)
        for loc in locators:
            raw = result(self.current, loc["device"], loc["dataset"])
            self.assertEqual(loc["sha256"], raw["sha256"])
            self.assertEqual(loc["captured"], raw["captured"])
            self.assertTrue(1 <= loc["row"] <= len(raw["rows"]))
            self.assertEqual(loc["basis"], "current")
            self.assertEqual(loc["origin_snapshot"], self.current["id"])
            self.assertEqual(loc["binding"], "bound")
        code, payload, err = cli(
            "explain", self.parent, EDGE, DESTINATION, "--expected", "0" * 64, "--evidence"
        )
        self.assertEqual((code, payload), (1, None))
        self.assertIn("digest", err.lower())

    def test_valid_hypothesis_with_retained_owner_and_route_is_inconclusive(self):
        code, report, err = cli("explain", self.refresh, EDGE, DESTINATION, "--evidence")
        self.assertEqual((code, err), (2, ""))
        self.assertEqual(report["status"], "inconclusive")
        self.assertEqual(report["evidence_gaps"], ["owner_origin_retained", "route_origin_retained"])
        self.assertFalse(report["expected_digest_checked"])
        (branch,) = report["branches"]
        self.assertEqual((branch["stop"], branch["evidence_status"]), ("connected_route", "withheld"))
        first, last = branch["steps"]
        self.assertEqual(first["route_receipt"]["origin_snapshot"], self.mixed["id"])
        self.assertEqual(last["route_receipt"]["origin_snapshot"], self.current["id"])
        self.assertEqual(last["route_receipt"]["origin_snapshot_sha256"], self.anchor)
        for owner in first["owners"]:
            proof = owner["receipt"]
            self.assertEqual(proof["origin_snapshot"], self.current["id"])
            self.assertEqual(proof["origin_snapshot_sha256"], self.anchor)
            self.assertEqual(proof["basis"], "retained")
        legacy = route_candidates(self.mixed, EDGE, DESTINATION)
        self.assertEqual(branch["stop"], legacy["branches"][0]["stop"])

    def test_selection_truncation_explicit_and_legacy_objects_not_mutated(self):
        result = explain_route_evidence(self.current, EDGE, DESTINATION, max_hops=1)
        self.assertEqual(result["status"], "inconclusive")
        self.assertIn("hop_limit", result["evidence_gaps"])
        self.assertEqual(result["branches"][0]["stop"], "hop_limit")
        raw = route_candidates(self.current, EDGE, DESTINATION)
        preserved = deepcopy(raw)
        with patch("relaymap.route_evidence.route_candidates", return_value=raw):
            explain_route_evidence(self.current, EDGE, DESTINATION)
        self.assertEqual(raw, preserved)

    def test_rebinding_mismatch_cannot_qualify_even_for_terminal_branch(self):
        raw = route_candidates(self.current, EDGE, DESTINATION)
        raw["branches"][0]["steps"][0]["owners"][0]["sha256"] = "0" * 64
        with patch("relaymap.route_evidence.route_candidates", return_value=raw):
            report = explain_route_evidence(self.current, EDGE, DESTINATION)
        self.assertEqual(report["status"], "inconclusive")
        self.assertIn("owner_reference_mismatch", report["evidence_gaps"])

    def test_multiple_candidate_branches_are_not_one_qualified_path(self):
        raw = route_candidates(self.current, EDGE, DESTINATION)
        raw["branches"].append(deepcopy(raw["branches"][0]))
        with patch("relaymap.route_evidence.route_candidates", return_value=raw):
            report = explain_route_evidence(self.current, EDGE, DESTINATION)
        self.assertEqual(report["status"], "inconclusive")
        self.assertEqual(report["evidence_gaps"], ["multiple_rib_candidates"])
        self.assertTrue(all(b["evidence_status"] == "recorded_candidate" for b in report["branches"]))
