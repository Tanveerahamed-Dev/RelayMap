"""Saved review, HTML and window projection for three bounded vendor questions."""

from pathlib import Path
from shutil import move
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.evidence_panel import _Action, _MODE_VERIFY, _run_action
from relaymap.inventory import decode_json
from relaymap.review_request import validate_review_request
from tests.test_route_evidence import cli


LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"


class VendorEndpointProjectTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))

    def test_build_relocate_verify_and_display_bound_rows(self):
        with TemporaryDirectory() as d:
            work = Path(d)
            source = work / "original"
            code, result, _ = cli("import", LAB / "vendor-endpoints.json", LAB / "vendor-endpoints", "--out", source)
            self.assertEqual(code, 0)
            expected = result["sha256"]
            out = work / "review"
            questions = LAB / "vendor-endpoint-review.json"
            code, result, _ = cli("evidence-review", "create", source, questions, "--expected", expected, "--out", out)
            self.assertEqual((code, result["counts"]), (2, {"recorded": 2, "needs_review": 1}))
            review_sha = result["review_sha256"]
            page = (out / "index.html").read_bytes()
            for label in (b"Eth1/17", b"Et14/2", b"Site.Blue", b"raw line 5",
                          b"ARP scope mismatch", b"FDB VRF is unprinted"):
                self.assertIn(label.lower(), page.lower())
            self.assertNotIn(b"dynamic 0 F F", page)
            original = (out / "review.json").read_bytes()
            detached, moved_source = (work / "moved review", work / "moved original")
            move(out, detached)
            move(source, moved_source)
            code, result, _ = cli("evidence-review", "verify", detached, moved_source, "--expected", expected,
                                  "--expected-review", review_sha)
            self.assertEqual((code, result["integrity"], result["review_sha256"]), (2, "verified", review_sha))
            self.assertEqual((detached / "review.json").read_bytes(), original)
            self.assertEqual((detached / "index.html").read_bytes(), page)
            projected = _run_action(_Action(_MODE_VERIFY, moved_source, detached, None, None, review_sha, expected, None))
            self.assertEqual((projected.recorded, projected.needs_review), (2, 1))
            self.assertIn("FDB VRF is unprinted", projected.questions[0].detail)
            self.assertIn("raw line 5", projected.questions[1].detail)
            self.assertIn("Check the exact printed ARP context", projected.questions[2].detail)

    def test_missing_and_malformed_scope_are_distinct(self):
        file = LAB / "vendor-endpoint-review.json"
        spec=decode_json(file.read_bytes())
        self.assertEqual(len(validate_review_request(spec)["questions"]), 3)
        for scope in (None, "@unnamed", "all", "../X", "Site Blue"):
            spec["questions"][0]["vrf"] = scope
            with self.subTest(scope=scope), self.assertRaisesRegex(ValueError, "literal saved ARP context"):
                validate_review_request(spec)
