"""Check packaged before/after saved fields via the actual CLI and review."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from tests.test_route_evidence import LAB, cli


class PortVlanCompareEntry(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline saved evidence only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("offline saved evidence only")))
        self.temp = Path(self.enterContext(TemporaryDirectory()))
        self.before, self.after = self.temp/"Before input", self.temp/"After input"
        results = []
        for side,out in (("before",self.before),("after",self.after)):
            code, captured, err = cli("import", LAB/"port-vlan-change.json", LAB/"port-vlan-change"/side, "--out", out)
            self.assertEqual((code, captured["parsed"], captured["requested"]), (0, 5, 5), err)
            results.append(captured["sha256"])
        self.pins = tuple(results)

    def test_exact_forward_printing_delta_is_not_a_service_result(self):
        code, data, err = cli(
            "port-vlan-compare", self.before, self.after, "lab-leaf", "Eth1/2", 10,
            "--switchport", "Ethernet1/2", "--dataset", "stp.10",
            "--before-expected", self.pins[0], "--after-expected", self.pins[1],
        )
        self.assertEqual((code, err, data["status"]), (0, "", "recorded_field_comparison"))
        self.assertEqual(data["continuity"]["status"], "reported_identity_matches")
        self.assertEqual(data["changed_fields"], ["vlan_membership", "stp_role", "stp_state"])
        self.assertTrue(data["before_expected_checked"] and data["after_expected_checked"])
        self.assertNotIn("SIMLAB0059", repr(data))
        self.assertIn("does not establish a cause", data["statement_scope"])
        for side in ("before", "after"):
            self.assertEqual(data[side]["printed_fields"]["port_status"], "connected")
            self.assertEqual(data[side]["printed_fields"]["mode"], "trunk")
        rejected = cli(
            "port-vlan-compare", self.before, self.after, "lab-leaf", "Eth1/2", 10,
            "--switchport", "Ethernet1/2", "--dataset", "stp.10",
            "--before-expected", self.pins[1], "--after-expected", self.pins[0],
        )
        self.assertEqual(rejected[:2], (1, None))

    def test_saved_comparison_keeps_both_qualified_sides_and_moved_digest(self):
        request = LAB/"port-vlan-compare-review.json"
        review = self.temp/"local comparison"
        rc, result, err = cli(
            "evidence-review", "create", self.after, request, "--before", self.before,
            "--expected", self.pins[1], "--before-expected", self.pins[0], "--out", review,
        )
        self.assertEqual((rc, result["counts"]), (0, {"recorded": 1, "needs_review": 0}), err)
        html = (review/"index.html").read_text(encoding="utf-8")
        for token in ("vlan membership: listed → unlisted", "stp role: Altn → Root", "stp state: BLK → FWD"):
            self.assertIn(token, html)
        self.assertEqual(html.count("before saved raw field"), 3)
        self.assertEqual(html.count("after saved raw field"), 3)
        self.assertNotIn("SIMLAB0059", html)
        moved = self.temp/"folder moved intact"
        review.rename(moved)
        rc, copy, _ = cli("evidence-review", "verify", moved, self.after, "--before", self.before,
                          "--expected", self.pins[1], "--before-expected", self.pins[0],
                          "--expected-review", result["review_sha256"])
        self.assertEqual((rc, copy["review_sha256"]), (0, result["review_sha256"]))

    def test_missing_baseline_keeps_the_checked_choice_held(self):
        request = LAB/"port-vlan-compare-review.json"
        review = self.temp/"no earlier"
        rc, result, _ = cli("evidence-review", "create", self.after, request, "--out", review,
                            "--expected", self.pins[1])
        self.assertEqual((rc, result["counts"]), (2, {"recorded": 0, "needs_review": 1}))
        self.assertIn("baseline not supplied", (review/"index.html").read_text(encoding="utf-8"))
