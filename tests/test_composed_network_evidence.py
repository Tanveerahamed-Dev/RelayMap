"""Use archived CLI and saved-project entry points for source-local L2 and policy receipts."""

from pathlib import Path
from shutil import move
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import digest, encode
from relaymap.inventory import decode_json
from tests.test_route_evidence import cli


LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"


class ComposeNetworkEvidenceTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("source controller only")))
        self.folder = Path(self.enterContext(TemporaryDirectory()))

    def test_vlans_keep_switchport_and_neighbor_receipts_and_do_not_promote_held_chain(self):
        raw = self.folder / "Shipped switching"
        code, origin, _ = cli("switching-demo", "--out", raw)
        self.assertIn(code, (0, 2))
        sha = origin["sha256"]
        pin = ("--expected", sha)
        code, positive, _ = cli("vlan-chain-evidence", raw, "core-01", "access-01", 20, *pin)
        self.assertEqual((code, positive["status"], positive["selected_hop_count"]),
                         (0, "recorded_vlan_field_chain", 1))
        hop, = positive["hops"]
        self.assertEqual(hop["adjacency"]["status"], "recorded_adjacency")
        self.assertTrue(hop["adjacency"]["witnesses"])
        for side in ("left", "right"):
            membership = hop[side]["membership"]
            self.assertEqual(membership["raw_audit"]["membership"], "listed")
            self.assertIsNotNone(membership["raw_audit"]["witness"]["source_line"])
        code, held, _ = cli("vlan-chain-evidence", raw, "core-01", "nexus-01", 20, *pin)
        self.assertEqual((code, held["status"], held["selected_hop_count"]), (2, "inconclusive", 2))
        reason = [gap["reason"] for gap in held["evidence_gaps"]]
        self.assertIn("recorded_native_vlans_disagree", reason)
        code, bounded, _ = cli("vlan-chain-evidence", raw, "core-01", "nexus-01", 20, *pin, "--max-hops", 1)
        self.assertEqual((code, bounded["reason"], bounded["hops"]), (2, "selected_chain_hop_limit", []))

        folder = self.folder / "Recorded chain project"
        code, summary, _ = cli("evidence-review", "create", raw, LAB / "vlan-chain-review.json",
                                "--out", folder, *pin)
        self.assertEqual((code, summary["counts"]), (2, {"recorded": 1, "needs_review": 2}))
        page = (folder/"index.html").read_bytes()
        for text in (b"raw line", b"switchports", b"recorded native vlans disagree", b"lldp", b"select"):
            self.assertIn(text.lower(), page.lower())
        self.assertNotIn(b"http://", page)
        result = decode_json((folder/"review.json").read_bytes())
        standalones = (positive, held, bounded)
        for cardinal, question in enumerate(result["questions"]):
            self.assertEqual(question["evidence"], {k:v for k,v in standalones[cardinal].items()
                                                    if k != "expected_digest_checked"})
        dest, dest_raw = self.folder/"Moved chain review", self.folder/"Moved switching source"
        move(folder, dest)
        move(raw, dest_raw)
        code, verified, _ = cli("evidence-review", "verify", dest, dest_raw, *pin,
                                 "--expected-review", summary["review_sha256"])
        self.assertEqual((code, verified["review_sha256"]), (2, summary["review_sha256"]))
        self.assertEqual(page, (dest/"index.html").read_bytes())

    def test_small_reviews_keep_acl_unset_and_bundle_held_separate(self):
        for specimen, questions, demo in (
            ("policy-interface",
             [{"id": direction, "kind":"acl_reference", "device":"policy-gateway",
               "interface":"GigabitEthernet0/0", "direction": direction, "acl": "REVIEW-LAB"}
              for direction in ("inbound", "outgoing")], b"raw line 6"),
            ("nxos-bundle",
             [{"id":"bundle-"+p.lower(), "kind":"bundle_members", "device":"nexus-bundle", "bundle":p}
              for p in ("Po17","Po23")], b"Eth1/17"),
        ):
            raw = self.folder / specimen
            code, seed, _ = cli("import", LAB/(specimen+".json"), LAB/specimen, "--out", raw)
            self.assertEqual(code, 0)
            ready = self.folder / (specimen+"-review")
            spec = self.folder / (specimen+"-queries.json")
            spec.write_bytes(encode({"schema":1, "questions":questions}))
            code, summary, err = cli("evidence-review", "create", raw, spec, "--out", ready,
                                     "--expected", seed["sha256"])
            self.assertEqual((code, summary["counts"]), (2, {"recorded":1, "needs_review":1}), err)
            page=(ready/"index.html").read_bytes()
            self.assertIn(demo,page)
            self.assertIn(b"Next recheck",page)
            self.assertEqual(summary["review_sha256"],digest((ready/"review.json").read_bytes()))
