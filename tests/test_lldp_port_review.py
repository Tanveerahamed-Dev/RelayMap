"""Compare two exact saved LLDP details, never a different edge or protocol."""

from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import Files, digest, encode, run
from relaymap.inventory import inventory, read_json
from tests.test_route_evidence import cli


EXAMPLE = Path(__file__).resolve().parents[1]/"examples"/"demo"
IOS = "floor-02"
NEXUS = "core-01"


class LldpPortReviewEntryTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("saved evidence only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("saved evidence only")))
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.out = self.root/"selected detail samples"
        self.devices = inventory(read_json(EXAMPLE/"inventory.json"))

    def data(self, left=IOS, right=NEXUS, *, folder=None):
        folder = folder or self.out
        return cli("lldp-port-evidence", folder, left, right, "--expected",
                   digest((folder/"snapshot.json").read_bytes()))

    def test_exact_detail_port_id_not_nexus_description(self):
        run(self.devices, Files(EXAMPLE/"responses"), self.out)
        code, result, err = self.data()
        self.assertEqual((code, err, result["status"]), (0, "", "recorded_reciprocal_lldp_detail"))
        self.assertTrue(result["expected_digest_checked"])
        self.assertEqual(result["edge"], {"from": IOS, "from_port": "Gi1/0/24",
                                          "to": NEXUS, "to_port": "Eth1/2"})
        for item, (device, row, raw_local, raw_remote, expected_local, expected_remote) in zip(
            result["inputs"], [(IOS, 1, 2, 4, "Gi1/0/24", "Eth1/2"),
                               (NEXUS, 2, 19, 18, "Eth1/2", "Gi1/0/24")], strict=True,
        ):
            witness = item["raw_audit"]["witness"]
            self.assertEqual((item["device"], witness["row_number"], witness["local_line"], witness["remote_line"]),
                             (device, row, raw_local, raw_remote))
            self.assertEqual((witness["local_port"], witness["remote_port"]), (expected_local, expected_remote))
            self.assertEqual(item["table_receipt"]["sha256"], digest((EXAMPLE/"responses"/device/"lldp.txt").read_bytes()))
            self.assertNotIn("GigabitEthernet", str(witness))
        rc, opposite, _ = self.data(NEXUS, IOS)
        self.assertEqual((rc, opposite["edge"]["from_port"]), (0, "Eth1/2"))
        self.assertEqual(opposite["inputs"][0]["raw_audit"]["witness"], result["inputs"][1]["raw_audit"]["witness"])
        rc, near, _ = self.data("floor-01", IOS)
        self.assertEqual((rc, near["reason"]), (2, "requires_one_exact_selected_edge"))
        self.assertEqual(near["selected_hop_count"], 2)
        self.assertEqual(near["inputs"], [])

    def test_invisible_extra_local_field_holds_one_direction_and_not_the_other(self):
        source = self.root/"new raw earlier line"
        copytree(EXAMPLE/"responses", source)
        raw = source/IOS/"lldp.txt"
        body = raw.read_bytes()
        raw.write_bytes(body.replace(b"Local Intf: Gi1/0/24", b"Local Intf: Gi1/0/29\nLocal Intf: Gi1/0/24"))
        baseline = run(self.devices, Files(EXAMPLE/"responses"), self.root/"normal")
        modified = run(self.devices, Files(source), self.out)
        def target(data):
            return next(r for d in data["devices"] if d["name"] == IOS for r in d["results"]
                        if r["dataset"] == "lldp")["rows"]
        self.assertEqual(target(baseline), target(modified))
        old = cli("path", self.out, IOS, NEXUS, "--evidence")
        self.assertEqual(old[1]["status"], "recorded_adjacency")
        rc, new, _ = self.data()
        self.assertEqual((rc, new["reason"]), (2, "not_all_detailed_port_sources_qualified"))
        self.assertEqual(new["inputs"][0]["status"], "inconclusive")
        self.assertEqual(new["inputs"][1]["status"], "recorded_lldp_detail_ports")
        self.assertIsNone(new["inputs"][0]["raw_audit"]["witness"])

    def test_retained_peer_needs_review_without_reading_unqualified_raw_again(self):
        run(self.devices, Files(EXAMPLE/"responses"), self.out)
        pin = digest((self.out/"snapshot.json").read_bytes())
        partial = self.root/"only core current"
        run(self.devices, Files(EXAMPLE/"responses"), partial, refresh=self.out, selected=(NEXUS,), expected=pin)
        with patch("relaymap.lldp_port_review.display_payload", side_effect=AssertionError("do not reread held graph")):
            rc, view, _ = self.data(folder=partial)
        self.assertEqual((rc, view["reason"]), (2, "selected_edge_not_current_and_reciprocal"))
        self.assertEqual(view["inputs"], [])
        self.assertIn("link_origin_retained", view["evidence_gaps"])

    def test_saved_review_preserves_four_raw_coordinates_and_no_false_two_hop(self):
        run(self.devices, Files(EXAMPLE/"responses"), self.out)
        pin = digest((self.out/"snapshot.json").read_bytes())
        request = self.root/"reviewed questions.json"
        request.write_bytes(encode({"schema": 1, "questions": [
            {"kind": "lldp_pair", "id": "both", "source": IOS, "target": NEXUS},
            {"kind": "lldp_pair", "id": "far", "source": "floor-01", "target": IOS},
        ]}))
        review = self.root/"review"
        rc, result, err = cli("evidence-review", "create", self.out, request, "--expected", pin, "--out", review)
        self.assertEqual((rc, result["counts"]), (2, {"recorded": 1, "needs_review": 1}), err)
        for text in ("raw line 2", "raw line 4", "raw line 19", "raw line 18"):
            self.assertIn(text, (review/"index.html").read_text(encoding="utf-8"))
        self.assertEqual(cli("evidence-review", "verify", review, self.out, "--expected", pin,
                             "--expected-review", result["review_sha256"])[0], 2)
