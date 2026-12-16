"""Keep exact saved status, VLAN membership and displayed STP tokens distinct."""

from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import Files, digest, run
from relaymap.inventory import inventory, read_json
from tests.test_route_evidence import cli


EXAMPLES = Path(__file__).resolve().parents[1]/"examples"/"switching"/"per-vlan"


class PortVlanEntryTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("saved input only")))
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.saved = self.root/"actual saved VLAN fixtures"

    def create(self, *, source=None):
        if source is None:
            code, stats, err = cli("switching-demo", "--per-vlan", "--out", self.saved)
            self.assertIn(code, (0, 2), err)
            self.assertTrue(self.saved.is_dir())
        else:
            run(inventory(read_json(EXAMPLES/"inventory.json")), Files(source), self.saved)

    def query(self, vlan, *, dataset=None, command="port-vlan-evidence", label="Ethernet1/2", device="leaf-02",
              port="Eth1/2", extra=()):
        pin = digest((self.saved/"snapshot.json").read_bytes())
        switchport = ("--switchport", label) if command == "port-vlan-evidence" else ()
        return cli(command, self.saved, device, port, vlan, "--dataset", dataset or f"stp.{vlan}",
                   "--expected", pin, *switchport, *extra)

    def test_same_connected_trunk_lists_both_vlans_but_separate_stp_states(self):
        self.create()
        for vlan, role, state in ((10, "Altn", "BLK"), (20, "Root", "FWD")):
            with self.subTest(vlan=vlan):
                rc, view, err = self.query(vlan)
                self.assertEqual((rc, err, view["status"]), (0, "", "recorded_local_port_vlan_fields"))
                self.assertEqual(view["label_basis"], "nxos_eth_and_ethernet")
                self.assertEqual(view["printed_fields"], {
                    "port_status": "connected", "port_status_vlan_field": "trunk",
                    "mode": "trunk", "vlan_membership": "listed", "stp_role": role, "stp_state": state,
                })
                children = {child: view[child] for child in ("port_status_evidence", "switchport_evidence", "stp_evidence")}
                physical_names = {"port_status_evidence": "ports", "switchport_evidence": "switchports",
                                  "stp_evidence": f"stp.{vlan}"}
                for child, source in children.items():
                    body = (EXAMPLES/"responses"/"leaf-02"/(physical_names[child]+".txt")).read_bytes()
                    self.assertEqual(source["receipt"]["sha256"], digest(body))
                    self.assertEqual(source["receipt"]["dataset"], physical_names[child])
                    self.assertEqual(source["basis"], "current")
                stp = children["stp_evidence"]["raw_audit"]["witness"]
                self.assertEqual((stp["row_number"], stp["line_number"], stp["vlan_line"]), (2, 12, 1))
                self.assertIn("do not prove actual packet", view["statement_scope"])
                standalone = self.query(vlan, command="stp-port-evidence")[1]
                self.assertTrue(standalone.pop("expected_digest_checked"))
                self.assertTrue(view["expected_digest_checked"])
                self.assertEqual(standalone, children["stp_evidence"])

    def test_exact_other_vlan_dataset_and_other_port_are_never_substituted(self):
        self.create()
        self.assertEqual(self.query(10, dataset="stp.20")[0], 1)
        self.assertEqual(self.query(10, dataset="stp.010")[0], 1)
        rc, view, _ = self.query(10, dataset="stp", command="stp-port-evidence")
        self.assertEqual((rc, view["reason"]), (2, "unscoped_stp_not_supported_for_profile"))
        rc, view, _ = self.query(10, label="Ethernet1/1")
        self.assertEqual((rc, view["reason"]), (2, "exact_local_port_labels_do_not_correspond"))
        self.assertIsNone(view["stp_evidence"])
        rc, view, _ = self.query(30)
        self.assertEqual(rc, 2)
        self.assertIsNone(view["printed_fields"])
        self.assertIsNotNone(view["port_status_evidence"]["raw_audit"]["witness"])
        self.assertIn("native_result_not_accepted", [g["reason"] for g in view["evidence_gaps"]])

    def test_native_invisible_root_label_conflict_only_holds_affected_vlan(self):
        copied = self.root/"reimported source"
        copytree(EXAMPLES/"responses", copied)
        stp = copied/"leaf-02/stp.10.txt"
        body = stp.read_bytes()
        stp.write_bytes(body.replace(b"177 (Ethernet1/1)", b"178 (Ethernet1/2)"))
        self.create(source=copied)
        rc, view, _ = self.query(10)
        self.assertEqual((rc, view["status"]), (2, "inconclusive"))
        unchanged = view["stp_evidence"]
        self.assertEqual((unchanged["receipt"]["status"], unchanged["reason"]), ("ok", "root_port_mismatch"))
        self.assertIsNone(view["printed_fields"])
        self.assertIsNotNone(view["switchport_evidence"]["raw_audit"]["witness"])
        self.assertEqual(self.query(20)[0], 0)

    def test_generic_review_reopens_exactly_with_three_separate_receipts(self):
        self.create()
        request = EXAMPLES.parents[1]/"lab"/"port-vlan-review.json"
        report = self.root/"VLAN project"
        sha = digest((self.saved/"snapshot.json").read_bytes())
        code, result, err = cli("evidence-review", "create", self.saved, request, "--expected", sha, "--out", report)
        self.assertEqual((code, result["counts"]), (2, {"recorded": 2, "needs_review": 1}), err)
        rendered = (report/"index.html").read_text(encoding="utf-8")
        for value in ("Port status: connected", "VLAN field: listed", "STP printed role/state: Altn / BLK",
                      "STP printed role/state: Root / FWD", "raw line 12"):
            self.assertIn(value, rendered)
        copied = self.root/"moved VLAN project"
        report.rename(copied)
        rc, landed, _ = cli("evidence-review", "verify", copied, self.saved, "--expected", sha,
                            "--expected-review", result["review_sha256"])
        self.assertEqual((rc, landed["review_sha256"]), (2, result["review_sha256"]))
        request2 = self.root/"wrong question.json"
        request2.write_bytes(request.read_bytes().replace(b'"dataset": "stp.10"', b'"dataset": "stp.20"'))
        rc, view, err = cli("evidence-review", "create", self.saved, request2, "--out", self.root/"no report")
        self.assertEqual((rc, view), (1, None))
        self.assertIn("must match the selected VLAN", err)
