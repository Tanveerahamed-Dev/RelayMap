"""Raw Nexus VLAN memberships, local endpoint association, and held negatives."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import Files, digest, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.switchport_review import explain_saved_switchport
from tests.test_route_evidence import cli


LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
SPEC = LAB / "switchport-endpoint.json"
SOURCES = LAB / "switchport-endpoint"
DEVICE = "nexus-local"


class SwitchportReviewTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("saved input only")))
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.root = self.folder / "saved switchport run"

    def build(self, hidden=False, conflicting_vlan=False):
        if hidden or conflicting_vlan:
            source = self.folder / "altered projection" / DEVICE
            source.mkdir(parents=True)
            for file in (SOURCES / DEVICE).glob("*.txt"):
                body = file.read_bytes()
                if file.name == "switchports.txt":
                    if hidden:
                        body = body.replace(b"  Operational Mode: trunk\n",
                                            b"  Operational Mode: access\n  Operational Mode: trunk\n", 1)
                    elif conflicting_vlan:
                        body = body.replace(b"10,20,381", b"10,20")
                (source / file.name).write_bytes(body)
            run(inventory(read_json(SPEC)), Files(source.parent), self.root)
        else:
            code, result, _ = cli("import", SPEC, SOURCES, "--out", self.root)
            self.assertEqual((code, result["parsed"], result["requested"]), (0, 3, 3))

    def ask(self, vlan=381, port="Ethernet1/17", extras=()):
        expected = digest((self.root / "snapshot.json").read_bytes())
        return cli("switchport-evidence", self.root, DEVICE, port, vlan, "--expected", expected, *extras)

    def test_listed_and_unlisted_receipts_are_two_distinct_positive_field_reads(self):
        self.build()
        for vlan, wanted in ((381, "listed"), (382, "unlisted")):
            code, result, _ = self.ask(vlan)
            self.assertEqual((code, result["status"], result["raw_audit"]["membership"]),
                             (0, "recorded_switchport_membership", wanted))
            witness = result["raw_audit"]["witness"]
            self.assertEqual((witness["port"], witness["row_number"], witness["source_line"]),
                             ("Ethernet1/17", 1, 7))
            self.assertEqual(result["receipt"]["sha256"], digest((SOURCES / DEVICE / "switchports.txt").read_bytes()))
            self.assertIn("No active VLAN", result["statement_scope"])
        code, result, _ = self.ask(vlan=20, port="Ethernet1/18")
        self.assertEqual((code, result["raw_audit"]["witness"]["source_field"]), (0, "access_vlan"))
        self.assertEqual(self.ask(port="Eth1/17")[0], 1)

    def test_same_snapshot_exact_binding_never_imputes_physical_attachment(self):
        self.build()
        extras=("--endpoint", "198.51.100.82", "--arp-context", "default")
        code, agreement, _ = self.ask(extras=extras)
        self.assertEqual((code, agreement["association"]["status"]), (0, "recorded_local_label_correspondence"))
        self.assertEqual(agreement["association"]["learned_label"], "Eth1/17")
        self.assertEqual(agreement["association"]["switchport_label"], "Ethernet1/17")
        self.assertEqual(agreement["association"]["endpoint_observation"]["basis"], "current")
        code, mismatch, _ = self.ask(port="Ethernet1/18", extras=extras)
        self.assertEqual((code, mismatch["raw_audit"]["membership"], mismatch["reason"]),
                         (2, "unlisted", "exact_local_ethernet_labels_do_not_correspond"))
        code, mismatch, _ = self.ask(extras=("--endpoint", "198.51.100.82", "--arp-context", "wrong"))
        self.assertEqual((code, mismatch["reason"]), (2, "endpoint_scope_unqualified"))
        self.assertEqual(self.ask(extras=("--endpoint", "198.51.100.82"))[0], 1)

    def test_native_parser_drops_extra_mode_but_raw_guard_withholds(self):
        self.build(hidden=True)
        code, result, _ = self.ask()
        self.assertEqual((code, result["receipt"]["status"], result["raw_audit"]["membership"]), (2, "ok", "unknown"))
        self.assertEqual(result["reason"], "duplicate_field")
        self.assertIsNone(result["association"])

    def test_agreeing_port_names_do_not_hide_unlisted_learned_vlan(self):
        self.build(conflicting_vlan=True)
        code, result, _ = self.ask(extras=("--endpoint", "198.51.100.82", "--arp-context", "default"))
        self.assertEqual((code, result["raw_audit"]["membership"], result["reason"]),
                         (2, "unlisted", "learned_vlan_not_listed_in_saved_switchport_field"))
        detail = result["association"]
        self.assertEqual((detail["status"], detail["spelling_basis"]), ("inconclusive", "nxos_eth_and_ethernet"))
        self.assertEqual(detail["endpoint_observation"]["status"], "scoped_candidate")

    def test_input_change_cannot_reuse_a_result_from_an_earlier_verification(self):
        self.build()
        verified = verify(self.root)
        raw = self.root / "raw" / "0-switchports.bin"
        raw.write_bytes(raw.read_bytes().replace(b"10,20,381", b"10,20,382"))
        with self.assertRaisesRegex(ValueError, "changed after verification"):
            explain_saved_switchport(self.root, verified, DEVICE, "Ethernet1/17", 381)
        self.assertEqual(self.ask()[0], 1)

class IosSwitchportEntryTests(TestCase):
    def test_ios_saved_admin_and_operational_modes_are_two_literal_fields(self):
        with TemporaryDirectory() as td, patch("socket.socket", side_effect=AssertionError("offline only")):
            output = Path(td) / "Shipped offline switching"
            exit_code, report, err = cli("switching-demo", "--out", output)
            self.assertIsNotNone(report, err)
            self.assertIn(exit_code, (0, 2))
            expected = report["sha256"]
            args = ("switchport-evidence", output, "core-01", "Gi1/0/1", 20, "--expected", expected)
            code, view, err = cli(*args)
            self.assertEqual((code, err, view["status"]), (0, "", "recorded_switchport_membership"))
            row = view["raw_audit"]["witness"]
            self.assertEqual((row["admin_mode"], row["mode"], row["admin_mode_line"], row["mode_line"]),
                             ("trunk", "trunk", 3, 4))
            self.assertEqual(view["raw_audit"]["membership"], "listed")
            exit_code, result, _ = cli(*args, "--endpoint", "192.0.2.1", "--arp-context", "default")
            self.assertEqual((exit_code, result["reason"], result["raw_audit"]["membership"]),
                             (2, "explicit_arp_context_endpoint_join_is_nxos_only", "listed"))
