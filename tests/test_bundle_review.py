"""Scope real saved IOS bundle records and reject native-invisible flags."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.bundle_review import explain_saved_bundle
from relaymap.engine import Files, digest, run, verify
from relaymap.inventory import Device, inventory, read_json
from tests.test_route_evidence import cli


LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
SOURCES = LAB / "ios-bundle"
DEV = "floor-bundle"
PORT = "Po12"


class BundleReviewTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("saved inputs only")))
        folder = self.enterContext(TemporaryDirectory())
        self.root = Path(folder)
        self.out = self.root / "saved bundle receipt"

    def sha(self, folder=None):
        return digest(((folder or self.out) / "snapshot.json").read_bytes())

    def query(self, bundle=PORT, run=None):
        run = run or self.out
        return cli("bundle-evidence", run, DEV, bundle, "--expected", self.sha(run))

    def test_current_labels_and_receipts_are_not_traffic_or_peer_claims(self):
        code, first, err = cli("import", LAB / "ios-bundle.json", SOURCES, "--out", self.out)
        self.assertEqual((code, first["requested"], first["parsed"]), (0, 1, 1))
        code, data, err = self.query()
        self.assertEqual((code, err, data["status"]), (0, "", "recorded_bundle_members"))
        body = (SOURCES / DEV / "bundles.txt").read_bytes()
        self.assertEqual(digest(body), data["receipt"]["sha256"])
        audit = data["raw_audit"]
        self.assertEqual((audit["declared_groups"], audit["declared_aggregators"]), (2, 2))
        self.assertEqual((audit["witness"]["row_number"], audit["witness"]["line_number"]), (1, 6))
        self.assertEqual([(x["interface"], x["status"]) for x in audit["witness"]["members"]],
                         [("Gi1/0/1", "P"), ("Gi1/0/2", "P")])
        self.assertIn("does not show which link carries traffic", data["statement_scope"])
        code, miss, _ = self.query("Po13")
        self.assertEqual((code, miss["reason"], miss["raw_audit"]["witness"]), (2, "no_captured_match", None))
        self.assertEqual(self.query("Port-channel12")[0], 1)

    def test_extra_member_does_not_disappear_behind_accepted_native_record(self):
        folder = self.root / "changed capture" / DEV
        folder.mkdir(parents=True)
        original = (SOURCES / DEV / "bundles.txt").read_bytes()
        original = original.replace(b"Gi1/0/2(P)", b"Gi1/0/2(P) Gi1/0/3(P) Gi1/0/4(P)")
        hidden = original.replace(b"Gi1/0/4(P)\n", b"Gi1/0/4(P) Gi1/0/5(s)\n")
        file = folder / "bundles.txt"
        file.write_bytes(original)
        devices = inventory(read_json(LAB / "ios-bundle.json"))
        clean = self.root / "original"
        known = run(devices, Files(folder.parent), clean)
        file.write_bytes(hidden)
        actual = run(devices, Files(folder.parent), self.out)
        self.assertEqual(known["devices"][0]["results"][0]["rows"], actual["devices"][0]["results"][0]["rows"])
        code, view, _ = self.query()
        self.assertEqual((code, view["receipt"]["status"], view["reason"]), (2, "ok", "member_columns"))
        self.assertIsNone(view["raw_audit"]["witness"])

    def test_retained_and_replay_time_tamper_stay_held(self):
        devices = [Device(DEV, "192.0.2.90", "cisco_ios", ("bundles",)),
                   Device("other-example", "192.0.2.91", "cisco_ios", ("bundles",))]
        source = self.root / "inputs"
        table_body = (SOURCES / DEV / "bundles.txt").read_bytes()
        for device in devices:
            d = source / device.name
            d.mkdir(parents=True)
            (d / "bundles.txt").write_bytes(table_body)
        run(devices, Files(source), self.out)
        old_pin = self.sha()
        partial = self.root / "selected other"
        run(devices, Files(source), partial, refresh=self.out, selected=("other-example",), expected=old_pin)
        code, retained, _ = self.query(run=partial)
        self.assertEqual((code, retained["basis"], retained["reason"]), (2, "retained", "earlier_or_recovered"))
        self.assertIsNone(retained["raw_audit"])
        self.assertEqual(retained["origin_snapshot_sha256"], old_pin)
        snap = verify(self.out)
        response = self.out / "raw" / "0-bundles.bin"
        response.write_bytes(response.read_bytes().replace(b"Gi1/0/2", b"Gi1/0/3"))
        with self.assertRaisesRegex(ValueError, "changed after verification"):
            explain_saved_bundle(self.out, snap, DEV, PORT)
        self.assertEqual(self.query()[0], 1)

class NexusBundleReviewTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("saved input only")))
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.out = self.root / "saved Nexus"

    def read(self, bundle, *options, folder=None):
        folder = folder or self.out
        return cli("bundle-evidence", folder, "nexus-bundle", bundle, "--expected",
                   digest((folder / "snapshot.json").read_bytes()), *options)

    def test_optional_same_logical_label_needs_exact_qualified_bundle_and_saved_vlan_field(self):
        code, result, err = cli("import", LAB / "nxos-bundle.json", LAB / "nxos-bundle",
                                 "--out", self.out)
        self.assertEqual((code, result["parsed"], result["requested"]), (0, 2, 2), err)
        code, result, err = self.read("Po17", "--switchport", "port-channel17", "--vlan", 381)
        self.assertEqual((code, err, result["status"]), (0, "", "recorded_bundle_and_saved_vlan_field"))
        audit = result["raw_audit"]
        self.assertIsNone(audit["declared_groups"])
        self.assertIsNone(audit["declared_aggregators"])
        self.assertEqual((audit["witness"]["bundle_type"], audit["witness"]["line_number"]), ("Eth", 11))
        self.assertEqual([m["interface"] for m in audit["witness"]["members"]], ["Eth1/17", "Eth1/18"])
        local = result["switchport_context"]
        self.assertEqual(local["label_basis"], "nxos_po_and_port_channel")
        self.assertEqual(local["switchport_evidence"]["raw_audit"]["membership"], "listed")
        code, no, _ = self.read("Po17", "--switchport", "port-channel17", "--vlan", 382)
        self.assertEqual((code, no["reason"]), (2, "vlan_not_listed_on_saved_bundle_switchport"))
        self.assertIsNotNone(no["raw_audit"]["witness"])
        code, wrong, _ = self.read("Po17", "--switchport", "port-channel23", "--vlan", 381)
        self.assertEqual((code, wrong["reason"]), (2, "same_bundle_label_not_established"))
        self.assertIsNone(wrong["switchport_context"]["switchport_evidence"])
        code, down, _ = self.read("Po23")
        self.assertEqual((code, down["reason"]), (2, "selected_bundle_not_eligible"))

    def test_hidden_printed_group_is_detected_even_when_native_rows_match(self):
        fixtures = LAB / "nxos-bundle"
        device = "nexus-bundle"
        native = self.root / "changed" / device
        native.mkdir(parents=True)
        original_file = fixtures / device / "bundles.txt"
        (native / "bundles.txt").write_bytes(original_file.read_bytes().replace(b"17    Po17", b"18    Po17"))
        (native / "switchports.txt").write_bytes((fixtures / device / "switchports.txt").read_bytes())
        devices = inventory(read_json(LAB / "nxos-bundle.json"))
        original = run(devices, Files(fixtures), self.root / "original")
        changed = run(devices, Files(native.parent), self.out)
        self.assertEqual(original["devices"][0]["results"][0]["rows"], changed["devices"][0]["results"][0]["rows"])
        code, result, _ = self.read("Po17")
        self.assertEqual((code, result["receipt"]["status"], result["reason"]), (2, "ok", "group_label_mismatch"))
        self.assertIsNone(result["raw_audit"]["witness"])


class EosBundleReviewTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("saved input only")))
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.out = self.root / "saved EOS"
        self.files = LAB / "eos-bundle"
        self.device = "eos-bundle"

    def query(self, bundle="Po21", *switchport):
        return cli("bundle-evidence", self.out, self.device, bundle, "--expected",
                   digest((self.out / "snapshot.json").read_bytes()), *switchport)

    def test_saved_u_only_printed_count_and_literal_member_witness(self):
        rc, loaded, err = cli("import", LAB / "eos-bundle.json", self.files, "--out", self.out)
        self.assertEqual((rc, loaded["parsed"], loaded["requested"]), (0, 1, 1), err)
        rc, result, err = self.query()
        self.assertEqual((rc, err, result["status"]), (0, "", "recorded_bundle_members"))
        audit = result["raw_audit"]
        self.assertEqual((audit["raw_count"], audit["parsed_count"], audit["declared_groups"],
                          audit["declared_aggregators"], audit["declared_channels_in_use"],
                          audit["observed_channels_in_use"]), (2, 2, None, 1, 1, 1))
        w = audit["witness"]
        self.assertEqual((w["row_number"], w["line_number"], w["group"], w["bundle_status"],
                          w["bundle_protocol_state"]), (2, 16, None, "U", "a"))
        self.assertEqual([(m["interface"], m["status"], m["line_number"]) for m in w["members"]],
                         [("Et13/1", "PG+", 16), ("Et14/1", "PG+", 16)])
        self.assertEqual(result["receipt"]["sha256"], digest((self.files / self.device / "bundles.txt").read_bytes()))
        rc, held, _ = self.query("Po19")
        self.assertEqual((rc, held["reason"], held["raw_audit"]["witness"]), (2, "selected_bundle_not_eligible", None))
        rc, held, _ = self.query("Po21", "--switchport", "Po21", "--vlan", 381)
        self.assertEqual((rc, held["reason"]), (2, "bundle_switchport_join_not_supported_for_profile"))
        self.assertEqual(held["raw_audit"]["witness"], w)
        self.assertIsNone(held["switchport_context"]["switchport_evidence"])

    def test_same_native_rows_do_not_authorize_wrong_printed_totals(self):
        devices = inventory(read_json(LAB / "eos-bundle.json"))
        before = run(devices, Files(self.files), self.root / "exact")
        changed = self.root / "hidden count" / self.device
        changed.mkdir(parents=True)
        body = (self.files / self.device / "bundles.txt").read_bytes()
        self.assertIn(b"Number of aggregators: 1", body)
        (changed / "bundles.txt").write_bytes(body.replace(b"Number of aggregators: 1", b"Number of aggregators: 2"))
        after = run(devices, Files(changed.parent), self.out)
        self.assertEqual(before["devices"][0]["results"][0]["rows"], after["devices"][0]["results"][0]["rows"])
        rc, held, _ = self.query()
        self.assertEqual((rc, held["receipt"]["status"], held["raw_audit"]["status"]), (2, "ok", "unqualified"))
        self.assertEqual(held["reason"], "unsupported_count_relation")
        self.assertIsNone(held["raw_audit"]["witness"])

    def test_six_digit_label_is_eos_only_and_absent_observation_is_held(self):
        run(inventory(read_json(LAB / "eos-bundle.json")), Files(self.files), self.out)
        rc, held, _ = self.query("Po999999")
        self.assertEqual((rc, held["reason"]), (2, "no_captured_match"))
        self.assertEqual(self.query("Po1000000")[0], 1)
        ios = self.root / "original IOS"
        run(inventory(read_json(LAB / "ios-bundle.json")), Files(SOURCES), ios)
        self.assertEqual(cli("bundle-evidence", ios, DEV, "Po999999")[0], 1)
