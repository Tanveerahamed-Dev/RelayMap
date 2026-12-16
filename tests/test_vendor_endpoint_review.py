"""Compound offline project checks using two independent saved profiles."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import Files, digest, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.vendor_endpoint_review import explain_saved_vendor_endpoint
from tests.test_route_evidence import cli


LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
SOURCE = LAB / "vendor-endpoints"
TARGETS = LAB / "vendor-endpoints.json"
IP = "198.51.100.82"
MAC = "02:00:00:fe:00:82"
DEVICES = {"nexus-local": ("default", "Eth1/17"), "eos-local": ("Site.Blue", "Et14/2")}


class VendorEndpointReviewTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("no external program")))
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.out = self.folder / "two local devices"

    def data(self, device, table):
        return (SOURCE / device / f"{table}.txt").read_bytes()

    def import_sample(self, replacements=None, *, name=None):
        replacements = replacements or {}
        path = self.folder / name if name else self.out
        root = self.folder / ("open " + path.name)
        for device in DEVICES:
            local = root / device
            local.mkdir(parents=True)
            for dataset in ("arp", "mac"):
                data = replacements.get((device, dataset), self.data(device, dataset))
                if data is not None:
                    (local / f"{dataset}.txt").write_bytes(data)
        run(inventory(read_json(TARGETS)), Files(root), path)
        return path

    def call(self, device, *, vrf=None, vlan=381, out=None, allow=False):
        out = out or self.out
        scope = DEVICES[device][0] if vrf is None else vrf
        args = ["locate", out, IP, "--scope-device", device, "--scope-vlan", vlan,
                "--scope-vrf", scope, "--expected", digest((out / "snapshot.json").read_bytes())]
        if allow:
            args.append("--allow-eos-port-channel-labels")
        return cli(*args)

    def test_shared_ip_mac_and_vlan_do_not_merge_devices_or_scope(self):
        code, data, _ = cli("import", TARGETS, SOURCE, "--out", self.out)
        self.assertEqual((code, data["parsed"], data["requested"]), (0, 4, 4))
        for device, (scope, port) in DEVICES.items():
            code, detail, _ = self.call(device)
            self.assertEqual((code, detail["status"], detail["basis"]), (0, "scoped_candidate", "current"))
            self.assertEqual(detail["candidate"], {"mac": MAC, "port": port})
            self.assertEqual(detail["arp_vrf_observed"], scope)
            self.assertIsNone(detail["fdb_vrf_observed"])
            self.assertIn("not a physical attachment", detail["scope"])
            for table in ("arp", "mac"):
                self.assertEqual(detail["coverage"][("arp", "mac").index(table)]["sha256"],
                                 digest(self.data(device, table)))
                witness, = detail["raw_audit"][table]["witnesses"]
                self.assertEqual(witness["row_number"], 1)
                self.assertIn(witness["line_number"], (3, 4, 5))
            code, changed, _ = self.call(device, vrf=scope.upper())
            self.assertEqual((code, changed["candidate"]), (2, None))
            self.assertEqual(changed["evidence_gaps"], [{"reason": "arp_scope_mismatch", "dataset": "arp"}])
            code, changed, _ = self.call(device, vlan=382)
            self.assertEqual((code, changed["candidate"]), (2, None))

    def test_unprinted_context_and_second_literal_layer2_label_remain_unjoined(self):
        source = self.data("eos-local", "arp")
        for index, (raw, reason) in enumerate((
                (source.split(b"\n", 1)[1], "arp_unlabelled_scope"),
                (source.replace(b"Vlan381", b"Vlan381, Ethernet14/2"), "arp_extra_layer2_label_unreconciled"))):
            with self.subTest(index=index):
                out = self.import_sample({("eos-local", "arp"): raw}, name=f"unknown-{index}")
                code, result, _ = self.call("eos-local", out=out)
                self.assertEqual((code, result["coverage"][0]["status"], result["candidate"]), (2, "ok", None))
                self.assertEqual([gap["reason"] for gap in result["evidence_gaps"]], [reason])
                self.assertIsNone(result["fdb_vrf_observed"])
                proof, = result["raw_audit"]["arp"]["witnesses"]
                self.assertEqual(proof["displayed_l2_interface"], None if index == 0 else "Ethernet14/2")

    def test_optional_port_channel_receipt_requires_same_number_and_never_expands_ethernet(self):
        arp_before = self.data("eos-local", "arp")
        mac_before = self.data("eos-local", "mac")
        for n, (shown, fdb, reason) in enumerate((
                (b"Port-Channel41", b"Po41", None),
                (b"Port-Channel41", b"Po42", "arp_fdb_label_number_mismatch"),
                (b"Ethernet16/2", b"Et16/2", "arp_fdb_unverified_ethernet_pair"))):
            arp = arp_before.replace(b"Vlan381", b"Vlan381, " + shown)
            mac = mac_before.replace(b"Et14/2", fdb)
            replies = {("eos-local", "arp"): arp, ("eos-local", "mac"): mac}
            out = self.import_sample(replies, name=f"paired-{n}")
            code, closed, _ = self.call("eos-local", out=out)
            self.assertEqual((code, closed["candidate"]), (2, None))
            self.assertNotIn("port_label_receipt", closed["raw_audit"])
            code, opened, _ = self.call("eos-local", out=out, allow=True)
            proof = opened["raw_audit"]["port_label_receipt"]
            if reason is None:
                self.assertEqual((code, opened["candidate"]["port"]), (0, "Po41"))
                self.assertEqual(proof, {"status": "qualified", "reason": None,
                                         "source_class": "arista_atd_port_channel"})
            else:
                self.assertEqual((code, opened["candidate"]), (2, None))
                self.assertEqual(opened["evidence_gaps"], [{"reason": reason, "dataset": "arp"}])
                self.assertIsNone(proof["source_class"])
            self.assertEqual(opened["raw_audit"]["arp"]["witnesses"][0]["displayed_l2_interface"], shown.decode())
            self.assertEqual(opened["raw_audit"]["mac"]["witnesses"][0]["port"], fdb.decode())
    def test_known_raw_lossage_and_ambiguity_hold(self):
        nx = self.data("nexus-local", "mac")
        eos = self.data("eos-local", "mac")
        other = eos.splitlines(keepends=True)[4].replace(b"Et14/2", b"Et14/3")
        doubled = b"".join(eos.splitlines(keepends=True)[:5]) + other + eos.splitlines(keepends=True)[5]
        changes = (
            ("nexus-local", nx.replace(b"Eth1/17", b"Eth1/17 Eth1/18"), "mac_unsupported_row"),
            ("eos-local", doubled.replace(b"criterion: 1", b"criterion: 2"), "mac_multiple_matches"),
            ("eos-local", eos.rstrip(b"\n"), "mac_unterminated_line"),
        )
        for index, (device, content, reason) in enumerate(changes):
            with self.subTest(device=device, reason=reason):
                out = self.import_sample({(device, "mac"): content}, name=f"bad-{index}")
                code, result, _ = self.call(device, out=out)
                self.assertEqual((code, result["status"], result["candidate"]), (2, "inconclusive", None))
                self.assertEqual(result["evidence_gaps"], [{"reason": reason, "dataset": "mac"}])

    def test_retained_scope_and_tampered_raw_are_never_current(self):
        self.import_sample()
        newer = self.folder / "selective"
        pin = digest((self.out / "snapshot.json").read_bytes())
        run(inventory(read_json(TARGETS)), Files(SOURCE), newer, refresh=self.out,
            expected=pin, selected=("eos-local",))
        code, result, _ = self.call("nexus-local", out=newer)
        self.assertEqual((code, result["basis"], result["origin_snapshot_sha256"]), (2, "retained", pin))
        self.assertEqual(result["evidence_gaps"], [{"reason": "earlier_or_recovered", "dataset": None}])
        self.assertIsNone(result["raw_audit"])
        self.assertEqual(self.call("eos-local", out=newer)[0], 0)

        snapshot = verify(self.out, expected=pin)
        raw = self.out / "raw" / "0-arp.bin"
        raw.write_bytes(raw.read_bytes().replace(b"00:01:40", b"00:01:41"))
        with self.assertRaisesRegex(ValueError, "changed after verification"):
            explain_saved_vendor_endpoint(self.out, snapshot, "nexus-local", IP, 381, vrf="default")
        self.assertEqual(self.call("nexus-local")[0], 1)

    def test_no_cross_device_guess_or_unscoped_cli_regression(self):
        self.import_sample()
        for args in (("--scope-vrf", "default"), ("--scope-device", "eos-local", "--scope-vrf", "default")):
            code, result, _ = cli("locate", self.out, IP, *args)
            self.assertEqual((code, result), (1, None))
        flagless = cli("locate", self.out, IP)
        self.assertEqual(flagless[0], 0)
        self.assertNotIn("fdb_vrf_observed", flagless[1])
        for device in DEVICES:
            code, detail, _ = cli("locate", self.out, IP, "--scope-device", device, "--scope-vlan", 381)
            self.assertEqual((code, detail["status"]), (2, "unsupported"))
