"""Strict EOS bundle spelling checks on synthetic, independently selected rows."""

import json
import unittest
from unittest.mock import patch

from relaymap.eos_endpoint_audit import audit_eos_arp_mac
from relaymap.eos_port_receipt import eos_port_receipt
from tests.test_eos_endpoint_audit import _A, _B, _D1, _D2, _arp, _mac, _native


class EosPortReceipt(unittest.TestCase):
    def held(self, arp, fdb, reason="unsupported_label_pair"):
        result = eos_port_receipt(arp, fdb)
        self.assertEqual(result, {"status": "unqualified", "reason": reason, "source_class": None})
        self.assertNotIn("private-canary", json.dumps(result))

    def test_literal_decimal_id_boundaries_and_mismatch(self):
        for number in ("1", "5", "47", "2000", "2001", "4001", "999999"):
            receipt = eos_port_receipt("Port-Channel" + number, "Po" + number)
            self.assertEqual(receipt, {
                "status": "qualified", "reason": None, "source_class": "arista_atd_port_channel",
            })
            self.assertEqual(receipt, json.loads(json.dumps(receipt)))
            self.held("Port-Channel" + number, "Po21", "label_number_mismatch")

    def test_never_trim_parse_prefixes_or_fold_aliases(self):
        for tail in ("", "0", "01", "1000000", "5/1", "5.1", "5,Po6", "5-6", "5(MLAG)",
                     "-5", "+5", " 5", "5 ", "5\n", "5\r", "5\t", "５", "٥", "5\u200b"):
            self.held("Port-Channel" + tail, "Po" + tail)
            self.held("Port-Channel5", "Po" + tail)
            self.held("Port-Channel" + tail, "Po5")
        for arp, fdb in (
            ("Po5", "Port-Channel5"), ("Po5", "Po5"), ("Port-Channel5", "Port-Channel5"),
            ("port-channel5", "Po5"), ("Port-channel5", "Po5"), ("Port-Channel5", "PO5"),
            ("PortChannel5", "Po5"), ("Port-Channel 5", "Po5"), ("Port-Channel5", "Po5,Po6"),
            ("Ethernet5", "Po5"), ("Port-Channel5", "Et5"), ("Vxlan5", "Vx5"),
            ("Vlan112, Port-Channel5", "Po5"), ("Management5", "Ma5"), ("MLAG5", "Po5"),
            ("private-canary", "Po5"), ("Port-Channel5", "private-canary"),
        ):
            self.held(arp, fdb)

    def test_no_ethernet_analogy_without_paired_display_evidence(self):
        for number in ("1", "33", "16/2"):
            self.held("Ethernet" + number, "Et" + number, "unverified_ethernet_pair")
        self.held("Ethernet2", "Et3", "unverified_ethernet_pair")
        self.held("Ethernet16/2/1", "Et16/2/1")
        self.held("Ethernet016/2", "Et016/2")

    def test_no_inference_or_implicit_conversion_from_nonliteral_values(self):
        for value in (None, True, 5, b"Po5", ["Po5"], {"interface": "Po5"}):
            self.held("Port-Channel5", value)
            self.held(value, "Po5")

    def test_label_only_receipt_on_existing_verified_native_witness_shapes(self):
        arp = _arp(_A, _B)
        mac = _mac(_D2, _D1)
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            audit = audit_eos_arp_mac(arp, mac, _native("arp", arp), _native("mac", mac),
                                      arp_indices=(1, 2), mac_indices=(1, 2))
        self.assertEqual(audit["status"], "qualified")
        ethernet_arp, bundle_arp = audit["arp"]["witnesses"]
        bundle_mac, ethernet_mac = audit["mac"]["witnesses"]
        for left, right in ((bundle_arp, bundle_mac), (ethernet_arp, ethernet_mac)):
            self.assertEqual((left["vlan"], left["mac"]), (right["vlan"], right["mac"]))
            self.assertTrue(left["endpoint_eligible"] and right["endpoint_eligible"])
        saved = json.dumps(audit, sort_keys=True)
        receipt = eos_port_receipt(bundle_arp["displayed_l2_interface"], bundle_mac["port"])
        self.assertEqual(receipt["status"], "qualified")
        self.held(ethernet_arp["displayed_l2_interface"], ethernet_mac["port"], "unverified_ethernet_pair")
        self.held(bundle_arp["displayed_l2_interface"], ethernet_mac["port"])
        self.assertEqual(json.dumps(audit, sort_keys=True), saved)
