"""Closed, read-only question selectors for one saved command receipt."""

from copy import deepcopy
import unittest
from unittest.mock import patch

from relaymap.engine import digest, encode
from relaymap.review_request import validate_review_request
from relaymap.saved_command_receipt import MAX_NATIVE_ROW


_LEGACY_NORMALIZED_SHA256 = "839d3014a1f669c18d0600dc641535d1a685cea626dee60e8a6c60156d07a972"
_DEFAULT = {"id": "reader", "kind": "command_receipt", "device": "Lab-A", "dataset": "arp"}


def _request(*questions):
    return {"schema": 1, "questions": list(questions)}


def _legacy():
    port_vlan = {"device": "Lab-A", "port": "Gi1/0/7", "switchport": "Gi1/0/7",
                 "vlan": 10, "dataset": "stp.10"}
    endpoint = {"device": "Lab-A", "address": "198.51.100.82", "vlan": 10}
    peer = {"source": "Lab-A", "target": "Lab-B"}
    question = [
        {"kind": "facts", "device": "Lab-A", "table": "addresses"},
        {"kind": "endpoint", **endpoint},
        {"kind": "vendor_endpoint", **endpoint, "vrf": "Site.Blue"},
        {"kind": "vendor_endpoint", **endpoint, "vrf": "Site.Blue", "allow_port_channel_labels": False},
        {"kind": "adjacency", **peer},
        {"kind": "lldp_pair", **peer},
        {"kind": "cdp_pair", **peer},
        {"kind": "vlan_chain", **peer, "vlan": 10},
        {"kind": "acl_reference", "device": "Lab-A", "interface": "GigabitEthernet1/0/7",
         "direction": "inbound", "acl": "CHECK_IN"},
        {"kind": "bundle_members", "device": "Lab-A", "bundle": "Po11"},
        {"kind": "port_status", "device": "Lab-A", "port": "Gi1/0/7"},
        {"kind": "port_vlan", **port_vlan},
        {"kind": "port_vlan_compare", **port_vlan},
        {"kind": "rib", "device": "Lab-A", "destination": "198.51.100.82", "vrf": "@unnamed"},
        {"kind": "rib_pair", "source_device": "Lab-A", "source_ip": "192.0.2.7",
         "source_vrf": "@unnamed", "destination_device": "Lab-B", "destination_ip": "198.51.100.82",
         "destination_vrf": "default"},
        {"kind": "fib_path", "source": "Lab-A", "destination": "198.51.100.82", "vrf": "@unnamed",
         "selections": {"Lab-A": "fib"}},
        {"kind": "feature_plan", "device": "Lab-A", "goal": "endpoint"},
        {"kind": "changes"},
    ]
    return _request(*({"id": f"legacy-{i}", **q} for i, q in enumerate(question)))


class CommandReceiptRequestTests(unittest.TestCase):
    def test_closed_exact_selection_and_absent_or_null_ordinal(self):
        plain = _request(dict(_DEFAULT))
        before = deepcopy(plain)
        selected = validate_review_request(plain)
        self.assertEqual(selected, _request({**_DEFAULT, "native_row": None}))
        self.assertEqual(encode(selected),
                         encode(validate_review_request(_request({**_DEFAULT, "native_row": None}))))
        self.assertEqual(plain, before)
        self.assertIsNot(selected["questions"][0], plain["questions"][0])
        self.assertNotIn("native_row", plain["questions"][0])

    def test_nominal_bounds_and_unexamined_exact_dataset_labels(self):
        tests = (("arp", 1), ("mac", MAX_NATIVE_ROW), ("routes.Site.Blue", None),
                 ("stp.10", 12), ("unknown_reviewed_key", None), ("ports", 2))
        with (patch("socket.socket", side_effect=AssertionError("no live I/O")),
              patch("relaymap.operation_sources.catalog", side_effect=AssertionError("no catalog load")),
              patch("relaymap.engine.verify", side_effect=AssertionError("no snapshot open"))):
            for dataset, native_row in tests:
                with self.subTest(dataset=dataset, native_row=native_row):
                    question = {**_DEFAULT, "device": "Lab-A.case",
                                "dataset": dataset, "native_row": native_row}
                    self.assertEqual(validate_review_request(_request(question)), _request(question))

    def test_commands_paths_and_disguised_aliases_are_not_labels(self):
        for invalid in (
            "", "ARP", "arp ", " arp", "show ip arp", "arp;show version", "arp\n",
            "arp\u2028", "arp/../raw", "arp\\raw", "https://example.test/arp",
            "../arp", "routes..BLUE", "routes.", "arp%2fraw", "arp\x00", "árp",
            "x" * 97, ["arp"], {"key": "arp"}, 2, None,
        ):
            with self.subTest(dataset=invalid), self.assertRaises(ValueError):
                validate_review_request(_request({**_DEFAULT, "dataset": invalid}))
        for name in ("../Lab-A", "Lab-A.", "Lab-A/Port", "Lab-A\n", "nUL.tsv", "Laβ-a"):
            with self.subTest(device=name), self.assertRaises(ValueError):
                validate_review_request(_request({**_DEFAULT, "device": name}))

    def test_ordinal_type_and_closed_fields(self):
        for bad in (True, False, 0, -1, MAX_NATIVE_ROW + 1, "1", 1.0, [], {}):
            with self.subTest(native_row=bad), self.assertRaises(ValueError):
                validate_review_request(_request({**_DEFAULT, "native_row": bad}))
        for field in ("raw", "path", "command", "profile", "scope", "offset",
                      "limit", "baseline", "snapshot_sha256", "ordinal", "captured_at"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_review_request(_request({**_DEFAULT, field: None}))
        for missing in ("id", "kind", "device", "dataset"):
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                validate_review_request(_request({k: v for k, v in _DEFAULT.items() if k != missing}))

    def test_legacy_all_kinds_bytes_stay_same_in_mixed_order(self):
        plan = _legacy()
        normalized = validate_review_request(plan)
        self.assertEqual(digest(encode(normalized)), _LEGACY_NORMALIZED_SHA256)
        mixed = deepcopy(plan)
        mixed["questions"].insert(7, _DEFAULT)
        result = validate_review_request(mixed)
        command = result["questions"].pop(7)
        self.assertEqual(command, {**_DEFAULT, "native_row": None})
        self.assertEqual(encode(result), encode(normalized))

    def test_unchanged_schema_and_question_limits(self):
        questions = [{**_DEFAULT, "id": f"reader-{i}"} for i in range(24)]
        self.assertEqual(len(validate_review_request(_request(*questions))["questions"]), 24)
        for bad in (_request(), _request(*questions, _DEFAULT), _request(_DEFAULT, _DEFAULT),
                    {**_request(_DEFAULT), "schema": 2},
                    {**_request(_DEFAULT), "schema": True},
                    {**_request(_DEFAULT), "url": "https://example.test/"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_review_request(bad)


if __name__ == "__main__":
    unittest.main()
