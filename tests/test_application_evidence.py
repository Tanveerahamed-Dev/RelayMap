"""Closed reviewed service identity and actual TEST-NET evidence controls."""
import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap.application_evidence import MAX_BINDINGS, explain_application_evidence
from relaymap.engine import Files, run, verify
from relaymap.route_pair_evidence import explain_route_pair
from tests.test_route_pair_evidence import DESTINATION, FLEET, LEFT, RIGHT, ROUTES, SOURCE, TRANSIT, fixture

_REVISION = "rev-Closed-2026.04"
_SOURCE = {"device": LEFT, "address": SOURCE, "vrf": "@unnamed"}
_BASE = {"workload": "bms-portal", "service": "https-ui", "protocol": "tcp", "port": 443,
         "device": RIGHT, "address": DESTINATION, "vrf": "@unnamed"}
_SAME_IP_SECONDARY = (
    {**_BASE, "workload": "guest-demo", "vrf": "Guest"},
    {**_BASE, "service": "metrics", "port": 8443},
    {**_BASE, "protocol": "udp"},
    {**_BASE, "port": 9443},
)


def _choice(row=_BASE, revision=_REVISION):
    return {"revision": revision, **{key: row[key] for key in ("workload", "service", "protocol", "port")}}


def _manifest(snapshot_id, *rows, **changes):
    return {"schema": 1, "snapshot": snapshot_id, "revision": _REVISION,
            "bindings": list(rows), **changes}


class ApplicationEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = tempfile.TemporaryDirectory()
        cls.addClassCleanup(root.cleanup)
        zone = Path(root.name)
        with patch("socket.socket", side_effect=AssertionError("offline source only")):
            replies = fixture(zone / "replies")
            run(FLEET, Files(replies), zone / "original")
            cls.current = verify(zone / "original")
            run(FLEET, Files(replies), zone / "retained", refresh=zone / "original", selected=[LEFT, RIGHT])
            cls.retained = verify(zone / "retained")
            wrong = fixture(zone / "wrong", {RIGHT: (ROUTES[RIGHT][0],
                           "C      198.51.100.0/24 is directly connected, GigabitEthernet0/3")})
            run(FLEET, Files(wrong), zone / "wrong-terminal")
            cls.wrong_terminal = verify(zone / "wrong-terminal")
        cls.manifest = _manifest(cls.current["id"], _BASE, *_SAME_IP_SECONDARY)

    def _run(self, *, snapshot=None, manifest=None, selection=None, source=None, **options):
        return explain_application_evidence(
            self.current if snapshot is None else snapshot,
            self.manifest if manifest is None else manifest,
            _choice() if selection is None else selection,
            _SOURCE if source is None else source, **options,
        )

    def _held_without_lookup(self, reason, **options):
        with patch("relaymap.application_evidence.explain_route_pair",
                   side_effect=AssertionError("must not evaluate a routing query")) as trace:
            answer = self._run(**options)
        trace.assert_not_called()
        self.assertEqual(answer["status"], "inconclusive")
        self.assertEqual(answer["reason"], reason)
        self.assertIsNone(answer["routing"])
        self.assertIn(reason, answer["evidence_gaps"])
        return answer

    def test_exact_same_snapshot_application_receipt_and_original_asymmetric_route_pair(self):
        before = copy.deepcopy(self.manifest)
        answer = self._run()
        self.assertEqual(self.manifest, before)
        self.assertEqual((answer["schema_version"], answer["kind"], answer["status"]), (
            1, "application_evidence", "recorded_service_rib_pair"))
        self.assertEqual(answer["reason"], "declared_service_anchors_recorded")
        self.assertEqual(answer["snapshot"], self.current["id"])
        self.assertEqual(answer["source"], _SOURCE)
        self.assertEqual(answer["selection"], _choice())
        self.assertEqual(answer["identity"], {"status": "declared_binding_selected", "reason": None,
                                              "binding": _BASE, "row_number": 1})
        self.assertNotIn("guest-demo", repr(answer))
        self.assertEqual(answer["evidence_gaps"], [])
        self.assertFalse(answer["routing_uses_service_fields"])
        for lookup, expected in (("forward", [LEFT, RIGHT]), ("return", [RIGHT, TRANSIT, LEFT])):
            direction = answer["routing"][lookup]
            self.assertEqual(direction["pair_status"], "recorded_rib_direction")
            self.assertEqual([step["device"] for step in direction["branches"][0]["steps"]], expected)
        self.assertEqual(answer["routing"], explain_route_pair(
            self.current, LEFT, SOURCE, RIGHT, DESTINATION, source_vrf="@unnamed", destination_vrf="@unnamed"))
        for label in ("workload_address_ownership", "service_deployment", "service_health", "physical_attachment",
                      "routing_scope_equivalence", "fib", "acl_attachment", "policy_enforcement", "nat",
                      "return_packet", "traceroute", "latency", "reachability", "delivery"):
            self.assertIn(label, answer["unestablished"])

    def test_same_ip_never_overrides_exact_service_or_scope_selection(self):
        reference = self._run()
        for slot, other in enumerate(_SAME_IP_SECONDARY, 2):
            if other["vrf"] != "@unnamed":
                result = self._held_without_lookup("cross_scope_routing_unmodeled", selection=_choice(other))
            else:
                result = self._run(selection=_choice(other))
                self.assertEqual(result["status"], "recorded_service_rib_pair")
                self.assertEqual(result["routing"], reference["routing"])
                self.assertFalse(result["routing_uses_service_fields"])
            self.assertEqual(result["identity"]["binding"], other)
            self.assertEqual(result["identity"]["row_number"], slot)
        for updates in ({"workload": "bms"}, {"service": "https"}, {"workload": "BMS-portal"},
                        {"service": "HTTPS-UI"}, {"port": 11043}):
            result = self._held_without_lookup("service_not_declared", selection={**_choice(), **updates})
            self.assertEqual(result["identity"]["status"], "inconclusive")
            self.assertIsNone(result["identity"]["binding"])

    def test_case_and_duplicate_identity_collisions_hold_the_whole_revision(self):
        target = {**_BASE, "workload": "distinct-target"}
        duplicate = {**_BASE}
        changed_anchor = {**_BASE, "address": "203.0.113.88", "vrf": "Other"}
        for invalid, reason in (
            (duplicate, "duplicate_binding"),
            (changed_anchor, "conflicting_binding"),
            ({**_BASE, "workload": "BMS-Portal", "service": "status"}, "case_conflicting_workload_identifier"),
            ({**_BASE, "service": "HTTPS-UI", "port": 444}, "case_conflicting_service_identifier"),
        ):
            for rows in ((_BASE, target, invalid), (invalid, target, _BASE)):
                with self.subTest(reason=reason, rows=rows):
                    result = self._held_without_lookup("manifest_identity_conflict",
                        manifest=_manifest(self.current["id"], *rows), selection=_choice(target))
                    self.assertIn(reason, result["evidence_gaps"])
                    self.assertEqual(result["identity"]["status"], "not_attempted")

    def test_exact_pin_scope_and_device_stops_do_not_call_route_layer(self):
        for revision in ("rev-closed-2026.04", "rev-updated"):
            invalid = self._held_without_lookup("revision_mismatch", selection=_choice(revision=revision))
            self.assertIsNone(invalid["identity"]["binding"])
        self._held_without_lookup("manifest_snapshot_mismatch",
                                  manifest=_manifest("0" * 32, _BASE))
        self._held_without_lookup("binding_device_not_in_snapshot",
                                  manifest=_manifest(self.current["id"], _BASE, {**_BASE, "port": 445,
                                                                                 "device": RIGHT.upper()}))
        source = self._held_without_lookup("source_device_not_in_snapshot", source={**_SOURCE, "device": LEFT.upper()})
        self.assertEqual(source["identity"]["status"], "declared_binding_selected")
        self._held_without_lookup("cross_scope_routing_unmodeled", source={**_SOURCE, "vrf": "default"})
        self._held_without_lookup("cross_scope_routing_unmodeled",
            manifest=_manifest(self.current["id"], {**_BASE, "vrf": "testscope"}),
            source={**_SOURCE, "vrf": "Testscope"})
        self._held_without_lookup("distinct_source_and_service_addresses_required",
                                  source={**_SOURCE, "address": DESTINATION})
        self._held_without_lookup("not_direct_schema3", snapshot={**self.current, "provider": "apic"})
        self._held_without_lookup("not_direct_schema3", snapshot={**self.current, "schema": 2})
        self._held_without_lookup("recovered_snapshot_not_current", snapshot={**self.current, "source": "recovery"})
        ambiguous_devices = copy.deepcopy(self.current)
        ambiguous_devices["devices"].append({**ambiguous_devices["devices"][0], "name": LEFT.upper()})
        self._held_without_lookup("snapshot_device_identity_conflict", snapshot=ambiguous_devices)

    def test_scope_on_both_ends_and_same_ip_different_named_scope_do_not_infer_equivalence(self):
        named = {**_BASE, "vrf": "Guest"}
        answer = self._run(manifest=_manifest(self.current["id"], named), source={**_SOURCE, "vrf": "Guest"})
        self.assertEqual(answer["status"], "inconclusive")
        self.assertEqual(answer["identity"]["status"], "declared_binding_selected")
        self.assertEqual(answer["routing"]["forward"]["vrf_requested"], "Guest")
        self.assertEqual(answer["routing"]["return"]["vrf_requested"], "Guest")
        self.assertIn("forward_vrf_not_captured", answer["evidence_gaps"])
        self.assertIn("routing_scope_equivalence", answer["unestablished"])

    def test_held_return_and_wrong_terminal_do_not_erase_recorded_forward_or_identity(self):
        for saved, issue in (
            (self.retained, "return_same_run_receipts_not_established"),
            (self.wrong_terminal, "return_declared_terminal_device_not_reached"),
        ):
            with self.subTest(issue=issue):
                answer = self._run(snapshot=saved, manifest=_manifest(saved["id"], _BASE))
                self.assertEqual(answer["status"], "inconclusive")
                self.assertEqual(answer["reason"], "route_pair_inconclusive")
                self.assertEqual(answer["identity"]["status"], "declared_binding_selected")
                self.assertEqual(answer["routing"]["forward"]["pair_status"], "recorded_rib_direction")
                self.assertEqual(answer["routing"]["return"]["pair_status"], "inconclusive")
                self.assertIn(issue, answer["evidence_gaps"])
        short = self._run(max_hops=2)
        self.assertEqual(short["status"], "inconclusive")
        self.assertIn("return_hop_limit", short["evidence_gaps"])

    def test_route_echo_substitutions_cannot_be_laundered_through_service_selection(self):
        route = self._run()["routing"]
        for parent, key, changed in (
            ((), "snapshot", "0" * 32),
            ((), "snapshot_source", "recovery"),
            (("source",), "ip", "198.51.100.99"),
            (("destination",), "device", TRANSIT),
            (("forward", "declared_terminal"), "ip", "203.0.113.99"),
            (("forward",), "vrf_requested", None),
            (("return",), "destination", "198.51.100.99"),
            (("return",), "snapshot", "0" * 32),
        ):
            with self.subTest(parent=parent, key=key):
                broken = copy.deepcopy(route)
                group = broken
                for part in parent:
                    group = group[part]
                group[key] = changed
                with patch("relaymap.application_evidence.explain_route_pair", return_value=broken):
                    held = self._run()
                self.assertEqual(held["status"], "inconclusive")
                self.assertEqual(held["reason"], "route_pair_binding_mismatch")
                self.assertIsNone(held["routing"])
        withheld = copy.deepcopy(route)
        withheld["return"]["pair_status"] = "inconclusive"
        withheld["return"]["pair_gaps"] = ["local_evidence_withheld"]
        with patch("relaymap.application_evidence.explain_route_pair", return_value=withheld):
            result = self._run()
        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(result["routing"]["return"]["pair_gaps"], ["local_evidence_withheld"])
        self.assertIn("return_local_evidence_withheld", result["evidence_gaps"])

    def test_manifest_digest_covers_order_and_ordinal_not_json_spacing_or_field_order(self):
        expected = hashlib.sha256(json.dumps(self.manifest, sort_keys=True, ensure_ascii=True, allow_nan=False,
                                               separators=(",", ":")).encode("ascii")).hexdigest()
        self.assertEqual(self._run()["manifest"]["canonical_sha256"], expected)
        reordered_keys = {key: self.manifest[key] for key in reversed(self.manifest)}
        self.assertEqual(self._run(manifest=reordered_keys)["manifest"]["canonical_sha256"], expected)
        reordered_rows = {**self.manifest, "bindings": list(reversed(self.manifest["bindings"]))}
        receipt = self._run(manifest=reordered_rows)
        self.assertEqual(receipt["routing"], self._run()["routing"])
        self.assertEqual(receipt["identity"]["row_number"], len(reordered_rows["bindings"]))
        self.assertNotEqual(receipt["manifest"]["canonical_sha256"], expected)
        max_rows = _manifest(self.current["id"], *({**_BASE, "port": p} for p in range(1, MAX_BINDINGS + 1)))
        chosen = self._run(manifest=max_rows, selection={**_choice(), "port": MAX_BINDINGS})
        self.assertEqual(chosen["identity"]["row_number"], MAX_BINDINGS)

    def test_strict_inputs_and_read_only_call_path(self):
        for row in (
            {**_BASE, "bindings": []}, {**_BASE, "address": "203.0.113.42/32"},
            {**_BASE, "address": "127.0.0.1"}, {**_BASE, "address": "0.0.0.42"},
            {**_BASE, "address": "224.0.0.2"}, {**_BASE, "address": "256.0.0.2"},
            {**_BASE, "address": "2001:db8::99"}, {**_BASE, "address": "203.0.113.042"},
            {**_BASE, "port": True}, {**_BASE, "port": 0}, {**_BASE, "port": 65536},
            {**_BASE, "port": "443"}, {**_BASE, "protocol": "TCP"}, {**_BASE, "protocol": "icmp"},
            {**_BASE, "vrf": ""}, {**_BASE, "vrf": None}, {**_BASE, "workload": "bms portal"},
            {**_BASE, "service": "https<script>"}, {**_BASE, "device": "../route"},
        ):
            with self.subTest(row=row), self.assertRaises(ValueError):
                self._run(manifest=_manifest(self.current["id"], row))
        for invalid in (
            {**self.manifest, "schema": True}, {**self.manifest, "schema": 2},
            {**self.manifest, "snapshot": "x" * 32}, {**self.manifest, "revision": "next rev"},
            {**self.manifest, "bindings": []}, {**self.manifest, "bindings": [_BASE] * (MAX_BINDINGS + 1)},
            {**self.manifest, "default_service": "https"},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self._run(manifest=invalid)
        for invalid in ({**_choice(), "address": DESTINATION}, {**_choice(), "device": RIGHT},
                        {"address": DESTINATION}, {**_choice(), "vrf": "Guest"}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self._run(selection=invalid)
        with self.assertRaises(ValueError):
            self._run(source={"device": LEFT, "address": SOURCE})
        for max_hops in (0, 65, True, "3"):
            with self.subTest(max_hops=max_hops), self.assertRaises(ValueError):
                self._run(max_hops=max_hops)
        with (patch("socket.socket", side_effect=AssertionError("socket")),
              patch("subprocess.Popen", side_effect=AssertionError("process")),
              patch("builtins.open", side_effect=AssertionError("file"))):
            self.assertEqual(self._run()["status"], "recorded_service_rib_pair")


if __name__ == "__main__":
    unittest.main()
