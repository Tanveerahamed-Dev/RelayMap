"""Two-way RIB evidence stays independent from forwarding or endpoint identity."""

import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap.engine import Files, digest, encode, run, verify
from relaymap.inventory import inventory
from relaymap.route_evidence import explain_route_evidence
from relaymap.route_pair_evidence import explain_route_pair

from tests.test_route_evidence import cli


LEFT, RIGHT, TRANSIT = "lab-left", "lab-right", "lab-transit"
SOURCE, DESTINATION = "198.51.100.42", "203.0.113.42"
HEAD = "Gateway of last resort is not set\n\n"
INTERFACES = "Interface                  IP-Address      OK? Method Status                Protocol\n"
ROUTES = {
    LEFT: (
        "C      198.51.100.0/24 is directly connected, GigabitEthernet0/1",
        "S      203.0.113.0/24 [1/0] via 192.0.2.12",
    ),
    RIGHT: (
        "C      203.0.113.0/24 is directly connected, GigabitEthernet0/1",
        "S      198.51.100.0/24 [1/0] via 192.0.2.13",
    ),
    TRANSIT: ("S      198.51.100.0/24 [1/0] via 192.0.2.11",),
}
FLEET = inventory({"devices": [
    {"name": name, "host": f"192.0.2.{101 + i}", "platform": "cisco_ios",
     "datasets": ["interfaces", "routes"]}
    for i, name in enumerate(ROUTES)
]})


def fixture(root, overrides=None):
    overrides = overrides or {}
    for i, (name, rows) in enumerate(ROUTES.items()):
        folder = root / name
        folder.mkdir(parents=True)
        (folder / "interfaces.txt").write_text(
            INTERFACES + f"GigabitEthernet0/0        192.0.2.{11 + i}       YES manual up                    up\n",
            encoding="ascii",
        )
        rows = overrides.get(name, rows)
        if rows is not None:
            (folder / "routes.txt").write_text(HEAD + "\n".join(rows) + "\n", encoding="ascii")
    return root


def pair(snapshot, **opts):
    return explain_route_pair(
        snapshot, opts.pop("source", LEFT), opts.pop("source_ip", SOURCE),
        opts.pop("destination", RIGHT), opts.pop("destination_ip", DESTINATION),
        source_vrf=opts.pop("source_vrf", "@unnamed"),
        destination_vrf=opts.pop("destination_vrf", "@unnamed"), **opts,
    )


class RoutePairEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = tempfile.TemporaryDirectory()
        cls.addClassCleanup(root.cleanup)
        cls.root = Path(root.name)
        responses = fixture(cls.root / "base-files")
        replacements = {
            "missing-return": {TRANSIT: None},
            "wrong-terminal": {RIGHT: (ROUTES[RIGHT][0],
                                        "C      198.51.100.0/24 is directly connected, GigabitEthernet0/2")},
            "competing": {
                LEFT: (*ROUTES[LEFT], "       [1/0] via 192.0.2.13"),
                TRANSIT: (*ROUTES[TRANSIT],
                          "C      203.0.113.0/24 is directly connected, GigabitEthernet0/1"),
            },
        }
        cls.snapshots = {}
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            run(FLEET, Files(responses), cls.root / "original")
            cls.snapshots["original"] = verify(cls.root / "original")
            for label, changes in replacements.items():
                inputs = fixture(cls.root / (label + "-files"), changes)
                run(FLEET, Files(inputs), cls.root / label)
                cls.snapshots[label] = verify(cls.root / label)
            run(FLEET, Files(responses), cls.root / "stale-return",
                refresh=cls.root / "original", selected=[LEFT, RIGHT])
            cls.snapshots["stale-return"] = verify(cls.root / "stale-return")

    def test_asymmetric_paths_qualify_only_the_saved_rib_evidence(self):
        snap = self.snapshots["original"]
        out = pair(snap)
        self.assertEqual(out["status"], "recorded_rib_pair")
        self.assertEqual(out["source"], {"device": LEFT, "ip": SOURCE, "vrf": "@unnamed"})
        self.assertEqual(out["destination"], {"device": RIGHT, "ip": DESTINATION, "vrf": "@unnamed"})
        self.assertEqual(out["evidence_gaps"], [])
        for direction, expected, dest in (
            ("forward", [LEFT, RIGHT], DESTINATION),
            ("return", [RIGHT, TRANSIT, LEFT], SOURCE),
        ):
            view = out[direction]
            self.assertEqual(view["pair_status"], "recorded_rib_direction")
            self.assertEqual(view["observed_terminals"],
                             [{"device": expected[-1], "vrf": "@unnamed", "stop": "connected_route"}])
            (branch,) = view["branches"]
            self.assertEqual([s["device"] for s in branch["steps"]], expected)
            self.assertEqual(view["destination"], dest)
            self.assertEqual(view["vrf_requested"], "")
            self.assertTrue(all(step["route_receipt"]["origin_snapshot"] == snap["id"]
                                for step in branch["steps"]))
        self.assertTrue({"address_ownership", "scope_equivalence", "attachment", "policy",
                         "fib", "nat", "service", "reachability", "delivery"}
                        <= set(out["unestablished"]))

    def test_pair_operator_entrypoint_and_anchor_keep_directions_separate(self):
        folder = self.root / "original"
        common = ("route-pair", folder, LEFT, SOURCE, RIGHT, DESTINATION,
                  "--source-vrf", "@unnamed", "--destination-vrf", "@unnamed")
        anchor = digest(encode(self.snapshots["original"]))
        code, result, err = cli(*common, "--expected", anchor)
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(result["expected_digest_checked"])
        self.assertEqual(result["status"], "recorded_rib_pair")
        code, result, err = cli(*common, "--expected", anchor, "--max-hops", 2)
        self.assertEqual((code, err), (2, ""))
        self.assertEqual(result["forward"]["pair_status"], "recorded_rib_direction")
        self.assertEqual(result["return"]["pair_status"], "inconclusive")
        self.assertIn("return_hop_limit", result["evidence_gaps"])
        code, result, err = cli(*common, "--expected", "0" * 64)
        self.assertEqual((code, result), (1, None))
        self.assertIn("snapshot digest mismatch", err)

    def test_wrong_terminal_does_not_become_two_way_even_if_both_individual_results_qualify(self):
        out = pair(self.snapshots["wrong-terminal"])
        self.assertEqual(out["status"], "inconclusive")
        self.assertEqual(out["forward"]["pair_status"], "recorded_rib_direction")
        self.assertEqual(out["return"]["status"], "candidate")
        self.assertEqual(out["return"]["pair_status"], "inconclusive")
        self.assertEqual(out["return"]["observed_terminals"][0]["device"], RIGHT)
        self.assertIn("return_declared_terminal_device_not_reached", out["evidence_gaps"])

    def test_missing_or_stale_return_does_not_pollute_the_forward_disposition(self):
        for label, gap in (
            ("missing-return", "return_missing_capture"),
            ("stale-return", "return_same_run_receipts_not_established"),
        ):
            with self.subTest(label=label):
                out = pair(self.snapshots[label])
                self.assertEqual(out["status"], "inconclusive")
                self.assertEqual(out["forward"]["pair_status"], "recorded_rib_direction")
                self.assertEqual(out["return"]["pair_status"], "inconclusive")
                self.assertIn(gap, out["evidence_gaps"])

    def test_an_available_matching_branch_does_not_erase_an_alternate(self):
        out = pair(self.snapshots["competing"])
        self.assertEqual(out["status"], "inconclusive")
        self.assertIn("forward_single_rib_branch_required", out["evidence_gaps"])
        self.assertEqual({e["device"] for e in out["forward"]["observed_terminals"]}, {RIGHT, TRANSIT})
        self.assertEqual(out["return"]["pair_status"], "recorded_rib_direction")

    def test_explicit_scope_always_used_and_not_equated_to_another_scope(self):
        snap = self.snapshots["original"]
        exact = pair(snap, source_vrf="NOT-CAPTURED")
        self.assertEqual(exact["status"], "inconclusive")
        self.assertIn("forward_vrf_not_captured", exact["evidence_gaps"])
        self.assertIn("return_declared_terminal_scope_not_reached", exact["evidence_gaps"])

        def shifted(snapshot, source, destination, vrf, *, max_hops):
            captured = copy.deepcopy(explain_route_evidence(snapshot, source, destination, "",
                                                            max_hops=max_hops))
            captured["vrf_requested"] = vrf
            for step in captured["branches"][0]["steps"]:
                step["vrf"] = vrf
            return captured

        with patch("relaymap.route_pair_evidence.explain_route_evidence", side_effect=shifted):
            separate = pair(snap, source_vrf="BLUE", destination_vrf="RED")
        self.assertEqual(separate["status"], "inconclusive")
        self.assertIn("forward_declared_terminal_scope_not_reached", separate["evidence_gaps"])
        self.assertIn("return_declared_terminal_scope_not_reached", separate["evidence_gaps"])

    def test_a_terminal_label_does_not_mask_an_intermediate_scope_change(self):
        snap = self.snapshots["original"]

        def changed_origin(snapshot, source, destination, vrf, *, max_hops):
            captured = copy.deepcopy(explain_route_evidence(snapshot, source, destination,
                                                            vrf, max_hops=max_hops))
            if source == RIGHT:
                captured["branches"][0]["steps"][1]["vrf"] = "WRONG"
                captured["branches"][0]["steps"][1]["route_receipt"]["origin_snapshot"] = "0" * 32
            return captured

        with patch("relaymap.route_pair_evidence.explain_route_evidence", side_effect=changed_origin):
            out = pair(snap)
        self.assertEqual(out["return"]["observed_terminals"][0]["vrf"], "@unnamed")
        self.assertIn("return_route_scope_changed_or_unconfirmed", out["evidence_gaps"])
        self.assertIn("return_same_run_receipts_not_established", out["evidence_gaps"])

    def test_direction_must_echo_the_exact_query_and_qualify_its_branch(self):
        snap = self.snapshots["original"]

        def substituted(snapshot, source, destination, vrf, *, max_hops):
            trace = copy.deepcopy(explain_route_evidence(snapshot, source, destination,
                                                         vrf, max_hops=max_hops))
            if source == RIGHT:
                trace["destination"] = "198.51.100.254"
                trace["branches"][0]["evidence_status"] = "withheld"
            return trace

        with patch("relaymap.route_pair_evidence.explain_route_evidence", side_effect=substituted):
            out = pair(snap)
        self.assertEqual(out["status"], "inconclusive")
        self.assertIn("return_direction_query_mismatch", out["evidence_gaps"])
        self.assertIn("return_rib_branch_withheld", out["evidence_gaps"])

    def test_reject_implicit_or_malformed_inputs_and_keep_hop_limits(self):
        snap = self.snapshots["original"]
        for edit in (
            {"source_vrf": None}, {"source_vrf": ""}, {"destination_vrf": " @unnamed"},
            {"destination_vrf": "@auto"}, {"source": "not-listed"},
            {"source_ip": "0.0.0.0"}, {"destination_ip": "224.0.0.1"},
            {"destination_ip": "255.255.255.255"}, {"destination_ip": "2001:db8::1"},
            {"destination": LEFT, "destination_ip": SOURCE}, {"max_hops": True},
        ):
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                pair(snap, **edit)
        limited = pair(snap, max_hops=1)
        self.assertEqual(limited["status"], "inconclusive")
        self.assertIn("forward_hop_limit", limited["evidence_gaps"])
        self.assertIn("return_hop_limit", limited["evidence_gaps"])
