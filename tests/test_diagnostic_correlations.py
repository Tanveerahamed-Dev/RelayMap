"""Three independent matches across one exact offline diagnostic selection."""

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.diagnostic_correlations import correlate_saved_diagnostic
from relaymap.engine import Files, digest, run, verify
from relaymap.forwarding_path_evidence import corroborate_forwarding_path
from relaymap.forwarding_path_review import explain_forwarding_path
from relaymap.inventory import inventory
from relaymap.lldp_port_review import explain_saved_lldp_pair
from relaymap.port_vlan_review import explain_saved_port_vlan
from relaymap.route_pair_evidence import explain_route_pair


_EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
_SOURCE, _TARGET = "fabric-a", "fabric-b"
_PORT, _PEER_PORT = "Eth1/2", "Eth1/1"
_IP, _DST = "203.0.113.42", "198.51.100.74"
_FIB_SELECTION = {_SOURCE: "fib", _TARGET: "fib"}
_PORT_SELECTION = {"device": _SOURCE, "port": _PORT, "switchport": "Ethernet1/2",
                   "vlan": 10, "dataset": "stp.10"}
_HOP_LIMIT = 8
_SELECTION = {
    "flow": {"source": {"device": _SOURCE, "ip": _IP, "vrf": "default"},
             "destination": {"device": _TARGET, "ip": _DST, "vrf": "default"},
             "protocol": "tcp", "source_port": 49123, "destination_port": 443},
    "max_hops": _HOP_LIMIT, "forward_fib": _FIB_SELECTION,
    "adjacency": {"source": _SOURCE, "target": _TARGET}, "port": _PORT_SELECTION, "acl": None,
}
_KINDS = ["forward_rib_fib", "forward_path_lldp", "forward_egress_port"]
_POS = "matched_recorded_observations"
_HELD = "inconclusive"


def _capture(folder, label, *, egress=_PORT, owner=_PEER_PORT, omit_detail=False):
    raw = folder / f"{label} source"
    packaged = _EXAMPLES / "forwarding/path/responses"
    port_source = _EXAMPLES / "switching/per-vlan/responses/leaf-02"
    detail_header = (_EXAMPLES / "demo/responses/core-01/lldp.txt").read_bytes().split(b"\n\n", 1)[0]
    devices = []
    for i, name in enumerate((_SOURCE, _TARGET)):
        source = raw / name
        source.mkdir(parents=True)
        data = {p.stem: p.read_bytes() for p in (packaged / name).glob("*.txt")}
        if i == 0:
            data["routes"] = data["routes"].replace(b"Vlan10", egress.encode("ascii"))
            data["fib"] = data["fib"].replace(b"Vlan10", egress.encode("ascii"))
            local, peer, remote = _PORT, _TARGET, _PEER_PORT
        else:
            data["interfaces"] = data["interfaces"].replace(b"Vlan10", owner.encode("ascii"), 1)
            local, peer, remote = _PEER_PORT, _SOURCE, _PORT
        target_index = 2 if i == 0 else 1
        data["lldp"] = detail_header + b"\n\n" + (
            f"Chassis id: 0200.0045.000{target_index}\n"
            f"Port id: {remote}\n"
            f"Local Port id: {local}\n"
            f"Port Description: Fictional-Local-Lab-Link\n"
            f"System Name: {peer}\n"
            "Time remaining: 89 seconds\n"
            "System Capabilities: B, R\nEnabled Capabilities: B, R\n"
            f"Management Address: 192.0.2.{80 + target_index}\n"
            "Vlan ID: 10\n\nTotal entries displayed: 1\n"
        ).encode("ascii")
        for key in ("ports", "switchports", "vlans", "stp.10"):
            data[key] = (port_source / (key + ".txt")).read_bytes()
        for key, body in data.items():
            if key == "lldp" and i == 1 and omit_detail:
                continue
            (source / (key + ".txt")).write_bytes(body)
        devices.append({"name": name, "host": f"192.0.2.{81 + i}", "platform": "cisco_nxos", "datasets": list(data)})
    output = folder / f"{label} sealed"
    run(inventory({"devices": devices}), Files(raw), output)
    snapshot = verify(output, expected=digest((output / "snapshot.json").read_bytes()))
    return raw, output, snapshot


def _views(capture):
    _, root, snap = capture
    return {
        "routing": explain_route_pair(snap, _SOURCE, _IP, _TARGET, _DST, source_vrf="default",
                                      destination_vrf="default", max_hops=_HOP_LIMIT),
        "fib": explain_forwarding_path(root, snap, _SOURCE, _DST, vrf="default", selections=_FIB_SELECTION,
                                       max_hops=_HOP_LIMIT),
        "lldp": explain_saved_lldp_pair(root, snap, _SOURCE, _TARGET),
        "port": explain_saved_port_vlan(root, snap, **_PORT_SELECTION),
    }


class DiagnosticCorrelationTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("saved evidence only")))
        cls.enterClassContext(patch("subprocess.Popen", side_effect=AssertionError("saved evidence only")))
        cls.root = Path(cls.enterClassContext(TemporaryDirectory()))
        cls.capture = _capture(cls.root, "exact physical labels")
        cls.views = _views(cls.capture)
        cls.run_id = cls.capture[2]["id"]

    def match(self, *, selection=None, changed=None, capture=None):
        selected = _SELECTION if selection is None else selection
        saved = self.capture if capture is None else capture
        views = self.views if capture is None else _views(saved)
        return correlate_saved_diagnostic(saved[2]["id"], selected, **{**views, **(changed or {})})

    def test_actual_saved_all_three_matches_return_held_and_distinct_receipts(self):
        answer = self.match()
        self.assertEqual([row["kind"] for row in answer], _KINDS)
        self.assertEqual([row["status"] for row in answer], [_POS, _POS, _POS], answer)
        self.assertTrue(all(row["reason"] is None for row in answer))
        self.assertEqual([len(result["receipts"]) for result in answer], [5, 4, 4])
        self.assertEqual(self.views["routing"]["status"], _HELD)
        self.assertEqual(self.views["routing"]["return"]["pair_status"], _HELD)
        self.assertEqual(self.views["routing"]["forward"]["pair_status"], "recorded_rib_direction")
        self.assertEqual(self.views["port"]["printed_fields"]["vlan_membership"], "listed")
        self.assertEqual(self.views["port"]["printed_fields"]["stp_state"], "BLK")
        self.assertEqual([(ref["role"], ref["device"], ref["row"]) for ref in answer[0]["receipts"]],
                         [("rib", _SOURCE, 2), ("fib", _SOURCE, 1), ("next_hop_owner", _TARGET, 1),
                          ("rib", _TARGET, 1), ("fib", _TARGET, 2)])
        self.assertEqual([ref["raw_lines"] for ref in answer[1]["receipts"]], [[], [], [8, 7], [8, 7]])
        self.assertEqual([ref["raw_lines"] for ref in answer[2]["receipts"]], [[], [5], [9, 12, 15], [12, 1]])
        for item in answer:
            for ref in item["receipts"]:
                dataset = self.capture[0] / ref["device"] / (ref["dataset"] + ".txt")
                self.assertEqual((ref["origin_snapshot"], ref["sha256"]), (self.run_id, digest(dataset.read_bytes())))
                self.assertEqual(set(ref), {"role", "hop", "device", "dataset", "row", "sha256",
                                            "origin_snapshot", "raw_lines"})
                self.assertNotIn("conclusion", item)
        self.assertEqual(answer, self.match())

    def test_absent_optional_views_and_no_default_join(self):
        output = self.match(selection={**_SELECTION, "forward_fib": None, "adjacency": None, "port": None})
        self.assertEqual(output, [{"kind": key, "status": "not_selected", "reason": None, "receipts": []}
                                  for key in _KINDS])
        output = self.match(changed={"fib": None, "lldp": None, "port": None})
        self.assertEqual([row["reason"] for row in output],
                         ["strict_fib_view_unavailable", "detailed_lldp_view_unavailable", "saved_port_vlan_view_unavailable"])
        self.assertTrue(all(item["status"] == _HELD and item["receipts"] == [] for item in output))
        no_routing = self.match(changed={"routing": None})
        self.assertEqual({row["reason"] for row in no_routing}, {"route_pair_unavailable"})

    def test_same_raw_bytes_in_another_verified_run_never_borrow_receipts(self):
        other = _capture(self.root, "new exact run with same bytes")
        old, new = (c[2]["id"] for c in (self.capture, other))
        self.assertNotEqual(old, new)
        views = _views(other)
        self.assertEqual(views["fib"]["hops"][0]["route_receipt"]["sha256"],
                         self.views["fib"]["hops"][0]["route_receipt"]["sha256"])
        output = self.match(changed={k: views[k] for k in ("fib", "lldp", "port")})
        self.assertEqual([row["reason"] for row in output], ["fib_snapshot_mismatch", "lldp_snapshot_mismatch",
                                                            "port_snapshot_mismatch"])
        self.assertTrue(all(row["receipts"] == [] for row in output))
        unbound = self.match(changed={"routing": views["routing"]})
        self.assertEqual({row["reason"] for row in unbound}, {"routing_snapshot_mismatch"})

    def test_route_anchor_scope_duplicate_branch_and_owner_do_not_fallback(self):
        edited = deepcopy(_SELECTION)
        edited["flow"]["source"]["ip"] = "203.0.113.43"
        self.assertEqual({row["reason"] for row in self.match(selection=edited)}, {"routing_endpoint_anchor_mismatch"})
        for key, value, reason in (
            ("vrf_requested", "BLUE", "routing_scope_mismatch"),
            ("truncated", True, "single_complete_forward_branch_required"),
            ("pair_status", "inconclusive", "forward_rib_direction_unqualified"),
        ):
            with self.subTest(key=key):
                broken = deepcopy(self.views["routing"])
                broken["forward"][key] = value
                self.assertEqual({row["reason"] for row in self.match(changed={"routing": broken})}, {reason})
        broken = deepcopy(self.views["routing"])
        branches = broken["forward"]["branches"]
        branches.append(deepcopy(branches[0]))
        self.assertEqual({row["reason"] for row in self.match(changed={"routing": broken})},
                         {"single_complete_forward_branch_required"})
        broken = deepcopy(self.views["routing"])
        broken["forward"]["branches"][0]["steps"][0]["owners"][0]["receipt"]["basis"] = "retained"
        self.assertEqual({row["reason"] for row in self.match(changed={"routing": broken})},
                         {"forward_owner_receipt_unbound"})

    def test_fib_order_query_exact_native_echo_and_required_raw_gates(self):
        _, _, snapshot = self.capture
        parsed = corroborate_forwarding_path(snapshot, _SOURCE, _DST, vrf="default",
                                             selections=_FIB_SELECTION, max_hops=_HOP_LIMIT)
        self.assertEqual(parsed["status"], "parsed_rib_fib_path")
        self.assertEqual(self.match(changed={"fib": parsed})[0]["reason"], "strict_fib_direction_unqualified")
        for mutation, reason in (
            (lambda v: v.update(destination="198.51.100.75"), "fib_endpoint_anchor_mismatch"),
            (lambda v: v.update(vrf="BLUE"), "fib_scope_mismatch"),
            (lambda v: v.update(max_hops=7), "fib_selection_or_budget_mismatch"),
            (lambda v: v["hops"].reverse(), "fib_ordered_route_step_mismatch"),
            (lambda v: v["raw_owner_audit"].update(status="inconclusive"), "strict_fib_raw_audits_unqualified"),
            (lambda v: v["raw_owner_audit"]["per_hop"][0]["witnesses"][0].update(interface="Eth1/3"),
             "strict_fib_owner_source_mismatch"),
            (lambda v: v["hops"][0]["raw_fib_audit"]["witnesses"][0].update(row_number=True),
             "strict_fib_raw_row_mismatch"),
            (lambda v: v["hops"][0]["lookup"]["forwarding"]["paths"][0].update(token="192.0.2.9"),
             "fib_local_next_hop_mismatch"),
            (lambda v: v["hops"][-1]["lookup"]["forwarding"]["paths"][0].update(token="Drop"),
             "fib_local_terminal_echo_mismatch"),
        ):
            with self.subTest(reason=reason):
                view = deepcopy(self.views["fib"])
                mutation(view)
                output = self.match(changed={"fib": view})
                self.assertEqual((output[0]["reason"], output[0]["receipts"]), (reason, []))
                self.assertEqual([r["status"] for r in output[1:]], [_POS, _POS])
        for key, value in (("row", 3), ("dataset", "routes.BLUE"), ("sha256", "1" * 64),
                           ("vrf", "BLUE"), ("via", "192.0.2.9"), ("prefix", "203.0.113.0/24"),
                           ("interfaces", ["Eth1/3"]), ("terminal", "local_route"), ("next_vrf", "FAKE")):
            with self.subTest(key=key):
                damaged = deepcopy(self.views["fib"])
                damaged["route"]["branches"][0]["steps"][0][key] = value
                self.assertEqual(self.match(changed={"fib": damaged})[0]["reason"], "fib_ordered_route_step_mismatch")

    def test_lldp_reverse_no_raw_detail_and_port_aliases_never_connect(self):
        _, root, snapshot = self.capture
        reverse = explain_saved_lldp_pair(root, snapshot, _TARGET, _SOURCE)
        self.assertEqual(reverse["status"], "recorded_reciprocal_lldp_detail")
        output = self.match(selection={**_SELECTION, "adjacency": {"source": _TARGET, "target": _SOURCE}},
                            changed={"lldp": reverse})
        self.assertEqual(output[1]["reason"], "selected_edge_not_unique_directed_forward_step")
        missing = _capture(self.root, "one detail missing", omit_detail=True)
        self.assertEqual(self.match(capture=missing)[1]["reason"], "strict_lldp_detail_unqualified")
        alias = self.match(capture=_capture(self.root, "full spelling egress", egress="Ethernet1/2"))
        self.assertEqual([view["status"] for view in alias], [_POS, _HELD, _HELD])
        self.assertEqual([view["reason"] for view in alias[1:]],
                         ["lldp_literal_port_echo_mismatch", "egress_literal_port_echo_mismatch"])
        switched = self.match(capture=_capture(self.root, "logical interface egress", egress="Vlan10"))
        self.assertEqual([view["status"] for view in switched], [_POS, _HELD, _HELD])
        self.assertEqual([view["reason"] for view in switched[1:]], ["forward_literal_single_egress_required"] * 2)
        peer = self.match(capture=_capture(self.root, "full spelling owner", owner="Ethernet1/1"))
        self.assertEqual([row["status"] for row in peer], [_POS, _HELD, _POS])
        self.assertEqual(peer[1]["reason"], "lldp_literal_port_echo_mismatch")

    def test_selected_terminal_other_port_or_vlan_never_associated(self):
        _, root, snap = self.capture
        for changed, reason in (
            ({"device": _TARGET}, "selected_device_not_unique_forward_egress"),
            ({"port": "Eth1/1", "switchport": "Ethernet1/1"}, "egress_literal_port_echo_mismatch"),
        ):
            with self.subTest(changed=changed):
                selected = {**_PORT_SELECTION, **changed}
                port = explain_saved_port_vlan(root, snap, **selected)
                self.assertEqual(port["status"], "recorded_local_port_vlan_fields")
                output = self.match(selection={**_SELECTION, "port": selected}, changed={"port": port})
                self.assertEqual(output[2]["reason"], reason)
        wrong = deepcopy(self.views["port"])
        wrong["stp_evidence"]["raw_audit"]["witness"]["vlan_id"] = "20"
        output = self.match(changed={"port": wrong})
        self.assertEqual(output[2]["reason"], "port_vlan_raw_witness_mismatch")
        self.assertTrue(all(row["status"] == _POS for row in output[:2]))
