"""Asymmetric saved Nexus fixtures. No active network or appliance access."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.cli import main
from relaymap.engine import Files, digest, run, verify
from relaymap.forwarding_path_review import explain_forwarding_path
from relaymap.inventory import inventory
from relaymap.route_pair_evidence import explain_route_pair


_A, _B, _C = "fabric-a", "fabric-b", "fabric-c"
_SOURCE, _TARGET = "203.0.113.42", "198.51.100.74"
_FORWARD = {_A: "fib", _B: "fib"}
_RETURN = {_B: "fib", _C: "fib", _A: "fib"}
_SCOPE = "default"
_PACKAGED = Path(__file__).resolve().parents[1] / "examples" / "forwarding" / "path" / "responses"
_RECORDED = "recorded_rib_fib_path"


def _generate():
    # Keep the original two-node fixture intact. Alternate return goes
    # through the newly added third router. These are only TEST-NET values.
    files = {name: {f.stem: f.read_bytes() for f in (_PACKAGED / name).glob("*.txt")} for name in (_A, _B)}
    a, b = files[_A], files[_B]
    route_title = a["routes"].split(b"\n\n", 1)[0] + b"\n\n"
    fib_title = b"\n".join(a["fib"].splitlines()[:5]) + b"\n"
    interface_title = b"\n".join(b["interfaces"].splitlines()[:2]) + b"\n"
    a["routes"] += (
        b"203.0.113.0/24, ubest/mbest: 1/0, attached\n"
        b"    *via 203.0.113.1, Vlan11, [0/0], 2d07h, direct\n"
    )
    a["fib"] += b"203.0.113.0/24     Attached           Vlan11\n"
    a["interfaces"] = interface_title + (
        b"Vlan10               192.0.2.1       protocol-up/link-up/admin-up\n"
        b"Vlan40               192.0.2.9       protocol-up/link-up/admin-up\n"
        b"Vlan11               203.0.113.1     protocol-up/link-up/admin-up\n"
    )
    b["routes"] += (
        b"203.0.113.0/24, ubest/mbest: 1/0\n"
        b"    *via 192.0.2.6, Vlan30, [1/0], 1d10h, static\n"
    )
    b["fib"] += b"203.0.113.0/24     192.0.2.6          Vlan30\n"
    b["interfaces"] += (
        b"Vlan30               192.0.2.5       protocol-up/link-up/admin-up\n"
        b"Vlan20               198.51.100.1    protocol-up/link-up/admin-up\n"
    )
    files[_C] = {
        "routes": route_title + (
            b"0.0.0.0/0, ubest/mbest: 1/0\n"
            b"    *via 192.0.2.13, Vlan90, [1/0], 1d10h, static\n"
            b"203.0.113.0/24, ubest/mbest: 1/0\n"
            b"    *via 192.0.2.9, Vlan40, [1/0], 1d10h, static\n"
        ),
        "fib": fib_title + (
            b"203.0.113.0/24     192.0.2.9          Vlan40\n"
            b"0.0.0.0/0           Drop               Null0\n"
        ),
        "interfaces": interface_title + (
            b"Vlan30               192.0.2.6       protocol-up/link-up/admin-up\n"
            b"Vlan40               192.0.2.10      protocol-up/link-up/admin-up\n"
        ),
    }
    return files


class SavedReturnCaptureTests(TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("saved evidence only")))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("saved evidence only")))
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.files = _generate()
        self.devices = inventory({"devices": [
            {"name": name, "host": f"192.0.2.{i}", "platform": "cisco_nxos", "datasets": list(tables)}
            for i, (name, tables) in enumerate(self.files.items(), 90)
        ]})

    def save(self, variant, edits=None, *, parent=None):
        values = deepcopy(self.files)
        for (name, field), change in (edits or {}).items():
            if change is None:
                del values[name][field]
            else:
                values[name][field] = change(values[name][field])
        source, out = self.folder / (variant + "-source"), self.folder / variant
        for name, tables in values.items():
            (source / name).mkdir(parents=True)
            for key, value in tables.items():
                (source / name / f"{key}.txt").write_bytes(value)
        options = {}
        if parent:
            options = {"refresh": parent[0], "expected": parent[2], "selected": (_A, _B)}
        run(self.devices, Files(source), out, **options)
        seal = digest((out / "snapshot.json").read_bytes())
        return out, verify(out, expected=seal), seal

    def leg(self, saved, *, reverse=False, scope=_SCOPE, selections=None, max_hops=5):
        root, snapshot, _ = saved
        source, target, chosen = (_B, _SOURCE, _RETURN) if reverse else (_A, _TARGET, _FORWARD)
        return explain_forwarding_path(root, snapshot, source, target, vrf=scope,
                                       selections=dict(chosen if selections is None else selections), max_hops=max_hops)

    def route_pair(self, saved, *, reverse_scope=_SCOPE):
        return explain_route_pair(saved[1], _A, _SOURCE, _B, _TARGET,
                                  source_vrf=_SCOPE, destination_vrf=reverse_scope, max_hops=5)

    def refs(self, view):
        return [
            (h["device"], h["destination"], h["vrf"], h["route_receipt"]["row"],
             h["forwarding_receipt"]["row"], h["route_receipt"]["sha256"], h["forwarding_receipt"]["sha256"],
             tuple(i["nexthop_line"] for i in h["raw_rib_audit"]["witnesses"]),
             tuple(i["nexthop_line"] for i in h["raw_fib_audit"]["witnesses"]))
            for h in view["hops"]
        ]

    def held(self, view, *expected):
        self.assertEqual(view["status"], "inconclusive", view.get("evidence_gaps"))
        self.assertTrue(set(expected) <= set(view["evidence_gaps"]), view["evidence_gaps"])

    def same_forward(self, clean, current):
        self.assertEqual(clean["status"], _RECORDED)
        self.assertEqual(current["status"], _RECORDED)
        self.assertEqual(self.refs(clean), self.refs(current))
        self.assertEqual(clean["raw_owner_audit"]["per_hop"][0]["address"], "192.0.2.2")
        self.assertEqual(current["raw_owner_audit"]["per_hop"][0]["address"], "192.0.2.2")
        self.assertEqual([step["via"] for step in clean["route"]["branches"][0]["steps"]],
                         [step["via"] for step in current["route"]["branches"][0]["steps"]])

    def test_asymmetric_both_legs_bind_independent_original_target_and_row_order(self):
        saved = self.save("asymmetric")
        snapshot, result = saved[1], self.route_pair(saved)
        self.assertEqual(result["status"], "recorded_rib_pair")
        signals = {(r["name"], item["dataset"]): item for r in snapshot["devices"] for item in r["results"]}
        for reverse, start, target, devices, refs, via, ports, owners, direction in (
            (False, _A, _TARGET, [_A, _B], [(2, 1, 6, 6), (1, 2, 4, 7)],
             ["192.0.2.2", None], ["Vlan10", "Vlan20"], [(_B, "192.0.2.2", "Vlan10", 1, 3)], "forward"),
            (True, _B, _SOURCE, [_B, _C, _A], [(2, 3, 6, 8), (2, 1, 6, 6), (3, 3, 8, 8)],
             ["192.0.2.6", "192.0.2.9", None], ["Vlan30", "Vlan40", "Vlan11"],
             [(_C, "192.0.2.6", "Vlan30", 1, 3), (_A, "192.0.2.9", "Vlan40", 2, 4)], "return"),
        ):
            with self.subTest(direction=direction):
                view = self.leg(saved, reverse=reverse)
                self.assertEqual((view["snapshot"], view["source"], view["destination"], view["vrf"]),
                                 (snapshot["id"], start, target, _SCOPE))
                self.assertEqual(view["selections"], _RETURN if reverse else _FORWARD)
                self.assertEqual((view["status"], view["parsed_status"], view["evidence_gaps"]),
                                 (_RECORDED, "parsed_rib_fib_path", []))
                self.assertEqual((view["raw_rib_status"], view["raw_fib_status"]), ("qualified", "qualified"))
                branch, = view["route"]["branches"]
                self.assertEqual((branch["device"], branch["stop"]), (devices[-1], "connected_route"))
                self.assertEqual(branch["steps"], result[direction]["branches"][0]["steps"])
                self.assertEqual([h["device"] for h in view["hops"]], devices)
                self.assertEqual([s["via"] for s in branch["steps"]], via)
                self.assertEqual([s["interfaces"] for s in branch["steps"]], [[p] for p in ports])
                for pos, (hop, (rib_row, fib_row, rib_line, fib_line)) in enumerate(zip(view["hops"], refs, strict=True), 1):
                    self.assertEqual((hop["position"], hop["status"], hop["basis"], hop["origin_snapshot"],
                                      hop["destination"], hop["vrf"]),
                                     (pos, "recorded_rib_fib_hop", "current", snapshot["id"], target, _SCOPE))
                    lookup = hop["lookup"]
                    self.assertEqual(lookup["address"], target)
                    self.assertEqual(lookup["routing"]["scope"], _SCOPE)
                    self.assertEqual(lookup["forwarding"]["scope"], "default/base")
                    self.assertEqual(lookup["forwarding"]["paths"][0]["action"], "via" if via[pos-1] else "attached")
                    for suffix, dataset, label, number, line in (
                        ("rib", "routes", "route_receipt", rib_row, rib_line),
                        ("fib", "fib", "forwarding_receipt", fib_row, fib_line),
                    ):
                        receipt = hop[label]
                        recorded = signals[hop["device"], dataset]
                        self.assertEqual((receipt["dataset"], receipt["sha256"], receipt["row"], receipt["origin_snapshot"]),
                                         (dataset, digest(self.files[hop["device"]][dataset]), number, snapshot["id"]))
                        self.assertEqual(receipt["captured"], recorded["captured"])
                        item, = hop["raw_" + suffix + "_audit"]["witnesses"]
                        self.assertEqual((item["row_number"], item["nexthop_line"]), (number, line))
                census = view["raw_owner_audit"]
                self.assertEqual((census["status"], census["bodies_checked"]), ("qualified", 3))
                for item, (device, address, port, ordinal, line) in zip(census["per_hop"], owners, strict=True):
                    witness, = item["witnesses"]
                    self.assertEqual((witness["device"], witness["address"], witness["interface"], witness["row_number"],
                                      witness["line_number"], witness["role"], witness["vrf"], witness["origin_snapshot"]),
                                     (device, address, port, ordinal, line, "primary", _SCOPE, snapshot["id"]))
                self.assertTrue({"return_path", "reachability", "delivery", "policy", "physical_attachment"} <=
                                set(view["unestablished"]))

    def test_return_only_longest_prefix_drop_keeps_valid_raw_source_but_no_direction(self):
        first = self.save("known")
        dropped = self.save("return-drop", {
            (_C, "fib"): lambda body: body + b"203.0.113.42/32    Drop               Null0\n"
        })
        self.same_forward(self.leg(first), self.leg(dropped))
        self.assertEqual(self.route_pair(dropped)["status"], "recorded_rib_pair")
        original = self.leg(first, reverse=True)
        view = self.leg(dropped, reverse=True)
        self.held(view, "selected_prefix_mismatch", "native_path_mismatch")
        self.assertEqual([h["route_receipt"]["sha256"] for h in view["hops"]],
                         [h["route_receipt"]["sha256"] for h in original["hops"]])
        self.assertEqual((view["raw_rib_status"], view["raw_fib_status"]), ("qualified", "qualified"))
        middle = view["hops"][1]
        self.assertEqual(middle["device"], _C)
        self.assertEqual(middle["lookup"]["routing"]["prefix"], "203.0.113.0/24")
        fib = middle["lookup"]["forwarding"]
        self.assertEqual((fib["prefix"], fib["state"], fib["paths"]),
                         ("203.0.113.42/32", "matched", [{"row": 3, "action": "drop", "token": "Drop",
                                                         "interface": "Null0", "marked": False}]))
        self.assertEqual(middle["raw_fib_audit"]["witnesses"],
                         [{"row_number": 3, "prefix_line": 8, "nexthop_line": 8, "path_position": 1, "marked": False}])
        self.assertIn("delivery", view["unestablished"])
        self.assertIn("policy", view["unestablished"])

    def test_missing_return_only_capture_is_a_gap_not_a_drop(self):
        clean = self.save("baseline")
        incomplete = self.save("no-return-fib", {(_C, "fib"): None})
        self.same_forward(self.leg(clean), self.leg(incomplete))
        view = self.leg(incomplete, reverse=True)
        self.held(view, "forwarding_unavailable", "raw_fib_not_attempted")
        self.assertEqual(self.route_pair(incomplete)["status"], "recorded_rib_pair")
        bad = view["hops"][1]
        self.assertEqual(bad["device"], _C)
        self.assertIsNone(bad["forwarding_receipt"])
        self.assertEqual(bad["lookup"]["forwarding"]["error"], "missing_capture")
        self.assertEqual(bad["lookup"]["forwarding"]["paths"], [])
        self.assertEqual(bad["raw_rib_audit"]["status"], "qualified")

    def test_real_refresh_never_promotes_a_retained_return_only_owner_even_with_identical_bytes(self):
        parent = self.save("parent")
        fresh = self.save("partially-refreshed", parent=parent)
        self.assertNotEqual(fresh[1]["id"], parent[1]["id"])
        self.same_forward(self.leg(parent), self.leg(fresh))
        view = self.leg(fresh, reverse=True)
        before = self.leg(parent, reverse=True)
        self.held(view, "owner_origin_retained", "route_origin_retained", "forwarding_origin_retained")
        anchor = view["route"]["branches"][0]["steps"][0]["owners"][0]["receipt"]
        self.assertEqual((anchor["device"], anchor["basis"], anchor["origin_snapshot"], anchor["origin_snapshot_sha256"]),
                         (_C, "retained", parent[1]["id"], parent[2]))
        middle = view["hops"][1]
        for key in ("route_receipt", "forwarding_receipt"):
            receipt = middle[key]
            self.assertEqual((receipt["sha256"], receipt["captured"]),
                             (before["hops"][1][key]["sha256"], before["hops"][1][key]["captured"]))
            self.assertEqual((receipt["basis"], receipt["origin_snapshot"], receipt["origin_snapshot_sha256"]),
                             ("retained", parent[1]["id"], parent[2]))
        self.assertEqual(middle["raw_rib_audit"]["status"], "not_attempted")
        self.assertEqual(middle["raw_fib_audit"]["status"], "not_attempted")
        pair = self.route_pair(fresh)
        self.assertEqual(pair["forward"]["pair_status"], "recorded_rib_direction")
        self.assertEqual(pair["return"]["pair_status"], "inconclusive")

    def test_reverse_selection_scope_and_hop_limit_are_not_inferred_from_the_forward_leg(self):
        saved = self.save("independent-scopes")
        self.assertEqual(self.leg(saved)["status"], _RECORDED)
        self.assertEqual(self.leg(saved, reverse=True)["status"], _RECORDED)
        reused = self.leg(saved, reverse=True, selections=_FORWARD)
        self.held(reused, "forwarding_selection_missing")
        self.assertIsNone(reused["hops"][1]["selection"])
        self.held(self.leg(saved, selections=_RETURN), "unused_forwarding_selection")
        self.held(self.leg(saved, reverse=True, max_hops=2), "hop_limit")
        self.held(self.leg(saved, reverse=True, scope="BLUE"), "vrf_not_captured")
        pair = self.route_pair(saved, reverse_scope="BLUE")
        self.assertIn("declared_terminal_scope_not_reached", pair["forward"]["pair_gaps"])
        self.assertIn("vrf_not_captured", pair["return"]["pair_gaps"])

    def path_cli(self, saved, *, reverse=False, pin=None):
        node, address, options = (_B, _SOURCE, _RETURN) if reverse else (_A, _TARGET, _FORWARD)
        out, errors = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(errors):
            status = main(["forwarding", "path", str(saved[0]), node, address, "--vrf", _SCOPE,
                           "--max-hops", "5", "--expected", saved[2] if pin is None else pin,
                           *[value for key, item in options.items() for value in ("--select", f"{key}={item}")]])
        return status, json.loads(out.getvalue()) if out.getvalue() else None, errors.getvalue()

    def test_public_pinned_direction_entry_point_chooses_the_actual_reverse_sources(self):
        saved = self.save("cli")
        for reverse, wanted in ((False, [_A, _B]), (True, [_B, _C, _A])):
            code, result, errors = self.path_cli(saved, reverse=reverse)
            self.assertEqual((code, errors, result["status"], result["expected_digest_checked"]),
                             (0, "", _RECORDED, True))
            self.assertEqual([h["device"] for h in result["hops"]], wanted)
        code, report, err = self.path_cli(saved, reverse=True, pin="0"*64)
        self.assertEqual((code, report), (1, None))
        self.assertIn("digest", err.lower())

    def test_changed_return_fib_after_verify_cannot_reuse_the_earlier_receipt(self):
        saved = self.save("source-binding")
        body = saved[0] / "raw" / "2-fib.bin"
        original = body.read_bytes()
        self.assertIn(b"192.0.2.9", original)
        body.write_bytes(original.replace(b"192.0.2.9", b"192.0.2.8", 1))
        with self.assertRaisesRegex(ValueError, "forwarding response changed after verification"):
            self.leg(saved, reverse=True)
        code, report, err = self.path_cli(saved, reverse=True)
        self.assertEqual((code, report), (1, None))
        self.assertRegex(err, "hash|digest|integrity")
