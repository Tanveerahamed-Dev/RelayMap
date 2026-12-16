"""Offline, synthetic directional RIB/FIB evidence and deliberate contradictions."""

import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from relaymap import forwarding
from relaymap import forwarding_path_evidence as subject
from relaymap.engine import Files, digest, encode, recover, run, verify
from relaymap.inventory import Device
from relaymap.pages import PagedRows
from relaymap.route_evidence import explain_route_evidence


from tests.test_route_evidence import cli


SOURCE, NEXT = "fabric-a", "fabric-b"
TARGET = "198.51.100.74"
RIB = 'IP Route Table for VRF "default"\n\n'
FIB = (
    "IPv4 routes for table default/base\n\n"
    "------------------+------------------+----------------------+-----------------\n"
    "Prefix            | Next-hop         | Interface            | Labels\n"
    "------------------+------------------+----------------------+-----------------\n"
)
PORTS = (
    'IP Interface Status for VRF "default"(1)\n'
    "Interface            IP Address      Interface Status\n"
)
VIA = "    *via 192.0.2.2, Vlan10, [1/0], 1d10h, static\n"
LEARNED = "198.51.100.0/24, ubest/mbest: 1/0\n" + VIA
CONNECTED = (
    "198.51.100.0/24, ubest/mbest: 1/0, attached\n"
    "    *via 198.51.100.1, Vlan20, [0/0], 2d09h, direct\n"
)
PATH = "198.51.100.0/24     192.0.2.2          Vlan10\n"
ATTACHED = "198.51.100.0/24     Attached           Vlan20\n"
ADJ = (
    "IPv4 adjacency information\n\n"
    "next-hop         rewrite info    interface\n"
    "-------------- --------------- -------------\n"
    "192.0.2.2       0200.0011.2200  Vlan10\n"
)
SAVED = {
    SOURCE: {
        "routes": RIB + "0.0.0.0/0, ubest/mbest: 1/0\n"
                        "    *via 192.0.2.5, Vlan99, [1/0], 1d10h, static\n" + LEARNED,
        "fib": FIB + PATH + "192.0.2.2/32        Drop               Null0\n",
    },
    NEXT: {
        "interfaces": PORTS + "Vlan10               192.0.2.2       protocol-up/link-up/admin-up\n",
        "routes": RIB + CONNECTED,
        "fib": FIB + "0.0.0.0/0           Drop               Null0\n" + ATTACHED,
    },
}


def _detail(ip="192.0.2.2", *, vrf="default", port="Vlan10", subnet="192.0.2.0/24",
            secondary=None, unnumbered=False):
    """Synthetic form of the optional NX-OS IP-interface example."""
    value = (
        f'IP Interface Status for VRF "{vrf}"\n'
        f"{port}, Interface status: protocol-up/link-up/admin-up, iod: 5,\n"
        f"  IP address: {ip}, IP subnet: {subnet} route-preference: 0, tag: 0\n"
    )
    if secondary:
        value += f"  IP address: {secondary}, IP subnet: {subnet} secondary route-preference: 0, tag: 0\n"
    if unnumbered:
        value += "  IP unnumbered interface (Ethernet1/1)\n"
    return value + "  IP MTU: 1500 bytes (using link MTU)\n"


def _with_extra_owner(text):
    return {**SAVED, "fabric-c": {"ip_interfaces": text}}


def _fixture(root, edits=None, inputs=SAVED, platform="cisco_nxos"):
    values = deepcopy(inputs)
    for (name, key), value in (edits or {}).items():
        values[name][key] = value
    devices = []
    for i, (name, files) in enumerate(values.items()):
        folder = root / name
        folder.mkdir(parents=True)
        for key, body in files.items():
            if body is not None:
                (folder / (key + ".txt")).write_bytes(body.encode("ascii"))
        devices.append(Device(name, f"192.0.2.{90 + i}", platform, tuple(files)))
    return devices


def _save(folder, devices, src, **kwargs):
    saved = run(devices, Files(src), folder, **kwargs)
    return verify(folder, expected=digest(encode(saved)))


def _table(snapshot, name, key):
    d = next(d for d in snapshot["devices"] if d["name"] == name)
    return next(r for r in d["results"] if r["dataset"] == key)


def query(snapshot, **edits):
    args = {
        "source": SOURCE, "destination": TARGET, "vrf": "default",
        "selections": {SOURCE: "fib", NEXT: "fib"},
    }
    return subject.corroborate_forwarding_path(snapshot, **{**args, **edits})


class ForwardingPathEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("offline only")))
        cls.root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.src = cls.root / "source"
        cls.devices = _fixture(cls.src)
        cls.path = cls.root / "baseline"
        cls.snap = _save(cls.path, cls.devices, cls.src)

    def capture(self, edits, **kwargs):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        src = folder / "in"
        return _save(folder / "recorded", _fixture(src, edits, **kwargs), src)

    def held(self, result, *expected):
        self.assertEqual(result["status"], "inconclusive")
        self.assertTrue(result["evidence_gaps"])
        for reason in expected:
            self.assertIn(reason, result["evidence_gaps"])

    def test_bundled_path_demo_uses_exact_independent_rcpts(self):
        folder = self.root / "packaged two-node example"
        code, built, err = cli("forwarding", "path-demo", "--out", folder)
        self.assertEqual((code, err, built["parsed"], built["requested"]), (0, "", 5, 5))
        args = ("forwarding", "path", folder, SOURCE, TARGET, "--vrf", "default",
                "--select", f"{SOURCE}=fib", "--select", f"{NEXT}=fib", "--expected", built["sha256"])
        code, view, err = cli(*args)
        self.assertEqual((code, err, view["status"]), (0, "", "recorded_rib_fib_path"))
        self.assertEqual([(h["route_receipt"]["row"], h["forwarding_receipt"]["row"]) for h in view["hops"]],
                         [(2, 1), (1, 2)])

    def test_cli_and_saved_project_keep_exact_hop_guards(self):
        expected = digest(encode(self.snap))
        args = ("forwarding", "path", self.path, SOURCE, TARGET, "--vrf", "default")
        code, view, err = cli(*args, "--select", f"{SOURCE}=fib", "--select", f"{NEXT}=fib",
                              "--expected", expected)
        self.assertEqual((code, err, view["status"]), (0, "", "recorded_rib_fib_path"))
        self.assertTrue(view["expected_digest_checked"])
        self.assertEqual([h["forwarding_receipt"]["row"] for h in view["hops"]], [1, 2])
        self.assertEqual(view["raw_rib_status"], "qualified")
        self.assertEqual([h["raw_rib_audit"]["witnesses"] for h in view["hops"]], [
            [{"row_number": 2, "prefix_line": 5, "nexthop_line": 6}],
            [{"row_number": 1, "prefix_line": 3, "nexthop_line": 4}],
        ])
        code, missing, err = cli(*args, "--select", f"{SOURCE}=fib")
        self.assertEqual((code, err, missing["status"]), (2, "", "inconclusive"))
        self.assertIn("forwarding_selection_missing", missing["evidence_gaps"])
        code, duplicate, err = cli(*args, "--select", f"{SOURCE}=fib", "--select", f"{SOURCE}=fib")
        self.assertEqual((code, duplicate), (1, None))
        self.assertIn("unique exact device names", err)
        code, bad_pin, err = cli(*args, "--select", f"{SOURCE}=fib", "--expected", "0" * 64)
        self.assertEqual((code, bad_pin), (1, None))
        self.assertIn("snapshot digest mismatch", err)

        question = self.root / "fib-only.json"
        question.write_bytes(encode({"schema": 1, "questions": [
            {"kind": "fib_path", "id": "fib-proof", "source": SOURCE, "destination": TARGET, "vrf": "default",
             "selections": {SOURCE: "fib", NEXT: "fib"}},
        ]}))
        out = self.root / "forwarding review"
        code, project, err = cli("evidence-review", "create", self.path, question, "--out", out)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(project["counts"], {"recorded": 1, "needs_review": 0})
        review = json.loads((out / "review.json").read_bytes())
        self.assertEqual(review["questions"][0]["evidence"]["status"], "recorded_rib_fib_path")
        self.assertIn("Saved RIB and FIB corroboration", (out / "index.html").read_text(encoding="utf-8"))
        self.assertEqual(cli("evidence-review", "verify", out, self.path,
                             "--expected-review", project["review_sha256"])[0], 0)
        del review["questions"][0]["evidence"]["raw_rib_status"]
        (out / "review.json").write_bytes(encode(review))
        code, rebuilt, err = cli("evidence-review", "verify", out, self.path)
        self.assertEqual((code, rebuilt), (1, None))
        self.assertIn("predates the raw RIB check", err)

    def test_parsed_single_rib_cannot_hide_incomplete_native_routes(self):
        entries = (
            (SAVED[SOURCE]["routes"].replace("198.51.100.0/24, ubest/mbest: 1/0",
                                            "198.51.100.0/24, ubest/mbest: 2/0"),
             "declared_count_mismatch"),
            (SAVED[SOURCE]["routes"] + "198.51.100.64/26, ubest/mbest: 1/0\n", "orphan_prefix"),
        )
        for text, expected in entries:
            with self.subTest(reason=expected), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                raw = root / "source"
                devices = _fixture(raw, {(SOURCE, "routes"): text})
                saved = root / "run"
                current = _save(saved, devices, raw)
                self.assertEqual(query(current)["status"], "parsed_rib_fib_path")
                code, view, err = cli(
                    "forwarding", "path", saved, SOURCE, TARGET, "--vrf", "default",
                    "--select", f"{SOURCE}=fib", "--select", f"{NEXT}=fib",
                )
                self.assertEqual((code, err, view["status"]), (2, "", "inconclusive"))
                self.assertEqual(view["parsed_status"], "parsed_rib_fib_path")
                self.assertEqual(view["raw_rib_status"], "mismatch")
                self.assertEqual(view["hops"][0]["raw_rib_audit"]["reason"], expected)
                self.assertEqual(view["hops"][0]["raw_rib_audit"]["witnesses"], [])
                self.assertEqual(view["hops"][1]["raw_rib_audit"]["status"], "qualified")

    def test_probe_refuses_raw_changes_between_replay_and_projection(self):
        with patch("relaymap.forwarding_path_review.read_file", return_value=b"changed route bytes\n"):
            code, result, err = cli(
                "forwarding", "path", self.path, SOURCE, TARGET, "--vrf", "default",
                "--select", f"{SOURCE}=fib", "--select", f"{NEXT}=fib",
            )
        self.assertEqual((code, result), (1, None))
        self.assertIn("route response changed after verification", err)

    def test_raw_owner_collects_exact_branch_witness(self):
        result = self.root / "indexed owner branch"
        code, built, err = cli("forwarding", "path-demo", "--out", result)
        self.assertEqual((code, err), (0, ""))
        args = ("forwarding", "path", result, SOURCE, TARGET, "--vrf", "default",
                "--select", f"{SOURCE}=fib", "--select", f"{NEXT}=fib", "--expected", built["sha256"])
        code, view, err = cli(*args)
        self.assertEqual((code, err, view["status"]), (0, "", "recorded_rib_fib_path"))
        self.assertEqual(view["raw_owner_audit"]["status"], "qualified")
        self.assertEqual(view["raw_owner_audit"]["bodies_checked"], 1)
        owner, = view["hops"][0]["raw_owner_evidence"]["witnesses"]
        self.assertEqual((owner["device"], owner["dataset"], owner["row_number"], owner["line_number"]),
                         (NEXT, "interfaces", 1, 3))
        self.assertEqual((owner["address"], owner["vrf"], owner["role"]),
                         ("192.0.2.2", "default", "primary"))
        self.assertNotIn("raw_owner_evidence", view["hops"][1])  # directly connected terminal

    def test_hidden_owner_disagreements_remain_isolated_and_withheld(self):
        extra = "fabric-c"
        detail = _detail(ip="192.0.2.9")
        target = "  IP address: 192.0.2.9,"
        self.assertIn(target, detail)
        old = detail.replace(target, "  IP address: 192.0.2.2, IP subnet: 192.0.2.0/24 route-preference: 0, tag: 0\n" + target)
        trailing = SAVED[NEXT]["interfaces"].rstrip() + " 192.0.2.9\n"
        for edits, reason in (
            ({(extra, "ip_interfaces"): old}, "duplicate_primary"),
            ({(NEXT, "interfaces"): trailing}, "unsupported_brief_row"),
        ):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                inputs = {**SAVED, **({extra: {"ip_interfaces": detail}} if reason == "duplicate_primary" else {})}
                raw = root / "input"
                devices = _fixture(raw, edits, inputs=inputs)
                folder = root / "run"
                snap = _save(folder, devices, raw)
                self.assertEqual(query(snap)["status"], "parsed_rib_fib_path")
                code, view, err = cli("forwarding", "path", folder, SOURCE, TARGET, "--vrf", "default",
                                      "--select", f"{SOURCE}=fib", "--select", f"{NEXT}=fib")
                self.assertEqual((code, err, view["status"]), (2, "", "inconclusive"))
                self.assertEqual(view["raw_rib_status"], "qualified")
                self.assertEqual(view["raw_owner_audit"]["status"], "inconclusive")
                self.assertIn(reason, [r["reason"] for r in view["raw_owner_audit"]["tables"]])
                self.assertIn("raw_owner_unqualified", view["evidence_gaps"])

    def test_clipped_fib_suffix_cannot_be_a_qualified_shorter_port(self):
        routes = SAVED[SOURCE]["routes"].replace("Vlan10", "Vlan1")
        tail = "192.0.2.2/32        Drop               Null0\n"
        contradictory = FIB + tail + PATH
        clipped = contradictory.removesuffix("0\n")
        self.assertTrue(clipped.endswith("Vlan1"))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for label, body, expected, reason in (
                ("contradictory", contradictory, 2, "different_interfaces"),
                ("clipped", clipped, 2, "raw_fib_unqualified"),
                ("complete", clipped + "\n", 0, None),
            ):
                responses = root / (label + "-input")
                devices = _fixture(responses, {(SOURCE, "routes"): routes, (SOURCE, "fib"): body})
                run_dir = root / label
                saved = _save(run_dir, devices, responses)
                if label == "clipped":
                    self.assertEqual(query(saved)["status"], "parsed_rib_fib_path")
                code, out, err = cli("forwarding", "path", run_dir, SOURCE, TARGET, "--vrf", "default",
                                     "--select", f"{SOURCE}=fib", "--select", f"{NEXT}=fib")
                self.assertEqual((code, err), (expected, ""))
                if reason:
                    self.assertIn(reason, out["evidence_gaps"])
                if label == "clipped":
                    self.assertEqual(out["hops"][0]["raw_fib_audit"]["reason"], "unterminated_line")
                if label == "complete":
                    self.assertEqual(out["raw_fib_status"], "qualified")
                    self.assertEqual(out["hops"][0]["raw_fib_audit"]["witnesses"][0]["nexthop_line"], 7)

    def test_two_devices_same_destination_and_unequal_native_ordinals(self):
        before = encode(self.snap)
        original = explain_route_evidence(self.snap, SOURCE, TARGET, "default")
        report = query(self.snap)
        self.assertEqual(report, json.loads(json.dumps(report, allow_nan=False)))
        self.assertEqual(report["status"], "parsed_rib_fib_path")
        self.assertFalse(report["evidence_gaps"])
        self.assertEqual(report["route"], original)
        self.assertEqual(report["route"]["branches"][0]["stop"], "connected_route")
        self.assertEqual([h["device"] for h in report["hops"]], [SOURCE, NEXT])
        for position, (name, rib, fib) in enumerate(((SOURCE, 2, 1), (NEXT, 1, 2)), 1):
            hop = report["hops"][position - 1]
            self.assertEqual(hop["position"], position)
            self.assertEqual(hop["status"], "parsed_rib_fib_hop")
            self.assertEqual(hop["comparison"], "same_observations")
            self.assertEqual(hop["lookup"], forwarding.lookup(self.snap, name, TARGET, "fib"))
            self.assertEqual(hop["lookup"]["address"], TARGET)
            self.assertEqual(hop["lookup"]["routing"]["scope"], "default")
            self.assertEqual(hop["lookup"]["forwarding"]["scope"], "default/base")
            self.assertEqual(hop["lookup"]["adjacency"]["state"], "not_selected")
            for field, key, n in (("route_receipt", "routes", rib), ("forwarding_receipt", "fib", fib)):
                ref = hop[field]
                self.assertEqual(ref["device"], name)
                self.assertEqual(ref["row"], n)
                self.assertEqual(ref["dataset"], key)
                self.assertEqual(ref["sha256"], digest((self.src / name / (key + ".txt")).read_bytes()))
                self.assertEqual(ref["captured"], _table(self.snap, name, key)["captured"])
                self.assertEqual(ref["basis"], "current")
                self.assertEqual(ref["origin_snapshot"], self.snap["id"])
                self.assertEqual(ref["binding"], "bound")
        first, last = report["hops"]
        self.assertEqual(first["lookup"]["forwarding"]["paths"][0]["token"], "192.0.2.2")
        # Looking up that next hop instead would select a different Drop row.
        wrong = forwarding.lookup(self.snap, SOURCE, "192.0.2.2", "fib")
        self.assertEqual(wrong["forwarding"]["paths"][0]["action"], "drop")
        self.assertEqual(last["lookup"]["forwarding"]["paths"][0]["action"], "attached")
        self.assertEqual(encode(self.snap), before)
        self.assertFalse({"return", "delivery", "reachable"} & report.keys())
        self.assertTrue({"hardware_programming", "adjacency", "policy", "nat", "delivery",
                         "return_path", "scope_equivalence"} <= set(report["unestablished"]))

    def test_matching_local_host_route_but_not_contradictory_terminal(self):
        local = ("198.51.100.74/32, ubest/mbest: 1/0, attached\n"
                 "    *via 198.51.100.74, Vlan20, [0/0], 2d09h, local\n")
        receive = "198.51.100.74/32   Receive            Vlan20\n"
        choices = {SOURCE: "fib"}
        good = self.capture({(SOURCE, "routes"): RIB + local, (SOURCE, "fib"): FIB + receive})
        self.assertEqual(query(good, selections=choices)["status"], "parsed_rib_fib_path")
        for route, forwarding_row in (
            (local.replace("100.74/32", "100.0/24"), receive.replace("100.74/32", "100.0/24")),
            (local.replace("via 198.51.100.74", "via 198.51.100.73"), receive),
            (CONNECTED.replace("via 198.51.100.1", "via 192.0.2.1"), ATTACHED),
        ):
            snap = self.capture({(SOURCE, "routes"): RIB + route, (SOURCE, "fib"): FIB + forwarding_row})
            self.assertEqual(forwarding.lookup(snap, SOURCE, TARGET, "fib")["comparison"], forwarding.MATCH)
            self.held(query(snap, selections=choices), "terminal_token_unconfirmed")

    def test_same_local_label_does_not_resolve_ios_unlabelled_routing_context(self):
        ios = {SOURCE: {
            "routes": ("Gateway of last resort is not set\n\n"
                       "C      198.51.100.0/24 is directly connected, GigabitEthernet0/1\n"),
            "fib": ("Prefix               Next Hop             Interface\n"
                    "198.51.100.0/24      attached             GigabitEthernet0/1\n"),
            "cef_detail": ("IPv4 CEF is enabled and running\nVRF Default\n 1 prefixes (1/0 fwd/non-fwd)\n"
                           " Table id 0x0\n Database epoch:        3 (1 entries at this epoch)\n\n"
                           "198.51.100.0/24, epoch 3\n  attached to GigabitEthernet0/1\n"),
        }}
        snap = self.capture({}, inputs=ios, platform="cisco_ios")
        for key in ("fib", "cef_detail"):
            result = query(snap, vrf="@unnamed", selections={SOURCE: key})
            self.held(result, "routing_context_unverified")
            self.assertEqual(result["hops"][0]["comparison"], "same_observations")
            self.assertEqual(result["hops"][0]["forwarding_receipt"]["dataset"], key)
        self.held(query(snap, vrf="default", selections={SOURCE: "fib"}), "vrf_not_captured")

    def test_named_route_cannot_be_substituted_by_default_forwarding_lookup(self):
        snap = self.capture({
            (SOURCE, "routes"): RIB.replace("default", "BLUE") + CONNECTED,
            (SOURCE, "fib"): FIB + ATTACHED,
        })
        with patch.object(forwarding, "lookup", side_effect=AssertionError("wrong scope")):
            report = query(snap, vrf="BLUE", selections={SOURCE: "fib"})
        self.held(report, "unsupported_routing_scope")
        self.assertEqual(report["route"]["status"], "candidate")
        self.assertIsNone(report["hops"][0]["lookup"])

    def test_longest_prefix_discard_and_per_hop_discrepancies_preserved(self):
        for first, reason in (
            (PATH.replace("192.0.2.2", "192.0.2.3"), "different_next_hops"),
            (PATH.replace("Vlan10", "Vlan100"), "different_interfaces"),
            (PATH + "198.51.100.64/26    Drop                Null0\n", "different_prefixes"),
            ("198.51.100.0/24     Drop                Null0\n", "different_actions"),
            ("*"+PATH, "marked_prefix"),
            (PATH + "                    192.0.2.3           Vlan12\n", "single_forwarding_path_required"),
            (PATH + "                    192.0.2.2           Vlan10\n", "single_forwarding_path_required"),
        ):
            with self.subTest(reason=reason):
                snap = self.capture({(SOURCE, "fib"): FIB + first})
                result = query(snap)
                self.held(result, reason)
                a, b = result["hops"]
                self.assertIn(reason, a["evidence_gaps"])
                self.assertEqual(b["status"], "parsed_rib_fib_hop")
                if "Drop" in first:
                    self.assertIn("null_interface", a["evidence_gaps"])
                    self.assertEqual(a["lookup"]["forwarding"]["paths"][0]["action"], "drop")
                if reason == "single_forwarding_path_required":
                    self.assertIsNone(a["forwarding_receipt"])

    def test_repeated_route_or_owner_must_not_enable_cherry_picking(self):
        route = RIB + LEARNED.replace("1/0\n", "2/0\n") + VIA
        snap = self.capture({(SOURCE, "routes"): route})
        with patch.object(forwarding, "lookup", side_effect=AssertionError("ambiguous branch")):
            result = query(snap)
        self.held(result, "multiple_rib_candidates", "single_rib_branch_required")
        self.assertEqual(result["hops"], [])
        self.assertEqual(len(result["route"]["branches"]), 2)
        duplicate = SAVED[NEXT]["interfaces"] + "Vlan10               192.0.2.2       protocol-up/link-up/admin-up\n"
        snap = self.capture({(NEXT, "interfaces"): duplicate})
        self.held(query(snap), "single_next_hop_owner_required")

    def test_owner_and_trajectory_limits(self):
        wrong = SAVED[NEXT]["interfaces"].replace("default", "BLUE")
        self.held(query(self.capture({(NEXT, "interfaces"): wrong})), "scope_unconfirmed")
        self.held(query(self.capture({(NEXT, "interfaces"): None})), "next_hop_unobserved")
        self.held(query(self.snap, max_hops=1), "hop_limit", "terminal_route_not_established")
        early = self.capture({(SOURCE, "routes"): RIB + CONNECTED, (SOURCE, "fib"): FIB + ATTACHED})
        self.held(query(early), "unused_forwarding_selection")

    def test_selection_and_availability_fail_closed_without_implicit_fallback(self):
        self.held(query(self.snap, selections={}), "forwarding_selection_missing")
        self.held(query(self.snap, selections={SOURCE: "fib"}), "forwarding_selection_missing")
        self.held(query(self.snap, selections={SOURCE: "cef_detail", NEXT: "fib"}),
                  "unsupported_forwarding_selection")
        no_fib = deepcopy(SAVED)
        del no_fib[NEXT]["fib"]
        self.held(query(self.capture({}, inputs=no_fib)), "forwarding_table_not_requested")
        for body in (None, "unrecognized layout\n"):
            self.held(query(self.capture({(NEXT, "fib"): body})), "forwarding_unavailable")
        duplicate = deepcopy(self.snap)
        duplicate["devices"][0]["results"].append(_table(duplicate, SOURCE, "fib"))
        self.held(query(duplicate), "dataset_mismatch")

    def test_adjacency_cannot_prove_scoped_installation(self):
        conflicting = "slot  1\n=======\n\n" + ADJ + "\nslot  2\n=======\n\n" + ADJ.replace("2200", "2201")
        for raw, why in ((ADJ, "adjacency_scope_unverified"), (conflicting, "adjacency_needs_review"),
                         (None, "adjacency_unavailable")):
            snap = self.capture({(SOURCE, "forwarding_adjacency"): raw})
            result = query(snap)
            self.held(result, why)
            self.assertEqual(result["hops"][0]["comparison"], "same_observations")
            self.assertIn(why, result["hops"][0]["evidence_gaps"])

    def test_mixed_age_actual_refresh_retains_original_receipts(self):
        parent_sha = digest(encode(self.snap))
        snap = _save(self.root / "refresh", self.devices, self.src,
                     refresh=self.path, selected=(SOURCE,), expected=parent_sha)
        result = query(snap)
        self.held(result, "route_origin_retained", "owner_origin_retained", "forwarding_origin_retained")
        self.assertEqual(result["hops"][0]["basis"], "current")
        receipt = result["hops"][1]["forwarding_receipt"]
        self.assertEqual(receipt["binding"], "bound")
        self.assertEqual(receipt["basis"], "retained")
        self.assertEqual(receipt["origin_snapshot"], self.snap["id"])
        self.assertEqual(receipt["origin_snapshot_sha256"], parent_sha)

    def test_interrupted_run_and_continuation_keep_actual_historical_basis(self):
        class Cut(Files):
            def collect(self, device, limit, stop):
                if device.name == SOURCE:
                    raise RuntimeError("planned interruption")
                yield from super().collect(device, limit, stop)

        devices = list(reversed(self.devices))
        partial, saved = self.root / "partial", self.root / "recovered"
        with self.assertRaisesRegex(RuntimeError, "planned interruption"):
            run(devices, Cut(self.src), partial, workers=1)
        recover(partial, saved)
        earlier = verify(saved)
        result = query(earlier, source=NEXT, selections={NEXT: "fib"})
        self.held(result, "route_origin_recovery", "forwarding_origin_recovery")
        resumed = _save(self.root / "continued", devices, self.src, resume=saved, workers=1)
        continued = query(resumed)
        self.held(continued, "forwarding_origin_continued", "owner_origin_continued")
        self.assertEqual(continued["hops"][1]["basis"], "continued")
        self.assertEqual(continued["hops"][1]["forwarding_receipt"]["origin_snapshot"], earlier["id"])
        self.assertEqual(continued["hops"][1]["forwarding_receipt"]["origin_snapshot_sha256"],
                         digest(encode(earlier)))

    def test_verified_pages_and_last_native_marker(self):
        filler = "".join(f"198.18.{i // 250}.{i % 250 + 1}/32   192.0.2.5  Vlan99\n" for i in range(1024))
        for marker in ("", "*"):
            snap = self.capture({(SOURCE, "fib"): FIB + filler + marker + PATH})
            self.assertIsInstance(_table(snap, SOURCE, "fib")["rows"], PagedRows)
            report = query(snap)
            self.assertEqual(report["hops"][0]["forwarding_receipt"]["row"], 1025)
            if marker:
                self.held(report, "marked_prefix")
            else:
                self.assertEqual(report["status"], "parsed_rib_fib_path")

    def test_rebinding_and_proof_controls(self):
        for key, damaged, reason in (
            ("captured", None, "forwarding_capture_time_missing"),
            ("captured", "2026-12-16T12:00:00", "forwarding_capture_time_missing"),
            ("sha256", "not a digest", "forwarding_reference_mismatch"),
            ("forwarding_proof", {}, "forwarding_proof_mismatch"),
        ):
            snap = deepcopy(self.snap)
            _table(snap, SOURCE, "fib")[key] = damaged
            self.held(query(snap), reason)
        snap = deepcopy(self.snap)
        route = _table(snap, NEXT, "routes")["rows"][0]
        route["tunnelid"] = "7"
        self.held(query(snap), "unsupported_route_context")
        for field, value in (("scope", "other/base"), ("starred", ""), ("prefix_lines", 0)):
            snap = deepcopy(self.snap)
            _table(snap, SOURCE, "fib")["forwarding_proof"][field] = value
            self.held(query(snap))

    def test_reject_replayed_query_or_wrong_native_record_behind_a_matching_label(self):
        real = forwarding.lookup
        for change, reason in (
            (lambda x: x.update(address="192.0.2.2"), "lookup_query_mismatch"),
            (lambda x: x.update(snapshot="other"), "lookup_query_mismatch"),
            (lambda x: x.update(table="cef_detail"), "lookup_query_mismatch"),
            (lambda x: x["routing"]["paths"][0].update(row=1), "route_reference_mismatch"),
            (lambda x: x["forwarding"]["paths"][0].update(row=2), "native_prefix_mismatch"),
            (lambda x: x["forwarding"].update(sha256="0" * 64), "forwarding_receipt_mismatch"),
            (lambda x: x["forwarding"]["paths"][0].update(row=True), "forwarding_reference_mismatch"),
        ):
            def drift(snap, name, destination, selection):
                view = real(snap, name, destination, selection)
                if name == SOURCE:
                    change(view)
                return view

            with self.subTest(reason=reason), patch.object(forwarding, "lookup", drift):
                self.held(query(self.snap), reason)

    def test_held_trace_cannot_be_rebound_to_a_different_query_or_receipt(self):
        for change, reason in (
            (lambda t: t.update(snapshot="other"), "route_query_mismatch"),
            (lambda t: t.update(destination="192.0.2.2"), "route_query_mismatch"),
            (lambda t: t.update(truncated=True), "branch_limit"),
            (lambda t: t["branches"][0]["steps"][0]["route_receipt"].update(sha256="0" * 64),
             "route_receipt_mismatch"),
            (lambda t: t["branches"][0]["steps"][0]["owners"][0].update(interface="Vlan11"),
             "owner_reference_mismatch"),
        ):
            trace = explain_route_evidence(self.snap, SOURCE, TARGET, "default")
            change(trace)
            before = deepcopy(trace)
            with patch.object(subject, "explain_route_evidence", return_value=trace):
                self.held(query(self.snap), reason)
            self.assertEqual(trace, before)

    def test_optional_detailed_owner_requires_consistent_native_address(self):
        inputs = deepcopy(SAVED)
        del inputs[NEXT]["interfaces"]
        for body, gap in (
            (_detail(), None),
            (_detail(subnet="203.0.113.0/24"), "owner_address_scope_unknown"),
            (_detail(unnumbered=True), "owner_unnumbered"),
            (_detail(secondary="198.51.100.9"), "owner_address_scope_unknown"),
        ):
            with self.subTest(gap=gap):
                snap = self.capture({(NEXT, "ip_interfaces"): body}, inputs=inputs)
                self.assertEqual(_table(snap, NEXT, "ip_interfaces")["status"], "ok")
                report = query(snap)
                self.assertEqual(report["route"]["status"], "candidate")
                if not gap:
                    self.assertEqual(report["status"], "parsed_rib_fib_path")
                    continue
                self.held(report, gap)
                detail = report["hops"][0]["owner_detail"]
                self.assertEqual(detail["conflict_count"], 1)
                reason = detail["conflicts"][0]
                self.assertEqual(reason["reason"], gap)
                self.assertEqual(reason["receipt"]["row"], 1)
                self.assertEqual(reason["receipt"]["device"], NEXT)
                self.assertEqual(reason["receipt"]["sha256"], digest(body.encode("ascii")))

    def test_contradictory_or_failed_selected_detail_does_not_erase_brief_witness(self):
        self.assertEqual(query(self.snap)["status"], "parsed_rib_fib_path")
        for detail, why in (
            (_detail(ip="192.0.2.11"), "owner_address_conflict"),
            (None, "owner_detail_unavailable"),
        ):
            snap = self.capture({(NEXT, "ip_interfaces"): detail})
            report = query(snap)
            self.held(report, why)
            owner = report["route"]["branches"][0]["steps"][0]["owners"][0]
            self.assertEqual((owner["device"], owner["dataset"]), (NEXT, "interfaces"))
            self.assertEqual(report["hops"][0]["owner_detail"]["conflicts"][0]["reason"], why)
        other = self.capture({(NEXT, "ip_interfaces"): _detail(ip="192.0.2.11", port="Vlan99")})
        self.assertEqual(query(other)["status"], "parsed_rib_fib_path")

    def test_competing_secondary_is_not_an_extra_projection_or_a_new_target(self):
        body = _detail("192.0.2.9", port="Vlan99", secondary="192.0.2.2")
        snap = self.capture({}, inputs=_with_extra_owner(body))
        before = encode(snap)
        report = query(snap)
        self.held(report, "owner_secondary_conflict")
        self.assertEqual(report["route"]["status"], "candidate")
        self.assertEqual([h["device"] for h in report["hops"]], [SOURCE, NEXT])
        self.assertEqual(report["hops"][1]["status"], "parsed_rib_fib_hop")
        issue = report["hops"][0]["owner_detail"]["conflicts"][0]
        self.assertEqual((issue["interface"], issue["vrf"], issue["field"]),
                         ("Vlan99", "default", "secondary_ip_address"))
        self.assertEqual(issue["receipt"]["device"], "fabric-c")
        self.assertEqual(issue["receipt"]["dataset"], "ip_interfaces")
        self.assertEqual(issue["receipt"]["binding"], "bound")
        self.assertEqual(encode(snap), before)
        # A literal other scope is not this query; an absent scope is not default.
        other = self.capture({}, inputs=_with_extra_owner(body.replace("default", "BLUE")))
        self.assertEqual(query(other)["status"], "parsed_rib_fib_path")
        unknown = deepcopy(snap)
        _table(unknown, "fabric-c", "ip_interfaces")["rows"][0]["vrf"] = ""
        result = query(unknown)
        self.held(result, "owner_scope_unconfirmed")
        self.assertIsNone(result["hops"][0]["owner_detail"]["conflicts"][0]["vrf"])

    def test_prior_secondary_conflict_receipt_names_actual_retained_snapshot(self):
        folder = self.root / "earlier detail"
        source = folder / "src"
        inputs = _with_extra_owner(_detail("192.0.2.9", port="Vlan88", secondary="192.0.2.2"))
        devices = _fixture(source, inputs=inputs)
        previous = _save(folder / "old", devices, source)
        seal = digest(encode(previous))
        fresh = _save(folder / "new", devices, source, refresh=folder / "old",
                      selected=(SOURCE, NEXT), expected=seal)
        report = query(fresh)
        self.held(report, "owner_secondary_conflict", "owner_detail_origin_retained")
        ref = report["hops"][0]["owner_detail"]["conflicts"][0]["receipt"]
        self.assertEqual((ref["basis"], ref["origin_snapshot"], ref["origin_snapshot_sha256"]),
                         ("retained", previous["id"], seal))

    def test_review_sample_never_truncates_total_conflict_check(self):
        pieces = [_detail("192.0.2.9", port=f"Vlan{n}", secondary="192.0.2.2") for n in range(100, 110)]
        raw = pieces[0] + "".join(text.partition("\n")[2] for text in pieces[1:])
        snap = self.capture({}, inputs=_with_extra_owner(raw))
        report = query(snap)
        self.held(report, "owner_secondary_conflict")
        detail = report["hops"][0]["owner_detail"]
        self.assertEqual(detail["conflict_count"], 10)
        self.assertTrue(detail["truncated"])
        self.assertEqual(len(detail["conflicts"]), 8)
        # New reasons beyond the display cap remain visible in the result.
        _table(snap, "fabric-c", "ip_interfaces")["rows"][-1]["subnet"] = "203.0.113.0/24"
        self.held(query(snap), "owner_secondary_conflict", "owner_address_scope_unknown")

    def test_cli_raw_route_agreement_alone_cannot_override_native_owner_conflict(self):
        folder = self.root / "secondary conflict"
        source = folder / "src"
        devices = _fixture(source, inputs=_with_extra_owner(_detail("192.0.2.9", secondary="192.0.2.2")))
        snap = _save(folder / "run", devices, source)
        code, report, err = cli(
            "forwarding", "path", folder / "run", SOURCE, TARGET, "--vrf", "default",
            "--select", f"{SOURCE}=fib", "--select", f"{NEXT}=fib", "--expected", digest(encode(snap)),
        )
        self.assertEqual((code, err), (2, ""))
        self.held(report, "owner_secondary_conflict")
        self.assertEqual(report["raw_rib_status"], "qualified")
        self.assertEqual(report["hops"][0]["status"], "inconclusive")
        self.assertEqual(report["hops"][1]["status"], "recorded_rib_fib_hop")
        self.assertEqual(report["hops"][1]["parsed_status"], "parsed_rib_fib_hop")

    def test_bad_selectors_and_controller_model(self):
        for options in (
            {"source": "unknown"}, {"selections": {SOURCE: "arbitrary"}},
            {"selections": {"unknown": "fib"}}, {"selections": []},
            {"vrf": None}, {"vrf": ""}, {"vrf": "default "},
            {"max_hops": True}, {"max_hops": 0}, {"max_hops": 65},
            {"destination": "0.0.0.0"}, {"destination": "224.0.0.1"},
            {"destination": "255.255.255.255"}, {"destination": 1},
        ):
            with self.subTest(options=options), self.assertRaises(ValueError):
                query(self.snap, **options)
        with patch.object(subject, "explain_route_evidence", side_effect=AssertionError("unsupported")):
            self.held(query({**self.snap, "provider": "controller"}), "not_direct_device_receipts")


if __name__ == "__main__":
    unittest.main()
