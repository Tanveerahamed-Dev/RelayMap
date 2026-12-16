"""Saved conditions don't turn missing evidence or independent models into facts."""

from copy import deepcopy
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.diagnostic_correlations import correlate_saved_diagnostic
from relaymap.diagnostic_expectations import (
    MAX_CONDITIONS_BYTES, decode_saved_conditions, evaluate_saved_conditions, validate_saved_conditions,
)
from relaymap.engine import Files, digest, encode, run, verify
from relaymap.forwarding_path_review import explain_forwarding_path
from relaymap.inventory import inventory, read_json
from relaymap.saved_diagnostic import build_saved_diagnostic
from tests.test_diagnostic_correlations import _capture, _SELECTION
from tests.test_forwarding_path_evidence import _detail
from tests.test_route_pair_evidence import (
    DESTINATION, FLEET, LEFT, RIGHT, SOURCE, fixture as pair_fixture,
)


_LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
_MATCHED = "matched_recorded_observations"
_ALL_NETWORK = (
    ("forward", "forward_rib", "recorded"), ("fib", "forward_fib", "recorded"),
    ("neighbors", "detailed_lldp", "recorded"), ("linked-fib", "forward_rib_fib", _MATCHED),
    ("linked-edge", "forward_path_lldp", _MATCHED), ("linked-port", "forward_egress_port", _MATCHED),
    ("port", "port_status", "connected"), ("vlan", "vlan_membership", "listed"),
    ("tree", "stp_state", "BLK"),
)
_EXACT_ACL = b"""Extended IP access list CONDITIONS-DEMO
    10 permit tcp host 203.0.113.42 host 198.51.100.74 eq 443
    20 deny ip any any
"""
_IMPLICIT_ACL = b"""Extended IP access list CONDITIONS-DEMO
    10 permit udp any any
"""


def _spec(diag, *clauses):
    return {"schema": 1, "diagnostic_request_sha256": diag["request_sha256"],
            "conditions": [{"id": key, "field": field, "expected": value} for key, field, value in clauses]}


def _state(output):
    return {row["id"]: row for row in output["conditions"]}


class SavedDiagnosticConditionsTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("saved offline evidence only")))
        cls.enterClassContext(patch("subprocess.Popen", side_effect=AssertionError("no commands")))
        cls.root = Path(cls.enterClassContext(TemporaryDirectory()))
        example = cls.root / "local documented SVI archive"
        run(inventory(read_json(_LAB / "diagnostic-network.json")), Files(_LAB / "diagnostic-network"), example)
        cls.svi = cls.from_files(example, _LAB / "diagnostic-request.json", acl=_LAB / "diagnostic-acl.txt")
        physical_raw, physical, proof = _capture(cls.root, "archived exact physical literals")
        cls.literal = cls.build("literal matched with independent permit", physical,
                                {**_SELECTION, "acl": {"name": "CONDITIONS-DEMO", "sequences": [10, 20]}},
                                acl=_EXACT_ACL)
        cls.implicit = cls.build("independent implicit deny", physical,
                                 {**_SELECTION, "acl": {"name": "CONDITIONS-DEMO", "sequences": [10]}},
                                 acl=_IMPLICIT_ACL)
        cls.unselected = cls.build("only routing requested", physical, {"flow": _SELECTION["flow"]})
        cls.acl_held = cls.build("independent ACL closure withheld", physical,
                                 {**_SELECTION, "acl": {"name": "CONDITIONS-DEMO", "sequences": [10, 30]}},
                                 acl=_EXACT_ACL)

        conflicting_inputs = cls.root / "physical but related owner ambiguous"
        copytree(physical_raw, conflicting_inputs)
        other = conflicting_inputs / "fabric-c"
        other.mkdir()
        (other / "ip_interfaces.txt").write_text(
            _detail("192.0.2.9", vrf="default", port="Vlan99", secondary="192.0.2.2"), encoding="ascii",
        )
        devices = [*proof["inventory"], {"name": "fabric-c", "host": "192.0.2.83",
                                         "platform": "cisco_nxos", "datasets": ["ip_interfaces"]}]
        guarded = cls.root / "physical with raw owner collision"
        run(inventory({"devices": devices}), Files(conflicting_inputs), guarded)
        cls.held_guard = cls.build("unselected FIB guarded literal", guarded, {**_SELECTION, "forward_fib": None})

        pair = cls.root / "actual separately recorded return"
        run(FLEET, Files(pair_fixture(cls.root / "return source files")), pair)
        cls.unnamed = cls.build("unnamed exact scope", pair, {"flow": {
            "source": {"device": LEFT, "ip": SOURCE, "vrf": "@unnamed"},
            "destination": {"device": RIGHT, "ip": DESTINATION, "vrf": "@unnamed"},
            "protocol": "icmp", "source_port": None, "destination_port": None,
        }})

    @classmethod
    def from_files(cls, run_folder, question, *, acl=None):
        return build_saved_diagnostic(
            run_folder, question, expected=digest((run_folder / "snapshot.json").read_bytes()),
            expected_request=digest(question.read_bytes()), acl_display=acl,
            expected_acl=digest(acl.read_bytes()) if acl else None,
        )

    @classmethod
    def build(cls, label, root, selected, *, acl=None):
        request = cls.root / (label + ".json")
        request.write_bytes(encode({"schema": 1, **selected}))
        acl_path = None
        if acl is not None:
            acl_path = cls.root / (label + ".acl")
            acl_path.write_bytes(acl)
        return cls.from_files(root, request, acl=acl_path)

    def evaluate(self, diag, *conditions):
        return evaluate_saved_conditions(diag, _spec(diag, *conditions))

    def test_all_reviewed_conditions_met_without_promotion_to_operational_verdict(self):
        clauses = (*_ALL_NETWORK, ("acl", "acl_decision", "permit"))
        spec = _spec(self.literal, *clauses)
        immutable = encode(self.literal)
        result = evaluate_saved_conditions(self.literal, spec)
        self.assertEqual((result["schema"], result["kind"], result["status"]),
                         (1, "saved_diagnostic_conditions", "recorded_conditions_met"))
        self.assertEqual(result["counts"], {"total": 10, "met": 10, "mismatch": 0, "unknown": 0})
        self.assertEqual([row["id"] for row in result["conditions"]], [c[0] for c in clauses])
        self.assertEqual(result["conditions_sha256"], digest(encode(spec)))
        self.assertEqual(result["diagnostic_request_sha256"], self.literal["request_sha256"])
        self.assertEqual(result["snapshot_sha256"], self.literal["snapshot_sha256"])
        self.assertEqual(encode(self.literal), immutable)
        found = _state(result)
        self.assertEqual(found["vlan"]["basis"], "projection")
        self.assertEqual(found["tree"]["basis"], "recorded")
        self.assertEqual(found["acl"]["basis"], "modeled_only")
        self.assertEqual(found["acl"]["locators"][0], {
            "role": "independent_acl_definition", "acl": "CONDITIONS-DEMO", "sha256": digest(_EXACT_ACL),
            "decision_kind": "first_recorded_match", "sequence": 10, "line": 2, "header_line": 1,
            "line_sha256": digest(_EXACT_ACL.splitlines()[1]),
        })
        self.assertNotIn("origin_snapshot", found["acl"]["locators"][0])
        for key, view in (("linked-edge", "forward_path_lldp"), ("linked-port", "forward_egress_port"),
                          ("linked-fib", "forward_rib_fib")):
            self.assertEqual(found[key]["locators"], next(row for row in self.literal["correlations"]
                                                         if row["kind"] == view)["receipts"])
        self.assertIn("does not establish authorization", result["statement_scope"])
        self.assertIn("ACL's placement or enforcement", result["statement_scope"])

    def test_actual_svi_holds_only_relations_and_return_other_sources_preserved(self):
        clauses = (*_ALL_NETWORK, ("return", "return_rib", "recorded"), ("acl", "acl_decision", "deny"))
        result = self.evaluate(self.svi, *clauses)
        self.assertEqual((result["status"], result["counts"]),
                         ("insufficient_recorded_evidence", {"total": 11, "met": 8, "mismatch": 0, "unknown": 3}))
        found = _state(result)
        for key, reason in (("return", "diagnostic_layer_held"), ("linked-edge", "diagnostic_correlation_held"),
                            ("linked-port", "diagnostic_correlation_held")):
            row = found[key]
            self.assertEqual((row["state"], row["actual"], row["basis"], row["locators"], row["reason"]),
                             ("unknown", None, None, [], reason))
        for key in ("neighbors", "port", "vlan", "tree", "acl", "linked-fib"):
            self.assertEqual(found[key]["state"], "met")
        output = self.evaluate(self.unnamed, ("out", "forward_rib", "recorded"), ("back", "return_rib", "recorded"))
        self.assertEqual((output["status"], output["counts"]["met"]), ("recorded_conditions_met", 2))
        locs = _state(output)
        self.assertEqual(locs["out"]["locators"][0]["device"], LEFT)
        self.assertEqual(locs["back"]["locators"][0]["device"], RIGHT)

    def test_known_mismatch_does_not_erase_unknown_and_no_inversion(self):
        clauses = (("tree", "stp_state", "FWD"), ("vlan", "vlan_membership", "unlisted"),
                   ("port", "port_status", "disabled"), ("return", "return_rib", "recorded"),
                   ("policy", "acl_decision", "permit"))
        result = self.evaluate(self.svi, *clauses)
        self.assertEqual(result["status"], "recorded_condition_mismatch")
        self.assertEqual(result["counts"], {"total": 5, "met": 0, "mismatch": 4, "unknown": 1})
        found = _state(result)
        for key, value in (("tree", "BLK"), ("vlan", "listed"), ("port", "connected"), ("policy", "deny")):
            row = found[key]
            self.assertEqual((row["state"], row["actual"], row["reason"]),
                             ("mismatch", value, "qualified_observed_value_differs"))
            self.assertTrue(row["locators"])
        omitted = self.evaluate(self.unselected, ("no-table", "forward_fib", "recorded"),
                                ("unlisted-is-not-default", "vlan_membership", "unlisted"),
                                ("denied-is-not-default", "acl_decision", "deny"),
                                ("no-relation", "forward_egress_port", _MATCHED))
        self.assertEqual(omitted["counts"], {"total": 4, "met": 0, "mismatch": 0, "unknown": 4})
        for row in omitted["conditions"]:
            self.assertIsNone(row["actual"])
            self.assertEqual(row["locators"], [])

    def test_guard_failure_only_holds_the_link_not_the_two_independent_layers(self):
        self.assertEqual(self.held_guard["correlation_source_guard"]["status"], "inconclusive")
        selected = (("lldp", "detailed_lldp", "recorded"), ("tree", "stp_state", "BLK"),
                    ("linked-edge", "forward_path_lldp", _MATCHED),
                    ("linked-port", "forward_egress_port", _MATCHED))
        result = self.evaluate(self.held_guard, *selected)
        self.assertEqual(result["counts"], {"total": 4, "met": 2, "mismatch": 0, "unknown": 2})
        for mutation, reason in (
            (lambda data: data.pop("correlation_source_guard"), "correlation_source_guard_unqualified"),
            (lambda data: data["correlation_source_guard"].update(status="not_needed"),
             "correlation_source_guard_unqualified"),
            (lambda data: data["correlation_source_guard"]["route_inputs"][0].update(sha256="1" * 64),
             "correlation_source_guard_unbound"),
            (lambda data: data["correlations"][1]["receipts"][0].update(origin_snapshot="0" * 32),
             "diagnostic_correlation_receipt_mismatch"),
        ):
            with self.subTest(reason=reason):
                diagnostics = deepcopy(self.literal)
                mutation(diagnostics)
                result = _state(self.evaluate(diagnostics, *selected))
                self.assertEqual((result["linked-edge"]["actual"], result["linked-edge"]["reason"]), (None, reason))
                self.assertEqual((result["lldp"]["state"], result["tree"]["state"]), ("met", "met"))

    def test_acl_requires_modeled_closure_pin_and_decision_not_advisory(self):
        clause = ("acl", "acl_decision", "deny")
        held = _state(self.evaluate(self.acl_held, clause))["acl"]
        self.assertEqual((held["state"], held["reason"], held["locators"]),
                         ("unknown", "diagnostic_layer_held", []))
        model = _state(self.evaluate(self.implicit, clause))["acl"]
        self.assertEqual((model["state"], model["basis"]), ("met", "modeled_only"))
        self.assertEqual(model["locators"][0], {
            "role": "independent_acl_definition", "acl": "CONDITIONS-DEMO", "sha256": digest(_IMPLICIT_ACL),
            "decision_kind": "implicit_deny", "sequence": None, "line": None, "line_sha256": None, "header_line": 1,
        })
        for branch, value in (
            (("source", "sha256_matches"), False), (("closure", "qualified"), False),
            (("flow", "destination_port"), 80), (("decision", "line"), 3),
            (("decision", "line_sha256"), "unverified"),
        ):
            with self.subTest(branch=branch):
                fake = deepcopy(self.literal)
                first, second = branch
                fake["layers"]["acl_model"]["evidence"][first][second] = value
                row = _state(self.evaluate(fake, clause))["acl"]
                self.assertEqual((row["state"], row["actual"], row["locators"]), ("unknown", None, []))

    def test_missing_foreign_or_unsupported_original_receipt_cannot_qualify(self):
        edits = (
            (lambda data: data["layers"].pop("local_port_vlan"), ("tree", "stp_state", "BLK"),
             "diagnostic_layer_missing"),
            (lambda data: data["layers"]["local_port_vlan"]["evidence"]["stp_evidence"]["raw_audit"]["witness"].update(status="LIS"),
             ("tree", "stp_state", "BLK"), "diagnostic_value_unbound_or_unsupported"),
            (lambda data: data["layers"]["local_port_vlan"]["evidence"]["port_status_evidence"].update(origin_snapshot="1" * 32),
             ("port", "port_status", "connected"), "current_display_receipt_unbound"),
            (lambda data: data["layers"]["local_port_vlan"]["evidence"]["switchport_evidence"]["raw_audit"]["witness"].update(vlan=20),
             ("membership", "vlan_membership", "listed"), "local_port_vlan_witness_unbound"),
            (lambda data: data["layers"]["forward_fib"]["evidence"].update(raw_fib_status="not_attempted"),
             ("fib", "forward_fib", "recorded"), "strict_fib_raw_audits_unqualified"),
        )
        for mutate, clause, reason in edits:
            with self.subTest(field=clause[1]):
                diagnostics = deepcopy(self.literal)
                mutate(diagnostics)
                row = self.evaluate(diagnostics, clause)["conditions"][0]
                self.assertEqual((row["state"], row["actual"], row["reason"], row["locators"]),
                                 ("unknown", None, reason, []))

    def test_closed_schema_distinct_ids_and_conditions_denominator_stay_ordered(self):
        normal = _spec(self.svi, ("one", "stp_state", "BLK"))
        self.assertEqual(decode_saved_conditions(encode(normal)), normal)
        self.assertEqual(validate_saved_conditions(normal), normal)
        cases = (
            {**normal, "schema": True}, {**normal, "extra": 2}, {**normal, "conditions": []},
            {**normal, "diagnostic_request_sha256": "A" * 64},
            {**normal, "conditions": [{"id": "x", "field": "reachability", "expected": "reachable"}]},
            {**normal, "conditions": [{"id": "x", "field": "forward_rib", "expected": "held"}]},
            {**normal, "conditions": [{"id": "x", "field": "stp_state", "expected": "blk"}]},
            {**normal, "conditions": [{"id": "x\ny", "field": "stp_state", "expected": "BLK"}]},
            {**normal, "conditions": [{"id": "x", "field": "stp_state", "expected": True}]},
            {**normal, "conditions": [{"id": "x", "field": "stp_state", "expected": "BLK", "operator": "not_equals"}]},
            _spec(self.svi, ("Repeat", "stp_state", "BLK"), ("repeat", "stp_state", "BLK")),
            _spec(self.svi, *((str(i), "stp_state", "BLK") for i in range(25))),
        )
        for i, data in enumerate(cases):
            with self.subTest(i=i):
                with self.assertRaises(ValueError):
                    validate_saved_conditions(data)
        for raw in (b"", b" " * (MAX_CONDITIONS_BYTES + 1), b'{"schema":1,"schema":1}'):
            with self.assertRaises(ValueError):
                decode_saved_conditions(raw)
        with self.assertRaisesRegex(ValueError, "does not match the pinned diagnostic request"):
            evaluate_saved_conditions(self.literal, normal)
        with self.assertRaisesRegex(ValueError, "original snapshot pin"):
            self.evaluate({**self.literal, "kind": "diagnostic-copy"}, ("one", "stp_state", "BLK"))
        maxed = self.evaluate(self.svi, *((str(i), "stp_state", "BLK") for i in range(24)))
        self.assertEqual(maxed["counts"], {"total": 24, "met": 24, "mismatch": 0, "unknown": 0})
        self.assertEqual([row["id"] for row in maxed["conditions"]], list(map(str, range(24))))
        mixed = self.evaluate(self.svi, ("first", "stp_state", "BLK"), ("other", "stp_state", "FWD"))
        self.assertEqual([row["state"] for row in mixed["conditions"]], ["met", "mismatch"])


_RETURN_REQUEST = {_SELECTION["flow"]["destination"]["device"]: "fib", "fabric-c": "fib",
                   _SELECTION["flow"]["source"]["device"]: "fib"}
_RETURN_CLAUSES = (("out-rib", "forward_rib", "recorded"), ("out-fib", "forward_fib", "recorded"),
                   ("out-link", "forward_rib_fib", _MATCHED), ("in-rib", "return_rib", "recorded"),
                   ("in-fib", "return_fib", "recorded"), ("in-link", "return_rib_fib", _MATCHED))


class ReturnFibDiagnosticConditionsTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("offline return fields only")))
        cls.enterClassContext(patch("subprocess.Popen", side_effect=AssertionError("no device commands")))
        cls.root = Path(cls.enterClassContext(TemporaryDirectory()))
        cls.good_run = cls.capture("separate asymmetric saved routes")
        cls.drop_run = cls.capture("only return FIB prints Drop", drop=True)
        cls.legacy = cls.build_v1(cls.good_run)
        cls.v2 = cls.v2_envelope(cls.good_run)
        cls.drop = cls.v2_envelope(cls.drop_run)
        cls.not_selected = cls.v2_envelope(cls.good_run, return_fib=None)

    @classmethod
    def capture(cls, label, *, drop=False):
        # Extend the two independently authored TEST-NET direct captures
        # with a third node that participates only in the return direction.
        original, _, proof = _capture(cls.root, label + " base")
        raw = cls.root / (label + " distinct raw")
        copytree(original, raw)
        a, b, c = "fabric-a", "fabric-b", "fabric-c"
        head = b'IP Route Table for VRF "default"\n\n'
        fib_head = (raw / a / "fib.txt").read_bytes().split(b"198.51.100.0/24", 1)[0]
        reverse = b"203.0.113.0/24, ubest/mbest: 1/0\n"
        replies = {
            a: {
                "interfaces": _assigned_address("Eth1/1", "192.0.2.1"),
                "routes": (raw / a / "routes.txt").read_bytes().rstrip(b"\n") + b"\n"
                          + reverse.rstrip(b"\n") + b", attached\n"
                          b"    *via 203.0.113.1, Vlan100, [0/0], 2d09h, direct\n",
                "fib": (raw / a / "fib.txt").read_bytes().rstrip(b"\n") + b"\n"
                       b"203.0.113.0/24      Attached           Vlan100\n",
            },
            b: {
                "routes": (raw / b / "routes.txt").read_bytes().rstrip(b"\n") + b"\n" + reverse
                          + b"    *via 192.0.2.3, Eth1/9, [1/0], 1d10h, static\n",
                "fib": (raw / b / "fib.txt").read_bytes().rstrip(b"\n") + b"\n" + (
                    b"203.0.113.0/24      Drop               Null0\n" if drop
                    else b"203.0.113.0/24      192.0.2.3          Eth1/9\n"
                ),
            },
            c: {
                "interfaces": _assigned_address("Eth1/4", "192.0.2.3"),
                "routes": head + reverse + b"    *via 192.0.2.1, Eth1/3, [1/0], 1d10h, static\n",
                "fib": fib_head + b"203.0.113.0/24      192.0.2.1          Eth1/3\n",
            },
        }
        devices = {record["name"]: deepcopy(record) for record in proof["inventory"]}
        devices[c] = {"name": c, "host": "192.0.2.83", "platform": "cisco_nxos", "datasets": []}
        for name, inputs in replies.items():
            directory = raw / name
            directory.mkdir(exist_ok=True)
            for dataset, body in inputs.items():
                (directory / (dataset + ".txt")).write_bytes(body)
                if dataset not in devices[name]["datasets"]:
                    devices[name]["datasets"].append(dataset)
        output = cls.root / (label + " verified")
        run(inventory({"devices": list(devices.values())}), Files(raw), output)
        snapshot = verify(output, expected=digest((output / "snapshot.json").read_bytes()))
        return raw, output, snapshot

    @classmethod
    def build_v1(cls, captured, *, forward_fib=_SELECTION["forward_fib"]):
        _, path, _ = captured
        question = cls.root / (path.name + " v1.json")
        question.write_bytes(encode({"schema": 1, **_SELECTION, "forward_fib": forward_fib}))
        return SavedDiagnosticConditionsTests.from_files(path, question)

    @classmethod
    def v2_envelope(cls, captured, *, return_fib=_RETURN_REQUEST, forward_fib=_SELECTION["forward_fib"]):
        # This tests the new conditions contract on actual offline reader
        # outputs, assembled independently of the V2 CLI adapter.
        _, path, snapshot = captured
        version1 = cls.build_v1(captured, forward_fib=forward_fib)
        selection = {**version1["selection"], "schema": 2, "return_fib": return_fib}
        if return_fib is None:
            evidence = {"state": "not_selected", "reasons": [], "evidence": None}
            correlation = {"kind": "return_rib_fib", "status": "not_selected", "reason": None, "receipts": []}
        else:
            source, target = (selection["flow"][key] for key in ("source", "destination"))
            view = explain_forwarding_path(path, snapshot, target["device"], source["ip"],
                                           vrf=target["vrf"], selections=return_fib, max_hops=selection["max_hops"])
            good = view["status"] == "recorded_rib_fib_path"
            evidence = {"state": "recorded" if good else "held",
                        "reasons": [] if good else view["evidence_gaps"], "evidence": view}
            direction = version1["layers"]["return_rib"]["evidence"]
            projected = {"snapshot": snapshot["id"], "snapshot_source": snapshot["source"],
                         "source": target, "destination": source, "forward": direction}
            query = {"flow": {**selection["flow"], "source": target, "destination": source},
                     "max_hops": selection["max_hops"], "forward_fib": return_fib,
                     "adjacency": None, "port": None, "acl": None}
            correlation = {**correlate_saved_diagnostic(snapshot["id"], query, routing=projected, fib=view)[0],
                           "kind": "return_rib_fib"}
        layers = {**version1["layers"], "return_fib": evidence}
        return {**version1, "schema": 2, "selection": selection, "request_sha256": digest(encode(selection)),
                "layers": layers, "counts": {key: sum(v["state"] == key for v in layers.values())
                                            for key in version1["counts"]},
                "correlations": [*version1["correlations"], correlation],
                "unestablished": {**{k: v for k, v in version1["unestablished"].items() if k != "return_fib"},
                                  "actual_return_delivery": "not_evaluated"}}

    def evaluate(self, diagnostic, *clauses):
        return _state(evaluate_saved_conditions(diagnostic, _spec(diagnostic, *(clauses or _RETURN_CLAUSES))))

    def test_explicit_asymmetric_with_three_return_devices_and_separate_typed_receipts(self):
        clauses = (*_RETURN_CLAUSES, ("physical-source-link", "forward_path_lldp", _MATCHED))
        answer = evaluate_saved_conditions(self.v2, _spec(self.v2, *clauses))
        self.assertEqual(answer["counts"], {"total": 7, "met": 7, "mismatch": 0, "unknown": 0})
        self.assertEqual(answer["status"], "recorded_conditions_met")
        states = _state(answer)
        forward, back = states["out-link"]["locators"], states["in-link"]["locators"]
        self.assertEqual([p["device"] for p in forward if p["role"] == "rib"], ["fabric-a", "fabric-b"])
        self.assertEqual([p["device"] for p in back if p["role"] == "rib"], ["fabric-b", "fabric-c", "fabric-a"])
        self.assertEqual([p["device"] for p in back if p["role"] == "next_hop_owner"], ["fabric-c", "fabric-a"])
        self.assertEqual(back, states["in-fib"]["locators"])
        self.assertTrue(all(p["origin_snapshot"] == self.v2["snapshot"] for p in back))
        forward_view = self.v2["layers"]["forward_fib"]["evidence"]
        back_view = self.v2["layers"]["return_fib"]["evidence"]
        self.assertEqual((forward_view["destination"], back_view["destination"]), ("198.51.100.74", "203.0.113.42"))
        self.assertNotEqual({(r["device"], r["row"]) for r in forward if r["role"] == "fib"},
                            {(r["device"], r["row"]) for r in back if r["role"] == "fib"})

    def test_return_can_qualify_when_forward_fib_is_explicitly_unselected(self):
        answer = self.evaluate(self.v2_envelope(self.good_run, forward_fib=None))
        self.assertEqual([answer[key]["state"] for key in ("out-rib", "out-fib", "out-link",
                                                         "in-rib", "in-fib", "in-link")],
                         ["met", "unknown", "unknown", "met", "met", "met"])
        self.assertEqual(answer["out-fib"]["reason"], "diagnostic_layer_not_selected")
        self.assertEqual(answer["out-link"]["reason"], "diagnostic_correlation_not_selected")

    def test_return_only_printed_drop_does_not_erase_forward_or_recorded_return_rib(self):
        result = self.evaluate(self.drop)
        self.assertEqual({key: row["state"] for key, row in result.items()}, {
            "out-rib": "met", "out-fib": "met", "out-link": "met", "in-rib": "met",
            "in-fib": "unknown", "in-link": "unknown",
        })
        self.assertEqual(result["in-fib"]["reason"], "diagnostic_layer_held")
        self.assertEqual(result["in-link"]["reason"], "diagnostic_correlation_held")
        self.assertIn("different_actions", self.drop["layers"]["return_fib"]["evidence"]["evidence_gaps"])
        self.assertIsNone(result["in-fib"]["actual"])
        self.assertEqual(result["in-link"]["locators"], [])

    def test_null_partial_or_foreign_scope_return_never_borrows_forward(self):
        omitted = self.evaluate(self.not_selected)
        self.assertEqual((omitted["in-fib"]["reason"], omitted["in-link"]["reason"]),
                         ("diagnostic_layer_not_selected", "diagnostic_correlation_not_selected"))
        self.assertEqual(omitted["out-fib"]["state"], "met")
        incomplete = self.v2_envelope(self.good_run, return_fib={"fabric-b": "fib", "fabric-a": "fib"})
        self.assertIn("forwarding_selection_missing", incomplete["layers"]["return_fib"]["evidence"]["evidence_gaps"])
        self.assertEqual((self.evaluate(incomplete)["in-fib"]["state"], self.evaluate(incomplete)["in-link"]["state"]),
                         ("unknown", "unknown"))
        for edit, reason in (
            (lambda d: d["layers"].update(return_fib=deepcopy(d["layers"]["forward_fib"])),
             "return_fib_not_bound_to_branch"),
            (lambda d: d["layers"]["return_fib"]["evidence"].update(vrf="BLUE"), "fib_scope_mismatch"),
            (lambda d: d["layers"]["return_fib"]["evidence"].update(snapshot="1" * 32), "fib_snapshot_mismatch"),
            (lambda d: d["layers"]["return_fib"]["evidence"].update(destination="203.0.113.43"),
             "fib_endpoint_anchor_mismatch"),
        ):
            with self.subTest(reason=reason):
                candidate = deepcopy(self.v2)
                edit(candidate)
                rows = self.evaluate(candidate)
                self.assertEqual((rows["in-fib"]["state"], rows["in-fib"]["reason"]), ("unknown", reason))
                self.assertEqual(rows["in-link"]["state"], "unknown")
                self.assertEqual((rows["in-rib"]["state"], rows["out-link"]["state"]), ("met", "met"))

    def test_mismatched_or_missing_return_rows_and_v1_disguise_hold(self):
        for edit, reason in (
            (lambda d: d["correlations"][-1].update(receipts=deepcopy(d["correlations"][0]["receipts"])),
             "diagnostic_correlation_receipt_mismatch"),
            (lambda d: d["correlations"][-1]["receipts"].reverse(), "diagnostic_correlation_receipt_mismatch"),
            (lambda d: d["layers"].update(return_rib=deepcopy(d["layers"]["forward_rib"])),
             "routing_endpoint_anchor_mismatch"),
            (lambda d: d["correlations"].pop(), "diagnostic_correlation_missing"),
            (lambda d: d["layers"].pop("return_fib"), "diagnostic_layer_missing"),
        ):
            with self.subTest(reason=reason):
                candidate = deepcopy(self.v2)
                edit(candidate)
                rows = self.evaluate(candidate)
                self.assertEqual((rows["in-link"]["state"], rows["in-link"]["reason"]), ("unknown", reason))
                self.assertEqual(rows["in-link"]["locators"], [])
        disguised = deepcopy(self.legacy)
        disguised["layers"]["return_fib"] = self.v2["layers"]["return_fib"]
        disguised["correlations"].append(self.v2["correlations"][-1])
        rows = self.evaluate(disguised)
        for key in ("in-fib", "in-link"):
            self.assertEqual((rows[key]["state"], rows[key]["reason"], rows[key]["actual"]),
                             ("unknown", "diagnostic_schema_2_required", None))

    def test_selected_schema_and_exact_independent_map_are_required(self):
        for edit in (lambda d: d["selection"].pop("return_fib"),
                     lambda d: d["selection"].update(return_fib={}),
                     lambda d: d["selection"].update(return_fib={"fabric-b": "not-a-forwarding-dataset"}),
                     lambda d: d["selection"].update(schema=1)):
            bad = deepcopy(self.v2)
            edit(bad)
            rows = self.evaluate(bad)
            self.assertEqual((rows["in-fib"]["state"], rows["in-fib"]["reason"]),
                             ("unknown", "diagnostic_selection_unbound"))
        with self.assertRaisesRegex(ValueError, "pinned diagnostic request"):
            evaluate_saved_conditions(self.v2, _spec(self.legacy, *_RETURN_CLAUSES))


def _assigned_address(port, address):
    return (f'IP Interface Status for VRF "default"(1)\n'
            "Interface            IP Address      Interface Status\n"
            f"{port:<21}{address:<16}protocol-up/link-up/admin-up\n").encode("ascii")
