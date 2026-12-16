"""Check private saved diagnostic rendering and its exact evidence boundaries."""

from copy import deepcopy
from hashlib import sha256
from html.parser import HTMLParser
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from relaymap.diagnostic_report import render_diagnostic_report
from relaymap.engine import Files, digest, encode, run
from relaymap.inventory import inventory, read_json

LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"


class Dom(HTMLParser):
    def __init__(self, body):
        super().__init__()
        self.elements, self.text = [], []
        self.feed(body.decode("utf-8"))

    def handle_starttag(self, name, attrs):
        self.elements.append((name, dict(attrs)))

    def handle_data(self, data):
        self.text.append(data)


def layer(state, evidence=None, reasons=()):
    return {"state": state, "description": "Test evidence for this layer.", "evidence": evidence, "reasons": list(reasons)}


def terminal(pin="a" * 64):
    return {"device": "fabric-a", "dataset": "routes", "row": 3, "basis": "current",
            "binding": "bound", "sha256": pin}


def model():
    route = terminal()
    step = {"device": "fabric-a", "prefix": "198.51.100.0/24", "vrf": "default", "route_receipt": route}
    branch = {"stop": "connected_route", "evidence_status": "recorded_candidate", "steps": [step]}
    lldp = {
        "status": "recorded_reciprocal_lldp_detail",
        "edge": {"from": "fabric-a", "from_port": "Eth1/2", "to": "fabric-b", "to_port": "Eth1/2"},
        "inputs": [{
            "direction": "forward", "device": "fabric-a",
            "receipt": {"dataset": "lldp", "binding": "bound", "row": 2},
            "table_receipt": {"device_number": 1, "result_number": 4, "sha256": "b" * 64},
            "raw_audit": {"status": "qualified", "witness": {"local_line": 9, "remote_line": 16}},
        }],
    }
    port = {
        "device": "fabric-a", "port": "Eth1/2", "vlan": 10, "printed_fields": {
            "port_status": "connected", "mode": "trunk", "vlan_membership": "listed",
            "stp_role": "Altn", "stp_state": "BLK",
        },
        "stp_evidence": {
            "receipt": {"dataset": "stp.10", "result_number": 6},
            "raw_audit": {"status": "qualified", "witness": {"row_number": 4, "line_number": 23}},
        },
    }
    fib = {"hops": [{
        "device": "fabric-a", "selection": "fib", "status": "recorded_rib_fib_hop", "route_receipt": route,
        "forwarding_receipt": {**route, "dataset": "fib", "row": 5},
        "raw_rib_audit": {"status": "qualified", "witnesses": [
            {"row_number": 2, "nexthop_line": 987}, {"row_number": 3, "nexthop_line": 33},
        ]},
        "raw_fib_audit": {"status": "qualified", "witnesses": [{"row_number": 5, "nexthop_line": 41}]},
    }]}
    return {
        "schema": 1, "kind": "saved_reachability_diagnostic", "status": "diagnostic_report", "snapshot": "1" * 32,
        "snapshot_sha256": "a" * 64, "request_sha256": "b" * 64, "acl_display_sha256": "c" * 64,
        "selection": {"flow": {
            "source": {"device": "fabric-a", "ip": "192.0.2.1", "vrf": "default"},
            "destination": {"device": "fabric-b", "ip": "198.51.100.44", "vrf": "default"},
            "protocol": "tcp", "source_port": 53000, "destination_port": 443,
        }},
        "layers": {
            "forward_rib": layer("recorded", {"branches": [branch]}),
            "return_rib": layer("held", {"branches": []}, ["terminal_route_not_established"]),
            "forward_fib": layer("recorded", fib),
            "detailed_lldp": layer("recorded", lldp),
            "local_port_vlan": layer("recorded", port),
            "acl_model": layer("modeled_only", {
                "status": "modeled_deny", "decision": {"action": "deny", "kind": "first_match", "sequence": 10, "line": 2},
            }),
        },
        "counts": {"recorded": 4, "held": 1, "not_selected": 0, "modeled_only": 1},
        "correlations": [
            {"kind": "forward_rib_fib", "status": "matched_recorded_observations", "reason": None,
             "receipts": [{"role": "fib", "hop": 1, "device": "fabric-a", "dataset": "fib",
                           "row": 5, "sha256": "d" * 64, "origin_snapshot": "1" * 32, "raw_lines": [40, 41]}]},
            {"kind": "forward_path_lldp", "status": "inconclusive", "reason": "scope_mismatch", "receipts": []},
        ],
        "unestablished": {"live_reachability": "not_evaluated", "policy_enforcement": "not_evaluated"},
        "statement_scope": "Saved observations only; no packet path or deployed policy is established.",
    }


def model_v2(state="recorded"):
    fixture = model()
    fixture["schema"] = 2
    selection = fixture["selection"]
    selection["schema"] = 2
    fixture["unestablished"]["actual_return_delivery"] = "not_evaluated"
    chosen = state != "not_selected"
    selection["return_fib"] = {"fabric-b": "fib", "fabric-c": "fib", "fabric-a": "fib"} if chosen else None
    route = {**terminal("e" * 64), "device": "fabric-c", "row": 9}
    fib = {**route, "dataset": "fib", "row": 7, "sha256": "f" * 64}
    hop = {
        "device": "fabric-c", "status": "recorded_rib_fib_hop" if state == "recorded" else "inconclusive",
        "selection": "fib", "route_receipt": route, "forwarding_receipt": fib,
        "raw_rib_audit": {"status": "qualified", "witnesses": [{"row_number": 9, "nexthop_line": 56}]},
        "raw_fib_audit": {"status": "qualified", "witnesses": [{"row_number": 7, "nexthop_line": 75}]},
        "internal_raw": "INTERNAL RETURN BODY NOT TO PRINT",
    }
    evidence = {
        "snapshot": fixture["snapshot"], "source": "fabric-b", "destination": "192.0.2.1", "vrf": "default",
        "selections": selection["return_fib"], "status": "recorded_rib_fib_path" if state == "recorded" else "inconclusive",
        "hops": [hop],
    } if chosen else None
    fixture["layers"]["return_fib"] = layer(state, evidence, ["return_selected_fib_held"] if state == "held" else [])
    if chosen:
        route_step = {"device": "fabric-c", "prefix": "192.0.2.0/24", "vrf": "default", "route_receipt": route}
        fixture["layers"]["return_rib"] = layer("recorded", {"branches": [
            {"stop": "connected_route", "evidence_status": "recorded_candidate", "steps": [route_step]},
        ]})
    fixture["counts"] = {key: sum(item["state"] == key for item in fixture["layers"].values())
                         for key in ("recorded", "held", "not_selected", "modeled_only")}
    fixture["correlations"] += [
        {"kind": "forward_egress_port", "status": "not_selected", "reason": None, "receipts": []},
        {"kind": "return_rib_fib", "status": {"recorded": "matched_recorded_observations", "held": "inconclusive",
                                            "not_selected": "not_selected"}[state],
         "reason": "return_fib_unqualified" if state == "held" else None,
         "receipts": [{"role": "fib", "hop": 2, "device": "fabric-c", "dataset": "fib",
                       "row": 7, "sha256": "f" * 64, "origin_snapshot": fixture["snapshot"], "raw_lines": [75]}]
         if state == "recorded" else []},
    ]
    return fixture


def card(page, name):
    return page.split(f'id="layer-{name}"'.encode(), 1)[1].split(b"</article>", 1)[0]


class DiagnosticReportTests(unittest.TestCase):
    def test_v1_report_is_byte_exact_at_original_supported_schema(self):
        body = render_diagnostic_report(model())
        self.assertEqual(sha256(body).hexdigest(), "78f970b0e0d7954912b67a93083938bda89915c35434de2f4c977d253adb9c59")
        self.assertIn(b"Six independent evidence layers", body)
        self.assertNotIn(b"layer-return_fib", body)

    def test_v2_return_fib_anchors_sources_and_fourth_check_are_independent(self):
        body = render_diagnostic_report(model_v2())
        self.assertIn(b"Seven independent evidence layers", body)
        ret = card(body, "return_fib")
        self.assertIn(b'data-state="recorded"', ret)
        for label in (b"Declared return start", b"fabric-b", b"198.51.100.44", b"Return lookup target IPv4",
                      b"192.0.2.1", b"Return FIB hop 1, FIB locator", b"fabric-c", b">75<"):
            self.assertIn(label, ret)
        self.assertNotIn(b"fabric-c", card(body, "forward_fib"))
        self.assertIn(b"Cross-check 4: Return RIB and independently selected FIB", body)
        self.assertIn(b"actual return delivery: not evaluated", body)
        self.assertNotIn(b"return fib: not evaluated", body)
        self.assertIn(b"does not reverse the forward hops", body)
        self.assertIn(b"No combined verdict.", body)
        self.assertNotIn(b"INTERNAL RETURN BODY NOT TO PRINT", body)

    def test_v2_return_fib_held_and_null_are_different_and_do_not_change_forward_receipt(self):
        recorded = render_diagnostic_report(model_v2())
        for state in ("held", "not_selected"):
            with self.subTest(state=state):
                body = render_diagnostic_report(model_v2(state))
                self.assertEqual(card(recorded, "forward_fib"), card(body, "forward_fib"))
                ret = card(body, "return_fib")
                self.assertIn(f'data-state="{state}"'.encode(), ret)
                self.assertIn(b"return_selected_fib_held" if state == "held" else b"No optional input was selected", ret)
                fourth = body.split(b"Cross-check 4: ", 1)[1].split(b"</article>", 1)[0]
                self.assertNotIn(b"locator", fourth)
                self.assertNotIn(b"matched recorded observations", fourth)

    def test_v2_never_displays_malformed_or_opposite_direction_receipts(self):
        for bad in ("shape", "missing_choice", "forward_target", "forward_start", "different_pin_selection",
                     "matched_without_receipt", "missing_check", "legacy_limit", "matched_without_return_rib",
                    "foreign_body", "foreign_receipt", "wrong_selection_version", "held_view_claimed_as_recorded"):
            with self.subTest(bad=bad):
                fixture = model_v2()
                evidence = fixture["layers"]["return_fib"]["evidence"]
                if bad == "shape":
                    del fixture["layers"]["return_fib"]
                elif bad == "missing_choice":
                    del fixture["selection"]["return_fib"]
                elif bad == "forward_target":
                    evidence["destination"] = fixture["selection"]["flow"]["destination"]["ip"]
                elif bad == "forward_start":
                    evidence["source"] = fixture["selection"]["flow"]["source"]["device"]
                elif bad == "different_pin_selection":
                    evidence["selections"] = {"fabric-b": "cef_detail"}
                elif bad == "matched_without_receipt":
                    fixture["correlations"][3]["receipts"] = []
                elif bad == "missing_check":
                    fixture["correlations"].pop()
                elif bad == "legacy_limit":
                    fixture["unestablished"]["return_fib"] = "not_evaluated"
                elif bad == "foreign_body":
                    evidence["snapshot"] = "2" * 32
                elif bad == "foreign_receipt":
                    fixture["correlations"][3]["receipts"][0]["origin_snapshot"] = "2" * 32
                elif bad == "wrong_selection_version":
                    fixture["selection"]["schema"] = 1
                elif bad == "held_view_claimed_as_recorded":
                    evidence["status"] = "inconclusive"
                elif bad == "matched_without_return_rib":
                    fixture["layers"]["return_rib"]["state"] = "held"
                    fixture["counts"]["held"] += 1
                    fixture["counts"]["recorded"] -= 1
                with self.assertRaises(ValueError):
                    render_diagnostic_report(fixture)

    def test_receipts_and_layer_states_are_explicit_and_modes_stay_independent(self):
        fixture = model()
        original = deepcopy(fixture)
        with (patch("builtins.open", side_effect=AssertionError("pure renderer cannot read files")),
              patch("socket.socket", side_effect=AssertionError("renderer cannot connect"))):
            body = render_diagnostic_report(fixture)
        self.assertEqual(fixture, original)
        self.assertEqual(render_diagnostic_report(deepcopy(fixture)), body)
        dom = Dom(body)
        states = {a["data-layer"]: a["data-state"] for tag, a in dom.elements if tag == "article" and "data-layer" in a}
        self.assertEqual(states, {key: value["state"] for key, value in fixture["layers"].items()})
        for text in (b"No combined verdict.", b"Transport and ports", b"One-based native result row",
                     b"Physical line in saved reply: next hop", b"One-based device position",
                     b"Physical line in saved reply: remote port ID", b"live reachability: not evaluated",
                     b"scope mismatch", b"Cross-check 1", b"Physical lines in that saved reply", b">40, 41<"):
            self.assertIn(text, body)
        self.assertIn(b">33<", card(body, "forward_fib"))
        self.assertIn(b">41<", card(body, "forward_fib"))
        self.assertNotIn(b">987<", card(body, "forward_fib"))
        self.assertIn(b"terminal_route_not_established", card(body, "return_rib"))
        self.assertNotIn(b"Modeled deny", card(body, "return_rib"))
        self.assertIn(b"Modeled deny", card(body, "acl_model"))
        self.assertIn(b"Physical line in the separate ACL display", card(body, "acl_model"))
        self.assertIn(b"BLK", card(body, "local_port_vlan"))
        self.assertIn(b"listed", card(body, "local_port_vlan"))
        self.assertIn(b"Neither proves a frame was forwarded or dropped", card(body, "local_port_vlan"))

    def test_not_selected_and_held_acl_reasons_do_not_promote_a_partial_match(self):
        fixture = model()
        fixture["layers"]["forward_fib"] = layer("not_selected")
        fixture["layers"]["acl_model"]["state"] = "held"
        fixture["layers"]["acl_model"]["reasons"] = ["reviewed_sequences_mismatch"]
        fixture["counts"] = {"recorded": 3, "held": 2, "not_selected": 1, "modeled_only": 0}
        body = render_diagnostic_report(fixture)
        self.assertIn(b"No optional input was selected", card(body, "forward_fib"))
        self.assertIn(b"No qualified modeled outcome", card(body, "acl_model"))
        self.assertNotIn(b"Modeled deny", card(body, "acl_model"))
        self.assertIn(b"reviewed_sequences_mismatch", card(body, "acl_model"))

    def test_excerpts_are_bounded_and_result_cannot_emit_arbitrary_output_fields(self):
        fixture = model()
        branch = deepcopy(fixture["layers"]["forward_rib"]["evidence"]["branches"][0])
        branch["steps"] = branch["steps"] * 12
        fixture["layers"]["forward_rib"]["evidence"]["branches"] = [deepcopy(branch) for _ in range(8)]
        fixture["layers"]["forward_rib"]["evidence"]["raw_response"] = "DO NOT PRINT THE ORIGINAL RESPONSE"
        fixture["selection"]["file"] = "/private/operator/directory"
        fixture["selection"]["flow"]["source"]["device"] = '<img src="https://example.test/x"><script>bad()</script>'
        body = render_diagnostic_report(fixture)
        self.assertEqual(card(body, "forward_rib").count(b"route locator</summary>"), 4)
        self.assertIn(b"Showing 2 of 8 branches", body)
        self.assertIn(b"&lt;img src=&quot;https://example.test/x&quot;&gt;", body)
        self.assertNotIn(b"DO NOT PRINT THE ORIGINAL RESPONSE", body)
        self.assertNotIn(b"/private/operator/directory", body)
        dom = Dom(body)
        tag_names = {name for name, _ in dom.elements}
        self.assertFalse(tag_names & {"script", "iframe", "img", "object", "form", "link"})
        self.assertIn("summary", tag_names)
        self.assertIn("details", tag_names)
        self.assertIn(b"summary:focus-visible", body)
        self.assertIn(b"default-src 'none'", body)
        ids = {a["id"] for tag, a in dom.elements if "id" in a}
        for tag, attrs in dom.elements:
            self.assertNotIn("src", attrs)
            if "href" in attrs:
                self.assertTrue(attrs["href"].startswith("#"))
                self.assertIn(attrs["href"][1:], ids)

    def test_no_summary_when_pin_layer_count_or_authority_shape_changes(self):
        original = model()
        for variation in ("pin", "count", "live", "acl_as_recorded", "route_as_model"):
            result = deepcopy(original)
            if variation == "pin":
                result["snapshot_sha256"] = "false"
            elif variation == "count":
                result["counts"]["recorded"] = 5
            elif variation == "live":
                result["status"] = "reachable"
            elif variation == "acl_as_recorded":
                result["layers"]["acl_model"]["state"] = "recorded"
            else:
                result["layers"]["forward_rib"]["state"] = "modeled_only"
            with self.subTest(variation=variation), self.assertRaises(ValueError):
                render_diagnostic_report(result)

    def test_literal_link_guard_reports_typed_sources_without_changing_layer_states(self):
        fixture = model()
        gate = {
            "status": "inconclusive",
            "reasons": ["saved_raw_owner_not_qualified"],
            "owner_bodies_checked": 2,
            "route_inputs": [{"hop": 1, "device": "fabric-a", "dataset": "routes",
                              "row": 3, "sha256": "a" * 64, "status": "qualified",
                              "raw_response": "INTERNAL BODY NOT DISPLAYED"}] * 7,
        }
        fixture["correlation_source_guard"] = gate
        fixture["correlations"][1]["reason"] = "source_route_or_owner_not_qualified"
        page = render_diagnostic_report(fixture)
        guard_page = page.split(b'data-source-guard="inconclusive"', 1)[1].split(b"</article>", 1)[0]
        self.assertIn(b"independent layer states above do not change", guard_page)
        self.assertIn(b"Saved next-hop owner responses checked: 2.", guard_page)
        self.assertIn(b"saved_raw_owner_not_qualified", guard_page)
        self.assertEqual(guard_page.count(b"Raw-RIB source locator, hop 1"), 4)
        self.assertIn(b"Showing at most 4 of 7", guard_page)
        self.assertNotIn(b"INTERNAL BODY NOT DISPLAYED", page)
        self.assertIn(b"source_route_or_owner_not_qualified", page)
        self.assertIn(b'data-state="recorded"', card(page, "detailed_lldp"))
        gate["status"] = "qualified"
        gate["reasons"] = []
        self.assertIn(b"Qualified in this saved scope", render_diagnostic_report(fixture))
        fixture.pop("correlation_source_guard")
        self.assertIn(b"Do not infer source qualification", render_diagnostic_report(fixture))

    def test_actual_shipped_diagnostic_typed_acl_and_same_scope_rows(self):
        if (not (LAB / "diagnostic-network.json").is_file()
                or not find_spec("relaymap.saved_diagnostic") or not find_spec("relaymap.diagnostic_correlations")):
            self.skipTest("Shipped diagnostic command and fixture not present at this revision")
        from relaymap.saved_diagnostic import build_saved_diagnostic

        with (TemporaryDirectory(prefix="RelayMap diagnostic HTML ") as folder,
              patch("socket.socket", side_effect=AssertionError("all diagnostic evidence is offline"))):
            root = Path(folder) / "saved diagnostic fixture"
            snapshot = run(inventory(read_json(LAB / "diagnostic-network.json")), Files(LAB / "diagnostic-network"), root)
            question = LAB / "diagnostic-request.json"
            acl = LAB / "diagnostic-acl.txt"
            result = build_saved_diagnostic(
                root, question, expected=digest(encode(snapshot)), expected_request=digest(question.read_bytes()),
                acl_display=acl, expected_acl=digest(acl.read_bytes()),
            )
            page = render_diagnostic_report(result)
            self.assertIn(b"No combined verdict.", page)
            self.assertIn(b"fabric-a", page)
            self.assertIn(b"fabric-b", page)
            self.assertIn(b"Modeled deny", card(page, "acl_model"))
            self.assertIn(b"Vlan10", card(page, "forward_rib"))
            self.assertIn(b"Eth1/2", card(page, "detailed_lldp"))
            self.assertNotIn(b"Eth1/2", card(page, "forward_rib"))
            self.assertIn(b"matched recorded observations", page)
            self.assertIn(b"forward_literal_single_egress_required", page)
            self.assertIn(b"Physical lines in that saved reply", page)
            self.assertIn(b"One-based native result row", page)
            if "correlation_source_guard" in result:
                self.assertEqual(result["correlation_source_guard"]["status"], "not_needed")
                self.assertIn(b'data-source-guard="not_needed"', page)
            self.assertIn(b"Physical line in saved reply", page)
            self.assertNotIn(acl.read_bytes().splitlines()[1].strip(), page)
            self.assertNotIn(str(root).encode(), page)
            for key, entry in result["layers"].items():
                self.assertIn(f'data-state="{entry["state"]}"'.encode(), card(page, key))
