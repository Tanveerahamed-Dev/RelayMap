"""Static comparison layout, authority boundaries and local saved replay."""

from collections import Counter
from copy import deepcopy
from html.parser import HTMLParser
from importlib.util import find_spec
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.diagnostic_comparison_report import render_diagnostic_comparison
from relaymap.engine import Files, digest, encode, run, verify
from relaymap.inventory import inventory, read_json

_LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
_A, _B = "1" * 32, "2" * 32
_ACL_SHA = "c" * 64
_PRIVATE_DEVICE = "192.0.2.222-private-device-label"
_DISTRACTOR = "PRIVATE RAW INPUT /private/operator/captures/input.txt"
_AV = ("known_in_both", "known_only_before", "known_only_after", "known_in_neither")
_COM = ("reported_value_comparison", "same_independent_acl_model", "inconclusive")
_REL = ("same_recorded_value", "different_recorded_value", "same_modeled_decision")


def _safe_loc(run_id, role="stp_state", number=2):
    return {"role": role, "hop": None, "device": _PRIVATE_DEVICE, "dataset": "stp.10", "row": number,
            "sha256": "d" * 64, "origin_snapshot": run_id, "raw_lines": [3, 5], "raw_body": _DISTRACTOR}


def _state(state, actual=None, locators=(), basis="recorded"):
    return {"state": state, "actual": actual, "basis": basis if state != "unknown" else None,
            "reason": {"unknown": "diagnostic_layer_held", "mismatch": "qualified_observed_value_differs",
                       "met": None}[state], "locators": list(locators)}


def _row(id_, field, expected, before, after, avail, status, relation=None, reason=None, devices=()):
    return {"id": id_, "field": field, "expected": expected, "before": before, "after": after, "availability": avail,
            "state_transition": before["state"] + "->" + after["state"],
            "comparison": {"status": status, "value_relation": relation, "reason": reason, "devices": list(devices)}}


def _model(rows=None):
    if rows is None:
        acl = _state("met", "deny", [{"role": "independent_acl_definition", "sha256": _ACL_SHA,
                                    "sequence": 10, "line": 2, "acl": "PRIVATE ACL NAME", "body": _DISTRACTOR}],
                     basis="modeled_only")
        gap = _state("unknown")
        rows = [
            _row("Q-STP", "stp_state", "BLK", _state("met","BLK",[_safe_loc(_A)]),
                 _state("mismatch","FWD",[_safe_loc(_B, number=4)]),
                 "known_in_both", "reported_value_comparison", "different_recorded_value", devices=[_PRIVATE_DEVICE]),
            _row("Q-Return", "return_fib", "recorded", _state("met","recorded",[_safe_loc(_A, "rib"),
                 _safe_loc(_A, "fib"), _safe_loc(_A, "next_hop_owner")]), deepcopy(gap),
                 "known_only_before", "inconclusive", reason="not_both_conditions_qualified"),
            _row("Q-Local", "vlan_membership", "listed", deepcopy(gap),
                 _state("met", "listed", [_safe_loc(_B, "vlan_membership")], "projection"),
                 "known_only_after", "inconclusive", reason="not_both_conditions_qualified"),
            _row("Q-ACL", "acl_decision", "deny", deepcopy(acl), deepcopy(acl), "known_in_both",
                 "same_independent_acl_model", "same_modeled_decision"),
            _row("Q-LLDP-192.0.2.33", "detailed_lldp", "recorded", deepcopy(gap), deepcopy(gap),
                 "known_in_neither", "inconclusive", reason="not_both_conditions_qualified"),
        ]

    def side(kind, run_id, snapshot_pin):
        cnt = Counter(row[kind]["state"] for row in rows)
        return {"snapshot": run_id, "snapshot_source": "files", "snapshot_sha256": snapshot_pin,
                "status": ("recorded_condition_mismatch" if cnt["mismatch"] else
                           "insufficient_recorded_evidence" if cnt["unknown"] else "recorded_conditions_met"),
                "counts": {"total": len(rows), **{k: cnt[k] for k in ("met", "mismatch", "unknown")}}}

    pin = "e" * 64
    spec = {"schema": 1, "diagnostic_request_sha256": pin, "conditions": [
        {k: row[k] for k in ("id", "field", "expected")} for row in rows
    ]}
    return {"schema": 1, "kind": "diagnostic_condition_comparison", "status": "recorded_condition_comparison",
            "reason": None, "diagnostic_schema": 2, "before": side("before", _A, "a" * 64),
            "after": side("after", _B, "b" * 64), "conditions": rows, "diagnostic_request_sha256": pin,
            "conditions_sha256": digest(encode(spec)), "conditions_file_sha256": "f" * 64, "acl_display_sha256": _ACL_SHA,
            "continuity": [{"device": _PRIVATE_DEVICE, "status": "reported_identity_matches", "reason": None,
                            "before_receipts": [{"dataset": "version", "result_number": 5,
                                                 "origin_snapshot": _A, "sha256": "9" * 64, "serial": "SIMSERIAL123"}],
                            "after_receipts": [], "raw_serial": "SIMSERIAL123"}],
            "counts": {"conditions": len(rows),
                       "availability": {k: sum(row["availability"] == k for row in rows) for k in _AV},
                       "comparisons": {k: sum(row["comparison"]["status"] == k for row in rows) for k in _COM},
                       "relations": {k: sum(row["comparison"]["value_relation"] == k for row in rows) for k in _REL}},
            "statement_scope": _DISTRACTOR}


class _Document(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.tags = []
        self.feed(page.decode())

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def _card(page, number):
    return page.split(f'id="condition-{number}"'.encode(), 1)[1].split(b"</article>", 1)[0]


class DiagnosticComparisonReportTests(TestCase):
    def test_side_by_side_has_reviewed_denominator_and_keeps_missing_and_model_separate(self):
        original = _model()
        fixture = deepcopy(original)
        with (patch("socket.socket", side_effect=AssertionError("pure report cannot connect")),
              patch("builtins.open", side_effect=AssertionError("pure report does not read files"))):
            page = render_diagnostic_comparison(fixture)
        self.assertEqual(original, fixture)
        self.assertEqual(render_diagnostic_comparison(deepcopy(fixture)), page)
        for text in (b"5 reviewed conditions", b"Known only before", b"Known only after", b"Known on neither side",
                     b"No readiness or live reachability verdict", b"not proven order", b"Exact conditions file SHA-256"):
            self.assertIn(text, page)
        self.assertIn(b"Different recorded value", _card(page, 1))
        self.assertIn(b"Before: Met the reviewed condition", _card(page, 1))
        self.assertIn(b"After: Different from the reviewed value", _card(page, 1))
        self.assertIn(b"After: Unknown", _card(page, 2))
        self.assertIn(b"Comparison unavailable", _card(page, 2))
        self.assertIn(b"Check the required saved receipt", _card(page, 2))
        self.assertNotIn(b"Different recorded value", _card(page, 2))
        self.assertIn(b"Projection of recorded fields", _card(page, 3))
        self.assertIn(b"Independent model only", _card(page, 4))
        self.assertIn(b"Physical line in separate ACL display", _card(page, 4))
        self.assertNotIn(b"reported device", _card(page, 4))

    def test_no_private_payload_or_active_content_and_receipts_order_is_bounded(self):
        page = render_diagnostic_comparison(_model())
        for body in (_PRIVATE_DEVICE, _DISTRACTOR, "SIMSERIAL123", "PRIVATE ACL NAME", "192.0.2.33"):
            self.assertNotIn(body.encode(), page)
        self.assertIn(b"Q-LLDP-[address hidden]", page)
        self.assertIn(b"Device 01", page)
        self.assertIn(b"one-based dataset position", page)
        self.assertIn(b"One-based native result row", page)
        self.assertIn(b"Physical lines in the saved response", page)
        card = _card(page, 2)
        self.assertLess(card.index(b"Before locator 1"), card.index(b"Before locator 2"))
        self.assertIn(b"Showing the first 2 of 3 locators", card)
        self.assertNotIn(b"Before locator 3", card)
        tags = _Document(page).tags
        ids = {a["id"] for _, a in tags if "id" in a}
        self.assertIn(b"default-src 'none'", page)
        self.assertIn(b":focus-visible", page)
        self.assertFalse({tag for tag, _ in tags} & {"script", "form", "iframe", "object", "img", "link"})
        for _, a in tags:
            self.assertNotIn("src", a)
            if "href" in a:
                self.assertTrue(a["href"].startswith("#"))
                self.assertIn(a["href"][1:], ids)

    def test_comparison_boundary_preserves_both_independent_sides_without_comparing(self):
        before = _model()
        for row in before["conditions"]:
            row["comparison"] = {"status": "inconclusive", "value_relation": None,
                                 "reason": "acquisition_method_changed_or_unpaired", "devices": []}
        outcome = _model(before["conditions"])
        outcome.update(status="inconclusive", reason="acquisition_method_changed_or_unpaired", continuity=[])
        outcome["after"]["snapshot_source"] = "toolkit"
        page = render_diagnostic_comparison(outcome)
        self.assertIn(b"Comparison held for this saved pair", page)
        self.assertIn(b"Different from the reviewed value", _card(page, 1))
        self.assertNotIn(b"Different recorded value", page)
        self.assertIn(b"Choose comparable saved runs", page)

    def test_do_not_display_unbound_pins_promoted_states_counts_or_wrong_comparisons(self):
        for bad in ("condition_pin", "snapshot_pin", "device continuity", "unknown_then_compared", "modeled_as_recorded",
                    "foreign_locator", "state", "denominator", "side_count"):
            fixture = _model()
            if bad == "condition_pin":
                fixture["conditions_sha256"] = "1" * 64
            elif bad == "snapshot_pin":
                fixture["before"]["snapshot_sha256"] = "1"
            elif bad == "device continuity":
                fixture["continuity"][0]["status"] = "unconfirmed"
            elif bad == "unknown_then_compared":
                fixture["conditions"][1]["comparison"] = deepcopy(fixture["conditions"][0]["comparison"])
            elif bad == "modeled_as_recorded":
                fixture["conditions"][3]["before"]["basis"] = "recorded"
            elif bad == "foreign_locator":
                fixture["conditions"][1]["before"]["locators"][0]["origin_snapshot"] = _B
            elif bad == "state":
                fixture["conditions"][0]["after"]["state"] = "met"
            elif bad == "denominator":
                fixture["counts"]["conditions"] = 4
            elif bad == "side_count":
                fixture["before"]["counts"]["unknown"] = 0
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                render_diagnostic_comparison(fixture)

    def test_same_aggregate_counts_can_hide_opposite_reviewed_value_changes(self):
        reverse = _row("Q-returning-STP", "stp_state", "FWD", _state("mismatch", "BLK", [_safe_loc(_A)]),
                       _state("met", "FWD", [_safe_loc(_B)]), "known_in_both", "reported_value_comparison",
                       "different_recorded_value", devices=[_PRIVATE_DEVICE])
        fixture = _model([_model()["conditions"][0], reverse])
        self.assertEqual(fixture["before"]["counts"], fixture["after"]["counts"])
        page = render_diagnostic_comparison(fixture)
        self.assertIn(b"Same counts, different evidence.", page)
        self.assertIn(b"Different recorded value", _card(page, 1))
        self.assertIn(b"Different recorded value", _card(page, 2))

    def test_twenty_four_rows_keep_order_and_one_missing_does_not_shrink_review_count(self):
        source = _model()["conditions"]
        rows = []
        for i in range(24):
            item = deepcopy(source[1 if i == 13 else 0])
            item["id"] = f"Question-{i+1:02}"
            rows.append(item)
        page = render_diagnostic_comparison(_model(rows))
        self.assertIn(b"24 reviewed conditions", page)
        self.assertEqual(page.count(b'data-side="before"'), 24)
        self.assertEqual(page.count(b'data-side="after"'), 24)
        self.assertIn(b"Question-14", _card(page, 14))
        self.assertIn(b"Known only before", _card(page, 14))
        self.assertLess(page.index(b"Question-01"), page.index(b"Question-24"))
        self.assertLess(len(page), 128 << 10)

    def test_actual_saved_asymmetric_drop_stays_unavailable_in_only_the_return_comparison(self):
        if find_spec("relaymap.diagnostic_condition_comparison") is None:
            self.skipTest("Saved comparison producer is not available in this checkout")
        from relaymap.diagnostic_condition_comparison import compare_diagnostic_conditions
        from relaymap.saved_diagnostic import build_saved_diagnostic

        with (TemporaryDirectory() as folder,
              patch("socket.socket", side_effect=AssertionError("offline fixture")),
              patch("subprocess.Popen", side_effect=AssertionError("offline fixture"))):
            root = Path(folder)
            source = _LAB / "diagnostic-return-network"
            setup = read_json(_LAB / "diagnostic-return-network.json")
            request = _LAB / "diagnostic-return-request.json"
            version = (_LAB / "before" / "core-01" / "version.txt").read_bytes()
            for i, device in enumerate(setup["devices"], 1):
                if "version" not in device["datasets"]:
                    device["datasets"].insert(0, "version")
            views = []
            for key in ("before", "after"):
                local = root / (key + " source")
                copytree(source, local)
                for i, device in enumerate(setup["devices"], 1):
                    name = device["name"]
                    (local / name / "version.txt").write_bytes(version.replace(b"SIMCORE0001", f"SIMUITEST00{i}".encode())
                                                                  .replace(b"Device name: core-01", b"Device name: " + name.encode()))
                if key == "after":
                    fib = local / "fabric-c" / "fib.txt"
                    fib.write_bytes(fib.read_bytes() + b"203.0.113.42/32    Drop               Null0\n")
                saved = root / (key + " sealed")
                run(inventory(setup), Files(local), saved)
                pin = digest((saved / "snapshot.json").read_bytes())
                views.extend((verify(saved, expected=pin), build_saved_diagnostic(
                    saved, request, expected=pin, expected_request=digest(request.read_bytes()),
                )))
            conditions = {"schema": 1, "diagnostic_request_sha256": views[1]["request_sha256"], "conditions": [
                {"id": "Forward-evidence", "field": "forward_fib", "expected": "recorded"},
                {"id": "Return-evidence", "field": "return_fib", "expected": "recorded"},
            ]}
            result = compare_diagnostic_conditions(*views, conditions)
            self.assertEqual(result["counts"]["conditions"], 2)
            page = render_diagnostic_comparison(result)
            self.assertIn(b"Same recorded value", _card(page, 1))
            self.assertIn(b"Before: Met the reviewed condition", _card(page, 2))
            self.assertIn(b"After: Unknown", _card(page, 2))
            self.assertIn(b"Comparison unavailable", _card(page, 2))
            for hidden in (str(root), "fabric-a", "SIMUITEST001", "203.0.113.42", "Null0"):
                self.assertNotIn(hidden.encode(), page)
