"""Static private APIC receipt rendering, with an actual local replay if installed."""

import base64
from copy import deepcopy
from hashlib import sha256
from html.parser import HTMLParser
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from relaymap import apic_contract as api
from relaymap.apic_projection_receipt_report import render_apic_projection_receipt


try:
    from relaymap.apic_projection_receipt import inspect_apic_projection
except ModuleNotFoundError as exc:
    if exc.name != "relaymap.apic_projection_receipt":
        raise
    inspect_apic_projection = None


def _pin(c):
    return c * 64


def _base():
    return {
        "schema": 1, "kind": "apic_projection_receipt", "status": "projected_receipt_only",
        "reason": "original_not_supplied",
        "statement_scope": "Inert scope from the proof. The report writes its own bounded explanation.",
        "selection": {"receipt_number": 2, "object_number": 6, "planned_class": "topSystem"},
        "run": {"snapshot": "a" * 32, "snapshot_sha256": _pin("1"), "source": api.FILES,
                "contract": api.CONTRACT, "scope_plan_sha256": _pin("2"),
                "capture_plan_sha256": _pin("3"), "chain_tail_sha256": _pin("4"),
                "incomplete": False, "halt": None},
        "receipt": {"number": 2, "receipt_sha256": _pin("5"), "previous_receipt_sha256": _pin("6"),
                    "previous_anchor": "receipt", "envelope_file_sha256": _pin("7"),
                    "class": "topSystem", "error": None, "outcome": "accepted_projection",
                    "input_sha256": _pin("8"), "projection_sha256": _pin("9"),
                    "projection_bytes": 178, "stored_objects": 4, "input_objects": 4,
                    "omitted_objects": 0, "sample": False,
                    "class_coverage": [{"class": "topSystem", "state": "observed", "objects": 4}]},
        "original": {"status": "not_supplied", "bytes": None},
        "object": {"number": 6, "projection_number": 1, "class": "topSystem",
                   "schema_parent": None, "source_position": [1], "present_fields": ["dn", "name", "address"]},
    }


def _original_bound(payload):
    payload.update(status="bound_original_projection", reason="original_and_projection_match",
                   original={"status": "matched_original", "bytes": 386})
    return payload


def _held(payload, reason, *, original_requested=False):
    payload.update(status="held", reason=reason, object=None)
    if original_requested:
        payload["original"] = {"status": "not_compared", "bytes": None}
    return payload


def _empty():
    p = _original_bound(_base())
    p["selection"]["object_number"] = None
    p["object"] = None
    p["receipt"].update(outcome="verified_empty", stored_objects=0, input_objects=0,
                        class_coverage=[{"class": "topSystem", "state": "verified_empty", "objects": 0}])
    return p


def _export():
    p = _base()
    p["run"]["source"] = api.EXPORT
    p["selection"] = {"receipt_number": 1, "object_number": None, "planned_class": None}
    p["object"] = None
    p["receipt"].update(number=1, previous_anchor="capture_plan", previous_receipt_sha256=_pin("3"),
                        **{"class": None}, stored_objects=4, input_objects=4,
                        class_coverage=[
                            {"class": kind, "state": "observed" if kind == api.NODES else "not_observed_in_export",
                             "objects": 4 if kind == api.NODES else None} for kind in api.FIELDS
                        ])
    return p


class _HTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.style = ""
        self._in_style = False
        self.tags, self.ids, self.links, self.links_to_other = [], [], [], []
        self.policy = None

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        attrs = dict(attrs)
        if tag == "style":
            self._in_style = True
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if tag == "meta" and attrs.get("http-equiv") == "Content-Security-Policy":
            self.policy = attrs["content"]
        for name in ("src", "href", "action", "poster", "srcset", "data"):
            if name in attrs:
                if name == "href" and attrs[name].startswith("#"):
                    self.links.append(attrs[name][1:])
                else:
                    self.links_to_other.append(attrs[name])

    def handle_data(self, data):
        if self._in_style:
            self.style += data

    def handle_endtag(self, tag):
        if tag == "style":
            self._in_style = False


class APICProjectionReceiptReportTests(unittest.TestCase):
    def test_typed_receipt_offline_accessible_and_reproducible(self):
        view = _base()
        prior = deepcopy(view)
        with (patch("builtins.open", side_effect=AssertionError("renderer must not open any file")),
              patch("pathlib.Path.open", side_effect=AssertionError("renderer must not open any path")),
              patch("socket.socket", side_effect=AssertionError("renderer must not use transport"))):
            body = render_apic_projection_receipt(view)
            self.assertEqual(render_apic_projection_receipt(view), body)
        self.assertEqual(view, prior)
        self.assertLess(len(body), 64 << 10)
        page = body.decode()
        html = _HTML()
        html.feed(page)
        self.assertEqual(html.tags.count("h1"), 1)
        self.assertEqual(html.tags.count("h2"), 3)
        self.assertEqual(html.tags.count("table"), 1)
        self.assertTrue({"run-title", "projection-title", "object-title", "main"} <= set(html.ids))
        self.assertEqual(len(html.ids), len(set(html.ids)))
        self.assertEqual(set(html.links), {"main", "run", "projection", "object"})
        self.assertEqual(html.links_to_other, [])
        self.assertTrue(set(html.links) <= set(html.ids))
        self.assertTrue({"script", "iframe", "object", "form", "img"}.isdisjoint(html.tags))
        self.assertIn("default-src 'none'", html.policy)
        self.assertNotIn("unsafe-inline", html.policy)
        css_pin = base64.b64encode(sha256(html.style.encode()).digest()).decode()
        self.assertIn(f"style-src 'sha256-{css_pin}'", html.policy)

    def test_distinguishes_scope_chain_file_projection_original_and_coordinates(self):
        page = render_apic_projection_receipt(_original_bound(_base())).decode()
        for label in ("Independently supplied snapshot SHA-256", "Selection-plan SHA-256",
                      "Journal capture-plan SHA-256", "Saved journal tail SHA-256",
                      "Selected journal-link SHA-256", "Exact saved envelope-file SHA-256",
                      "Previous journal-link SHA-256", "Saved input SHA-256",
                      "Stored canonical projection SHA-256", "Exact independently checked input bytes",
                      "Global saved-object number (one-based)",
                      "Receipt-local projected-object number (one-based)",
                      "Source object coordinates (one-based)", "imdata entry 1", "Present admitted schema field names",
                      "Exact input digest and regenerated projection match"):
            self.assertIn(label, page)
        for pin in map(_pin, "123456789"):
            self.assertIn(pin, page)
        self.assertIn("<li><code>address</code></li>", page)
        self.assertIn("not raw line numbers", page)
        only = render_apic_projection_receipt(_base()).decode()
        self.assertIn("Stored projection receipt only", only)
        self.assertIn("Original input not supplied", only)
        self.assertIn("recorded in the stored projection; the original was not freshly checked", only)
        self.assertNotIn("Previous journal-link SHA-256", render_apic_projection_receipt(_export()).decode())

    def test_independent_run_incomplete_does_not_overrule_bound_receipt(self):
        p = _original_bound(_base())
        p["run"].update(incomplete=True, halt="missing_input")
        page = render_apic_projection_receipt(p).decode()
        self.assertIn("Saved run marked incomplete", page)
        self.assertIn("Original bytes and stored projection match", page)
        self.assertIn("Saved run stop code", page)
        p["selection"]["object_number"] = 5
        _held(p, "object_outside_selected_receipt")
        page = render_apic_projection_receipt(p).decode()
        self.assertIn("Needs review", page)
        self.assertIn("No nearby object was substituted", page)
        self.assertIn("Exact input digest and regenerated projection match", page)
        self.assertIn("Requested global object number", page)
        self.assertNotIn("Global saved-object number", page)

    def test_verified_class_empty_export_absence_and_unreached_are_not_conflated(self):
        empty = render_apic_projection_receipt(_empty()).decode()
        self.assertIn("Accepted empty saved class file", empty)
        self.assertIn("Verified empty saved class file</td><td>0</td>", empty)
        self.assertIn("No individual projection object was requested", empty)
        export = render_apic_projection_receipt(_export()).decode()
        self.assertIn("Class not observed in this export</td><td>Not established</td>", export)
        self.assertNotIn("Verified empty saved class file</td>", export)
        self.assertIn("Initial journal capture-plan SHA-256", export)

        p = _held(_base(), "receipt_not_reached", original_requested=True)
        p["run"].update(incomplete=True, halt="missing_input")
        p["receipt"] = None
        unreached = render_apic_projection_receipt(p).decode()
        self.assertIn("did not reach the exact selected plan slot", unreached)
        self.assertIn("Original requested, but not compared", unreached)
        self.assertNotIn("Stored projection objects</dt><dd>0", unreached)
        p["selection"]["planned_class"] = None
        p["reason"] = "receipt_outside_plan"
        outside = render_apic_projection_receipt(p).decode()
        self.assertIn("outside the saved plan", outside)
        self.assertNotIn("No individual class selected (export)", outside)

        p = _held(_base(), "receipt_rejected", original_requested=True)
        p["run"].update(incomplete=True, halt="missing_input")
        p["receipt"].update(
            outcome="rejected", error="missing_input", input_sha256=None,
            projection_sha256=None, projection_bytes=None, stored_objects=None, input_objects=None,
            omitted_objects=None, sample=None, class_coverage=None,
        )
        rejected = render_apic_projection_receipt(p).decode()
        self.assertIn("Selected input was missing in the saved run", rejected)
        self.assertIn("Stored projection objects</dt><dd>Not established", rejected)

    def test_defensive_zero_export_outcome_is_not_verified_class_empty(self):
        p = _export()
        p["receipt"].update(outcome="accepted_export_without_objects", stored_objects=0,
                            input_objects=1, omitted_objects=1, class_coverage=[
                                {"class": kind, "state": "not_observed_in_export", "objects": None}
                                for kind in api.FIELDS
                            ])
        page = render_apic_projection_receipt(p).decode()
        self.assertIn("Export projection accepted with no retained objects", page)
        self.assertIn("Class not observed in this export", page)
        self.assertNotIn("Accepted empty saved class file", page)

    def test_unsupported_source_keeps_independent_snapshot_pin_without_fake_journal(self):
        p = _held(_base(), "requires_direct_offline_apic", original_requested=True)
        p["run"].update(snapshot=None, source=None, contract=None, scope_plan_sha256=None,
                        capture_plan_sha256=None, chain_tail_sha256=None, incomplete=None, halt=None)
        p["selection"]["planned_class"] = None
        p["receipt"] = None
        page = render_apic_projection_receipt(p).decode()
        self.assertIn(_pin("1"), page)
        self.assertIn("No qualifying offline APIC journal", page)
        self.assertIn("Original requested, but not compared", page)
        self.assertNotIn("Saved journal tail SHA-256", page)

    def test_no_raw_nondisclosure_bypass_and_exact_shape(self):
        models = (
            (("receipt", "path"), "/api/class/topSystem.json"),
            (("receipt", "error"), "GET /api/class/topSystem.json"),
            (("receipt", "projection_number"), True),
            (("receipt", "projection_bytes"), True),
            (("receipt", "previous_anchor"), "capture_plan"),
            (("receipt", "class_coverage"), [{"class": "topSystem", "state": "verified_empty", "objects": 0}]),
            (("receipt", "class"), "customer-name"),
            (("receipt", "outcome"), "accepted_export_without_objects"),
            (("selection", "object_number"), True),
            (("object", "schema_parent"), "fvTenant"),
            (("object", "source_position"), [1, 1]),
            (("object", "number"), 7),
            (("object", "present_fields"), ["name", "dn", "address"]),
            (("object", "present_fields"), ["dn", "name", "address", "203.0.113.71"]),
            (("object", "present_fields"), ["dn", "dn"]),
            (("object", "fields"), {"dn": "uni/tn-CUSTOMER"}),
            (("original", "status"), "matched_original"),
            (("run", "snapshot_sha256"), "http://pinned.example"),
            (("run", "source"), {"url": "https://example.invalid/"}),
            (("run", "incomplete"), 0),
            (("status",), "bound_original_projection"),
            (("reason",), "receipt_not_reached"),
            (("claims",), ["123-CUSTOMER-SERIAL"]),
        )
        for path, value in models:
            with self.subTest(path=path):
                p = _base()
                owner = p if len(path) == 1 else p[path[0]]
                owner[path[-1]] = value
                with self.assertRaisesRegex(ValueError, "^invalid typed APIC projection receipt$"):
                    render_apic_projection_receipt(p)
        p = _base()
        p["statement_scope"] = "203.0.113.71 /tmp/Customer-DN <script>secretToken</script>"
        page = render_apic_projection_receipt(p).decode()
        for sensitive in ("203.0.113.71", "/tmp/Customer-DN", "<script>", "secretToken", "/api/", "GET "):
            self.assertNotIn(sensitive, page)


@unittest.skipIf(inspect_apic_projection is None, "paired APIC inspector not installed in this isolated worktree")
class ActualSavedAPICReportTests(unittest.TestCase):
    def test_shipped_and_edited_exports_receipt_one_object_thirty_four(self):
        from relaymap.apic_capture import collect
        from relaymap.apic_input import Export
        from relaymap.engine import verify
        from tests.apic_samples import EXAMPLE, document, envelope

        with TemporaryDirectory() as stage, patch("socket.socket", side_effect=AssertionError("offline only")):
            root = Path(stage)
            edited = root / "reviewed-export.json"
            imdata = document()["imdata"]
            attrs = imdata[23]["fvTenant"]["children"][3]["fvAp"]["children"][0]["fvAEPg"]["children"][0]["fvRsBd"]["attributes"]
            attrs["tnFvBDName"] = "PRIVATE-TEACHING-NAME"
            edited.write_bytes(envelope([{"unmodeledClass": {}}] + imdata))
            for label, original, coordinate in (("shipped", EXAMPLE, 24), ("edited", edited, 25)):
                with self.subTest(label=label):
                    saved = root / label
                    collect(None, Export(original), saved)
                    pin = (saved / "snapshot.sha256").read_text().strip()
                    result = inspect_apic_projection(
                        verify(saved, expected=pin), 1, expected=pin, object_number=34,
                        receipt_body=(saved / "requests/1.json").read_bytes(),
                        projection_body=(saved / "projections/1.json").read_bytes(),
                        original_body=original.read_bytes(),
                    )
                    page = render_apic_projection_receipt(result).decode()
                    self.assertIn(f"imdata entry {coordinate} / child 4 / child 1 / child 1", page)
                    self.assertIn("Global saved-object number (one-based)</dt><dd>34", page)
                    self.assertIn("Receipt-local projected-object number (one-based)</dt><dd>34", page)
                    self.assertIn("<li><code>tnFvBDName</code></li>", page)
                    self.assertIn("Original bytes and stored projection match", page)
                    self.assertIn("Saved run marked incomplete", page)
                    for private in ("PRIVATE-TEACHING-NAME", "rsbd", "GET /api/", str(saved), str(original)):
                        self.assertNotIn(private, page)
            self.assertNotEqual(EXAMPLE.read_bytes(), edited.read_bytes())


if __name__ == "__main__":
    unittest.main()
