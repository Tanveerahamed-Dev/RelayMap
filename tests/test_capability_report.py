"""Render verified saved capability evidence without adding claims or resources."""

from collections import Counter
from copy import deepcopy
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from relaymap.capability_input import compare_saved_capabilities
from relaymap.capability_report import render_capability_report
from relaymap.engine import Files, digest, encode, run
from relaymap.inventory import inventory, read_json
from relaymap.workspace import build_apic_demo

LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"


class ReportDom(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.elements = []
        self.blocks = []
        self.feed(page.decode("utf-8"))

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.blocks.append(data)


class CapabilityReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = TemporaryDirectory(prefix="RelayMap private capability ")
        cls.addClassCleanup(folder.cleanup)
        cls.root = Path(folder.name)
        cls.files = {}
        with patch("socket.socket", side_effect=AssertionError("saved capability tests are offline")):
            fleet = inventory(read_json(LAB / "inventory.json"))
            for name, response in (("Before saved", "before"), ("After saved", "after")):
                out = cls.root / name
                snapshot = run(fleet, Files(LAB / response), out)
                cls.files[name] = digest(encode(snapshot))
            out = cls.root / "Selective saved"
            selective = run(fleet, Files(LAB / "before"), out, refresh=cls.root / "Before saved",
                            selected=["core-01"])
            cls.files[out.name] = digest(encode(selective))
            out = cls.root / "Controller saved"
            cls.files[out.name] = digest(encode(build_apic_demo(out)))

    def matrix(self, names, *, alias=False, pin_manifest=True):
        items = [{"label": name, "folder": name, "expected_sha256": self.files[name]} for name in names]
        if alias:
            items.append(dict(items[0], label="Other label for same verified run"))
        file = self.root / "explicit corpus.json"
        data = encode({"schema": 1, "snapshots": items})
        file.write_bytes(data)
        with patch("socket.socket", side_effect=AssertionError("saved capability tests are offline")):
            result = compare_saved_capabilities(file, expected_manifest=digest(data) if pin_manifest else None)
        self.assertEqual(file.read_bytes(), data)
        return result

    def test_real_matrix_counts_scope_and_independent_controller_rows(self):
        matrix = self.matrix(["After saved", "Controller saved"], alias=True)
        with (patch("builtins.open", side_effect=AssertionError("renderer must not read source files")),
              patch("socket.socket", side_effect=AssertionError("renderer is offline"))):
            page = render_capability_report(matrix)
        self.assertEqual(page, render_capability_report(deepcopy(matrix)))
        dom = ReportDom(page)
        body = " ".join(dom.blocks)
        self.assertIn("Other label for same verified run", body)
        self.assertIn("Exact input-manifest digest matched", body)
        for source in matrix["input_pins"]:
            self.assertIn(source["snapshot"], body)
            self.assertIn(source["sha256"], body)
        self.assertIn("Controller projections", body)
        self.assertIn("Recorded projection", body)
        self.assertIn("No qualified current input", body)
        self.assertIn("Not exercised", body)
        self.assertIn("not a device census", body)
        self.assertIn("not a coverage claim beyond those inputs", body)
        for private in (str(self.root), "floor-01", "floor-02", "192.0.2.12", "show ip route"):
            self.assertNotIn(private, body)
        states = Counter(
            (attrs["data-basis"], attrs["data-state"])
            for tag, attrs in dom.elements if tag == "tr" and "data-state" in attrs
        )
        self.assertEqual(states, Counter(
            [("direct", row["state"]) for row in matrix["direct"]] +
            [("controller", row["state"]) for row in matrix["controllers"]]
        ))
        self.assertEqual(states[("direct", "recorded")], matrix["counts"]["direct_recorded_cells"])
        self.assertEqual(states[("controller", "recorded")], matrix["counts"]["controller_recorded_cells"])
        cells_with_receipts = sum(bool(row["evidence"]) for row in matrix["direct"] + matrix["controllers"])
        self.assertEqual(sum(tag == "details" and attrs.get("class") == "receipt" for tag, attrs in dom.elements),
                         cells_with_receipts)

    def test_selective_fixture_marks_earlier_receipts_and_origin_separately(self):
        matrix = self.matrix(["Selective saved"], pin_manifest=False)
        page = render_capability_report(matrix)
        dom = ReportDom(page)
        self.assertTrue(any(c["state"] == "earlier_only" for c in matrix["direct"]))
        self.assertIn(b'data-state="earlier_only"', page)
        self.assertIn(b"Manifest digest recorded locally", page)
        self.assertIn(b"Earlier origin", page)
        self.assertIn(b"Not separately supplied in this corpus.", page)
        self.assertIn(self.files["Before saved"].encode(), page)
        self.assertIn(b"No controller projection cells were exercised", page)
        self.assertFalse(any(tag == "tr" and attrs.get("data-basis") == "controller" for tag, attrs in dom.elements))

    def test_accessible_structure_and_hostile_text_do_not_add_markup_or_network_links(self):
        matrix = self.matrix(["After saved"])
        row = next(c for c in matrix["direct"] if c["evidence"] and c["evidence"]["sample_fields"])
        payload = '<img src="https://example.test/leak"><script>bad()</script>'
        row["dataset"] = payload
        row["evidence"]["sample_fields"][0] = payload
        page = render_capability_report(matrix)
        self.assertIn(b"&lt;img src=&quot;https://example.test/leak&quot;&gt;", page)
        dom = ReportDom(page)
        actual = {tag for tag, _ in dom.elements}
        self.assertTrue(actual.isdisjoint({"script", "iframe", "object", "form", "img", "link"}))
        self.assertIn("caption", actual)
        self.assertIn("summary", actual)
        self.assertIn("details", actual)
        self.assertIn(b"a:focus-visible", page)
        self.assertIn(b"default-src 'none'", page)
        ids = [attrs["id"] for _, attrs in dom.elements if "id" in attrs]
        self.assertEqual(len(ids), len(set(ids)))
        for tag, attrs in dom.elements:
            self.assertNotIn("src", attrs)
            if "href" in attrs:
                self.assertEqual(tag, "a")
                self.assertTrue(attrs["href"].startswith("#"))
                self.assertIn(attrs["href"][1:], ids)
            if attrs.get("class") == "scroll":
                self.assertEqual(attrs.get("tabindex"), "0")
                self.assertEqual(attrs.get("role"), "region")
                self.assertTrue(attrs.get("aria-label"))
            if tag == "th":
                self.assertIn(attrs.get("scope"), {"row", "col"})

    def test_partial_matrix_does_not_turn_omitted_positions_into_unsupported_devices(self):
        baseline = self.matrix(["Controller saved"])
        limit = baseline["counts"]["catalog_declared_cells"] + 1
        with patch("relaymap.observed_capability.MAX_CELLS", limit):
            matrix = self.matrix(["Controller saved"])
        self.assertEqual(matrix["status"], "partial")
        self.assertGreater(matrix["counts"]["result_positions_outside_matrix"], 0)
        page = render_capability_report(matrix)
        self.assertIn(b"Partial matrix.", page)
        self.assertIn(b"stored result positions outside the displayed matrix", page)
        actual = sum(len(rows) for rows in (matrix["direct"], matrix["controllers"]))
        self.assertEqual(actual, limit)

    def test_missing_or_inconsistent_pins_are_not_rendered_as_verified(self):
        matrix = self.matrix(["After saved"], alias=True)
        invalid = (
            {k: v for k, v in matrix.items() if k != "input_pins"},
            dict(matrix, input_pins=matrix["input_pins"][:-1]),
            dict(matrix, input_manifest_sha256="not verified"),
            dict(matrix, input_pins=[dict(p, sha256="e" * 64) if i == 0 else p
                                    for i, p in enumerate(matrix["input_pins"])]),
        )
        for value in invalid:
            with self.subTest(pins=value.get("input_pins")), self.assertRaises(ValueError):
                render_capability_report(value)
