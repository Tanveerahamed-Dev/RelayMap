"""Application evidence report: real archived controls and bounded UI projection."""

from copy import deepcopy
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from relaymap.application_input import explain_saved_application
from relaymap.application_report import render_application_report
from relaymap.engine import Files, digest, encode, run
from relaymap.inventory import inventory, read_json

LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"


class ReportDom(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.elements = []
        self.text = []
        self.feed(page.decode())

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.text.append(data)


class ApplicationReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        owner = TemporaryDirectory(prefix="RelayMap application review ")
        cls.addClassCleanup(owner.cleanup)
        cls.root = Path(owner.name)
        cls.snapshot = cls.root / "Saved service network"
        cls.bindings = cls.root / "Service manifest.json"
        cls.question = cls.root / "Scoped question.json"
        with patch("socket.socket", side_effect=AssertionError("offline input only")):
            fleet = inventory(read_json(LAB / "service-network.json"))
            saved = run(fleet, Files(LAB / "service-network"), cls.snapshot)
        cls.snapshot_pin = digest(encode(saved))
        declaration = read_json(LAB / "service-bindings-template.json")
        declaration["snapshot"] = saved["id"]
        cls.bindings.write_bytes(encode(declaration))

    def result(self, selection=None, max_hops=None, *, independent_question_pin=True):
        query = read_json(LAB / "service-question.json")
        if selection:
            query["selection"].update(selection)
        if max_hops is not None:
            query["max_hops"] = max_hops
        self.question.write_bytes(encode(query))
        with (patch("socket.socket", side_effect=AssertionError("no live route test")),
              patch("subprocess.Popen", side_effect=AssertionError("no executable workflow"))):
            return explain_saved_application(
                self.snapshot, self.bindings, self.question, expected=self.snapshot_pin,
                expected_bindings=digest(self.bindings.read_bytes()),
                expected_question=digest(self.question.read_bytes()) if independent_question_pin else None,
            )

    def test_exact_service_selectors_separate_from_identical_recorded_routing(self):
        original = self.result()
        second = self.result({"workload": "training-reports", "service": "metrics", "port": 8443})
        keep = deepcopy(original)
        with (patch("builtins.open", side_effect=AssertionError("renderer does not read inputs")),
              patch("socket.socket", side_effect=AssertionError("renderer cannot connect"))):
            portal_page, metrics_page = map(render_application_report, (original, second))
        self.assertEqual(original, keep)
        self.assertEqual(original["routing"], second["routing"])
        self.assertEqual(original["identity"]["row_number"], 1)
        self.assertEqual(second["identity"]["row_number"], 2)
        self.assertIn(b"training-portal", portal_page)
        self.assertIn(b"TCP/443", portal_page)
        self.assertIn(b"training-reports", metrics_page)
        self.assertIn(b"TCP/8443", metrics_page)
        first = portal_page.split(b'<section id="routing"', 1)[1].split(b'<section id="limits"', 1)[0]
        other = metrics_page.split(b'<section id="routing"', 1)[1].split(b'<section id="limits"', 1)[0]
        self.assertEqual(first, other)
        self.assertIn(b"Protocol and port do not enter route lookup.", first)
        self.assertNotIn(b"TCP/443", first)
        self.assertNotIn(b"TCP/8443", other)
        self.assertIn(b"service-west", first)
        self.assertIn(b"service-east", first)
        self.assertIn(b"service-return", first)
        self.assertIn(b"One-based saved native result row", first)
        dom = ReportDom(portal_page)
        self.assertEqual(sum(tag == "tr" and attrs.get("class") == "step" for tag, attrs in dom.elements), 5)

    def test_identity_held_and_selected_identity_without_routes_are_distinct(self):
        wrong = self.result({"revision": "previous-r1"})
        no_identity = render_application_report(wrong)
        self.assertIsNone(wrong["routing"])
        self.assertIn(b"Identity not evaluated", no_identity)
        self.assertIn(b"No declaration selected", no_identity)
        self.assertIn(b"No route directions are attached", no_identity)
        shadow = self.result({"workload": "training-shadow", "service": "metrics", "port": 8443})
        held = render_application_report(shadow)
        self.assertEqual(shadow["reason"], "cross_scope_routing_unmodeled")
        self.assertIsNone(shadow["routing"])
        self.assertIn(b"Exact declaration selected", held)
        self.assertIn(b"cross_scope_routing_unmodeled", held)
        self.assertNotIn(b'data-direction="forward"', held)
        self.assertNotIn(b'class="step"', held)

    def test_forward_can_be_recorded_while_return_is_held(self):
        bounded = self.result(max_hops=2, independent_question_pin=False)
        self.assertEqual(bounded["reason"], "route_pair_inconclusive")
        page = render_application_report(bounded)
        forward = page.split(b'data-direction="forward"', 1)[1].split(b'data-direction="return"', 1)[0]
        returned = page.split(b'data-direction="return"', 1)[1].split(b'<section id="limits"', 1)[0]
        self.assertIn(b"Recorded RIB direction", forward)
        self.assertIn(b"Held RIB direction", returned)
        self.assertIn(b"hop_limit", returned)
        self.assertIn(b"no independent question pin supplied", page)
        for sha in bounded["input_pins"].values():
            if isinstance(sha, str):
                self.assertIn(sha.encode(), page)
        self.assertIn(b"Canonical declaration content SHA-256", page)

    def test_display_budget_limits_branches_and_steps_across_both_legs(self):
        # Change only the input to the display to stress its independent cap.
        result = self.result(max_hops=2)
        for side in ("forward", "return"):
            leg = result["routing"][side]
            exemplar = deepcopy(leg["branches"][0])
            exemplar["steps"] = exemplar["steps"] * 5
            leg["branches"] = [deepcopy(exemplar) for _ in range(4)]
        result["routing"]["return"]["truncated"] = True
        dom = ReportDom(render_application_report(result))
        self.assertEqual(sum(tag == "article" and a.get("class") == "branch" for tag, a in dom.elements), 3)
        self.assertEqual(sum(tag == "tr" and a.get("class") == "step" for tag, a in dom.elements), 6)
        self.assertEqual({a["data-direction"] for tag, a in dom.elements if "data-direction" in a}, {"forward", "return"})
        text = " ".join(dom.text)
        self.assertIn("Showing 2 of 4 saved branches", text)
        self.assertIn("Showing 1 of 4 saved branches", text)
        self.assertIn("underlying trace also reached its own branch limit", text)

    def test_private_script_free_markup_and_only_explicitly_projected_fields(self):
        result = self.result()
        escaped = '<img src="https://example.test/leak"><script>bad()</script>'
        result["selection"]["workload"] = escaped
        result["input_pins"]["private_path"] = str(self.root)
        result["routing"]["forward"]["branches"][0]["steps"][0].update(
            raw_response="PRIVATE RAW RESPONSE", command="PRIVATE COMMAND", path="/private/original.txt",
        )
        page = render_application_report(result)
        self.assertIn(b"&lt;img src=&quot;https://example.test/leak&quot;&gt;", page)
        self.assertIn(b"default-src 'none'", page)
        self.assertIn(b"Keep this report private by default.", page)
        for private in (str(self.root).encode(), b"PRIVATE RAW RESPONSE", b"PRIVATE COMMAND", b"/private/original.txt"):
            self.assertNotIn(private, page)
        dom = ReportDom(page)
        tags = {tag for tag, _ in dom.elements}
        self.assertTrue(tags.isdisjoint({"script", "img", "iframe", "form", "object", "link"}))
        self.assertTrue({"caption", "details", "summary"} <= tags)
        ids = {attrs["id"] for _, attrs in dom.elements if "id" in attrs}
        for tag, attrs in dom.elements:
            self.assertNotIn("src", attrs)
            if "href" in attrs:
                self.assertEqual(tag, "a")
                self.assertTrue(attrs["href"].startswith("#"))
                self.assertIn(attrs["href"][1:], ids)
            if attrs.get("class") == "scroll":
                self.assertEqual((attrs.get("role"), attrs.get("tabindex")), ("region", "0"))
                self.assertTrue(attrs.get("aria-label"))
            if tag == "th":
                self.assertIn(attrs.get("scope"), {"row", "col"})
        self.assertIn(b"summary:focus-visible", page)

    def test_projection_does_not_turn_unbound_candidate_into_a_bound_locator(self):
        result = self.result(max_hops=2)
        row = result["routing"]["return"]["branches"][0]["steps"][0]["route_receipt"]
        row.update(binding="reference_mismatch", row=921)
        page = render_application_report(result)
        self.assertIn(b"No bound native result row.", page)
        self.assertIn(b"reference mismatch", page)
        self.assertNotIn(b"<strong>921</strong>", page)

    def test_fails_closed_with_missing_pins_service_fields_or_recorded_leg(self):
        result = self.result()
        held_leg = deepcopy(result)
        held_leg["routing"]["return"]["pair_status"] = "inconclusive"
        for bad in (
            {k: v for k, v in result.items() if k != "input_pins"},
            dict(result, input_pins=dict(result["input_pins"], expected_snapshot_checked=False)),
            dict(result, routing_uses_service_fields=True),
            dict(result, routing=None),
            held_leg,
        ):
            with self.subTest(status=bad.get("status")), self.assertRaises(ValueError):
                render_application_report(bad)
