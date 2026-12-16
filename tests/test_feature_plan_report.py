"""Offline why-plan report: exact catalog wording, guarded lineage and local inputs."""

from copy import deepcopy
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import Files, digest, encode, run, verify
from relaymap.feature_plan_report import render_feature_plan_report
from relaymap.feature_plan_review import explain_saved_feature_plan
from relaymap.inventory import inventory, read_json
from relaymap.workspace import build_apic_demo
from tests import test_feature_plan_evidence as _fixtures
from tests import test_feature_plan_report_entry as _entry

_LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
_RUN = "1" * 32
_PRIVATE = "192.0.2.20 PASSWORD /private/tmp/secret.txt"


def _ref(command, i, rows):
    return {"status": "ok", "result_number": i, "row_count": rows, "sha256": "f" * 64, "command": command,
            "basis": "current", "origin_snapshot": _RUN, "origin_snapshot_sha256": None, "reason": None,
            "phase": "parsed", "delivery": "offline", "clock": "local_processing", "raw_body": _PRIVATE}


def _row(dataset, role, command, i, rows):
    return {"dataset": dataset, "role": role, "plan": "approved", "planned_command": command,
            "conditional_commands": [], "guarded_by": [], "receipt": _ref(command, i, rows),
            "coverage": "parsed" if rows else "known_empty"}


def _model():
    version = _row("version", "identification", "show version", 1, 1)
    return {"snapshot": _RUN, "snapshot_sha256": "a" * 64, "snapshot_source": "files", "expected_digest_checked": True,
            "goal": "endpoint", "device": "saved-switch", "scope_requested": None, "status": "inputs_recorded",
            "basis": "current", "profile": {"declared": "cisco_ios", "effective": "cisco_ios", "selection": "declared",
                "version_required": False, "candidate_version_match": None, "accepted_version_match": None,
                "version_receipt": deepcopy(version["receipt"]), "family_evidence": {
                    "state": "observed", "vendor": "cisco", "family": "ios-xe", "sha256": "f" * 64, "reason": None,
                    "evidence": [{"kind": "profile_heading", "line": 3, "raw": _PRIVATE}],
                }},
            "tables": [version, _row("arp", "address_resolution", "show ip arp", 2, 0),
                        _row("mac", "learned_forwarding", "show mac address-table", 3, 14)],
            "dependencies": [], "evidence_gaps": [], "routing_scope": None,
            "normalization": {"ios_scoped_projection": "requires_separate_device_vlan_query"},
            "statement_scope": _PRIVATE, "observation_times": {"unselected_raw_data": _PRIVATE}}


def _tr(page, dataset):
    return page.split(f'data-dataset="{dataset}"'.encode(), 1)[1].split(b"</tr>", 1)[0]


def _gate(page, kind):
    return page.split(f'data-prerequisite="{kind}"'.encode(), 1)[1].split(b"</article>", 1)[0]


class _Layout(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.tags = []
        self.feed(page.decode())

    def handle_starttag(self, name, attrs):
        self.tags.append((name, dict(attrs)))


class FeaturePlanDisplayTests(TestCase):
    def test_declared_version_gate_advisory_and_native_empty_remain_distinct(self):
        example = _model()
        with (patch("socket.socket", side_effect=AssertionError("report cannot connect")),
              patch("builtins.open", side_effect=AssertionError("report must not read a path"))):
            body = render_feature_plan_report(example)
        self.assertEqual(example, _model())
        self.assertEqual(body, render_feature_plan_report(deepcopy(example)))
        for text in (b"Declared profile", b"Effective saved profile", b"Not required for this declared profile",
                     b"Accepted version match", b"Advisory family observed", b"ios-xe",
                     b"not select a catalog profile or a command", b"separate device and VLAN query",
                     b"One-based saved dataset position", b"Local processing, not device time"):
            self.assertIn(text, body)
        arp = _tr(body, "arp")
        self.assertIn(b"show ip arp", arp)
        self.assertIn(b"Accepted empty", arp)
        self.assertIn(b"<code>0</code> saved rows", arp)
        self.assertIn(b"not a live send", arp)
        self.assertIn(b"Accepted nonempty", _tr(body, "mac"))
        self.assertLess(body.index(b'data-dataset="version"'), body.index(b'data-dataset="arp"'))
        self.assertLess(body.index(b'data-dataset="arp"'), body.index(b'data-dataset="mac"'))

    def test_unknown_scope_and_unsafe_text_do_not_turn_into_command_or_a_link(self):
        fixture = _model()
        fixture["device"] = "192.0.2.20"
        fixture["status"], fixture["evidence_gaps"] = "inconclusive", [{"dataset": "arp", "reason": "feature_receipt_not_bound"}]
        arp = fixture["tables"][1]
        arp["planned_command"] = '<a href="https://example.test">show ip arp ; password secret</a>'
        arp["conditional_commands"] = [{"profile": "cisco_ios", "command": "show ip arp https://example.test"}]
        body = render_feature_plan_report(fixture)
        self.assertIn(b"Text withheld: no matching reviewed catalog entry", _tr(body, "arp"))
        self.assertIn(b"Label withheld", body)
        for secret in (_PRIVATE, "PASSWORD", "secret.txt", "192.0.2.20", "https://example.test"):
            self.assertNotIn(secret.encode(), body)
        tags = _Layout(body).tags
        ids = {a["id"] for _, a in tags if "id" in a}
        self.assertTrue(any(tag == "caption" for tag, _ in tags))
        self.assertTrue(any(tag == "div" and a.get("role") == "region" and a.get("tabindex") == "0" for tag, a in tags))
        self.assertFalse({name for name, _ in tags} & {"script","img","image","iframe","form","object","link"})
        for _, attrs in tags:
            self.assertNotIn("src",attrs)
            if "href" in attrs:
                self.assertTrue(attrs["href"].startswith("#"))
                self.assertIn(attrs["href"][1:],ids)

    def test_refuses_mismatched_report_pins_origins_or_fake_parser_dispositions(self):
        for bad in ("pin", "unchecked", "foreign_origin", "empty_claim", "code", "unsupported_provider", "bogus_accepted_command"):
            example = _model()
            if bad == "pin":
                del example["snapshot_sha256"]
            elif bad == "unchecked":
                example["expected_digest_checked"] = False
            elif bad == "foreign_origin":
                example["tables"][0]["receipt"]["origin_snapshot"] = "2" * 32
            elif bad == "empty_claim":
                example["tables"][1]["coverage"] = "parsed"
            elif bad == "code":
                example["tables"][1]["coverage"] = "invented_success"
            elif bad == "bogus_accepted_command":
                example["tables"][1]["planned_command"] = "show ip arp ; unknown"
            elif bad == "unsupported_provider":
                example["profile"] = None
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                render_feature_plan_report(example)


class RealSavedFeatureDisplayTests(TestCase):
    def render(self, root, snapshot, device, goal, scope=None):
        reply = explain_saved_feature_plan(root, snapshot, device, goal, scope=scope)
        reply["snapshot_sha256"] = digest((root / "snapshot.json").read_bytes())
        reply["expected_digest_checked"] = True
        return reply, render_feature_plan_report(reply)

    def test_actual_lab_profile_named_scope_hold_missing_and_not_exercised_are_separate(self):
        fixture = _fixtures.FeaturePlanEvidenceTests
        with (patch("socket.socket", side_effect=AssertionError("no device connections")),
              patch("subprocess.Popen", side_effect=AssertionError("no device execution"))):
            try:
                fixture.setUpClass()
                root = fixture.root
                view, page = self.render(root / "lab", fixture.lab, "floor-01", "endpoint")
                self.assertEqual(view["status"], "inputs_recorded")
                self.assertIn(b"ios-xe", page)
                self.assertIn(b"show ip arp", _tr(page, "arp"))
                self.assertIn(b"show mac address-table", _tr(page, "mac"))
                view, auto = self.render(root / "auto", fixture.auto, "floor-01", "endpoint")
                self.assertEqual(view["profile"]["accepted_version_match"], "cisco_ios")
                self.assertIn(b"No command selected", _tr(auto, "mac"))
                self.assertIn(b"No saved attempt record", _tr(auto, "mac"))
                self.assertNotIn(b"Accepted empty", _tr(auto, "mac"))
                view, incomplete = self.render(root / "incomplete", fixture.incomplete, "floor-02", "endpoint")
                self.assertIn(b"Missing capture", _tr(incomplete, "arp"))
                self.assertIn(b"Command rejected; no accepted parser result", _tr(incomplete, "mac"))
                view, blue = self.render(root / "named", fixture.named, "edge-01", "ipv4-rib", "BLUE")
                self.assertEqual(view["routing_scope"]["state"], "recorded_scope")
                self.assertIn(b"show ip route vrf BLUE", _tr(blue, "routes.BLUE"))
                self.assertIn(b"show ip route vrf BLUE summary", _tr(blue, "route_summary.BLUE"))
                self.assertIn(b"Named VRF prerequisite", blue)
                self.assertIn(b"Exact requested scope recorded", _tr(blue, "routes.BLUE"))
                view, amber = self.render(root / "named", fixture.named, "edge-01", "ipv4-rib", "AMBER")
                self.assertIn(b"Not exercised", amber)
                self.assertIn(b"Parser not reached", _tr(amber, "routes.AMBER"))
                view, unnamed = self.render(root / "lab", fixture.lab, "core-01", "ipv4-rib", "@unnamed")
                self.assertEqual(view["routing_scope"]["state"], "withheld")
                self.assertIn(b"@unnamed</code> (no saved name; not default)", unnamed)
                self.assertIn(b"requested default scope", unnamed)
                view, named_default = self.render(root / "lab", fixture.lab, "floor-02", "ipv4-rib", "default")
                self.assertEqual(view["routing_scope"]["state"], "withheld")
                self.assertIn(b"Requested literal scope not qualified", named_default)
                view, retained = self.render(root / "retained", fixture.retained, "floor-02", "endpoint")
                self.assertIn(b"Retained earlier", _tr(retained, "arp"))
                self.assertIn(b"Accepted nonempty", _tr(retained, "arp"))
                self.assertIn(b"Earlier origin snapshot SHA-256", retained)
            finally:
                fixture.doClassCleanups()

    def test_true_scoped_cli_counts_are_typed_receipt_bound_and_never_invented(self):
        fixture = _entry.PinnedFeaturePlanReportEntryTests
        try:
            fixture.setUpClass()
            instance = fixture()
            with TemporaryDirectory(prefix="saved typed count report ") as folder:
                destination = Path(folder)
                canonical = {}
                for scope, code in (("BLUE", 0), ("RED", 2), ("AMBER", 2)):
                    page_path = destination / (scope + ".html")
                    actual = instance.explain(scope, report=page_path)
                    self.assertEqual((actual[0], actual[2]), (code, ""))
                    self.assertEqual(actual, instance.explain(scope))
                    answer = actual[1]
                    self.assertNotIn("snapshot_sha256", answer)
                    canonical[scope] = {**answer, "snapshot_sha256": fixture.pin}
                    self.assertEqual(page_path.read_bytes(), render_feature_plan_report(canonical[scope]))
                blue = _gate(render_feature_plan_report(canonical["BLUE"]), "route_count")
                red = _gate(render_feature_plan_report(canonical["RED"]), "route_count")
                amber = _gate(render_feature_plan_report(canonical["AMBER"]), "route_count")
                for gate in (blue, red):
                    self.assertIn(b"<dt>Count unit</dt><dd>Networks and subnets</dd>", gate)
                    self.assertLess(gate.index(b"Observed total count"), gate.index(b"Observed BGP count"))
                self.assertIn(b"<dt>Observed total count</dt><dd><code>2</code>", blue)
                self.assertIn(b"<dt>Configured total limit</dt><dd><code>2</code>", blue)
                self.assertIn(b"<dt>Observed BGP count</dt><dd><code>2</code>", blue)
                self.assertIn(b"<dt>Configured BGP limit</dt><dd><code>2</code>", blue)
                self.assertIn(b"<dt>Observed BGP count</dt><dd><code>80,001</code>", red)
                self.assertIn(b"<dt>Configured BGP limit</dt><dd><code>40,000</code>", red)
                self.assertIn(b"<dt>Configured total limit</dt><dd>Not configured", red)
                self.assertIn(b"bgp_route_limit", red)
                self.assertIn(b"Not evaluated. No observed count is available.", amber)
                self.assertNotIn(b"Observed BGP count", amber)
                for scope, number in (("BLUE", 1), ("RED", 2)):
                    proof = _gate(render_feature_plan_report(canonical[scope]), "named_vrf")
                    self.assertIn(f"One-based native prerequisite row (not a physical line): <code>{number}</code>".encode(),
                                  proof)
                self.assertNotIn(b"native prerequisite row", _gate(render_feature_plan_report(canonical["AMBER"]), "named_vrf"))
                for field, value in (
                    ("unit", "other_source_unit"), ("scope", "OTHER"), ("summary_sha256", "0" * 64),
                    ("bgp", True), ("bgp", -1), ("bgp", "80001"), ("limits", {"bgp": (1 << 53)}),
                    ("limits", {"other": 1}), ("target", "routes.BLUE"),
                ):
                    bad = deepcopy(canonical["RED"])
                    bad["dependencies"][1]["detail"][field] = value
                    held = _gate(render_feature_plan_report(bad), "route_count")
                    with self.subTest(field=field, value=value):
                        self.assertIn(b"No qualified saved count detail is shown.", held)
                        self.assertNotIn(b"80,001", held)
                nonvalue = deepcopy(canonical["RED"])
                nonvalue["dependencies"][1]["detail"]["bgp"] = None
                unknown = _gate(render_feature_plan_report(nonvalue), "route_count")
                self.assertIn(b"<dt>Observed BGP count</dt><dd>No observed value</dd>", unknown)
                self.assertNotIn(b"<dt>Observed BGP count</dt><dd><code>0</code>", unknown)
        finally:
            fixture.doClassCleanups()

    def test_real_provider_has_no_direct_profile_or_implied_catalog_rows(self):
        with (TemporaryDirectory() as folder, patch("socket.socket", side_effect=AssertionError("offline only")),
              patch("subprocess.Popen", side_effect=AssertionError("offline only"))):
            root = Path(folder) / "provider"
            build_apic_demo(root)
            snapshot = verify(root)
            view, page = self.render(root, snapshot, snapshot["devices"][0]["name"], "endpoint")
            self.assertIsNone(view["profile"])
            self.assertIn(b"No direct device profile", page)
            self.assertIn(b"No direct catalog or result rows", page)
            self.assertNotIn(b"show version", page)
