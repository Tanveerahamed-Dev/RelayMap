"""Before/After fixed conditions, never a real forwarding or readiness result."""

from copy import deepcopy
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from relaymap import site_jobs
from relaymap.diagnostic_condition_comparison import _snapshot_sha, compare_diagnostic_conditions
from relaymap.diagnostic_expectations import evaluate_saved_conditions
from relaymap.engine import Files, digest, encode, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.pages import PAGE_ROWS, PagedRows
from relaymap.saved_diagnostic import build_saved_diagnostic
from relaymap.workspace import build_apic_demo
from tests.test_diagnostic_correlations import _capture, _SELECTION
from tests.test_pages import macs


_LAB = Path(__file__).resolve().parents[1] / "examples/lab"
_MATCH = "matched_recorded_observations"
_WITH_ACL = b"""Extended IP access list BEFORE-AFTER
    10 permit tcp host 203.0.113.42 host 198.51.100.74 eq 443
    20 deny ip any any
"""
_CHANGED_ACL = b"""Extended IP access list BEFORE-AFTER
    10 deny tcp host 203.0.113.42 host 198.51.100.74 eq 443
    20 permit ip any any
"""
_CLAUSES = (
    ("out-rib", "forward_rib", "recorded"), ("out-fib", "forward_fib", "recorded"),
    ("out-link", "forward_rib_fib", _MATCH), ("in-rib", "return_rib", "recorded"),
    ("in-fib", "return_fib", "recorded"), ("in-link", "return_rib_fib", _MATCH),
    ("independent-model", "acl_decision", "permit"),
)
_LOCAL = (("link-state", "port_status", "connected"), ("VLAN-token", "vlan_membership", "listed"),
          ("STP-token", "stp_state", "BLK"), ("literal-edge", "forward_path_lldp", _MATCH))


def _conditions(diag, clauses):
    return {"schema": 1, "diagnostic_request_sha256": diag["request_sha256"], "conditions": [
        {"id": key, "field": field, "expected": expected} for key, field, expected in clauses
    ]}


def _read(path):
    return path.read_bytes()


def _rewrite(path, old, new):
    original = _read(path)
    if old not in original:
        raise AssertionError("missing exact fictional fixture field")
    path.write_bytes(original.replace(old, new, 1))


def _map_rows(output):
    return {row["id"]: row for row in output["conditions"]}


class DiagnosticConditionComparisonTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("offline saved evidence only")))
        cls.enterClassContext(patch("subprocess.Popen", side_effect=AssertionError("no command execution in fixture")))
        cls.root = Path(cls.enterClassContext(TemporaryDirectory()))
        request = read_json(_LAB / "diagnostic-return-request.json")
        request["acl"] = {"name": "BEFORE-AFTER", "sequences": [10, 20]}
        cls.question = cls.root / "same exact asymmetric question.json"
        cls.question.write_bytes(encode(request))
        cls.alt_question = cls.root / "same normalized question different source bytes.json"
        cls.alt_question.write_bytes(b" " + cls.question.read_bytes())
        cls.acl = cls.root / "separate pinned ACL model.txt"
        cls.acl.write_bytes(_WITH_ACL)
        cls.new_acl = cls.root / "different separate pinned ACL model.txt"
        cls.new_acl.write_bytes(_CHANGED_ACL)
        cls.network = _LAB / "diagnostic-return-network"
        cls.devices = read_json(_LAB / "diagnostic-return-network.json")
        cls.before = cls.capture("original asymmetric pair")
        cls.drop = cls.capture("only return FIB prints Drop", variant="drop")
        cls.retained = cls.capture("retain reverse transit earlier", refresh=cls.before[0])
        cls.new_serial = cls.capture("transit reports new serial", variant="serial")
        cls.no_serial = cls.capture("transit current serial unknown", variant="unknown-serial")
        cls.shift = cls.capture("forward literal egress changed", variant="shift")
        cls.reordered = cls.capture("same path other native order", variant="ordinal")
        cls.paged = cls.capture("unrelated multi-page table in same sealed run", variant="page")
        cls.site_before = cls.capture("explicit same site first collection", site=("Lab-A", "1"))
        cls.site_next = cls.capture("explicit same site separate next collection", site=("Lab-A", "2"))
        cls.site_other = cls.capture("different site second collection", site=("Lab-B", "3"))
        ctrl = cls.root / "fictional archived controller"
        build_apic_demo(ctrl)
        cls.controller = ctrl, verify(ctrl), cls.make_view(ctrl)
        cls.changed_model = (cls.before[0], cls.before[1], cls.make_view(cls.before[0], acl=cls.new_acl))
        cls.changed_question = (cls.before[0], cls.before[1], cls.make_view(cls.before[0], question=cls.alt_question))

        raw, _, native = _capture(cls.root, "exact selected saved local port")
        port_question = cls.root / "same literal local question.json"
        port_question.write_bytes(encode({"schema": 1, **_SELECTION}))
        cls.port_before = cls.capture("local field before", source=raw, devices={"devices": native["inventory"]},
                                      question=port_question, acl=False)
        cls.port_after = cls.capture("local fields changed", source=raw, devices={"devices": native["inventory"]},
                                     question=port_question, acl=False, variant="port")
        cls.port_fresh_same = cls.capture("same local fields across another run", source=raw,
                                          devices={"devices": native["inventory"]}, question=port_question, acl=False)
        cls.toolkit = cls.capture("same recorded RIB inputs from separate indexed toolkit", toolkit=True)

    @classmethod
    def make_view(cls, output, *, question=None, acl=None):
        question = question or cls.question
        acl = cls.acl if acl is None else acl
        return build_saved_diagnostic(output, question, expected=digest(_read(output / "snapshot.json")),
                                      expected_request=digest(_read(question)),
                                      acl_display=acl or None, expected_acl=digest(_read(acl)) if acl else None)

    @classmethod
    def capture(cls, label, *, source=None, devices=None, variant=None, refresh=None, question=None,
                acl=None, site=None, toolkit=False):
        source = source or cls.network
        raw = cls.root / (label + " captures")
        copytree(source, raw)
        changed = deepcopy(devices or cls.devices)
        version_example = _read(_LAB / "before/core-01/version.txt")
        for i, device in enumerate(changed["devices"], 1):
            name = device["name"]
            if "version" not in device["datasets"]:
                device["datasets"].insert(0, "version")
            serial = f"SIMCMP0000{i}".encode("ascii")
            if name == "fabric-c" and variant == "serial":
                serial = b"SIMREPLACED333"
            if name == "fabric-c" and variant == "unknown-serial":
                serial = b"UNKNOWN"
            body = version_example.replace(b"SIMCORE0001", serial).replace(b"Device name: core-01",
                                                                            b"Device name: " + name.encode("ascii"))
            (raw / name / "version.txt").write_bytes(body)
        if variant == "drop":
            path = raw / "fabric-c/fib.txt"
            path.write_bytes(_read(path) + b"203.0.113.42/32    Drop               Null0\n")
        elif variant == "shift":
            _rewrite(raw / "fabric-a/routes.txt", b"192.0.2.2, Vlan10", b"192.0.2.2, Vlan12")
            _rewrite(raw / "fabric-a/fib.txt", b"192.0.2.2          Vlan10", b"192.0.2.2          Vlan12")
        elif variant == "ordinal":
            path = raw / "fabric-a/routes.txt"
            lines = _read(path).splitlines(keepends=True)
            path.write_bytes(b"".join(lines[:2] + lines[4:6] + lines[2:4] + lines[6:]))
        elif variant == "page":
            (raw / "unrelated-page-switch").mkdir()
            (raw / "unrelated-page-switch/mac.txt").write_bytes(macs(PAGE_ROWS + 7))
            changed["devices"].append({"name": "unrelated-page-switch", "host": "192.0.2.200",
                                       "platform": "cisco_ios", "datasets": ["mac"]})
        elif variant == "port":
            stp = raw / "fabric-a/stp.10.txt"
            _rewrite(stp, b"177 (Ethernet1/1)", b"178 (Ethernet1/2)")
            _rewrite(stp, b"Eth1/1           Root FWD", b"Eth1/1           Altn BLK")
            _rewrite(stp, b"Eth1/2           Altn BLK", b"Eth1/2           Root FWD")
            membership = raw / "fabric-a/switchports.txt"
            first, second = _read(membership).split(b"Name: Ethernet1/2\n", 1)
            membership.write_bytes(first + b"Name: Ethernet1/2\n" + second.replace(b"1,10,20", b"1,20", 1))

        if toolkit:
            # The real toolkit format cannot deliver FIB evidence. Keep only
            # the accepted RIB and identity positions to test the method boundary.
            for dev in changed["devices"]:
                if "fib" in dev["datasets"]:
                    dev["datasets"].remove("fib")
        path = cls.root / (label + " sealed")
        fleet = inventory(changed)
        selected = Files(raw)
        if toolkit:
            kit = cls.root / "toolkit captures with matching exact content"
            for dev in fleet:
                device = kit / dev.name
                device.mkdir(parents=True)
                commands = []
                for key, cmd in dev.commands.items():
                    filename = cmd.translate(str.maketrans(" |/", "___", "^")) + ".txt"
                    body = _read(raw / dev.name / (key + ".txt"))
                    (device / filename).write_bytes(body)
                    commands.append({"command": cmd, "file": filename, "path": "fixture/" + filename,
                                     "bytes": len(body), "sha256": digest(body),
                                     "collected_at": "2026-01-01T00:00:01Z", "has_output": True})
                (device / "device_info.json").write_bytes(encode({
                    "hostname": dev.name, "platform": "nxos", "output_dir": "fixture",
                    "collection_started": "2026-01-01T00:00:00Z", "collection_finished": "2026-01-01T00:00:02Z",
                    "command_count": len(commands),
                }))
                (device / "command_index.json").write_bytes(encode({"commands": commands}))
            selected = Files(kit, toolkit=True)
        choices = {"refresh": refresh, "selected": ["fabric-a", "fabric-b"]} if refresh else {}
        if site:
            choices["site_job"] = site_jobs.issue(site[0], site[1] * 32, "files", fleet)
        run(fleet, selected, path, **choices)
        saved = verify(path, expected=digest(_read(path / "snapshot.json")))
        return path, saved, cls.make_view(path, question=question, acl=acl)

    def compare(self, first=None, second=None, clauses=_CLAUSES):
        _, a, left = first or self.before
        _, b, right = second or self.reordered
        return compare_diagnostic_conditions(a, left, b, right, _conditions(left, clauses))

    def test_same_asymmetric_paths_match_with_other_saved_row_ordinals_and_raw_sha(self):
        outcome = self.compare()
        self.assertEqual((outcome["schema"], outcome["diagnostic_schema"], outcome["kind"], outcome["status"]),
                         (1, 2, "diagnostic_condition_comparison", "recorded_condition_comparison"))
        self.assertEqual(outcome["counts"]["conditions"], 7)
        self.assertEqual(outcome["counts"]["availability"],
                         {"known_in_both": 7, "known_only_before": 0, "known_only_after": 0, "known_in_neither": 0})
        self.assertEqual(outcome["counts"]["comparisons"], {
            "reported_value_comparison": 6, "same_independent_acl_model": 1, "inconclusive": 0,
        })
        rows = _map_rows(outcome)
        one, two = (rows["out-rib"][side]["locators"][0] for side in ("before", "after"))
        self.assertEqual((one["row"], two["row"]), (2, 1))
        self.assertNotEqual(one["sha256"], two["sha256"])
        self.assertEqual(rows["out-rib"]["comparison"]["value_relation"], "same_recorded_value")
        self.assertEqual(rows["out-rib"]["comparison"]["devices"], ["fabric-a", "fabric-b"])
        self.assertEqual(rows["in-link"]["comparison"]["devices"], ["fabric-a", "fabric-b", "fabric-c"])
        self.assertEqual(rows["independent-model"]["comparison"], {
            "status": "same_independent_acl_model", "reason": None, "value_relation": "same_modeled_decision", "devices": [],
        })
        self.assertEqual(outcome["acl_display_sha256"], digest(_WITH_ACL))
        self.assertEqual([row["device"] for row in outcome["continuity"]], ["fabric-a", "fabric-b", "fabric-c"])
        self.assertTrue(all(row["status"] == "reported_identity_matches" for row in outcome["continuity"]))
        self.assertNotIn("SIMCMP0000", repr(outcome))
        for side, captured in (("before", self.before), ("after", self.reordered)):
            independent = evaluate_saved_conditions(captured[2], _conditions(captured[2], _CLAUSES))
            self.assertEqual(outcome[side]["counts"], independent["counts"])
            self.assertEqual(outcome[side]["snapshot_sha256"], digest(_read(captured[0] / "snapshot.json")))
            for before_after, original in zip(outcome["conditions"], independent["conditions"], strict=True):
                self.assertEqual(before_after[side], {k: original[k] for k in ("state", "actual", "basis", "reason", "locators")})

    def test_saved_return_drop_and_retention_are_availability_not_recovery(self):
        for earlier, later, available in ((self.before, self.drop, "known_only_before"),
                                           (self.retained, self.before, "known_only_after")):
            with self.subTest(available=available):
                outcome = self.compare(earlier, later)
                rows = _map_rows(outcome)
                for key in ("in-fib", "in-link"):
                    self.assertEqual(rows[key]["availability"], available)
                    self.assertEqual((rows[key]["comparison"]["status"], rows[key]["comparison"]["reason"],
                                      rows[key]["comparison"]["value_relation"]),
                                     ("inconclusive", "not_both_conditions_qualified", None))
                self.assertEqual(rows["out-fib"]["comparison"]["status"], "reported_value_comparison")
                self.assertEqual(rows["independent-model"]["comparison"]["status"], "same_independent_acl_model")
        retained = self.compare(self.before, self.retained)
        self.assertEqual(_map_rows(retained)["in-rib"]["availability"], "known_only_before")
        self.assertIn("not recovery", retained["statement_scope"])

    def test_transit_serial_conflict_or_missing_only_holds_contributing_clauses(self):
        for after, reason in ((self.new_serial, "serial_set_changed"),
                              (self.no_serial, "current_serial_identity_missing")):
            with self.subTest(reason=reason):
                result = self.compare(second=after)
                rows = _map_rows(result)
                self.assertEqual(rows["in-fib"]["availability"], "known_in_both")
                self.assertEqual(rows["in-fib"]["comparison"]["reason"], reason)
                self.assertEqual(rows["in-link"]["comparison"]["reason"], reason)
                self.assertEqual(rows["out-link"]["comparison"]["status"], "reported_value_comparison")
                self.assertEqual(rows["independent-model"]["comparison"]["status"], "same_independent_acl_model")
                self.assertNotIn("SIMREPLACED333", repr(result))
                transit = next(row for row in result["continuity"] if row["device"] == "fabric-c")
                self.assertEqual(transit["reason"], reason)
                self.assertEqual(transit["before_serial_count"], 1)

    def test_exact_flow_but_other_literal_path_does_not_get_attributed(self):
        result = self.compare(second=self.shift)
        rows = _map_rows(result)
        self.assertEqual((rows["out-link"]["availability"], rows["out-link"]["comparison"]["reason"]),
                         ("known_in_both", "literal_evidence_scope_or_path_changed"))
        self.assertEqual(rows["out-fib"]["comparison"]["reason"], "literal_evidence_scope_or_path_changed")
        self.assertEqual(rows["in-link"]["comparison"]["status"], "reported_value_comparison")
        self.assertTrue(all(row["status"] == "reported_identity_matches" for row in result["continuity"]))

    def test_two_known_local_values_differ_under_same_reviewed_scope(self):
        result = self.compare(self.port_before, self.port_after, _LOCAL)
        rows = _map_rows(result)
        self.assertEqual((result["diagnostic_schema"], result["counts"]["relations"]["different_recorded_value"]), (1, 2))
        for key, expected in (("VLAN-token", ("listed", "unlisted")), ("STP-token", ("BLK", "FWD"))):
            row = rows[key]
            self.assertEqual((row["before"]["actual"], row["after"]["actual"]), expected)
            self.assertEqual(row["state_transition"], "met->mismatch")
            self.assertEqual(row["comparison"], {"status": "reported_value_comparison", "reason": None,
                                                  "value_relation": "different_recorded_value", "devices": ["fabric-a"]})
        self.assertEqual(rows["link-state"]["comparison"]["value_relation"], "same_recorded_value")
        same = self.compare(self.port_before, self.port_fresh_same, _LOCAL)
        self.assertTrue(all(row["comparison"]["value_relation"] == "same_recorded_value" for row in same["conditions"]))

    def test_distinct_site_method_controller_or_same_run_only_keeps_both_local_facts(self):
        for earlier, later, boundary in (
            (self.before, self.before, "same_snapshot_id"),
            (self.site_before, self.site_other, "site_assignment_changed_or_unpaired"),
            (self.before, self.toolkit, "acquisition_method_changed_or_unpaired"),
            (self.before, self.controller, "requires_direct_schema3_both_runs"),
        ):
            with self.subTest(boundary=boundary):
                result = self.compare(earlier, later)
                self.assertEqual((result["status"], result["reason"]), ("inconclusive", boundary))
                self.assertEqual(result["continuity"], [])
                self.assertTrue(all(row["comparison"]["reason"] == boundary for row in result["conditions"]))
                acl = _map_rows(result)["independent-model"]
                self.assertEqual((acl["before"]["basis"], acl["after"]["basis"]), ("modeled_only", "modeled_only"))
                self.assertEqual(acl["availability"], "known_in_both")
        actual = self.compare(self.site_before, self.site_next)
        self.assertEqual(actual["counts"]["comparisons"]["reported_value_comparison"], 6)
        self.assertEqual(self.toolkit[2]["layers"]["return_rib"]["state"], "recorded")

    def test_snapshot_and_question_pins_need_exact_echo_and_model_same_file(self):
        _, before, diagnostic = self.before
        _, after, good = self.reordered
        spec = _conditions(diagnostic, _CLAUSES)
        for left, right, reason in (
            (before, {**good, "snapshot": diagnostic["snapshot"]}, "supplied verified snapshot"),
            (before, {**good, "snapshot_sha256": "1" * 64}, "verified snapshot SHA-256"),
            (before, {**good, "snapshot_source": "toolkit"}, "supplied verified snapshot"),
            (before, self.changed_question[2], "same diagnostic schema and exact pinned diagnostic request"),
            (before, self.changed_model[2], "same independently pinned ACL"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                before_snapshot = left
                right_snapshot = self.before[1] if right in (self.changed_question[2], self.changed_model[2]) else after
                compare_diagnostic_conditions(before_snapshot, diagnostic, right_snapshot, right, spec)
        changed = deepcopy(good)
        changed["selection"]["flow"]["destination"]["vrf"] = "OTHER"
        with self.assertRaisesRegex(ValueError, "exact normalized request"):
            compare_diagnostic_conditions(before, diagnostic, after, changed, spec)

    def test_self_consistent_but_foreign_claim_cannot_supply_comparison_evidence(self):
        path, snapshot, original = self.reordered
        altered = deepcopy(original)
        # These typed child echoes agree with each other, but not with the
        # actual verified snapshot's independently bound source table.
        step = altered["layers"]["forward_rib"]["evidence"]["branches"][0]["steps"][0]
        step["sha256"] = step["route_receipt"]["sha256"] = "f" * 64
        row = _map_rows(self.compare(second=(path, snapshot, altered)))["out-rib"]
        self.assertEqual((row["availability"], row["comparison"]["reason"]),
                         ("known_in_both", "condition_locator_not_bound_to_supplied_run"))
        self.assertIsNone(row["comparison"]["value_relation"])

        # A same-pin model cannot be attributed as a policy change even if
        # two independently supplied typed decision echoes contradict.
        altered = deepcopy(original)
        model = altered["layers"]["acl_model"]["evidence"]
        model["decision"]["action"] = "deny"
        model["status"] = "modeled_deny"
        row = _map_rows(self.compare(second=(path, snapshot, altered)))["independent-model"]
        self.assertEqual((row["before"]["actual"], row["after"]["actual"]), ("permit", "deny"))
        self.assertEqual((row["comparison"]["reason"], row["comparison"]["value_relation"]),
                         ("independent_acl_model_disagrees", None))

    def test_verified_multi_page_raw_manifest_digest_parity_without_loading_pages(self):
        path, snapshot, diagnostic = self.paged
        side = next(device for device in snapshot["devices"] if device["name"] == "unrelated-page-switch")
        native = side["results"][0]["rows"]
        self.assertIsInstance(native, PagedRows)
        self.assertEqual((len(native), len(native.manifest()["pages"])), (PAGE_ROWS + 7, 2))
        self.assertEqual(sorted(p.suffix for p in (path / "tables").iterdir()), [".gz", ".gz"])
        before_hash = digest(_read(path / "snapshot.json"))
        with patch.object(PagedRows, "_load", side_effect=AssertionError("comparison must not read native pages")), patch(
            "pathlib.Path.open", side_effect=AssertionError("comparison must not open evidence files")
        ):
            self.assertEqual(_snapshot_sha(snapshot), before_hash)
            self.assertEqual(_snapshot_sha(snapshot), digest(encode(snapshot)))
            result = self.compare(second=self.paged)
        self.assertEqual(result["after"]["snapshot_sha256"], diagnostic["snapshot_sha256"])
        self.assertEqual(result["counts"]["comparisons"]["reported_value_comparison"], 6)
        self.assertNotIn("unrelated-page-switch", repr(result["continuity"]))
