"""Compare recorded evidence coverage without inferring changes to the network."""

from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from relaymap import collection_scope, site_jobs
from relaymap.coverage_census import MAX_REQUIREMENTS, explain_coverage_census
from relaymap.coverage_comparison import compare_reviewed_coverage
from relaymap.engine import Files, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.workspace import build_apic_demo
from tests.test_feature_plan_evidence import CORE, FLOOR, LAB, LIMITS


_OTHER = "floor-03"
_REQS = ({"device": FLOOR, "goal": "endpoint", "scope": None},
         {"device": CORE, "goal": "ipv4-rib", "scope": "default"},
         {"device": _OTHER, "goal": "endpoint", "scope": None})


def _row(answer, device, goal="endpoint", scope=None):
    return next(r for r in answer["requirements"]
                if (r["device"], r["goal"], r["scope"]) == (device, goal, scope))


def _slot(row, role):
    return next(r for r in row["inputs"] if r["role"] == role)


class CoverageComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = tempfile.TemporaryDirectory()
        cls.addClassCleanup(root.cleanup)
        cls.root = Path(root.name)

        def capture(label, fleet, source, **options):
            target = cls.root / label
            run(fleet, Files(source), target, **options)
            return verify(target)

        fleet = inventory(read_json(LAB / "inventory.json"))
        scoped = collection_scope.prepare(fleet, {"rules": [
            {"name": "held-switch", "devices": [FLOOR], "omit_device": True},
            {"name": "held-arp", "devices": [_OTHER], "omit": ["arp"]},
        ]})
        one = {"name": _OTHER, "host": "192.0.2.13", "platform": "cisco_ios",
               "datasets": ["version", "arp", "mac"]}
        lab_one = inventory({"devices": [one]})
        confirmed = inventory({"devices": [{**one, "confirm_platform": True}]})

        def files_variant(label, *, missing_version=False, replacement=None, invalid_version=False):
            folder = cls.root / label / _OTHER
            folder.mkdir(parents=True)
            base = LAB / "after" / _OTHER
            for name in ("version", "mac"):
                if name == "version" and missing_version:
                    continue
                content = (base / (name + ".txt")).read_bytes()
                if name == "version" and replacement:
                    content = content.replace(b"SIMFLR00003", replacement)
                if name == "version" and invalid_version:
                    content = (LAB / "before" / CORE / "version.txt").read_bytes()
                (folder / (name + ".txt")).write_bytes(content)
            return folder.parent

        edge = read_json(LIMITS / "inventory.json")["devices"][0]
        selected_edge = inventory({"devices": [{
            **edge, "datasets": list(edge["datasets"]) + ["interfaces", "version"]
        }]})

        def named_inputs(label, variant):
            directory = cls.root / label / "edge-01"
            directory.mkdir(parents=True)
            for file in (LIMITS / "responses" / "edge-01").glob("*.txt"):
                data = file.read_bytes()
                if variant == "corrupt-summary" and file.name == "route_summary.BLUE.txt":
                    data = b"% Invalid input detected\n"
                if variant == "missing-scope" and file.name == "vrfs.txt":
                    data = data[data.index(b"VRF RED"):]
                (directory / file.name).write_bytes(data)
            for file in ("version", "interfaces"):
                (directory / (file + ".txt")).write_bytes((LAB / "before" / FLOOR / (file + ".txt")).read_bytes())
            return directory.parent

        with patch("socket.socket", side_effect=AssertionError("offline only")):
            cls.before = capture("before", fleet, LAB / "before")
            cls.after = capture("after", fleet, LAB / "after")
            cls.selective = capture("selective", fleet, LAB / "after",
                                    refresh=cls.root / "before", selected=[CORE])
            cls.filtered = capture("filtered", scoped, LAB / "after")
            cls.replace = capture("replacement", lab_one, files_variant("replaced-files", replacement=b"SIMNEW00003"))
            cls.no_serial = capture("missing-serial", lab_one, files_variant("no-serial-files", missing_version=True))
            cls.version_confirmed = capture("confirmed-version", confirmed, LAB / "before")
            cls.version_held = capture("held-version", confirmed, files_variant("held-files", invalid_version=True))
            cls.version_missing = capture("missing-version", confirmed, files_variant("missing-files", missing_version=True))
            cls.named = capture("named", selected_edge, named_inputs("named-initial", None))
            cls.named_bad_summary = capture("named-corrupt", selected_edge, named_inputs("named-corrupt-files", "corrupt-summary"))
            cls.named_no_scope = capture("named-no-scope", selected_edge, named_inputs("named-no-scope-files", "missing-scope"))
            site_a = site_jobs.issue("Lab-A", "1" * 32, "files", lab_one)
            site_a_next = site_jobs.issue("Lab-A", "2" * 32, "files", lab_one)
            site_b = site_jobs.issue("Lab-B", "3" * 32, "files", lab_one)
            cls.site_a = capture("site-a", lab_one, LAB / "before", site_job=site_a)
            cls.site_a_next = capture("site-a-next", lab_one, LAB / "after", site_job=site_a_next)
            cls.site_b = capture("site-b", lab_one, LAB / "after", site_job=site_b)
            provider = cls.root / "provider"
            build_apic_demo(provider)
            cls.provider = verify(provider)

    def test_real_before_after_availability_and_exact_denominator(self):
        result = compare_reviewed_coverage(self.before, self.after, list(_REQS))
        self.assertEqual(result["status"], "recorded_availability_comparison")
        self.assertEqual(result, compare_reviewed_coverage(self.before, self.after, list(reversed(_REQS))))
        self.assertEqual((result["schema_version"], result["kind"]), (1, "coverage_comparison"))
        for run, name in ((self.before, "before"), (self.after, "after")):
            independent = explain_coverage_census(run, list(_REQS))
            self.assertEqual(result[name]["counts"], independent["counts"])
            self.assertEqual(result["requirements_sha256"], independent["requirements_sha256"])
            self.assertEqual(result[name]["snapshot"], run["id"])
        self.assertEqual((result["before"]["counts"]["covered_inputs"], result["after"]["counts"]["covered_inputs"],
                          result["counts"]["required_inputs"], result["counts"]["covered_inputs_delta"]),
                         (6, 5, 6, -1))
        self.assertEqual(result["counts"]["by_input_state_transition"],
                         {"current_nonempty->current_nonempty": 5, "current_nonempty->missing": 1})
        self.assertEqual(result["counts"]["by_input_availability_transition"],
                         {"current_in_both": 5, "current_only_before": 1})
        changed = _row(result, _OTHER)
        self.assertEqual(changed["continuity"]["status"], "reported_identity_matches")
        missing = _slot(changed, "address_resolution")
        self.assertEqual(missing["attribution"]["status"], "covered_input_no_longer_recorded")
        self.assertEqual(missing["after"]["receipt"]["reason"], "missing_capture")
        self.assertIsNone(missing["after"]["receipt"]["row_count"])
        self.assertEqual(missing["response_digest_relation"], "not_available_on_both_sides")
        still = _slot(_row(result, FLOOR), "learned_forwarding")
        self.assertEqual(still["response_digest_relation"], "different_recorded_bytes")
        self.assertFalse(still["recorded_disposition_changed"])
        self.assertNotIn("SIMFLR00003", repr(result))
        self.assertIn("No device", result["statement_scope"])

    def test_real_reverse_diff_gains_only_with_matching_current_identity(self):
        result = compare_reviewed_coverage(self.after, self.before, list(_REQS))
        gained = _slot(_row(result, _OTHER), "address_resolution")
        self.assertEqual(gained["availability_transition"], "current_only_after")
        self.assertEqual(gained["attribution"]["status"], "covered_input_now_recorded")
        self.assertEqual(result["counts"]["covered_inputs_delta"], 1)
        for side, snapshot in (("before", self.after), ("after", self.before)):
            refs = _row(result, _OTHER)["continuity"][side + "_receipts"]
            self.assertTrue(refs)
            self.assertTrue(all(r["origin_snapshot"] == snapshot["id"] and r["basis"] == "current" for r in refs))

    def test_device_replacement_or_only_matching_name_never_gains_or_loses_attribution(self):
        for after, status, reason in ((self.replace, "conflict", "serial_set_changed"),
                                      (self.no_serial, "unconfirmed", "current_serial_identity_missing")):
            for before, later, direction in ((self.before, after, "current_only_before"),
                                             (after, self.before, "current_only_after")):
                with self.subTest(status=status, direction=direction):
                    result = compare_reviewed_coverage(before, later, [_REQS[2]])
                    change = result["requirements"][0]
                    self.assertEqual((change["continuity"]["status"], change["continuity"]["reason"]), (status, reason))
                    slot = _slot(change, "address_resolution")
                    self.assertEqual(slot["availability_transition"], direction)
                    self.assertEqual(slot["attribution"], {"status": "unattributed", "reason": reason})
                    self.assertEqual(result["counts"]["by_input_attribution"], {"unattributed": 2})
                    self.assertNotIn("SIMNEW00003", repr(result))
        for key, value, reason in (("port", 2222, "device_binding_changed"),
                                   ("account", "other-reader", "account_assignment_changed")):
            modeled = deepcopy(self.after)
            dev = next(d for d in modeled["devices"] if d["name"] == _OTHER)
            dev[key] = value
            result = compare_reviewed_coverage(self.before, modeled, [_REQS[2]])
            self.assertEqual(result["requirements"][0]["continuity"]["reason"], reason)

    def test_filter_and_selective_refresh_keep_slots_and_original_receipts(self):
        retained = compare_reviewed_coverage(self.before, self.selective, list(_REQS))
        self.assertEqual(retained["counts"]["required_inputs"], 6)
        self.assertEqual(retained["after"]["counts"]["covered_inputs"], 2)
        old = _row(retained, _OTHER)
        self.assertEqual(old["continuity"]["reason"], "earlier_or_recovered_identity")
        arp = _slot(old, "address_resolution")
        self.assertEqual(arp["state_transition"], "current_nonempty->retained")
        self.assertEqual(arp["after"]["receipt"]["origin_snapshot"], self.before["id"])
        self.assertEqual(arp["after"]["receipt"]["basis"], "retained")
        self.assertEqual(arp["attribution"]["status"], "unattributed")
        filtered = compare_reviewed_coverage(self.before, self.filtered, list(_REQS))
        self.assertEqual(filtered["counts"]["required_inputs"], 6)
        omitted = _slot(_row(filtered, FLOOR), "learned_forwarding")
        self.assertEqual(omitted["after"]["exclusion"]["state"], "excluded")
        self.assertEqual(omitted["attribution"]["reason"], "device_not_present_in_both_runs")
        protected = _slot(_row(filtered, _OTHER), "address_resolution")
        self.assertEqual(protected["after"]["exclusion"]["state"], "task_excluded")
        self.assertEqual(protected["after"]["exclusion"]["scope_sha256"], filtered["after"]["collection_scope_sha256"])
        self.assertNotIn("held-switch", str(filtered))

    def test_prerequisite_transitions_are_distinct_from_roles_and_each_other(self):
        for saved, expected in ((self.named_bad_summary, {"named_vrf": "accepted->accepted",
                                                          "route_count": "accepted->withheld"}),
                                (self.named_no_scope, {"named_vrf": "accepted->withheld",
                                                       "route_count": "accepted->not_evaluated"})):
            req = [{"device": "edge-01", "goal": "ipv4-rib", "scope": "BLUE"}]
            result = compare_reviewed_coverage(self.named, saved, req)
            row = result["requirements"][0]
            self.assertEqual({gate["kind"]: gate["state_transition"] for gate in row["dependencies"]}, expected)
            self.assertEqual(result["counts"]["required_inputs"], 2)
            self.assertEqual(result["counts"]["prerequisite_positions"], 2)
            self.assertEqual(_slot(row, "interface_context")["state_transition"], "current_nonempty->current_nonempty")
            self.assertEqual(_slot(row, "ipv4_rib")["state_transition"], "current_nonempty->withheld_by_prerequisite")
            self.assertEqual(sum(result["counts"]["by_prerequisite_state_transition"].values()), 2)
        for saved, slot_state in ((self.version_held, "withheld_by_prerequisite"),
                                  (self.version_missing, "prerequisite_not_reached")):
            compared = compare_reviewed_coverage(self.version_confirmed, saved, [_REQS[2]])
            row = compared["requirements"][0]
            self.assertEqual(compared["counts"]["required_inputs"], 2)
            self.assertEqual(compared["counts"]["prerequisite_positions"], 1)
            self.assertEqual(row["dependencies"][0]["state_transition"], "accepted->withheld")
            self.assertEqual(_slot(row, "address_resolution")["after"]["state"], slot_state)
        no_gate = compare_reviewed_coverage(self.before, self.version_confirmed, [_REQS[2]])
        self.assertEqual(no_gate["requirements"][0]["dependencies"][0]["state_transition"], "not_declared->accepted")

    def test_stable_site_across_batches_not_versus_unpaired_site_or_same_snapshot(self):
        self.assertNotEqual(self.site_a["site_job"]["batch"], self.site_a_next["site_job"]["batch"])
        self.assertNotEqual(self.site_a["site_job"]["sha256"], self.site_a_next["site_job"]["sha256"])
        same = compare_reviewed_coverage(self.site_a, self.site_a_next, [_REQS[2]])
        self.assertEqual(same["status"], "recorded_availability_comparison")
        self.assertEqual(same["requirements"][0]["continuity"]["status"], "reported_identity_matches")
        for later, reason in ((self.site_b, "site_assignment_changed_or_unpaired"),
                              (self.after, "site_assignment_changed_or_unpaired"),
                              (self.site_a, "same_snapshot_id"),
                              (self.provider, "requires_direct_schema3_both_runs")):
            output = compare_reviewed_coverage(self.site_a, later, [_REQS[2]])
            self.assertEqual((output["status"], output["reason"]), ("inconclusive", reason))
            self.assertEqual(output["before"]["counts"]["required_inputs"], 2)
            self.assertEqual(output["after"]["counts"]["required_inputs"], 2)
            self.assertTrue(all(row["attribution"]["status"] == "unattributed"
                                for row in output["requirements"][0]["inputs"]))

    def test_explicit_empty_and_different_scopes_are_distinct_even_without_serial_attribution(self):
        earlier = deepcopy(self.after)
        a = next(device for device in earlier["devices"] if device["name"] == FLOOR)
        table = next(item for item in a["results"] if item["dataset"] == "arp")
        table["rows"] = []  # Data-shape control, not a claim the lab reported an empty table.
        result = compare_reviewed_coverage(self.before, earlier, [
            _REQS[0], _REQS[1], {**_REQS[1], "scope": "DEFAULT"},
        ])
        self.assertEqual(result["counts"]["required_inputs"], 6)
        empty = _slot(_row(result, FLOOR), "address_resolution")
        self.assertEqual(empty["state_transition"], "current_nonempty->current_empty")
        self.assertEqual(empty["availability_transition"], "current_in_both")
        self.assertEqual(empty["after"]["receipt"]["row_count"], 0)
        not_default = _slot(_row(result, CORE, "ipv4-rib", "DEFAULT"), "ipv4_rib")
        self.assertEqual(not_default["state_transition"], "scope_not_qualified->scope_not_qualified")

    def test_census_misalignment_and_duplicate_roles_fail_closed(self):
        def corrupt(kind):
            def calculated(snapshot, requirements):
                actual = explain_coverage_census(snapshot, requirements)
                if snapshot["id"] == self.after["id"]:
                    if kind == "role":
                        actual["requirements"][0]["inputs"][1]["role"] = actual["requirements"][0]["inputs"][0]["role"]
                    elif kind == "digest":
                        actual["requirements_sha256"] = "0" * 64
                    elif kind == "counts":
                        actual["counts"]["covered_inputs"] -= 1
                    else:
                        gate = {"kind": "version_profile", "dataset": "version", "targets": ["routes"]}
                        actual["requirements"][0]["dependencies"] = [gate, dict(gate)]
                return actual
            return calculated
        for kind, message in (("role", "unique native input roles"), ("digest", "requirement denominator"),
                              ("counts", "do not match"), ("gate", "duplicate saved census prerequisite")):
            with self.subTest(kind=kind), patch("relaymap.coverage_comparison.explain_coverage_census",
                                                side_effect=corrupt(kind)), self.assertRaisesRegex(ValueError, message):
                compare_reviewed_coverage(self.before, self.after, list(_REQS))
        many = [{"device": f"not-collected-{i}", "goal": "endpoint", "scope": None}
                for i in range(MAX_REQUIREMENTS)]
        bounded = compare_reviewed_coverage(self.before, self.after, many)
        self.assertEqual(bounded["counts"]["by_input_state_transition"], {"absent_device->absent_device": 128})
        self.assertEqual(bounded["counts"]["by_input_attribution"], {"unattributed": 128})
        for bad in ([], [*many, many[0]], [_REQS[0], _REQS[0]]):
            with self.assertRaises(ValueError):
                compare_reviewed_coverage(self.before, self.after, bad)


if __name__ == "__main__":
    unittest.main()
