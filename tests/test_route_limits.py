"""Fail closed on plan ambiguity, absent proof and contradictory route counts."""

import csv
import json
import shutil
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import collection_scope, history, site_jobs
from relaymap import route_limits as rules
from relaymap.catalog import command_for
from relaymap.changes import changes
from relaymap.editor import read_inventory, save_inventory
from relaymap.engine import Files, digest, encode, recover, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.jobs import inspect_result, job_status
from relaymap.route_limit_view import evidence
from relaymap.workspace import build_limit_demo
from tests.test_route_limits_wire import (
    ASSETS,
    BLUE,
    BLUE_REVIEW,
    CONFIG,
    DEVICES,
    EDGE,
    RED,
    RED_REVIEW,
    SPINE,
    TRANSIT,
    source,
)
from tests.test_scheduling import cli


def row(index=0):
    return read_json(CONFIG)["devices"][index]


def selection(profile, datasets, budget):
    return inventory(
        {
            "devices": [
                {
                    **row(),
                    "platform": profile,
                    "datasets": datasets,
                    "route_limits": budget,
                }
            ]
        }
    )[0]


class RoutePlan(unittest.TestCase):
    def test_explicit_summary_order_scope_and_actual_wire_spelling(self):
        self.assertEqual(
            EDGE.datasets,
            (
                "vrfs",
                "route_summary.BLUE",
                "routes.BLUE",
                "route_summary.RED",
                "routes.RED",
                "route_summary.AMBER",
                "routes.AMBER",
            ),
        )
        self.assertEqual(
            EDGE.commands["route_summary.BLUE"], "show ip route vrf BLUE summary"
        )
        self.assertEqual(
            SPINE.commands["route_summary.BLUE"], "show ip route summary vrf BLUE"
        )
        self.assertEqual(SPINE.commands["route_summary"], "show ip route summary")
        self.assertEqual(TRANSIT.commands["route_summary"], "show route summary")
        for device in DEVICES:
            self.assertEqual(inventory({"devices": [device.record()]})[0], device)
            self.assertEqual(rules.limits_for(device), device.route_limits)
            plan = device.preview()
            for guard in device.route_limits:
                self.assertLess(
                    device.datasets.index(guard.summary),
                    device.datasets.index(guard.target),
                )
                self.assertEqual(
                    plan["requires_route_summary"][guard.target], guard.summary
                )
                self.assertEqual(plan["route_limits"][guard.target], guard.settings())
                if "." in guard.target:
                    self.assertEqual(
                        plan["requires_observed_vrf"][guard.summary],
                        guard.target.split(".")[1],
                    )
        unprotected = inventory(
            {
                "devices": [
                    {
                        "name": "base",
                        "host": "192.0.2.99",
                        "platform": "cisco_ios",
                        "datasets": ["routes"],
                    }
                ]
            }
        )[0]
        self.assertEqual(list(unprotected.commands), ["routes"])
        self.assertNotIn("route_limits", unprotected.record())

    def test_zero_is_valid_bools_bad_keys_and_unsupported_profiles_are_refused(self):
        single = selection(
            "cisco_ios", ["route_summary", "routes"], {"routes": {"bgp": 0}}
        )
        self.assertEqual(single.datasets, ("route_summary", "routes"))
        for bad in (-1, True, 1.5, "1", None, 2**53, {}, []):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                selection("cisco_ios", ["routes"], {"routes": {"total": bad}})
        for invalid in (
            {},
            {"routes": {}},
            {"routes": {"path": 1}},
            {"arp": {"bgp": 1}},
            {"routes.red": {"total": 1}},
            {"route_summary": {"bgp": 1}},
            False,
            [],
            None,
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                selection("cisco_ios", ["routes", "arp"], invalid)
        for profile in ("arista_eos", "auto", "fortinet", "cisco_asa", "juniper_junos"):
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                selection(profile, ["routes"], {"routes": {"total": 1}})
        for key in (
            "routes.all",
            "routes.red extra",
            "routes.RED!",
            "routes..",
            "routes.",
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                selection("cisco_nxos", ["vrfs", key], {key: {"total": 100}})
        with self.assertRaises(ValueError):
            selection("cisco_xr", ["vrfs", BLUE], {BLUE: {"bgp": 2}})

    def test_missing_prerequisites_stale_or_detached_summaries_are_rejected(self):
        for keys in (
            [BLUE],
            [BLUE_REVIEW, "vrfs", BLUE],
            ["vrfs", BLUE, BLUE_REVIEW],
            ["vrfs", BLUE, BLUE],
        ):
            with self.subTest(keys=keys), self.assertRaises(ValueError):
                selection("cisco_ios", keys, {BLUE: {"total": 0}})
        with self.assertRaises(ValueError):
            rules.limits_for(replace(EDGE, datasets=("vrfs", BLUE)))
        with self.assertRaises(ValueError):
            inventory(
                {
                    "devices": [
                        {**SPINE.record(), "route_limits": {"routes": {"bgp": 0}}}
                    ]
                }
            )
        with self.assertRaises(ValueError):
            command_for("cisco_xr", BLUE_REVIEW)
        with self.assertRaises(ValueError):
            command_for("arista_eos", BLUE_REVIEW)

    def test_approved_csv_input_and_saved_json_keep_exact_frozen_policy(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        header = ["name", "host", "platform", "datasets", "route_limits"]
        with (root / "source.csv").open("w", newline="", encoding="utf-8") as out:
            sink = csv.DictWriter(out, fieldnames=header)
            sink.writeheader()
            for original in read_json(CONFIG)["devices"]:
                sink.writerow(
                    {
                        **original,
                        "datasets": "|".join(original["datasets"]),
                        "route_limits": json.dumps(original["route_limits"]),
                    }
                )
        selected = read_inventory(root / "source.csv")
        self.assertEqual(selected, DEVICES)
        save_inventory([d.record() for d in selected], root / "new.json")
        self.assertEqual(read_inventory(root / "new.json"), DEVICES)
        self.assertEqual([d.preview() for d in selected], cli("plan", CONFIG)[1])

    def test_collector_filter_never_removes_a_probe_in_isolation(self):
        def filtered(key):
            plan = collection_scope.prepare(
                DEVICES,
                {
                    "rules": [
                        {"name": "specific cap", "devices": [EDGE.name], "omit": [key]}
                    ]
                },
            )
            self.assertEqual(collection_scope.verify_document(plan.receipt()), plan)
            return plan[0]

        for key in (BLUE, BLUE_REVIEW):
            item = filtered(key)
            self.assertNotIn(BLUE, item.datasets)
            self.assertNotIn(BLUE_REVIEW, item.datasets)
            self.assertIn(RED, item.datasets)
            self.assertEqual(
                [r.target for r in item.route_limits], [RED, "routes.AMBER"]
            )
        self.assertEqual(filtered("route_summary").datasets, ("vrfs",))
        self.assertEqual(filtered("routes").datasets, ("vrfs",))

    def test_site_jobs_keep_bounds_and_reject_unverified_toolkit_mapping(self):
        job = site_jobs.issue("Counters", "3" * 32, "files", DEVICES)
        self.assertEqual(job.devices[0].route_limits, EDGE.route_limits)
        with self.assertRaises(ValueError):
            site_jobs.issue("Blocked", "4" * 32, "toolkit", [SPINE])
        only = selection("cisco_ios", ["routes"], {"routes": {"total": 150}})
        with self.assertRaises(ValueError):
            site_jobs.issue("Denied", "2" * 32, "toolkit", [only])


class RouteCollection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        cls.demo = Path(cls.enterClassContext(tempfile.TemporaryDirectory())) / "demo"
        cls.data = build_limit_demo(cls.demo)
        cls.sha = digest(encode(cls.data))

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder = self.root / "result"
        self.files = shutil.copytree(ASSETS / "responses", self.root / "input")

    def acquire(self, devices=DEVICES, **kwargs):
        state = run(devices, Files(self.files), self.folder, **kwargs)
        self.assertEqual(verify(self.folder), state)
        return state

    def test_six_checks_keep_distinct_units_and_count_the_missing_vrf_once(self):
        data = evidence(self.data)
        self.assertEqual(
            (data["selected"], data["accepted"], data["withheld"], data["not_reached"]),
            (6, 2, 4, 0),
        )
        self.assertEqual(
            data["reasons"],
            {
                "bgp_route_limit": 1,
                "vrf_not_observed": 1,
                "bgp_count_unknown": 1,
                "total_route_limit": 1,
            },
        )
        blue, red, missing, nx, named, xr = data["tables"]
        self.assertEqual(
            (blue["total"], blue["bgp"], blue["decision"]), (2, 2, "accepted")
        )
        self.assertEqual(
            (red["total"], red["bgp"], red["decision"]), (80004, 80001, "withheld")
        )
        self.assertIsNone(missing["summary_sha256"])
        self.assertEqual(missing["vrf_proof"]["reason"], "vrf_not_observed")
        self.assertEqual((nx["total"], nx["bgp"]), (8, None))
        self.assertEqual((named["total"], named["unit"]), (1, "best_and_backup_paths"))
        self.assertEqual(
            (xr["total"], xr["bgp"], xr["unit"]), (16, 12, "routes_and_backups")
        )
        for decision in data["tables"]:
            key = decision["target"]
            entry = inspect_result(self.demo, decision["device"], key)
            self.assertEqual(entry["route_limit"], decision)
            if decision["decision"] == "withheld":
                self.assertEqual(entry["delivery"], "not_sent")
                self.assertIsNone(entry["sha256"])
                self.assertFalse(entry["rows"])

    def test_files_source_never_opens_a_withheld_response(self):
        for d, key in (
            (EDGE, RED),
            (EDGE, "route_summary.AMBER"),
            (EDGE, "routes.AMBER"),
            (SPINE, "routes"),
            (TRANSIT, "routes"),
        ):
            (self.files / d.name / (key + ".txt")).write_bytes(b"withheld input")
        opened = []

        class Probe(Files):
            def collect(self, device, limit, stop):
                opened.extend((device.name, k) for k in device.datasets)
                return super().collect(device, limit, stop)

        result = run(DEVICES, Probe(self.files), self.folder)
        self.assertEqual(verify(self.folder), result)
        self.assertEqual(len(opened), 11)
        self.assertNotIn((EDGE.name, RED), opened)
        self.assertIn((TRANSIT.name, "ip_interfaces"), opened)
        self.assertEqual(len(list((self.folder / "raw").glob("*.bin"))), 11)

    def test_missing_summary_and_mixed_scope_are_not_zero(self):
        (self.files / EDGE.name / (BLUE_REVIEW + ".txt")).write_bytes(
            source(EDGE, RED_REVIEW)
        )
        (self.files / EDGE.name / (RED_REVIEW + ".txt")).unlink()
        item = self.acquire([EDGE])
        blue, red, _ = evidence(item)["tables"]
        self.assertEqual(
            (blue["summary_error"], blue["reason"]),
            ("summary_scope_unconfirmed", "summary_scope_unconfirmed"),
        )
        self.assertEqual(blue["summary_status"], "failed")
        self.assertIsNotNone(blue["summary_sha256"])
        self.assertFalse(inspect_result(self.folder, EDGE.name, BLUE_REVIEW)["rows"])
        self.assertEqual(red["reason"], "summary_unavailable")
        self.assertIsNone(red["total"])
        self.assertIsNone(red["bgp"])

    def test_inconsistent_totals_and_transient_counts_are_ineligible(self):
        original = source(EDGE, BLUE_REVIEW)
        modified = original.replace(b"Total           1", b"Total           8")
        self.assertNotEqual(modified, original)
        (self.files / EDGE.name / (BLUE_REVIEW + ".txt")).write_bytes(modified)
        file = self.files / SPINE.name / "route_summary.BLUE.txt"
        file.write_bytes(file.read_bytes().replace(b"/24: 1", b"/24: 9"))
        other = self.files / TRANSIT.name / "route_summary.txt"
        lines = other.read_text().splitlines()
        for i in (2, len(lines) - 1):
            parts = lines[i].split()
            parts[-2] = "1"
            lines[i] = "   ".join(parts)
        other.write_text("\n".join(lines) + "\n")
        data = evidence(self.acquire())
        self.assertEqual(data["accepted"], 0)
        self.assertEqual(data["reasons"]["summary_count_mismatch"], 2)
        self.assertEqual(data["reasons"]["summary_transient_routes"], 1)

    def test_change_in_policy_cannot_imply_removal(self):
        values = read_json(CONFIG)
        values["devices"][0]["route_limits"][BLUE]["bgp"] = 1
        data = self.acquire(inventory(values))
        summary = changes(self.data, data)
        self.assertIn("route_limits_changed", summary["caveats"])
        blue = next(
            d
            for d in summary["datasets"]
            if d["device"] == EDGE.name and d["dataset"] == BLUE
        )
        self.assertEqual(blue["kind"], "coverage_lost")
        self.assertNotIn("removed", blue)
        self.assertEqual(blue["after"], "bgp_route_limit")
        self.assertEqual(evidence(data)["withheld"], 5)

    def test_missing_or_damaged_source_bytes_cannot_be_promoted(self):
        data = self.acquire()
        entry = next(
            r for r in data["devices"][0]["results"] if r["dataset"] == RED_REVIEW
        )
        path = self.folder / "raw" / ("0-" + RED_REVIEW + ".bin")
        self.assertEqual(digest(path.read_bytes()), entry["sha256"])
        path.write_bytes(source(EDGE, BLUE_REVIEW))
        with self.assertRaises(ValueError):
            verify(self.folder)

    def test_signature_of_earlier_generation_and_edited_limit_fail(self):
        self.acquire()
        path = self.folder / "plan.json"
        source_doc = read_json(path)
        first_version = source_doc["versions"]["relaymap"]
        source_doc["versions"]["relaymap"] = "0.24.0"
        path.write_bytes(encode(source_doc))
        with self.assertRaisesRegex(ValueError, "compatible collector"):
            verify(self.folder)
        source_doc["versions"]["relaymap"] = first_version
        source_doc["inventory"][0]["route_limits"][RED]["bgp"] = 999999
        path.write_bytes(encode(source_doc))
        with self.assertRaises(ValueError):
            verify(self.folder)

    def test_refresh_and_recovery_recheck_proof_before_review(self):
        refreshed = self.acquire(refresh=self.demo, selected=[SPINE.name])
        info = evidence(refreshed)
        self.assertEqual(info["earlier"], 4)
        self.assertTrue(info["incomplete"])
        self.assertEqual(
            {r["transaction"] for r in info["tables"] if r["device"] == SPINE.name},
            {"selected"},
        )
        work = self.root / "interrupted"
        stop = threading.Event()
        with self.assertRaises(InterruptedError):
            run(
                DEVICES,
                Files(self.files),
                work,
                stop=stop,
                workers=1,
                progress=lambda *_: stop.set(),
            )
        self.assertEqual(job_status(work)["state"], "unsealed")
        fixed = self.root / "fresh"
        recovered = recover(work, fixed)
        self.assertEqual(verify(fixed), recovered)
        report = evidence(recovered)
        self.assertTrue(all(r["transaction"] == "recovery" for r in report["tables"]))
        self.assertTrue(report["not_reached"])
        self.assertEqual(report["earlier"], 6)
        book = history.build(fixed, self.root / "timeline")
        self.assertEqual(
            history.verify_history(self.root / "timeline", source=fixed), book
        )

    def test_cli_all_decisions_and_plan_digest(self):
        status, info = cli("route-limits", "demo", "--out", self.folder)
        self.assertEqual(status, 2)
        self.assertEqual(
            (info["parsed"], info["requested"], info["route_limits"]["withheld"]),
            (11, 16, 4),
        )
        status, details = cli(
            "route-limits", "evidence", self.folder, "--expected", info["sha256"]
        )
        self.assertEqual(status, 2)
        self.assertEqual(details, evidence(verify(self.folder)))
        self.assertEqual(
            cli("route-limits", "evidence", self.folder, "--expected", "1" * 64)[0], 1
        )

    def test_non_budget_inputs_unchanged_and_budgeted_toolkit_replay_refused(self):
        with self.assertRaises(ValueError):
            run([SPINE], Files(self.files, True), self.folder)
        self.assertFalse(self.folder.exists())
        plain = replace(EDGE, datasets=("vrfs",), route_limits=())
        ordinary = self.acquire([plain])
        with self.assertRaisesRegex(ValueError, "route limits"):
            evidence(ordinary)
        self.assertEqual(cli("route-limits", "evidence", self.folder)[0], 1)
