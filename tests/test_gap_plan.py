"""Reproduce reduced jobs from existing direct-device evidence only."""

import csv
import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import (
    collection_scope,
    gap_plan,
    gap_review,
    site_jobs,
)
from relaymap.editor import read_inventory, save_inventory
from relaymap.engine import Files, run, verify
from relaymap.inventory import read_json
from tests.test_site_jobs import BASE, FLEET, LAB


def pin(path):
    return (path / "snapshot.sha256").read_text().strip()


class Local(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.old = self.root / "prior"
        self.review = self.root / "review"
        self.after = self.root / "current"
        self.report = self.root / "report"
        self.path = self.root / "devices.json"
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("no network"))
        )
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("no credential prompt"))
        )

    def start(self, folder, *, config=None, inputs=None, workers=3, limits=None):
        self.config = config or folder / "inventory.json"
        self.source = inputs or folder / "responses"
        self.parent = run(
            read_inventory(self.config),
            Files(self.source),
            self.old,
            workers=workers,
            limits=limits,
        )
        self.pin = pin(self.old)

    def plan(self, **choices):
        return gap_plan.plan(self.config, self.old, expected=self.pin, **choices)

    def issue(self, **choices):
        selected = self.plan(**choices)
        receipt = gap_review.prepare(
            self.config, self.old, self.review, expected=self.pin, **choices
        )
        self.assertEqual(
            gap_review.verify(self.review, self.old, expected=receipt["sha256"]),
            receipt,
        )
        self.assertEqual(selected.digest, receipt["selection_sha256"])
        self.assertEqual(bool(selected.job), (self.review / gap_review.JOB).exists())
        self.receipt = receipt
        if selected.job:
            self.assertEqual(
                site_jobs.read_job(self.review / gap_review.JOB, receipt["job_sha256"]),
                selected.job,
            )
        return selected

    def paired(self, selection, inputs):
        job = selection.job
        run(job.devices, Files(inputs), self.after, site_job=job)
        result = gap_review.compare(
            self.review,
            self.old,
            self.after,
            self.report,
            expected=self.receipt["sha256"],
            current_sha256=pin(self.after),
        )
        self.assertEqual(
            result,
            gap_review.verify(
                self.report, self.old, expected=result["sha256"], current=self.after
            ),
        )
        self.assertEqual(result["selection_sha256"], selection.digest)
        self.assertFalse((self.report / gap_review.JOB).exists())
        return result


class ReducedCollection(Local):
    def test_51_selections_reduce_to_two_gaps_and_a_single_fresh_prerequisite(self):
        self.start(
            LAB, inputs=LAB / "after", limits=read_json(LAB / "session-limits.json")
        )
        selection = self.issue()
        summary = selection.document()["summary"]
        self.assertEqual(
            (
                summary["previous_tables"],
                summary["target_gaps"],
                summary["prerequisites"],
                summary["planned_tables"],
            ),
            (51, 2, 1, 3),
        )
        self.assertEqual(summary["conditional_devices"], 2)
        job = selection.job
        self.assertEqual(
            [(d.name, d.seed, d.datasets) for d in job.devices],
            [
                ("core-01", True, ("lldp",)),
                ("lab-01", False, ("lldp",)),
                ("floor-03", False, ("arp",)),
            ],
        )
        self.assertEqual(job.workers, 3)
        self.assertEqual(
            job.limits.record(),
            {
                "per_account": 3,
                "sites": [
                    {"name": "Backbone", "limit": 2, "devices": ["core-01", "lab-01"]},
                    {"name": "Access", "limit": 1, "devices": ["floor-03"]},
                ],
            },
        )
        self.assertEqual(
            set(job.devices.reserved()), {"floor-01", "floor-02", "border-01"}
        )
        result = self.paired(selection, LAB / "before")
        self.assertFalse(result["review"])
        self.assertEqual(result["summary"]["now_accepted"], 2)
        self.assertEqual(
            [r["round"] for r in verify(self.after)["discovery"]], [1, 2, 2]
        )
        self.assertEqual(len(list((self.after / "raw").iterdir())), 3)
        self.assertEqual(verify(self.old), self.parent)
        with (self.report / "tables.csv").open(encoding="utf-8-sig") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual([r["role"] for r in rows], ["support", "gap", "gap"])
        self.assertEqual([r["original_position"] for r in rows], ["1", "3", "6"])
        self.assertEqual([r["position"] for r in rows], ["1", "2", "3"])
        self.assertEqual(
            [r["outcome"] for r in rows],
            ["accepted_support", "now_accepted", "now_accepted"],
        )

    def test_prior_neighbors_do_not_authorize_new_conditional_inputs(self):
        self.start(LAB, inputs=LAB / "after")
        selection = self.issue(tables=["floor-03/arp"])
        staged = self.root / "incomplete"
        shutil.copytree(LAB / "before" / "floor-03", staged / "floor-03")
        report = self.paired(selection, staged)
        self.assertEqual(
            (report["summary"]["now_accepted"], report["summary"]["support_gaps"]),
            (0, 1),
        )
        self.assertTrue(report["review"])
        latest = verify(self.after)
        self.assertEqual(latest["discovery"][1]["reason"], "not_observed")
        self.assertIsNone(latest["devices"][1]["depth"])
        self.assertFalse(latest["devices"][1]["session"]["attempted"])
        self.assertFalse(list((self.after / "raw").iterdir()))

    def test_three_rounds_retain_only_two_link_requests_and_the_target(self):
        source = BASE / "switching"
        commands = source / "responses"
        files = self.root / "missing"
        shutil.copytree(commands, files)
        (files / "nexus-01" / "switchports.txt").write_bytes(b"")
        self.start(source, inputs=files)
        plan = self.issue(tables=["nexus-01/switchports"])
        self.assertEqual(
            [(r.name, r.datasets) for r in plan.job.devices],
            [
                ("core-01", ("lldp",)),
                ("relay-01", ("lldp",)),
                ("nexus-01", ("switchports",)),
            ],
        )
        self.assertEqual(plan.document()["summary"]["prerequisites"], 2)
        report = self.paired(plan, commands)
        self.assertEqual(report["summary"]["now_accepted"], 1)
        current = read_json(self.report / "results.json")
        self.assertEqual([d["round"] for d in current["discovery"]], [1, 2, 3])
        self.assertEqual(current["discovery"][2]["evidence"][0]["device"], "relay-01")

    def test_prior_scoped_xr_neighbor_always_rechecks_the_instance_list(self):
        sample = BASE / "xr"
        files = self.root / "gap"
        shutil.copytree(sample / "responses", files)
        (files / "edge-01" / "ip_interfaces.txt").write_bytes(b"")
        self.start(sample, inputs=files)
        blocked = self.plan(devices=["held-01"])
        self.assertIsNone(blocked.job)
        self.assertEqual(blocked.document()["tables"][0]["reasons"], ["not_observed"])
        choice = self.issue(tables=["edge-01/ip_interfaces"])
        self.assertEqual(
            [d.datasets for d in choice.job.devices],
            [("vrfs", "bgp_vrf_summary"), ("ip_interfaces",)],
        )
        previous = choice.document()["discovery"][0]["previous"]
        self.assertIn("vrf_sha256", previous)
        result = self.paired(choice, sample / "responses")
        self.assertEqual(result["summary"]["now_accepted"], 1)
        self.assertFalse(
            any(t["dataset"] == "routes.gold" for t in choice.document()["tables"])
        )

    def test_route_guard_cannot_be_split_or_broadened(self):
        source = BASE / "route-limits"
        self.start(source)
        only = self.plan(tables=["edge-01/route_summary.AMBER"])
        self.assertIsNone(only.job)
        self.assertEqual(
            only.document()["tables"][0]["reasons"], ["select_guarded_route"]
        )
        plan = self.issue(devices=["edge-01"], datasets=["routes.AMBER"])
        self.assertEqual(
            plan.job.devices[0].datasets,
            ("vrfs", "route_summary.AMBER", "routes.AMBER"),
        )
        self.assertEqual(plan.job.devices[0].route_limits[0].total, 2000)
        self.assertEqual(plan.document()["summary"]["outside_selection"], 4)
        current = self.paired(plan, self.source)
        self.assertTrue(current["review"])
        self.assertEqual(current["summary"]["accepted_support"], 1)
        self.assertEqual(current["summary"]["still_unavailable"], 1)
        self.assertEqual(
            [v.name for v in (self.after / "raw").iterdir()], ["0-vrfs.bin"]
        )

    def test_target_pairs_do_not_expand_to_the_cross_product(self):
        original = BASE / "junos-chassis"
        d = read_inventory(original / "inventory.json")[0]
        original_devices = [d, replace(d, name="Another", host="192.0.2.70")]
        save_inventory([d.record() for d in original_devices], self.path)
        files = self.root / "empty"
        files.mkdir()
        self.start(original, config=self.path, inputs=files)
        requests = ["Another/vc_ports", d.name + "/vc_topology"]
        selection = self.plan(tables=requests)
        self.assertEqual(selection, self.plan(tables=requests[::-1]))
        self.assertEqual(
            [d.datasets for d in selection.job.devices],
            [("vc_topology",), ("vc_ports",)],
        )
        self.assertEqual(selection.document()["summary"]["outside_selection"], 4)
        for fields in (
            {"tables": requests, "devices": [d.name]},
            {"tables": requests * 2},
            {"tables": []},
            {"devices": ["missing"]},
            {"datasets": ["vc_ports", "vc_ports"]},
            {"tables": ["Another/arp"]},
        ):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.plan(**fields)

    def test_auto_branches_reconfirm_profile_and_do_not_switch_the_requested_work(self):
        original = BASE / "identification"
        d = read_inventory(original / "inventory.json")[0]
        save_inventory([d.record()], self.path)
        replies = self.root / "replies"
        shutil.copytree(original / "responses" / d.name, replies / d.name)
        (replies / d.name / "interfaces.txt").write_bytes(b"")
        self.start(original, config=self.path, inputs=replies)
        selected = self.issue()
        target = selected.job.devices[0]
        self.assertEqual(target.datasets, ("version",))
        self.assertEqual(target.candidates, d.candidates)
        self.assertEqual([p for p, k in target.branches if k], ["cisco_nxos"])
        self.assertEqual(
            target.active_datasets("cisco_nxos"), ("version", "interfaces")
        )
        shutil.copyfile(
            original / "responses" / "floor-01" / "version.txt",
            replies / d.name / "version.txt",
        )
        stats = self.paired(selected, replies)["summary"]
        self.assertEqual(stats["now_accepted"], 0)
        self.assertEqual(stats["still_unavailable"], 1)
        self.assertEqual(stats["recorded_tables"], 1)
        device = verify(self.after)["devices"][0]
        self.assertEqual(device["platform"], "cisco_ios")
        self.assertEqual(device["datasets"], ["version"])
        self.assertEqual(len(list((self.after / "raw").iterdir())), 1)

    def test_filtered_parent_keeps_the_reserved_names_and_excluded_rows(self):
        policy = read_json(LAB / "filters.json")
        filtered = collection_scope.prepare(FLEET, policy)
        path = self.root / "scope.json"
        collection_scope.save(filtered, path)
        inputs = self.root / "some"
        shutil.copytree(LAB / "before", inputs)
        (inputs / "floor-01" / "ports.txt").write_bytes(b"")
        self.start(LAB, config=path, inputs=inputs)
        with self.assertRaisesRegex(ValueError, "differs"):
            gap_plan.plan(LAB / "inventory.json", self.old, expected=self.pin)
        chosen = self.issue(tables=["floor-01/ports"])
        self.assertEqual(len(chosen.job.devices), 2)
        self.assertEqual(chosen.job.devices[1].datasets, ("ports",))
        self.assertTrue(
            filtered.reserved().items() <= chosen.job.devices.reserved().items()
        )
        self.assertEqual(
            self.paired(chosen, LAB / "before")["summary"]["now_accepted"], 1
        )
