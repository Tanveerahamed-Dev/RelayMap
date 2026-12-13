"""Batch evidence, cancellation, scheduling and replay. No network required."""

import csv
import json
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import (
    batch,
    batch_plan,
    campus_access,
    collection_scope,
    manager_analysis,
    site_jobs,
)
from relaymap.engine import verify
from tests.test_site_jobs import BASE, FLEET, LAB, invoke


def source(name="Campus"):
    return {
        "name": name,
        "type": "devices",
        "plan": str(BASE / "campus-access" / "inventory.json"),
        "files": str(BASE / "campus-access" / "responses"),
        "workers": 3,
    }


def manager(name="WAN"):
    return {
        "name": name,
        "type": "manager_export",
        "files": str(BASE / "manager" / "export.json"),
    }


def center(name="Center"):
    return {
        "name": name,
        "type": "catalyst",
        "plan": str(BASE / "catalyst" / "scope.json"),
        "files": str(BASE / "catalyst"),
    }


def cloud(name="Cloud"):
    return {
        "name": name,
        "type": "dashboard",
        "plan": str(BASE / "dashboard" / "scope.json"),
        "files": str(BASE / "dashboard" / "responses"),
    }


class Offline(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.base / "run"
        self.plan = self.base / "jobs.batch.json"
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("files only"))
        )
        self.enterContext(
            patch(
                "getpass.getpass", side_effect=AssertionError("no credential request")
            )
        )

    def configure(self, *items, parallel=2):
        document = {"parallel": parallel, "jobs": items}
        self.plan.write_text(json.dumps(document), "utf8")
        return batch_plan.load(self.plan)


class Plans(Offline):
    def test_scope_previews_hold_only_approved_requests_and_local_reference_digests(
        self,
    ):
        plan = self.configure(source(), cloud(), manager(), center())
        data = plan.preview()
        self.assertFalse(plan.live)
        self.assertEqual(data["maximum_slots"], 4)
        self.assertEqual(data["plan_sha256"], batch_plan.sha(plan.raw))
        self.assertNotIn(str(BASE), str(data))
        self.assertEqual(len(data["jobs"][0]["targets"]), 4)
        self.assertEqual(data["jobs"][1]["operations"]["method"], "GET")
        self.assertIsNone(data["jobs"][2]["operations"])
        self.assertEqual(data["jobs"][3]["operations"]["max_requests"], 10)
        self.assertEqual(plan, batch_plan.load(self.plan))
        self.assertFalse(self.path.exists())

    def test_bad_manifest_rejected_before_any_source(self):
        for jobs, parallel in (
            ([], 1),
            ([source(), source("CAMPUS")], 1),
            ([manager()], 5),
            ([center()], False),
            ([{**cloud(), "live": True}], 1),
            ([{**source(), "type": "unknown"}], 2),
            ([{**manager(), "live": True}], 1),
            ([{**manager(), "token": "not-allowed"}], 1),
            ([{**source(), "commands": []}], 2),
            ([{**source(), "workers": 0}], 3),
            ([{**source(), "files": "https://example.invalid/no"}], 1),
            ([source("../elsewhere")], 1),
            ([source("NUL")], 1),
            ([{**source(), "plan": str(self.base / "missing")}], 1),
        ):
            with (
                self.subTest(n=len(jobs), parallel=parallel),
                self.assertRaises(ValueError),
            ):
                self.configure(*jobs, parallel=parallel)
        for bad in (
            '{"jobs":[],"jobs":[],"parallel":2}',
            '{"jobs":[],"parallel":NaN}',
            "[]",
        ):
            self.plan.write_text(bad, "utf8")
            with self.assertRaises(ValueError):
                batch_plan.load(self.plan)
        self.assertFalse(self.path.exists())

    def test_review_rechecked_before_dispatch_and_no_overwrite(self):
        plan = self.configure(source(), manager())
        with self.assertRaises(ValueError):
            batch.collect(plan, self.path, expected="f" * 64)
        with self.assertRaises(ValueError):
            batch.collect(plan, self.path, allow_live=True)
        altered = self.configure(source(), manager("Another"))
        with self.assertRaisesRegex(ValueError, "changed"):
            batch.collect(plan, self.path, expected=plan.digest)
        self.assertFalse(self.path.exists())
        self.path.mkdir()
        with self.assertRaises(FileExistsError):
            batch.collect(altered, self.path)
        self.assertFalse(list(self.path.iterdir()))

    def test_worker_budget_and_duplicate_inputs_respect_local_boundaries(self):
        config = self.base / "wide.json"
        config.write_text(
            json.dumps(
                {
                    "devices": [
                        {
                            "name": f"item{i}",
                            "platform": "cisco_ios",
                            "host": f"192.0.2.{i}",
                            "datasets": ["version"],
                        }
                        for i in range(1, 20)
                    ]
                }
            ),
            "utf8",
        )
        a = {**source(), "workers": 19, "plan": str(config)}
        b = {**a, "name": "Second"}
        with self.assertRaisesRegex(ValueError, "slots"):
            self.configure(a, b, parallel=2)
        plan = self.configure(a, b, parallel=1)
        self.assertEqual(plan.preview()["maximum_slots"], 19)

    def test_export_changed_after_review_is_not_a_live_fallback(self):
        export = self.base / "controller.json"
        shutil.copyfile(BASE / "manager" / "export.json", export)
        plan = self.configure({**manager(), "files": str(export)})
        export.write_bytes(export.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "changed"):
            batch.collect(plan, self.path)
        self.assertFalse(self.path.exists())

    def test_site_approval_and_filtered_selection_survive_replay(self):
        filtered = collection_scope.prepare(
            FLEET, json.loads((LAB / "filters.json").read_bytes())
        )
        limited = self.base / "filtered.json"
        collection_scope.save(filtered, limited)
        jobs = self.base / "plans"
        site_jobs.prepare(jobs, [("East", "files", limited)], workers=2)
        (job,) = site_jobs.load(jobs)
        record = {
            "type": "devices",
            "name": "East",
            "plan": str(jobs / "jobs" / "East.site.json"),
            "files": str(LAB / "before"),
            "job_sha256": job.digest,
        }
        for changed in (
            {"name": "West"},
            {"job_sha256": "0" * 64},
            {"workers": 2},
            {"type": "toolkit"},
        ):
            with self.assertRaises(ValueError):
                self.configure({**record, **changed})
        plan = self.configure(record)
        out = batch.collect(plan, self.path)
        self.assertEqual(out["summary"]["reports"], 1)
        self.assertEqual(verify(self.path / "runs" / "1")["site_job"], job.receipt())
        self.assertEqual(out, batch.verify_batch(self.path, expected=out["sha256"]))


class Results(Offline):
    def test_controlled_mixed_demo_recomputed_with_all_findings(self):
        log = []
        result = batch.demo(
            self.path, progress=lambda i, state, frame: log.append((i, state))
        )
        self.assertEqual(
            result,
            batch.verify_batch(
                self.path, expected=result["sha256"], plan_digest=result["plan_sha256"]
            ),
        )
        self.assertEqual(
            result["summary"],
            {
                "jobs": 4,
                "reports": 4,
                "states": {"complete": 1, "partial": 3},
                "live_jobs": 0,
                "peak_sources": 2,
                "review": True,
                "devices": 16,
                "table_records": 82,
                "parsed": 78,
                "receipts": 39,
                "stored_replies": 39,
                "findings": 21,
            },
        )
        self.assertEqual([j["findings"] for j in result["jobs"]], [11, 0, 6, 4])
        self.assertEqual([j["report"] for j in result["jobs"]], [1, 2, 3, 4])
        snapshots = [verify(self.path / "runs" / str(i)) for i in range(1, 5)]
        self.assertEqual(campus_access.observations(snapshots[0])["review"], 11)
        self.assertEqual(len(manager_analysis.observations(snapshots[2])["review"]), 6)
        self.assertEqual(snapshots[3]["catalyst"]["review"], 4)
        self.assertEqual(
            sum(len(r["results"]) for snap in snapshots for r in snap["devices"]), 76
        )
        self.assertEqual(len(snapshots[1]["controller"]["shared"]), 6)
        self.assertEqual(
            sorted(i for i, event in log if event == "returned"), [1, 2, 3, 4]
        )
        self.assertEqual(log[-1], (0, "checking"))
        with (self.path / "jobs.csv").open(encoding="utf-8-sig", newline="") as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(
            [r["name"] for r in rows], ["Access", "Wireless", "WAN", "Fabric"]
        )
        for i in range(1, 5):
            self.assertTrue(
                (self.path / "inventory" / "reports" / f"{i}.html").is_file()
            )
        self.assertEqual(batch.status(self.path)["state"], "verified")

    def test_user_stop_prevents_queue_and_preserves_returned_job(self):
        plan = self.configure(cloud(), source(), center(), parallel=1)
        stop = threading.Event()

        def signal(i, stage, frame):
            if i == 1 and stage == "returned":
                stop.set()

        report = batch.collect(plan, self.path, stop=stop, progress=signal)
        self.assertTrue(report["dispatch"]["stopped"])
        self.assertEqual(report["summary"]["reports"], 1)
        self.assertEqual(
            [r["state"] for r in report["jobs"]],
            ["complete", "not_started", "not_started"],
        )
        self.assertEqual([p.name for p in (self.path / "runs").iterdir()], ["1"])
        self.assertEqual(batch.verify_batch(self.path), report)

    def test_failed_source_sets_only_its_own_stop_and_preserves_other_sources(self):
        plan = self.configure(source(), manager(), cloud())
        original = batch._capture

        def fail(job, client, path, stop):
            if job.kind == "devices":
                stop.set()
                raise OSError("private-path-error")
            return original(job, client, path, stop)

        with patch.object(batch, "_capture", side_effect=fail):
            report = batch.collect(plan, self.path)
        self.assertEqual(report["summary"]["reports"], 2)
        self.assertFalse(report["dispatch"]["stopped"])
        self.assertEqual(
            [x["dispatch"] for x in report["jobs"]], ["failed", "returned", "returned"]
        )
        self.assertEqual(report["jobs"][1]["report"], 1)
        self.assertNotIn("private-path-error", str(report))
        self.assertEqual(report, batch.verify_batch(self.path))

    def test_successful_overlap_requires_review_and_keeps_both_labels(self):
        plan = self.configure(source("Left"), source("Right"))
        view = batch.collect(plan, self.path)
        self.assertEqual(view["summary"]["devices"], 8)
        self.assertEqual(view["inventory"]["summary"]["addresses"], 4)
        self.assertTrue(view["summary"]["review"])
        for d in json.loads((self.path / "inventory/sites.json").read_bytes())[
            "devices"
        ]:
            self.assertIn(d["site"], ("Left", "Right"))
        self.assertEqual(view, batch.verify_batch(self.path))

    def test_substituted_return_even_with_a_matching_scope_is_excluded(self):
        plan = self.configure(cloud())
        original = batch.collect(plan, self.path)
        with self.assertRaisesRegex(ValueError, "has a receipt"):
            batch.recover(self.path, self.base / "blocked", plan_digest=plan.digest)
        foreign = self.base / "prior"
        proof = batch.collect(plan, foreign)
        self.assertNotEqual(proof["batch"], original["batch"])

        def interrupted(name, copy_marker):
            root = self.base / name
            root.mkdir()
            for file in (batch.PLAN, batch.LAUNCH):
                shutil.copyfile(self.path / file, root / file)
            shutil.copytree(foreign / "runs", root / "runs")
            (root / batch.RETURNS).mkdir()
            if copy_marker:
                shutil.copyfile(foreign / "returns/1.json", root / "returns/1.json")
            return root

        for idx in (0, 1):
            root = interrupted(f"unsealed-{idx}", idx)
            view = self.base / f"check-{idx}"
            result = batch.recover(root, view, plan_digest=plan.digest)
            self.assertEqual(result["summary"]["reports"], 0)
            self.assertEqual(result["jobs"][0]["state"], "unbound_snapshot")
            self.assertFalse((view / "inventory").exists())
            self.assertEqual(
                result, batch.verify_batch(view, source=root, expected=result["sha256"])
            )

    def test_recovery_uses_only_the_position_bound_to_a_receipt(self):
        plan = self.configure(source(), manager(), center())
        original = batch.collect(plan, self.path)
        root = self.base / "interrupted"
        root.mkdir()
        for file in (batch.PLAN, batch.LAUNCH):
            shutil.copyfile(self.path / file, root / file)
        shutil.copytree(self.path / "returns", root / "returns")
        first = self.path / "runs" / "1"
        shutil.copytree(first, root / "runs" / "1")
        (root / "runs" / "2").mkdir()
        original_files = sorted(p.relative_to(root) for p in root.rglob("*"))
        self.assertEqual(batch.status(root)["state"], "unsealed")
        with self.assertRaisesRegex(ValueError, "digest"):
            batch.recover(root, self.base / "wrong", plan_digest="4" * 64)
        self.assertFalse((self.base / "wrong").exists())
        out = self.base / "report"
        value = batch.recover(root, out, plan_digest=original["plan_sha256"])
        self.assertTrue(value["recovered"])
        self.assertIsNone(value["dispatch"])
        self.assertTrue(value["summary"]["review"])
        self.assertEqual(
            [r["state"] for r in value["jobs"]], ["partial", "unsealed", "missing"]
        )
        self.assertEqual(
            sorted(p.relative_to(root) for p in root.rglob("*")), original_files
        )
        self.assertEqual(value, batch.verify_batch(out, source=root))
        with self.assertRaises(ValueError):
            batch.verify_batch(out)

    def test_decorated_workflow_refuses_modified_plan_receipts_inputs_and_report_files(
        self,
    ):
        run = batch.collect(self.configure(source(), manager()), self.path)
        with self.assertRaises(ValueError):
            batch.verify_batch(self.path, expected="0" * 64)
        with self.assertRaises(ValueError):
            batch.verify_batch(self.path, plan_digest="0" * 64)
        for file in (
            "batch-launch.json",
            "batch-plan.json",
            "returns/1.json",
            "runs/1/raw/0-ap_cdp.bin",
            "jobs.csv",
            "report.html",
            "batch.sha256",
            "batch-result.json",
            "inventory/devices.csv",
            "inventory/reports/2.html",
        ):
            target = self.path / file
            raw = target.read_bytes()
            target.write_bytes(raw + b" ")
            try:
                with self.subTest(name=file), self.assertRaises(ValueError):
                    batch.verify_batch(self.path, expected=run["sha256"])
            finally:
                target.write_bytes(raw)
        self.assertEqual(batch.verify_batch(self.path), run)

    def test_wrong_provider_is_not_an_acceptable_return(self):
        plan = self.configure(cloud(), manager())
        result = batch.collect(plan, self.path)
        record = batch._inspect(
            self.path / "runs/2", plan.items[0].record, result["collector"]
        )
        self.assertEqual(record, {"state": "scope_mismatch"})

    def test_dispatch_history_rejects_out_of_order_slots_and_forged_completion(self):
        plan = self.configure(source(), manager(), parallel=1)
        result = batch.collect(plan, self.path)
        events = result["dispatch"]["events"]
        for attempt in (
            events[:-1],
            events[1:],
            events + events,
            events[:1] + events[2:3] + events[1:2] + events[3:],
            [*events[:-1], {**events[-1], "receipt": None}],
            [*events[:-1], {**events[-1], "elapsed_ms": -1}],
        ):
            with self.assertRaises(ValueError):
                batch._audit(plan.preview(), attempt, False)
        self.assertEqual(result["summary"]["peak_sources"], 1)

    def test_cli_review_run_verify_status_and_excluded_passwords(self):
        plan = self.configure(source(), manager())
        self.assertEqual(invoke("batch", "plan", self.plan), plan.preview())
        self.assertIn(
            "digest",
            invoke(
                "batch",
                "run",
                self.plan,
                "--plan-sha256",
                "4" * 64,
                "--out",
                self.path,
                status=1,
            ),
        )
        report = invoke(
            "batch",
            "run",
            self.plan,
            "--plan-sha256",
            plan.digest,
            "--out",
            self.path,
            status=2,
        )
        self.assertEqual(
            invoke(
                "batch", "verify", self.path, "--expected", report["sha256"], status=2
            ),
            report,
        )
        self.assertEqual(invoke("batch", "status", self.path, status=2), report)
        self.assertFalse(report["summary"]["live_jobs"])
        for f in ("batch-plan.json", "batch-result.json", "jobs.csv", "report.html"):
            content = (self.path / f).read_text("utf-8-sig")
            self.assertNotIn(self.base.name, content)
            self.assertNotIn(self.plan.name, content)
        self.assertIn(
            "already exists",
            invoke("batch", "run", self.plan, "--out", self.path, status=1),
        )
