"""Treat site returns as independent snapshots with separate coverage and identities."""

import csv
import io
import json
import shutil
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

from relaymap import site_jobs, sites
from relaymap.engine import Files, run, verify
from relaymap.workspace import build_manager_demo
from tests.test_site_jobs import BATCH, DEVICE, LAB, LIMITS, SMALL, Offline, invoke


class MultiSite(Offline):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.demo = Path(temp.name) / "batch"
        cls.addClassCleanup(temp.cleanup)
        cls.returns = cls.demo / "returns"
        cls.plan = cls.demo / "plan"
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            cls.receipt = sites.demo(cls.demo)
            cls.model = json.loads((cls.demo / "sites.json").read_bytes())

    def test_returns_missing_site_and_overlap_keep_original_addresses_separate(self):
        self.assertEqual(
            sites.verify_sites(self.demo, expected=self.receipt["sha256"]), self.receipt
        )
        s = self.model["summary"]
        self.assertEqual(
            (s["reports"], s["sites"], s["planned"], s["devices"]), (2, 3, 14, 10)
        )
        self.assertEqual(
            (s["parsed"], s["requested"], s["fresh"], s["earlier"]), (76, 77, 9, 0)
        )
        self.assertEqual(s["states"], {"missing": 1, "partial": 1, "verified": 1})
        self.assertTrue(s["review"])
        missing = self.model["sites"][2]
        self.assertEqual(missing["site"], "Depot")
        self.assertNotIn("snapshot", missing)
        self.assertFalse((self.demo / "reports/3.html").exists())
        (pair,) = self.model["overlaps"]
        self.assertEqual(pair["kind"], "login_ip")
        self.assertEqual(pair["value"], "192.0.2.1")
        members = [self.model["devices"][i] for i in pair["members"]]
        self.assertEqual([d["site"] for d in members], ["Market", "Quay"])
        self.assertEqual([d["device"] for d in members], ["core-01", "quay-01"])
        self.assertNotEqual(members[0]["serials"], members[1]["serials"])
        for n, label in enumerate(pair["sites"], 1):
            self.assertEqual(
                (self.demo / "reports" / f"{n}.html").read_bytes(),
                (self.returns / label / "report.html").read_bytes(),
            )
        for name, expected in [
            ("sites.csv", 3),
            ("devices.csv", 10),
            ("overlaps.csv", 2),
        ]:
            rows = list(
                csv.DictReader(io.StringIO((self.demo / name).read_text("utf-8-sig")))
            )
            self.assertEqual(len(rows), expected)
        self.assertNotIn(str(self.demo), str(self.model))

    def test_swapped_or_foreign_return_is_never_attached_to_equivalent_inventory(self):
        jobs = [
            site_jobs.issue(site, BATCH, "files", SMALL) for site in ("Blue", "Green")
        ]
        plan, returns = self.root / "plan", self.root / "returns"
        site_jobs.save(plan, jobs)
        for job, name in zip(jobs, ("Green", "Blue"), strict=True):
            run(job.devices, Files(LAB / "before"), returns / name, site_job=job)
        result = sites.build(self.root / "swapped", plan, returns)
        self.assertEqual(result["summary"]["states"], {"wrong_assignment": 2})
        self.assertEqual(result["summary"]["devices"], 0)
        self.assertEqual(result["summary"]["reports"], 0)
        self.assertEqual(list((self.root / "swapped/reports").iterdir()), [])
        foreign = self.root / "foreign"
        non = site_jobs.issue("Blue", "2" * 32, "files", SMALL)
        run(SMALL, Files(LAB / "before"), foreign / "Blue", site_job=non)
        run(SMALL, Files(LAB / "before"), foreign / "Green")
        result = sites.build(self.root / "mismatch", plan, foreign)
        self.assertEqual(result["summary"]["states"], {"wrong_assignment": 2})

    def test_same_serial_and_label_in_independent_sites_are_candidates_only(self):
        jobs = [
            site_jobs.issue(site, BATCH, "files", SMALL) for site in ("Blue", "Green")
        ]
        plan, returns = self.root / "plan", self.root / "returns"
        site_jobs.save(plan, jobs)
        for job in jobs:
            run(job.devices, Files(LAB / "before"), returns / job.site, site_job=job)
        out = self.root / "paired"
        report = sites.build(out, plan, returns)
        self.assertEqual(report["summary"]["devices"], 4)
        self.assertEqual(report["summary"]["reports"], 2)
        self.assertEqual(report["summary"]["overlaps"], 6)
        model = json.loads((out / "sites.json").read_bytes())
        self.assertEqual(
            {r["kind"] for r in model["overlaps"]},
            {"login_ip", "device_label", "reported_serial"},
        )
        for row in model["overlaps"]:
            self.assertEqual(row["sites"], ["Blue", "Green"])
            self.assertEqual(len(row["members"]), 2)
        self.assertEqual(sites.verify_sites(out, plan, returns), report)

    def test_pinned_input_failure_cannot_leave_a_sealed_result(self):
        out = self.root / "check"
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            sites.build(out, self.plan, self.returns, pins=[("Market", "0" * 64)])
        self.assertFalse((out / "sites.sha256").exists())
        for name, pins in [
            ("unknown", [("Other", "0" * 64)]),
            ("missing", [("Depot", "0" * 64)]),
            ("invalid", [("Market", "BAD")]),
            ("repeat", [("Market", "0" * 64), ("Market", "1" * 64)]),
        ]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                sites.build(self.root / name, self.plan, self.returns, pins=pins)
            self.assertFalse((self.root / name / "sites.sha256").exists())
        with self.assertRaises(ValueError):
            sites.verify_sites(self.demo, plan_sha256="0" * 64)
        with self.assertRaises(ValueError):
            sites.verify_sites(self.demo, expected="0" * 64)
        self.assertEqual(
            sites.verify_sites(
                self.demo, pins=[("Market", self.model["sites"][0]["snapshot_sha256"])]
            ),
            self.receipt,
        )

    def test_reference_copies_and_all_csv_files_are_bound_to_the_receipt(self):
        temp = self.root / "modified"
        shutil.copytree(self.demo, temp)
        for name in (
            "report.html",
            "reports/1.html",
            "reports/2.html",
            "sites.json",
            "sites.csv",
            "devices.csv",
            "overlaps.csv",
            "sites-receipt.json",
            "sites.sha256",
        ):
            with self.subTest(name=name):
                target = temp / name
                raw = target.read_bytes()
                target.write_bytes(raw[:-1] + b"!")
                with self.assertRaises(ValueError):
                    sites.verify_sites(temp)
                target.write_bytes(raw)
        self.assertEqual(sites.verify_sites(temp), self.receipt)
        changed = temp / "returns/Market/raw/0-version.bin"
        changed.write_bytes(changed.read_bytes() + b"\n")
        with self.assertRaises(ValueError):
            sites.verify_sites(temp)
        review = sites.build(self.root / "rejected", temp / "plan", temp / "returns")
        self.assertEqual(review["summary"]["states"]["verification_failed"], 1)
        self.assertEqual(review["summary"]["devices"], 4)
        self.assertFalse((self.root / "rejected/reports/1.html").exists())

    def test_unissued_report_cannot_appear_as_a_third_site(self):
        temp = self.root / "extra"
        shutil.copytree(self.demo, temp)
        shutil.copyfile(temp / "reports/1.html", temp / "reports/3.html")
        with self.assertRaisesRegex(ValueError, "site report set"):
            sites.verify_sites(temp)

    def test_pending_and_late_returns_are_rechecked_by_position(self):
        base = self.root / "returned"
        base.mkdir()
        (base / "Market").mkdir()
        result = sites.build(self.root / "early", self.plan, base)
        self.assertEqual(
            result["summary"]["states"], {"missing_evidence": 1, "missing": 2}
        )
        shutil.copytree(self.returns / "Quay", base / "Quay")
        with self.assertRaises(ValueError):
            sites.verify_sites(self.root / "early", self.plan, base)

    def test_named_run_combination_does_not_claim_manifest_authority(self):
        other = self.root / "manager"
        build_manager_demo(other)
        folder = self.root / "views"
        listing = [
            ("Manager", other),
            ("Market", self.returns / "Market"),
            ("Repeat", other),
            ("Foreign", self.returns / "Quay"),
            ("Absent", self.root / "missing"),
        ]
        result = sites.build(folder, named=listing)
        self.assertIsNone(result["manifest_sha256"])
        self.assertEqual(result["summary"]["reports"], 2)
        self.assertEqual(
            result["summary"]["states"],
            {
                "partial": 1,
                "verified": 1,
                "duplicate_snapshot": 1,
                "wrong_site_label": 1,
                "missing": 1,
            },
        )
        data = json.loads((folder / "sites.json").read_bytes())
        self.assertEqual(data["mode"], "named")
        self.assertIsNone(data["batch"])
        self.assertTrue(
            all(not r["login_ip"] for r in data["devices"] if r["site"] == "Manager")
        )
        self.assertEqual(sites.verify_sites(folder, named=listing), result)
        with self.assertRaises(ValueError):
            sites.verify_sites(folder, named=list(reversed(listing)))
        with self.assertRaises(ValueError):
            sites.build(self.root / "both", self.plan, self.returns, named=listing)
        with self.assertRaises(ValueError):
            sites.build(self.root / "dupe", named=[("a", other), ("A", other)])

    def test_cancellation_and_bounded_reporting(self):
        flag = threading.Event()
        events = []

        def progress(n, total):
            events.append((n, total))
            flag.set()

        target = self.root / "cancelled"
        with self.assertRaises(InterruptedError):
            sites.build(target, self.plan, self.returns, stop=flag, progress=progress)
        self.assertEqual(events, [(1, 3)])
        self.assertFalse((target / "sites.sha256").exists())
        for key in ("MAX_SUMMARY", "MAX_REPORTS"):
            with patch.object(sites, key, 1), self.assertRaises(ValueError):
                sites.build(self.root / key, self.plan, self.returns)
            self.assertFalse((self.root / key / "sites.sha256").exists())

    def test_cli_manifest_jobs_and_new_run_round_trip(self):
        plan = self.root / "plan"
        jobs = invoke(
            "sites",
            "prepare",
            "--site",
            "A",
            "files",
            DEVICE,
            "--site-limits",
            "A",
            LIMITS,
            "--workers",
            "3",
            "--out",
            plan,
        )
        self.assertEqual(
            jobs, invoke("sites", "review", plan, "--expected", jobs["manifest_sha256"])
        )
        job = plan / "jobs/A.site.json"
        result = invoke("plan", job)
        self.assertEqual(result["site_job"]["sha256"], jobs["jobs"][0]["sha256"])
        self.assertEqual(result["schedule"]["workers"], 3)
        target = self.root / "returned/A"
        args = ["--job-sha256", result["site_job"]["sha256"]]
        invoke(
            "import",
            job,
            LAB / "before",
            "--workers",
            "7",
            "--out",
            target,
            *args,
            status=1,
        )
        invoke(
            "import",
            job,
            LAB / "before",
            "--job-sha256",
            "0" * 64,
            "--out",
            target,
            status=1,
        )
        self.assertFalse(target.exists())
        run_info = invoke("import", job, LAB / "before", "--out", target, *args)
        self.assertEqual(run_info["site_job"], result["site_job"])
        self.assertEqual(verify(target)["site_job"], result["site_job"])
        view = self.root / "view"
        inputs = [
            "--plan",
            plan,
            "--returns",
            target.parent,
            "--pin",
            "A",
            run_info["sha256"],
        ]
        reviewed = invoke("sites", "build", *inputs, "--out", view)
        self.assertEqual(reviewed["summary"]["reports"], 1)
        self.assertEqual(
            invoke("sites", "verify", view, *inputs, "--expected", reviewed["sha256"]),
            reviewed,
        )
        invoke("sites", "verify", view, *inputs, "--expected", "0" * 64, status=1)
        invoke("sites", "verify", view, *inputs, "--plan-sha256", "0" * 64, status=1)
        with self.assertRaises(FileExistsError):
            sites.build(view, plan, target.parent)
