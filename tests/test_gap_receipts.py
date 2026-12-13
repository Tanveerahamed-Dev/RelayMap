"""Binding, portability and tamper checks for the follow-up package."""

import hashlib
import threading
from dataclasses import replace
from unittest.mock import patch

from relaymap import gap_demo, gap_plan, gap_review, site_jobs
from relaymap.editor import read_inventory, save_inventory
from relaymap.engine import Files, run, verify
from relaymap.inventory import read_json
from tests.test_gap_plan import Local, pin
from tests.test_site_jobs import BASE, FLEET, LAB, invoke


class Receipts(Local):
    def test_cli_request_and_replay_require_all_matching_digests_and_artifacts(self):
        self.start(LAB, inputs=LAB / "after")
        args = (
            self.config,
            self.old,
            "--expected",
            self.pin,
            "--table",
            "floor-03/arp",
        )
        planned = invoke("gaps", "plan", *args)
        self.assertEqual(planned["summary"]["planned_tables"], 2)
        self.assertEqual(planned["selectors"]["tables"], ["floor-03/arp"])
        record = invoke("gaps", "build", *args, "--out", self.review)
        self.assertEqual(record["selection_sha256"], planned["selection_sha256"])
        self.assertEqual(self.pin, record["prior_sha256"])
        self.assertEqual(
            record,
            invoke(
                "gaps", "verify", self.review, self.old, "--expected", record["sha256"]
            ),
        )
        job = self.review / "followup.site.json"
        self.assertIn(
            "digest",
            invoke(
                "gaps",
                "verify",
                self.review,
                self.old,
                "--expected",
                record["job_sha256"],
                status=1,
            ),
        )
        result = invoke(
            "import",
            job,
            LAB / "before",
            "--job-sha256",
            record["job_sha256"],
            "--out",
            self.after,
        )
        self.assertEqual(result["requested"], 2)
        self.assertEqual(result["parsed"], 2)
        self.assertEqual(result["sha256"], pin(self.after))
        compare = (
            "gaps",
            "compare",
            self.review,
            self.old,
            self.after,
            "--expected",
            record["sha256"],
            "--out",
            self.report,
            "--current-sha256",
        )
        self.assertIn("digest", invoke(*compare, self.pin, status=1))
        self.assertFalse(self.report.exists())
        paired = invoke(*compare, result["sha256"])
        self.assertEqual(paired["summary"]["now_accepted"], 1)
        self.assertEqual(paired["summary"]["outside_selection"], 1)
        self.assertEqual(paired["summary"]["accepted_support"], 1)
        self.assertEqual(paired["current_sha256"], result["sha256"])
        check = (
            "gaps",
            "verify",
            self.report,
            self.old,
            "--expected",
            paired["sha256"],
        )
        self.assertIn("current", invoke(*check, status=1))
        self.assertEqual(paired, invoke(*check, "--current", self.after))
        self.assertEqual(verify(self.old), self.parent)
        for folder in (self.review, self.report):
            self.assertNotIn(
                str(self.root), (folder / "report.html").read_text("utf-8")
            )
            for file in folder.iterdir():
                before = file.read_bytes()
                file.write_bytes(before + b"\n")
                try:
                    with (
                        self.subTest(folder=folder.name, file=file.name),
                        self.assertRaises(ValueError),
                    ):
                        gap_review.verify(
                            folder,
                            self.old,
                            expected=(record if folder == self.review else paired)[
                                "sha256"
                            ],
                            current=None if folder == self.review else self.after,
                        )
                finally:
                    file.write_bytes(before)
        self.assertEqual(paired, invoke(*check, "--current", self.after))
        (self.report / "unknown.txt").write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "unexpected"):
            gap_review.verify(
                self.report, self.old, current=self.after, expected=paired["sha256"]
            )

    def test_scope_drift_mixed_providers_and_unrelated_capture_are_rejected(self):
        self.start(LAB, inputs=LAB / "after")
        for value in (None, "", "1" * 64, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                gap_review.prepare(self.config, self.old, self.review, expected=value)
        for i, d in enumerate(
            (
                replace(FLEET[0], host="192.0.2.182"),
                replace(FLEET[0], account="new"),
                replace(FLEET[0], port=1040),
                replace(FLEET[0], datasets=FLEET[0].datasets[:-1]),
            )
        ):
            edited = self.root / f"edited-{i}.json"
            save_inventory(
                [d.record(), *(device.record() for device in FLEET[1:])], edited
            )
            with self.assertRaises(ValueError):
                gap_review.prepare(edited, self.old, self.review, expected=self.pin)
        self.assertFalse(self.review.exists())
        with self.assertRaisesRegex(ValueError, "outside"):
            gap_review.prepare(
                self.config, self.old, self.old / "runs", expected=self.pin
            )
        selected = self.issue()
        with self.assertRaises(FileExistsError):
            gap_review.prepare(self.config, self.old, self.review, expected=self.pin)
        # An ordinary run with the right targets has no return binding.
        result = run(selected.job.devices, Files(LAB / "before"), self.after)
        self.assertNotIn("site_job", result)
        with self.assertRaisesRegex(ValueError, "exact follow-up"):
            gap_review.compare(
                self.review,
                self.old,
                self.after,
                self.report,
                expected=self.receipt["sha256"],
                current_sha256=pin(self.after),
            )
        self.assertFalse(self.report.exists())
        apic = self.root / "apic"
        from relaymap.workspace import build_apic_demo

        build_apic_demo(apic)
        with self.assertRaisesRegex(ValueError, "direct device"):
            gap_plan.plan(self.config, apic, expected=pin(apic))
        with self.assertRaises(ValueError):
            gap_review.verify(self.review, self.after, expected=self.receipt["sha256"])

    def test_tampered_review_cannot_authorize_an_earlier_successful_table(self):
        self.start(LAB, inputs=LAB / "after")
        self.issue()
        path = self.review / gap_review.PLAN
        original = read_json(path)
        original["targets"][0]["commands"]["lldp"] = FLEET[0].commands["version"]
        raw = site_jobs.encode(original)
        path.write_bytes(raw)
        saved = read_json(self.review / gap_review.RECEIPT)
        saved["selection_sha256"] = hashlib.sha256(raw).hexdigest()
        saved["files"][gap_review.PLAN] = {
            "bytes": len(raw),
            "sha256": saved["selection_sha256"],
        }
        updated = site_jobs.encode(saved)
        (self.review / gap_review.RECEIPT).write_bytes(updated)
        pin = hashlib.sha256(updated).hexdigest()
        (self.review / gap_review.PIN).write_text(
            pin + "\n", encoding="ascii", newline="\n"
        )
        with self.assertRaisesRegex(ValueError, "no longer supports"):
            gap_review.verify(self.review, self.old, expected=pin)

    def test_new_job_for_an_existing_assignment_preserves_identity_and_limits(self):
        previous = site_jobs.issue(
            "East",
            "1" * 32,
            "files",
            FLEET,
            limits=read_json(LAB / "session-limits.json"),
            workers=1,
        )
        original = self.root / "east.site.json"
        original.write_bytes(previous.raw)
        run(previous.devices, Files(LAB / "after"), self.old, site_job=previous)
        self.pin = pin(self.old)
        self.config = original
        for job in (None, "2" * 64):
            with self.assertRaises(ValueError):
                self.plan(job_sha256=job)
        with self.assertRaises(ValueError):
            gap_plan.plan(
                LAB / "inventory.json",
                self.old,
                expected=self.pin,
                job_sha256=previous.digest,
            )
        new = self.issue(job_sha256=previous.digest)
        self.assertEqual(new.job.site, previous.site)
        self.assertNotEqual(new.job.digest, previous.digest)
        self.assertNotEqual(new.job.batch, previous.batch)
        self.assertEqual(new.job.workers, 1)
        self.assertEqual(new.document()["prior_assignment"], previous.receipt())
        self.assertEqual(self.paired(new, LAB / "before")["summary"]["now_accepted"], 2)

    def test_unselected_device_retained_from_refresh_cannot_become_a_trigger(self):
        run(FLEET, Files(LAB / "after"), self.old)
        run(
            FLEET,
            Files(LAB / "after"),
            self.after,
            refresh=self.old,
            expected=pin(self.old),
            selected=("floor-03",),
            allow_retained=True,
        )
        current = verify(self.after)
        self.assertEqual(current["discovery"][-1]["evidence"][0]["basis"], "retained")
        plan = gap_plan.plan(
            LAB / "inventory.json", self.after, expected=pin(self.after)
        )
        self.assertIsNone(plan.job)
        self.assertEqual(
            [v["reasons"] for v in plan.document()["tables"]],
            [["retained_result"], ["no_fresh_path"]],
        )

    def test_zero_gap_and_no_earlier_evidence_have_distinct_receipts(self):
        self.start(LAB, inputs=LAB / "before")
        complete = self.issue()
        self.assertEqual(complete.document()["summary"]["previous_gaps"], 0)
        self.assertFalse(self.receipt["review"])
        self.assertIsNone(complete.job)
        inactive = BASE / "campus-access"
        folder = self.root / "not-observed"
        run(
            read_inventory(inactive / "inventory.json"),
            Files(inactive / "responses"),
            folder,
        )
        target = self.root / "blocked"
        blocked = invoke(
            "gaps",
            "build",
            inactive / "inventory.json",
            folder,
            "--expected",
            pin(folder),
            "--out",
            target,
            status=2,
        )
        self.assertTrue(blocked["review"])
        self.assertIsNone(blocked["job_sha256"])
        self.assertEqual(blocked["summary"]["held"], 2)
        self.assertFalse((target / gap_review.JOB).exists())

    def test_stopped_and_changed_example_never_write_a_partial_job(self):
        stop = threading.Event()
        stop.set()
        with self.assertRaises(InterruptedError):
            gap_demo.run(self.old, stop=stop)
        with (
            patch.object(gap_demo, "INPUTS", "0" * 64),
            self.assertRaisesRegex(ValueError, "changed"),
        ):
            gap_demo.run(self.old)
        self.assertFalse(self.old.exists())
        self.start(LAB, inputs=LAB / "after")
        with self.assertRaises(InterruptedError):
            gap_review.prepare(
                self.config, self.old, self.review, expected=self.pin, stop=stop
            )
        self.assertFalse(self.review.exists())

    def test_simulation_witness_controls_the_result_with_identical_target_inputs(self):
        launch = invoke("gaps", "demo", "--out", self.old, status=2)
        self.assertFalse(launch["compared"]["review"])
        self.assertTrue(launch["withheld"]["review"])
        self.assertEqual(
            launch["compared"]["job_sha256"], launch["withheld"]["job_sha256"]
        )
        for filename in gap_demo.RECEIVED:
            relative = filename.split("/", 1)[1]
            self.assertEqual(
                (self.old / "updated" / relative).read_bytes(),
                (self.old / "no-neighbor" / relative).read_bytes(),
            )
        self.assertEqual(
            [d["depth"] for d in verify(self.old / "conditional")["devices"]],
            [0, None, None],
        )
        self.assertEqual(
            [d["depth"] for d in verify(self.old / "followup")["devices"]], [0, 1, 1]
        )
        self.assertFalse(list((self.old / "conditional" / "raw").iterdir()))
        self.assertEqual(launch["withheld"]["summary"]["now_accepted"], 0)
        self.assertEqual(launch["compared"]["summary"]["now_accepted"], 2)
