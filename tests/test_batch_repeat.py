"""Re-run only reviewed jobs from a sealed or recovered mixed collection."""

import copy
import csv
import io
import json
import shutil
import threading
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from unittest.mock import patch

from relaymap import (
    batch,
    batch_plan,
    batch_tables,
    cli,
    repeat_demo,
)
from relaymap import batch_repeat as repeat
from relaymap.engine import verify
from tests.test_batch import Offline, source
from tests.test_site_jobs import BASE, invoke


def single(name="Chassis"):
    return {
        **source(name),
        "plan": str(BASE / "junos-chassis" / "inventory.json"),
        "files": str(BASE / "junos-chassis" / "responses"),
        "workers": 2,
    }


def cut_short(full, original, *positions):
    """Preserve matching return receipts and a subset of the run folders."""
    original.mkdir()
    for name in (batch.PLAN, batch.LAUNCH):
        shutil.copyfile(full / name, original / name)
    shutil.copytree(full / batch.RETURNS, original / batch.RETURNS)
    (original / "runs").mkdir()
    for pos in positions:
        shutil.copytree(full / "runs" / str(pos), original / "runs" / str(pos))


class Repeats(Offline):
    def start(self, *jobs, parallel=2):
        self.original = self.configure(*jobs, parallel=parallel)
        self.first = batch.collect(self.original, self.path)
        self.output = self.base / "second"
        self.pin = self.first["sha256"]

    def choose(self, *names):
        return repeat.review(self.plan, self.path, expected=self.pin, names=names)

    def test_previous_digest_and_exact_source_names_are_required(self):
        self.start(single())
        for digest in (None, False, "", "0" * 64, "abc"):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                repeat.choices(self.path, expected=digest)
        for bad in (
            [],
            ["chassis"],
            ["Chassis", "Chassis"],
            ["Chassis", "Unknown"],
            ["Chassis "],
            [None],
            [""],
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.choose(*bad)
        self.assertEqual(
            repeat.choices(self.path, expected=self.pin)["jobs"][0]["parsed"], 4
        )
        self.assertFalse(self.output.exists())

    def test_only_chosen_inputs_are_opened_and_new_runs_keep_the_initial_order(self):
        ignored = self.base / "untouched.json"
        shutil.copyfile(single()["plan"], ignored)
        self.start(
            single("First"),
            {**single("Skip"), "plan": str(ignored)},
            single("Third"),
            parallel=4,
        )
        ignored.write_text("not json", encoding="utf-8")
        with self.assertRaises(ValueError):
            batch_plan.load(self.plan)
        plan = self.choose("Third", "First")
        self.assertEqual(plan, self.choose("First", "Third"))
        self.assertEqual([j.name for j in plan.items], ["First", "Third"])
        self.assertNotIn(b"Skip", plan.raw)
        self.assertNotIn(self.base.name.encode(), plan.raw)
        self.assertEqual(plan.parallel, 2)
        self.assertEqual(plan.preview()["maximum_slots"], 4)
        self.assertEqual(
            plan.preview()["manifest_sha256"],
            self.original.preview()["manifest_sha256"],
        )
        result = batch.collect(plan, self.output, expected=plan.digest)
        self.assertEqual(
            result,
            batch.verify_batch(
                self.output, expected=result["sha256"], parent=self.path
            ),
        )
        third = repeat.review(
            self.plan, self.output, expected=result["sha256"], names=["Third"]
        )
        info = third.preview()["repeat"]
        self.assertEqual((info["previous_jobs"], info["original_jobs"]), (2, 3))
        self.assertEqual(
            (
                info["jobs"][0]["previous_position"],
                info["jobs"][0]["original_position"],
            ),
            (2, 3),
        )
        self.assertEqual(third.parallel, 1)
        with self.assertRaises(ValueError):
            repeat.review(
                self.plan, self.output, expected=result["sha256"], names=["Skip"]
            )
        last = self.base / "third"
        current = batch.collect(third, last, expected=third.digest)
        self.assertEqual(current, batch.verify_batch(last, parent=self.output))
        with self.assertRaises(ValueError):
            batch.verify_batch(last, parent=self.path)
        self.assertEqual(current["summary"]["devices"], 2)
        self.assertEqual(current["summary"]["reports"], 1)
        self.assertNotIn("First", (last / "report.html").read_text("utf8"))
        ids = {
            j["snapshot"]
            for record in (self.first, result, current)
            for j in record["jobs"]
        }
        self.assertEqual(len(ids), 6)

    def test_review_cannot_expand_selection_or_change_target_or_reuse_prior_folder(
        self,
    ):
        spec = self.base / "targets.json"
        shutil.copyfile(single()["plan"], spec)
        self.start({**single(), "plan": str(spec)}, single("Other"))
        plan = self.choose("Chassis")
        for expected in (None, "f" * 64, self.pin, self.original.digest):
            with self.subTest(expected=expected), self.assertRaises(ValueError):
                batch.collect(plan, self.output, expected=expected)
        for edited in (
            replace(plan, repeat=None),
            replace(plan, repeat=replace(plan.repeat, names=("Other",))),
        ):
            with self.assertRaises(ValueError):
                batch.collect(edited, self.output, expected=plan.digest)
        forged = replace(plan, items=self.original.items)
        self.assertEqual(
            batch_plan.checked(forged, plan.digest, False).items, plan.items
        )
        for target in (
            self.path / "child",
            self.path / "runs" / ".." / "inside",
            self.path / "runs" / "4",
        ):
            with self.assertRaises(ValueError):
                batch.collect(plan, target, expected=plan.digest)
            self.assertFalse(target.exists())
        parent = self.plan.read_bytes()
        doc = json.loads(parent)
        doc["jobs"][1]["name"] = "Changed"
        self.plan.write_text(json.dumps(doc), "utf-8")
        with self.assertRaisesRegex(ValueError, "original batch JSON"):
            self.choose("Chassis")
        self.plan.write_bytes(parent)
        altered = json.loads(spec.read_bytes())
        altered["devices"][0]["host"] = "192.0.2.240"
        spec.write_text(json.dumps(altered), "utf-8")
        with self.assertRaisesRegex(ValueError, "changed"):
            batch.collect(plan, self.output, expected=plan.digest)
        self.assertFalse(self.output.exists())
        self.assertEqual(batch.verify_batch(self.path), self.first)

    def test_export_digest_may_advance_only_in_a_new_explicit_review(self):
        export = self.base / "apic.json"
        raw = (BASE / "apic" / "sample_export.json").read_bytes()
        export.write_bytes(raw)
        self.start({"name": "ACI", "type": "apic_export", "files": str(export)})
        before = self.choose("ACI")
        self.assertFalse(before.preview()["repeat"]["jobs"][0]["export_changed"])
        export.write_bytes(raw + b"\n")
        now = self.choose("ACI")
        self.assertNotEqual(before.digest, now.digest)
        old = now.preview()["repeat"]["jobs"][0]
        self.assertEqual(old["prior_export_sha256"], batch_plan.sha(raw))
        self.assertTrue(old["export_changed"])
        self.assertIsNone(old["tables"])
        with self.assertRaisesRegex(ValueError, "changed"):
            batch.collect(before, self.output, expected=before.digest)
        self.assertFalse(self.output.exists())
        result = batch.collect(now, self.output, expected=now.digest)
        self.assertEqual(result["jobs"][0]["receipts"], 1)
        self.assertNotIn("table_comparison", result["jobs"][0])
        export.write_text("no longer used", encoding="utf-8")
        self.assertEqual(result, batch.verify_batch(self.output, parent=self.path))
        with (self.output / "jobs.csv").open(encoding="utf-8-sig") as f:
            row = next(csv.DictReader(f))
            self.assertEqual(row["export_changed"], "True")
            self.assertEqual(row["now_accepted"], "")

    def test_equal_totals_can_hide_a_new_gap_and_a_newly_accepted_table(self):
        folder = self.base / "replies"
        shutil.copytree(single()["files"], folder)
        lost = folder / "edge-stack" / "vc_ports.txt"
        gained = folder / "edge-stack" / "vc_topology.txt"
        good = gained.read_bytes()
        gained.write_bytes(b"")
        self.start({**single(), "files": str(folder)})
        selected = self.choose("Chassis")
        gained.write_bytes(good)
        lost.write_bytes(b"")
        now = batch.collect(selected, self.output, expected=selected.digest)
        previous = self.first["jobs"][0]
        job = now["jobs"][0]
        self.assertEqual((previous["parsed"], job["parsed"]), (3, 3))
        paired = job["table_comparison"]
        self.assertEqual(paired["basis"], "ordered_tables")
        self.assertEqual(
            paired["counts"], {"now_accepted": 1, "new_gap": 1, "still_unavailable": 0}
        )
        self.assertEqual(paired["examples"]["new_gap"][0]["dataset"], "vc_ports")
        self.assertEqual(
            paired["examples"]["now_accepted"][0]["dataset"], "vc_topology"
        )
        self.assertEqual(batch.verify_batch(self.output, parent=self.path), now)
        with (self.output / "jobs.csv").open(encoding="utf-8-sig") as f:
            line = next(csv.DictReader(f))
        self.assertEqual((line["new_gap"], line["now_accepted"]), ("1", "1"))
        self.assertEqual(line["previous_snapshot_sha256"], previous["snapshot_sha256"])

    def test_no_automatic_reuse_if_a_selected_job_fails(self):
        self.start(single())
        selected = self.choose("Chassis")
        with patch.object(batch, "_capture", side_effect=ValueError("private context")):
            result = batch.collect(selected, self.output, expected=selected.digest)
        self.assertEqual(result["summary"]["reports"], 0)
        self.assertEqual(result["summary"]["devices"], 0)
        self.assertTrue(result["summary"]["review"])
        self.assertEqual(result["jobs"][0]["state"], "missing")
        self.assertNotIn("table_comparison", result["jobs"][0])
        self.assertNotIn("private context", str(result))
        self.assertFalse((self.output / "inventory").exists())
        self.assertEqual(batch.verify_batch(self.output, parent=self.path), result)
        next_plan = repeat.review(
            self.plan, self.output, expected=result["sha256"], names=["Chassis"]
        )
        self.assertIsNone(next_plan.preview()["repeat"]["jobs"][0]["parsed"])
        next_result = batch.collect(
            next_plan, self.base / "again", expected=next_plan.digest
        )
        self.assertNotIn("table_comparison", next_result["jobs"][0])

    def test_recovered_parent_and_interrupted_child_require_independent_sources(self):
        self.start(single(), single("Second"), single("Third"))
        broken = self.base / "interrupted"
        cut_short(self.path, broken, 1)
        (broken / "runs" / "2").mkdir()
        root = self.base / "earlier"
        receipt = batch.recover(broken, root, plan_digest=self.original.digest)
        with self.assertRaises(ValueError):
            repeat.choices(root, expected=receipt["sha256"])
        plan = repeat.review(
            self.plan,
            root,
            source=broken,
            expected=receipt["sha256"],
            names=["Third", "Second", "Chassis"],
        )
        info = plan.preview()["repeat"]
        self.assertTrue(info["recovered"])
        self.assertEqual(
            [j["state"] for j in info["jobs"]], ["review", "unsealed", "missing"]
        )
        self.assertEqual([j["devices"] for j in info["jobs"]], [2, None, None])
        for location in (root, broken):
            with self.assertRaisesRegex(ValueError, "outside"):
                batch.collect(plan, location / "child", expected=plan.digest)
        after = batch.collect(plan, self.output, expected=plan.digest)
        self.assertEqual(after["summary"]["reports"], 3)
        with self.assertRaises(ValueError):
            batch.verify_batch(self.output, parent=root)
        with self.assertRaises(ValueError):
            batch.verify_batch(self.output, parent_source=broken)
        self.assertEqual(
            after, batch.verify_batch(self.output, parent=root, parent_source=broken)
        )
        cut = self.base / "cut"
        cut_short(self.output, cut, 2)
        view = self.base / "view"
        restored = batch.recover(cut, view, plan_digest=plan.digest)
        self.assertEqual(restored["summary"]["reports"], 1)
        self.assertEqual(restored["jobs"][1]["report"], 1)
        self.assertNotIn("table_comparison", restored["jobs"][1])
        checked = invoke(
            "batch",
            "verify",
            view,
            "--expected",
            restored["sha256"],
            "--source",
            cut,
            "--parent",
            root,
            "--parent-source",
            broken,
            status=2,
        )
        self.assertTrue(checked["parent_checked"])
        self.assertEqual(checked["sha256"], restored["sha256"])

    def test_parent_replay_detects_rewritten_history_and_same_count_bit_swaps(self):
        self.start(source(), single())
        plan = self.choose("Campus", "Chassis")
        original = json.loads(plan.raw)
        parent = original["repeat"]
        self.assertEqual(repeat.check_parent(original, self.path), self.pin)
        for key, value in (
            ("recovered", True),
            ("plan_sha256", "b" * 64),
            ("batch", "4" * 32),
            ("original_jobs", 3),
        ):
            changed = copy.deepcopy(original)
            changed["repeat"][key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                repeat.check_parent(changed, self.path)
        changed = copy.deepcopy(original)
        row = changed["repeat"]["jobs"][0]
        bits = int.from_bytes(bytes.fromhex(row["tables"]["accepted"]), "little")
        size = row["table_records"]
        full = 2**size - 1
        # Swap one zero and one one without changing the prior accepted count.
        missed = bits ^ full
        switched = bits ^ (bits & -bits) ^ (missed & -missed)
        row["tables"]["accepted"] = switched.to_bytes((size + 7) // 8, "little").hex()
        batch_plan.validate_record(changed)
        with self.assertRaisesRegex(ValueError, "differs"):
            repeat.check_parent(changed, self.path)
        with self.assertRaisesRegex(ValueError, "reused"):
            repeat.fresh({"id": parent["batch"]}, original, [])
        for key in repeat.REFERENCES:
            with self.assertRaisesRegex(ValueError, "reused"):
                repeat.fresh(
                    {"id": "9" * 32}, original, [{key: parent["jobs"][1][key]}]
                )
        for field, value in (
            ("tables", None),
            ("parsed", True),
            ("original_position", 0),
            ("previous_position", 2),
            ("export_changed", True),
            ("snapshot", parent["jobs"][1]["snapshot"]),
            ("state", "missing"),
            ("new", False),
        ):
            doc = copy.deepcopy(original)
            doc["repeat"]["jobs"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                batch_plan.validate_record(doc)
        for field, value in (("collector", "0.32.0"), ("parallel", 3)):
            with self.assertRaises(ValueError):
                batch_plan.validate_record({**original, field: value})

    def test_history_drift_prevents_dispatch_and_parent_recheck_is_explicit(self):
        self.start(single())
        plan = self.choose("Chassis")
        parent_report = self.path / "report.html"
        body = parent_report.read_bytes()
        parent_report.write_bytes(body + b" ")
        with (
            self.assertRaises(ValueError),
            patch.object(
                batch, "_dispatch", side_effect=AssertionError("must not start")
            ),
        ):
            batch.collect(plan, self.output, expected=plan.digest)
        self.assertFalse(self.output.exists())
        parent_report.write_bytes(body)
        after = batch.collect(plan, self.output, expected=plan.digest)
        parent_report.write_bytes(body + b" ")
        self.assertEqual(
            batch.verify_batch(self.output, expected=after["sha256"]), after
        )
        with self.assertRaises(ValueError):
            batch.verify_batch(self.output, parent=self.path)
        parent_report.write_bytes(body)
        for name in (
            "batch-plan.json",
            "report.html",
            "jobs.csv",
            "returns/1.json",
            "batch-result.json",
        ):
            file = self.output / name
            saved = file.read_bytes()
            file.write_bytes(saved + b" ")
            with self.subTest(name=name), self.assertRaises(ValueError):
                batch.verify_batch(self.output, parent=self.path)
            file.write_bytes(saved)
        self.assertEqual(batch.verify_batch(self.output, parent=self.path), after)
        with self.assertRaisesRegex(ValueError, "repeated batch"):
            batch.verify_batch(self.path, parent=self.path)

    def test_cli_demonstrates_recovery_and_requires_an_independent_selected_digest(
        self,
    ):
        root = self.base / "example"
        result = invoke("batch", "repeat-demo", "--out", root, status=2)
        self.assertTrue(result["parent_checked"])
        self.assertEqual([r["parsed"] for r in result["jobs"]], [4, 6])
        self.assertEqual([r["parsed"] for r in result["repeat"]["jobs"]], [3, 5])
        self.assertEqual(result["summary"]["receipts"], 0)
        self.assertEqual(result["summary"]["devices"], 5)
        self.assertEqual(
            result["jobs"][1]["table_comparison"]["examples"]["still_unavailable"][0][
                "current_error"
            ],
            "incomplete_output",
        )
        args = (
            root / "example.batch.json",
            root / "before",
            "--expected",
            result["repeat"]["result_sha256"],
            "--job",
            "Forwarding",
        )
        plan = invoke("batch", "repeat-plan", *args)
        self.assertEqual(plan["repeat"]["jobs"][0]["previous_position"], 3)
        self.assertEqual(len(plan["jobs"]), 1)
        out = self.base / "retry"
        self.assertIn(
            "digest",
            invoke(
                "batch",
                "repeat",
                *args,
                "--out",
                out,
                "--plan-sha256",
                result["plan_sha256"],
                status=1,
            ),
        )
        self.assertFalse(out.exists())
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stderr(stderr), redirect_stdout(stdout):
            code = cli.main(
                [
                    "--activity",
                    "batch",
                    "repeat",
                    *map(str, args),
                    "--out",
                    str(out),
                    "--plan-sha256",
                    plan["plan_sha256"],
                ]
            )
        self.assertEqual(code, 2)
        emitted = json.loads(stdout.getvalue())
        self.assertTrue(emitted["parent_checked"])
        self.assertTrue(stderr.getvalue())
        self.assertNotIn(self.base.name, stderr.getvalue())
        self.assertNotIn("192.0.2.", stderr.getvalue())
        self.assertNotIn("Chassis", stdout.getvalue())
        independent = invoke(
            "batch", "verify", out, "--expected", emitted["sha256"], status=2
        )
        self.assertEqual(independent, {**emitted, "parent_checked": False})
        self.assertEqual(
            invoke("batch", "verify", out, "--parent", root / "before", status=2),
            emitted,
        )

    def test_interrupted_selection_never_reports_unstarted_sources_as_current(self):
        self.start(single("One"), single("Two"), parallel=1)
        plan = self.choose("One", "Two")
        stop = threading.Event()

        def observe(index, stage, _):
            if index == 1 and stage == "returned":
                stop.set()

        result = batch.collect(
            plan, self.output, expected=plan.digest, stop=stop, progress=observe
        )
        self.assertTrue(result["dispatch"]["stopped"])
        self.assertEqual(result["jobs"][1]["state"], "not_started")
        self.assertNotIn("table_comparison", result["jobs"][1])
        self.assertEqual(result["summary"]["devices"], 2)
        self.assertEqual(batch.verify_batch(self.output, parent=self.path), result)
        with self.assertRaises(InterruptedError):
            repeat_demo.run(self.base / "stop", stop=stop)
        self.assertFalse((self.base / "stop").exists())

    def test_source_report_binds_only_selected_commands_and_archive_is_never_an_input_plan(
        self,
    ):
        from relaymap import operation_sources, source_plan
        from tests.test_batch import center

        self.start(center(), single())
        root = self.base / "reference"
        args = (
            "batch",
            "repeat-plan",
            self.plan,
            self.path,
            "--expected",
            self.pin,
            "--job",
            "Chassis",
            "--sources-out",
        )
        self.assertIn("outside", invoke(*args, self.path / "new", status=1))
        proof = invoke(*args, root)
        preview = proof.pop("source_report")
        selected = self.choose("Chassis")
        self.assertEqual(proof, selected.preview())
        self.assertEqual(preview["plan_sha256"], selected.digest)
        self.assertEqual(preview["groups"], 2)
        self.assertNotIn("Center", str(proof))
        self.assertNotIn(str(self.base), str(proof))
        plan = json.loads((root / "sources.json").read_bytes())["plan"]
        self.assertEqual({g["source_position"] for g in plan["groups"]}, {1})
        self.assertEqual(
            len([s for group in plan["groups"] for s in group["steps"]]), 4
        )
        self.assertNotIn("192.0.2.", str(plan))
        self.assertNotIn("edge-stack", str(plan))
        result = batch.collect(selected, self.output, expected=selected.digest)
        self.assertFalse(batch.status(self.output)["parent_checked"])
        self.assertEqual(result["plan_sha256"], preview["plan_sha256"])
        record = self.output / batch.PLAN
        self.assertEqual(
            source_plan.read_plan(self.path / batch.PLAN),
            source_plan.read_plan(self.plan),
        )
        self.plan.write_bytes(b"{}")
        self.assertEqual(
            operation_sources.verify(root, record, expected=preview["sha256"]), preview
        )
        with self.assertRaises(ValueError):
            batch_plan.load(record)
        with self.assertRaises(ValueError):
            repeat.review(
                record, self.output, expected=result["sha256"], names=["Chassis"]
            )
        projection = json.loads(record.read_bytes())
        assignment = projection["jobs"][0]["targets"][0]["commands"]
        assignment["vc_members"] = assignment["vc_ports"]
        record.write_bytes(batch_plan.encoded(projection))
        with self.assertRaises(ValueError):
            source_plan.read_plan(record)
        with self.assertRaises(ValueError):
            operation_sources.verify(root, record, expected=preview["sha256"])

    def test_direct_comparison_requires_same_order_and_effective_request(self):
        self.start(single())
        snap = verify(self.path / "runs" / "1")
        before = batch_tables.stamp(snap, 4)
        previous = {"tables": before, "table_records": 4}
        self.assertTrue(batch_tables.valid(before, 4, 4))
        for invalid in ("ff", "F0", "00", "0", "0f00", None, 3):
            self.assertFalse(batch_tables.valid({**before, "accepted": invalid}, 4, 4))
        limit = batch_tables.MAX_TABLES + 1
        self.assertIsNone(batch_tables.stamp(snap, limit))
        self.assertTrue(batch_tables.valid(None, limit, 1))
        self.assertEqual(batch_tables.compare(snap, previous, None), {"basis": "limit"})
        for change in ("port", "platform", "dataset", "order"):
            edited = copy.deepcopy(snap)
            d = edited["devices"][0]
            if change == "port":
                d["port"] += 1
            elif change == "platform":
                d["platform"] = "auto"
            elif change == "dataset":
                d["results"][0]["dataset"] = d["results"][1]["dataset"]
            else:
                d["results"].reverse()
            marker = batch_tables.stamp(edited, 4)
            self.assertEqual(
                batch_tables.compare(edited, previous, marker), {"basis": "changed"}
            )
        with self.assertRaises(ValueError):
            batch_tables.stamp(snap, 5)
        many = copy.deepcopy(snap)
        many["devices"] = many["devices"] * 4
        complete = batch_tables.stamp(many, 16)
        for device in many["devices"]:
            for table in device["results"]:
                table["status"] = "failed"
                table["error"] = "outside allowable error codes"
        stats = batch_tables.compare(
            many,
            {"tables": complete, "table_records": 16},
            batch_tables.stamp(many, 16),
        )
        self.assertEqual(stats["counts"]["new_gap"], 16)
        self.assertEqual(len(stats["examples"]["new_gap"]), batch_tables.EXAMPLES)
        self.assertNotIn("outside allowable", str(stats))
