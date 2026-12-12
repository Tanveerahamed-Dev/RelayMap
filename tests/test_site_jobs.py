"""Separation of assignments, local collection and independently verified returns."""

import copy
import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import collection_scope, site_jobs
from relaymap.catalog import COMMANDS
from relaymap.cli import main
from relaymap.editor import read_inventory
from relaymap.engine import Files, _validate_plan, digest, encode, recover, run, verify
from relaymap.refresh import assert_lineage

BASE = Path(__file__).resolve().parents[1] / "examples"
LAB = BASE / "lab"
DEVICE = LAB / "inventory.json"
LIMITS = LAB / "session-limits.json"
FLEET = read_inventory(DEVICE)
SMALL = [replace(d, datasets=("version",), seed=True) for d in FLEET[:2]]
BATCH = "1" * 32


def invoke(*args, status=0):
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        actual = main([str(a) for a in args])
    if actual != status:
        raise AssertionError((actual, status, stderr.getvalue()))
    return json.loads(stdout.getvalue()) if status != 1 else stderr.getvalue()


class Offline(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )


class SiteJobs(Offline):
    def test_ordinary_and_filtered_assignments_keep_limits_without_credentials(self):
        filtered = collection_scope.prepare(
            FLEET, json.loads((LAB / "filters.json").read_bytes())
        )
        scope = self.root / "selection.json"
        collection_scope.save(filtered, scope)
        folder = self.root / "new"
        result = site_jobs.prepare(
            folder,
            [("East", "files", scope), ("West", "live", DEVICE)],
            limits=[("East", LIMITS)],
            workers=3,
        )
        self.assertEqual((result["devices"], result["sites"]), (10, 2))
        self.assertEqual(
            result["manifest_sha256"], digest((folder / "manifest.json").read_bytes())
        )
        first, second = site_jobs.load(folder, result["manifest_sha256"])
        self.assertEqual(first.devices, filtered)
        self.assertEqual((first.source, second.source), ("files", "ssh"))
        self.assertEqual((first.workers, second.workers), (3, 3))
        self.assertTrue(first.limits)
        self.assertFalse(second.limits)
        self.assertEqual(first.digest, result["jobs"][0]["sha256"])
        self.assertEqual(
            first, site_jobs.read_job(folder / "jobs/East.site.json", first.digest)
        )
        self.assertNotIn(b"West", first.raw)
        self.assertNotIn(b"East", second.raw)
        for value in (
            str(self.root).encode(),
            str(BASE).encode(),
            b'"password"',
            b'"username"',
            b'"token"',
        ):
            self.assertNotIn(value, first.raw)
        with self.assertRaises(FileExistsError):
            site_jobs.prepare(folder, [("New", "files", DEVICE)])
        with self.assertRaises(ValueError):
            site_jobs.load(folder, "0" * 64)

    def test_labels_aliases_methods_and_limits_are_validated_before_writes(self):
        for name in (
            "../outside",
            "X/Y",
            "X\\Y",
            "E:/file",
            "d.",
            "COM1",
            "NUL",
            "aux",
            "=cell",
            "two words",
            "a" * 49,
            "",
            "☼",
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                site_jobs.issue(name, BATCH, "files", SMALL)
        for inputs in (
            [],
            [("West", "files", DEVICE), ("west", "live", DEVICE)],
            [("West", "unsupported", DEVICE)],
        ):
            with self.assertRaises(ValueError):
                site_jobs.prepare(self.root / "plan", inputs)
            self.assertFalse((self.root / "plan").exists())
        with self.assertRaises(ValueError):
            site_jobs.prepare(
                self.root / "plan", [("A", "files", DEVICE)], limits=[("B", LIMITS)]
            )
        with self.assertRaises(ValueError):
            site_jobs.issue("A", BATCH, "files", SMALL, workers=True)
        with self.assertRaises(ValueError):
            site_jobs.issue("A", BATCH, "toolkit", FLEET)
        with self.assertRaises(ValueError):
            site_jobs.issue("A", "untrusted", "files", SMALL)
        with self.assertRaises(ValueError):
            site_jobs.save(
                self.root / "mixed",
                [
                    site_jobs.issue("A", BATCH, "files", SMALL),
                    site_jobs.issue("B", "2" * 32, "files", SMALL),
                ],
            )

    def test_job_pins_bind_names_method_commands_and_session_settings(self):
        original = site_jobs.issue(
            "branch", BATCH, "files", SMALL, limits={"per_account": 1}
        )
        site_jobs.save(self.root / "plan", [original])
        path = self.root / "plan/jobs/branch.site.json"
        for edits in (
            {"workers": 12},
            {"site": "new"},
            {"batch": "2" * 32},
            {"limits": None},
            {"method": "live", "source": "ssh"},
            {"site_format": True},
            {"ignored": True},
        ):
            path.write_bytes(encode({**json.loads(original.raw), **edits}))
            with self.assertRaises(ValueError):
                site_jobs.read_job(path, original.digest)
            with self.assertRaises(ValueError):
                site_jobs.load(self.root / "plan")
        for value in (
            original.raw + b" ",
            b'{"site":"x","site":"y"}',
            b"{}",
            b"null",
            b"\xff",
        ):
            path.write_bytes(value)
            with self.assertRaises(ValueError):
                site_jobs.read_job(path)
        path.write_bytes(original.raw)
        with patch.dict(
            COMMANDS[SMALL[0].platform], {"version": COMMANDS[SMALL[0].platform]["arp"]}
        ), self.assertRaisesRegex(ValueError, "catalog"):
            site_jobs.read_job(path, original.digest)
        self.assertEqual(site_jobs.read_job(path), original)

    def test_regular_file_limits_and_inconsistent_manifest(self):
        job = site_jobs.issue("Site", BATCH, "files", SMALL)
        folder = self.root / "plan"
        site_jobs.save(folder, [job])
        with self.assertRaises(ValueError), patch.object(site_jobs, "MAX_DEVICES", 1):
            site_jobs.load(folder)
        with self.assertRaises(ValueError), patch.object(site_jobs, "JOB_BYTES", 64):
            site_jobs.load(folder)
        data = folder / "manifest.json"
        edited = json.loads(data.read_bytes())
        edited["jobs"][0]["devices"] = 9
        data.write_bytes(encode(edited))
        (folder / "manifest.sha256").write_text(
            digest(data.read_bytes()) + "\n", encoding="ascii", newline="\n"
        )
        with self.assertRaisesRegex(ValueError, "manifest and jobs"):
            site_jobs.load(folder)
        path = folder / "jobs/Site.site.json"
        os.link(path, folder / "second-file")
        with self.assertRaisesRegex(ValueError, "unsafe"):
            site_jobs.read_job(path)

    def test_assignment_cannot_be_substituted_at_dispatch_or_replay(self):
        rule = site_jobs.issue(
            "same", BATCH, "files", SMALL, workers=2, limits={"per_account": 1}
        )
        path = self.root / "results"
        for changed in (
            replace(rule, site="different"),
            replace(rule, method="live"),
            replace(rule, raw=rule.raw + b"x"),
        ):
            with self.assertRaises(ValueError):
                run(SMALL, Files(LAB / "before"), path, site_job=changed)
            self.assertFalse(path.exists())
        for kwargs in (
            {"workers": 3},
            {"limits": {"per_account": 2}},
            {"seed_choice": True},
        ):
            with self.assertRaises(ValueError):
                run(SMALL, Files(LAB / "before"), path, site_job=rule, **kwargs)
        with self.assertRaises(ValueError):
            run(FLEET, Files(LAB / "before"), path, site_job=rule)
        self.assertFalse(path.exists())
        current = run(SMALL, Files(LAB / "before"), path, site_job=rule)
        self.assertEqual(current, verify(path))
        self.assertEqual(current["settings"]["limits"], {"per_account": 1})
        self.assertEqual(current["settings"]["workers"], 2)
        self.assertEqual(current["site_job"], rule.receipt())
        self.assertIn("Assignment details", (path / "report.html").read_text("utf8"))
        original = json.loads((path / "plan.json").read_bytes())
        for k, v in (
            ("site", "other"),
            ("batch", "2" * 32),
            ("method", "live"),
            ("sha256", "0" * 64),
        ):
            plan = copy.deepcopy(original)
            plan["site_job"][k] = v
            with self.assertRaises(ValueError):
                _validate_plan(plan)
        old = copy.deepcopy(original)
        old["versions"]["relaymap"] = "0.20.0"
        with self.assertRaisesRegex(ValueError, "compatible"):
            _validate_plan(old)

    def test_recovery_continuation_and_refresh_keep_the_exact_job(self):
        job = site_jobs.issue("Alpha", BATCH, "files", SMALL, workers=1)
        other = site_jobs.issue("Beta", BATCH, "files", SMALL, workers=1)
        flag = threading.Event()
        pending, recovery, result, refreshed = (
            self.root / k for k in ("pending", "recovery", "full", "refreshed")
        )
        with self.assertRaises(InterruptedError):
            run(
                SMALL,
                Files(LAB / "before"),
                pending,
                site_job=job,
                stop=flag,
                progress=lambda *_: flag.set(),
            )
        saved = recover(pending, recovery)
        self.assertEqual(saved["site_job"], job.receipt())
        for chosen in (other, None):
            with self.assertRaisesRegex(ValueError, "same site"):
                run(
                    SMALL,
                    Files(LAB / "before"),
                    result,
                    site_job=chosen,
                    resume=recovery,
                )
        final = run(SMALL, Files(LAB / "before"), result, site_job=job, resume=recovery)
        self.assertEqual(final, verify(result))
        self.assertEqual(final["site_job"], job.receipt())
        for chosen in (other, None):
            with self.assertRaisesRegex(ValueError, "same site"):
                run(
                    SMALL,
                    Files(LAB / "after"),
                    refreshed,
                    site_job=chosen,
                    refresh=result,
                    selected=[SMALL[0].name],
                )
        update = run(
            SMALL,
            Files(LAB / "after"),
            refreshed,
            site_job=job,
            refresh=result,
            selected=[SMALL[0].name],
        )
        self.assertEqual(assert_lineage(final, update)["retained_verified"], 1)
        self.assertEqual(update, verify(refreshed))
