"""Prevent timeline or comparison identity joins across assigned sites."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import history, seed_history, site_jobs
from relaymap.analysis import compare
from relaymap.changes import changes
from relaymap.engine import Files, run
from relaymap.workspace import build_manager_demo, build_workspace
from tests.test_site_jobs import BATCH, FLEET, LAB


class HistoryIsolation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.source = cls.root / "originals"
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            cls.jobs = {
                k: site_jobs.issue(k, BATCH, "files", FLEET) for k in ("East", "West")
            }
            for k, job in cls.jobs.items():
                run(job.devices, Files(LAB / "before"), cls.source / k, site_job=job)
            build_manager_demo(cls.source / "Controller")
            cls.output = cls.root / "history"
            cls.book = history.build(cls.source, cls.output)

    def setUp(self):
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )
        self.dest = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_manager_export_and_sites_reopen_without_aliasing(self):
        self.assertEqual(self.book["endpoints"], 16)
        self.assertEqual(len(self.book["runs"]), 3)
        self.assertEqual(
            history.verify_history(self.output, source=self.source), self.book
        )
        self.assertEqual(history.verify_history(self.output), self.book)
        self.assertEqual(
            {r["family"] for r in self.book["runs"]}, {"files", "manager_export"}
        )
        tracks = history.trace(self.book, "core-01")
        self.assertEqual(tracks["matches"], 2)
        self.assertEqual(
            {r["site_job"]["site"] for r in tracks["series"]}, {"East", "West"}
        )
        self.assertTrue(all(len(r["observations"]) == 1 for r in tracks["series"]))
        self.assertEqual(len({r["slot"] for r in tracks["series"]}), 2)

    def test_ordinary_seed_selection_never_consumes_assigned_run(self):
        with self.assertRaisesRegex(ValueError, "assigned site"):
            seed_history.inspect(FLEET, self.source / "East", days=7)

    def test_distinct_jobs_never_yield_unchanged_or_changed_rows(self):
        from relaymap.engine import verify

        east = verify(self.source / "East")
        west = verify(self.source / "West")
        plain = run(FLEET, Files(LAB / "before"), self.dest / "ordinary")
        for a, b in ((east, west), (east, plain), (plain, west)):
            review = compare(a, b)
            self.assertEqual(review["unchanged_datasets"], 0)
            self.assertFalse(review["changed"])
            self.assertEqual(
                review["not_comparable"],
                [{"device": None, "reason": "site_assignment_changed"}],
            )
            delta = changes(a, b)
            self.assertEqual(delta["caveats"], ["site_assignment_changed"])
            self.assertEqual((delta["datasets"], delta["inventory"]), ([], []))
        build_workspace(
            self.source / "East", self.dest / "comparison", before=self.source / "West"
        )
        self.assertEqual(
            json.loads((self.dest / "comparison/changes.json").read_bytes())["caveats"],
            ["site_assignment_changed"],
        )

    def test_repeated_exact_site_has_one_series_different_batch_does_not(self):
        entries = self.dest / "runs"
        initial = run(
            FLEET,
            Files(LAB / "before"),
            entries / "initial",
            site_job=self.jobs["East"],
        )
        repeated = run(
            FLEET, Files(LAB / "before"), entries / "second", site_job=self.jobs["East"]
        )
        different = site_jobs.issue("East", "2" * 32, "files", FLEET)
        run(FLEET, Files(LAB / "before"), entries / "third", site_job=different)
        self.assertEqual(compare(initial, repeated)["unchanged_datasets"], 51)
        self.assertEqual(changes(initial, repeated)["summary"], {"unchanged": 51})
        book = history.build(entries, self.dest / "history")
        self.assertEqual(book["endpoints"], 12)
        tracks = history.trace(book, "core-01")["series"]
        self.assertEqual(sorted(len(r["observations"]) for r in tracks), [1, 2])
        self.assertEqual(
            history.verify_history(self.dest / "history", source=entries), book
        )
        target = self.dest / "history/history.json"
        forged = json.loads(target.read_bytes())
        forged["runs"][0]["devices"][0]["site"] = "West"
        with self.assertRaises(ValueError):
            history._structure(forged)


class ManagerIsolation(unittest.TestCase):
    def test_one_inventory_has_distinct_file_export_and_https_histories(self):
        from dataclasses import replace

        from relaymap.manager_capture import collect
        from relaymap.manager_input import Manager, Responses
        from tests.manager_samples import (
            DRAFT,
            HOST,
            TOKEN,
            make_inputs,
            responses,
            server,
        )
        from tests.test_vendor_api import make_cert

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        data = root / "inputs"
        tls, ca = make_cert(root)
        with server(tls, responses().__getitem__) as (port, events):
            scope = replace(DRAFT, manager=HOST, port=port)
            collect(scope, Manager(scope, TOKEN, ca_file=ca, timeout=6), data / "https")
        self.assertEqual(len(events), 13)
        with patch("socket.socket", side_effect=AssertionError("offline review only")):
            collect(scope, Responses(make_inputs(root / "files")), data / "files")
            build_manager_demo(data / "export")
            folder = root / "review"
            book = history.build(data, folder)
            self.assertEqual(len(book["runs"]), 3)
            self.assertEqual(
                {r["family"]: r["requests"] for r in book["runs"]},
                {"manager_export": 0, "manager_files": 0, "manager_https": 13},
            )
            self.assertEqual(sum(r["attempted"] for r in book["runs"]), 0)
            self.assertEqual(book["endpoints"], sum(r["listed"] for r in book["runs"]))
            self.assertEqual(history.verify_history(folder, source=data), book)
            self.assertNotIn(TOKEN.encode(), (folder / "history.json").read_bytes())
