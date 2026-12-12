"""Active collection signals are isolated from requests and verified snapshot replay."""

import io
import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import patch

from relaymap import (
    activity,
    activity_window,
    manager_capture,
    meraki_capture,
)
from relaymap.cli import main
from relaymap.engine import Files, recover, run, verify
from relaymap.inventory import read_json
from relaymap.manager_input import Export
from relaymap.meraki_contract import parse_scope
from relaymap.meraki_input import Responses
from relaymap.workspace import (
    build_catalyst_demo,
    build_identification_demo,
    build_lab,
    build_limit_demo,
)
from tests.test_route_limits_wire import EDGE
from tests.test_site_jobs import BASE, FLEET, LAB


def invoke(*args, code=0):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        status = main([str(a) for a in args])
    if status != code:
        raise AssertionError((status, code, err.getvalue()[:300]))
    events = [
        json.loads(s[9:])
        for s in err.getvalue().splitlines()
        if s.startswith("activity ")
    ]
    return json.loads(out.getvalue()) if status != 1 else None, events, err.getvalue()


class Observe(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.board = activity.Board()
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("local data only"))
        )
        self.enterContext(activity.observe(self.board))

    def test_accepted_and_withheld_steps_omit_sensitive_arguments_and_delivery(self):
        snap = build_limit_demo(self.base / "run")
        view = self.board.frame()
        self.assertFalse(view.degraded)
        self.assertEqual(
            [r.sequence for r in view.recent], list(range(1, view.sequence + 1))
        )
        self.assertEqual(view.phase, "sealed")
        self.assertEqual(
            view.totals(),
            {
                "finished": 3,
                "total": 3,
                "previous": 0,
                "active": 0,
                "processed": 16,
                "accepted": 11,
                "stored": 11,
                "skipped": 5,
                "uncertain": 0,
                "failed": 0,
                "pending": 0,
            },
        )
        held = [s for s in view.recent if s.stage == "withheld"]
        self.assertEqual(len(held), 5)
        self.assertTrue(all(s.delivery == "not_sent" for s in held))
        self.assertFalse(any(e.stage in activity.PENDING for e in view.recent))
        for pos, item in enumerate(view.rows):
            reference = snap["devices"][pos]
            self.assertEqual(item.stage, reference["status"])
            self.assertEqual(item.processed, len(reference["results"]))
            self.assertEqual(
                item.stored, sum(r["sha256"] is not None for r in reference["results"])
            )
        self.assertEqual(verify(self.base / "run"), snap)
        self.assertEqual(view, self.board.frame())
        text = json.dumps(asdict(view))
        for piece in (
            "BLUE",
            "AMBER",
            "192.0.2.",
            "edge-01",
            "spine-01",
            *EDGE.commands.values(),
        ):
            self.assertNotIn(piece, text)

    def test_multiround_conditions_and_profile_identification_are_actual(self):
        snap = build_identification_demo(self.base / "run")
        frame = self.board.frame()
        self.assertEqual(frame.totals()["failed"], 1)
        for i, row in enumerate(snap["devices"], 1):
            position = frame.rows[i - 1]
            self.assertEqual(row["platform"], position.platform)
            self.assertEqual(position.planned, len(row["results"]))
            self.assertEqual(position.depth, row["depth"])
            completed = [
                e.operation
                for e in frame.recent
                if e.position == i and e.stage in {"parsed", "parse_failed"}
            ]
            self.assertEqual(completed, [r["dataset"] for r in row["results"]])
        self.assertEqual(len([r for r in frame.recent if r.stage == "parse_failed"]), 1)
        result = run(FLEET, Files(LAB / "before"), self.base / "rounds")
        frame = self.board.frame()
        self.assertEqual(frame.run, 2)
        self.assertGreater(max(r.depth or 0 for r in frame.rows), 0)
        self.assertEqual(
            [r.depth for r in frame.rows], [row["depth"] for row in result["devices"]]
        )

    def test_refresh_copies_never_occupy_a_new_session(self):
        build_lab(self.base / "lab", refresh=True, site_limits=True)
        frame = self.board.frame()
        self.assertEqual(frame.run, 2)
        self.assertEqual(frame.totals()["previous"], 4)
        self.assertEqual(frame.totals()["processed"], 19)
        self.assertEqual(sum(r.stage == "retained" for r in frame.rows), 4)
        for row in frame.rows:
            if row.stage == "retained":
                self.assertEqual(
                    [
                        r.stage
                        for r in frame.recent
                        if r.run == 2 and r.position == row.position
                    ],
                    ["retained"],
                )

    def test_continuation_separates_prior_receipts(self):
        devices = [replace(d, seed=True, datasets=("version",)) for d in FLEET[:3]]
        stop = threading.Event()
        with self.assertRaises(InterruptedError):
            run(
                devices,
                Files(LAB / "before"),
                self.base / "original",
                workers=1,
                stop=stop,
                progress=lambda *_: stop.set(),
            )
        first = self.board.frame()
        self.assertEqual(first.phase, "stopped")
        self.assertTrue(any(r.stage == "complete" for r in first.rows))
        self.assertTrue(any(r.stage == "not_started" for r in first.rows))
        recover(self.base / "original", self.base / "prefix")
        self.assertEqual(first, self.board.frame())
        run(
            devices,
            Files(LAB / "before"),
            self.base / "next",
            workers=1,
            resume=self.base / "prefix",
        )
        frame = self.board.frame()
        self.assertEqual(frame.phase, "sealed")
        self.assertEqual(frame.rows[0].stage, "continued")
        self.assertEqual(frame.totals()["previous"], 1)
        self.assertEqual(frame.totals()["processed"], 2)

    def test_guards_omitted_on_missing_evidence(self):
        empty = self.base / "missing"
        empty.mkdir()
        result = run(FLEET, Files(empty), self.base / "run")
        frame = self.board.frame()
        for i, device in enumerate(result["devices"], 1):
            if device["depth"] is None:
                self.assertEqual(frame.rows[i - 1].stage, "unobserved")
                self.assertFalse(
                    any(
                        r.stage in {"starting", "reading", "opening", "command_pending"}
                        and r.position == i
                        for r in frame.recent
                    )
                )
        self.assertIn("unobserved", {r.stage for r in frame.rows})

    def test_observer_fault_never_changes_collection_outcome_or_record_schema(self):
        with patch.object(
            self.board, "_operation", side_effect=RuntimeError("private failure")
        ):
            snap = build_limit_demo(self.base / "run")
        self.assertEqual(verify(self.base / "run"), snap)
        self.assertNotIn("activity", snap)
        self.assertTrue(self.board.frame().degraded)
        self.assertNotIn("private failure", str(self.board.frame()))
        self.assertIn("unavailable", activity_window.status(self.board.frame()))

    def test_uncommitted_device_cannot_be_marked_complete(self):
        with (
            patch(
                "relaymap.engine._journal", side_effect=OSError("private write fault")
            ),
            self.assertRaises(OSError),
        ):
            run(
                [replace(FLEET[0], seed=True, datasets=("version",))],
                Files(LAB / "before"),
                self.base / "run",
            )
        view = self.board.frame()
        self.assertEqual(view.phase, "aborted")
        self.assertEqual(view.rows[0].stage, "interrupted")
        self.assertNotIn("complete", {row.stage for row in view.recent})
        self.assertFalse((self.base / "run" / "snapshot.sha256").exists())

    def test_private_boards_for_concurrent_collectors_and_nested_calls(self):
        second = activity.Board()
        with ThreadPoolExecutor(max_workers=2) as pool:
            a = pool.submit(
                activity.run_with, self.board, build_limit_demo, self.base / "a"
            )
            b = pool.submit(
                activity.run_with, second, build_catalyst_demo, self.base / "b"
            )
            a.result()
            b.result()
        self.assertEqual(self.board.frame().provider, "devices")
        self.assertEqual(second.frame().provider, "catalyst_center")
        self.assertEqual(self.board.frame().run, 1)
        self.assertEqual(second.frame().run, 1)
        with activity.observe(second):
            self.assertIs(activity.current(), second)
        self.assertIs(activity.current(), self.board)

    def test_three_controller_adapters_only_count_completed_receipts(self):
        directory = BASE / "dashboard"
        scope = parse_scope(read_json(directory / "scope.json"))
        meraki_capture.collect(
            scope, Responses(directory / "responses"), self.base / "dashboard"
        )
        self.assertEqual(self.board.frame().totals()["stored"], 28)
        manager_capture.collect(
            None, Export(BASE / "manager" / "export.json"), self.base / "manager"
        )
        self.assertEqual(self.board.frame().totals()["stored"], 1)
        build_catalyst_demo(self.base / "center")
        view = self.board.frame()
        self.assertEqual(view.totals()["stored"], 10)
        self.assertEqual(
            [
                row.operation
                for row in view.recent
                if row.run == 2 and row.stage == "receipt"
            ],
            ["export"],
        )
        self.assertEqual(sum(r.stage == "receipt" for r in view.recent), 39)
        for folder in ("dashboard", "manager", "center"):
            verify(self.base / folder)
        self.assertEqual(view, self.board.frame())

    def test_stream_is_a_separate_opt_in_and_keeps_the_summary(self):
        plain, old, logs = invoke(
            "route-limits", "demo", "--out", self.base / "plain", code=2
        )
        active, updates, text = invoke(
            "--activity", "route-limits", "demo", "--out", self.base / "active", code=2
        )
        self.assertFalse(old)
        self.assertNotIn("activity ", logs)
        self.assertEqual(active["parsed"], plain["parsed"])
        self.assertEqual(
            (updates[0]["stage"], updates[-1]["stage"]), ("begin", "sealed")
        )
        self.assertEqual(sum(entry["stage"] == "withheld" for entry in updates), 5)
        self.assertNotIn("BLUE", text)
        self.assertNotIn("192.0.2.", text)
        _, replayed, _ = invoke("--activity", "replay", self.base / "active", code=2)
        self.assertFalse(replayed)
        _, failed, _ = invoke(
            "--activity", "route-limits", "demo", "--out", self.base / "active", code=1
        )
        self.assertFalse(failed)

    def test_slow_or_closed_consumer_does_not_stop_processing(self):
        class Disconnected:
            def write(self, text):
                raise BrokenPipeError

        with activity.stream(Disconnected()) as board:
            build_limit_demo(self.base / "limits")
        self.assertEqual(board.frame().phase, "sealed")

    def test_recent_capacity_and_stable_rows_are_independent(self):
        self.board.controller("meraki", "meraki_files")
        for i in range(1, 1301):
            self.board.request(i, "private operation")
            self.board.receipt(i, None, True)
        self.board.end("sealed")
        view = self.board.frame()
        self.assertEqual(view.totals()["stored"], 1300)
        self.assertEqual(len(view.recent), activity.RECENT)
        self.assertEqual(view.discarded, view.sequence - activity.RECENT)
        self.assertGreater(view.discarded, 0)
        self.assertTrue(all(r.operation is None for r in view.recent))
        self.assertEqual(
            activity_window.view_rows(view, activity_window.ACTIVE, ""), []
        )
        self.assertEqual(
            activity_window.view_rows(view, activity_window.CURRENT, "2" * 5000), []
        )
        self.assertEqual(
            activity_window.view_rows(view, activity_window.CURRENT, "²"), []
        )

    def test_unexpected_source_file_content_stays_out_of_the_stream(self):
        data = self.base / "capture" / EDGE.name
        data.mkdir(parents=True)
        (data / "vrfs.txt").write_bytes(b"PRIVATE OPERATIONAL DATA")
        snap = run([EDGE], Files(data.parent), self.base / "run")
        self.assertEqual(verify(self.base / "run"), snap)
        self.assertNotIn("PRIVATE", str(self.board.frame()))
        self.assertEqual(self.board.frame().totals()["stored"], 1)
        self.assertEqual(self.board.frame().totals()["accepted"], 0)
        self.assertEqual(self.board.frame().totals()["skipped"], 6)
