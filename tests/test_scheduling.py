"""Controlled concurrent file work, schedule replay and CLI behavior."""

import copy
import io
import json
import tempfile
import threading
import unittest
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap.cli import main
from relaymap.engine import Files, digest, encode, recover, run, verify
from relaymap.inventory import Device, inventory, read_json
from relaymap.scheduling import audit, effective, parse_limits, summary
from relaymap.workspace import build_lab, verify_lab
from tests.test_catalog import NX

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "examples" / "lab"
CONFIG = LAB / "session-limits.json"


def cli(*args):
    stream = io.StringIO()
    with redirect_stdout(stream), redirect_stderr(io.StringIO()):
        status = main(list(map(str, args)))
    return status, json.loads(stream.getvalue() or "null")


def sample():
    fleet = [
        Device(
            f"sw{i}",
            f"192.0.2.{i + 1}",
            "cisco_nxos",
            ("version",),
            account=("Blue", "Green")[i % 2],
        )
        for i in range(4)
    ]
    return fleet, {
        "per_account": 1,
        "sites": [
            {"name": "North", "limit": 1, "devices": ["sw0", "sw1"]},
            {"name": "South", "limit": 1, "devices": ["sw2", "sw3"]},
        ],
    }


class FilesWithCounters:
    mode = "files"

    def __init__(self, barriers=True, miss=None):
        self.lock = threading.Lock()
        self.order = []
        self.peak = Counter()
        self.busy = Counter()
        self.barrier = threading.Barrier(2) if barriers else None
        self.miss = miss

    def collect(self, device, limit, stop):
        keys = (
            "overall",
            device.account,
            "North" if device.name in ("sw0", "sw1") else "South",
        )
        with self.lock:
            self.order.append(device.name)
            for key in keys:
                self.busy[key] += 1
                self.peak[key] = max(self.peak[key], self.busy[key])
        try:
            if self.barrier:
                self.barrier.wait(timeout=4)
            yield "version", "missing_capture" if self.miss == device.name else NX
        finally:
            with self.lock:
                for key in keys:
                    self.busy[key] -= 1


class LimitTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.fleet, self.limits = sample()
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )

    def test_limit_validation_occurs_before_writes(self):
        north, south = self.limits["sites"]
        for bad in (None, False, True, 1.0, 33, -1, 0, "1", [], {}):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                parse_limits({"per_account": bad}, self.fleet)
        for bad in (
            [],
            {},
            {"sites": []},
            {"sites": None},
            {"sites": [north]},
            {"sites": [north, north]},
            {"sites": [north, {**south, "name": "north"}]},
            {"sites": [north, {**south, "limit": True}]},
            {"sites": [north, {**south, "devices": ["sw2", "SW3"]}]},
            {"sites": [north, {**south, "devices": ["sw1", "sw3"]}]},
            {"sites": [north, {**south, "devices": ["sw2", "sw3", "sw3"]}]},
            {"sites": [north, {**south, "devices": ["sw2", "192.0.2.4"]}]},
            {"sites": [north, {**south, "name": "not/a/site"}]},
            {"sites": [north, {**south, "extra": False}]},
            {"other": 1, "per_account": 1},
        ):
            with self.subTest(document=bad), self.assertRaises(ValueError):
                run(self.fleet, FilesWithCounters(), self.root / "bad", limits=bad)
            self.assertFalse((self.root / "bad").exists())
        for workers in (True, 0, 33, 1.1):
            with self.assertRaises(ValueError):
                effective(self.fleet, workers, None)

    def test_both_constraints_without_head_of_line_blocking(self):
        source = FilesWithCounters(miss="sw0")
        out = self.root / "run"
        snapshot = run(self.fleet, source, out, workers=4, limits=self.limits)
        self.assertEqual(
            source.peak, {"overall": 2, "North": 1, "South": 1, "Blue": 1, "Green": 1}
        )
        self.assertEqual(set(source.order[:2]), {"sw0", "sw3"})
        self.assertEqual(set(source.order[2:]), {"sw1", "sw2"})
        self.assertEqual(
            [d["name"] for d in snapshot["devices"]], [d.name for d in self.fleet]
        )
        self.assertEqual(
            snapshot["devices"][0]["results"][0]["error"], "missing_capture"
        )
        self.assertFalse(any(source.busy.values()))
        self.assertEqual(verify(out), snapshot)
        view = summary(snapshot)
        self.assertEqual(
            (view["state"], view["peak"], view["processed"]), ("verified", 2, 4)
        )
        self.assertTrue(all(g["peak"] == 1 for g in view["groups"]))
        for device in view["devices"]:
            self.assertGreater(device["release"], device["admission"])
            self.assertGreaterEqual(device["held_us"], 0)
        self.assertEqual(
            cli("schedule", out, "--expected", digest(encode(snapshot))), (0, view)
        )
        self.assertEqual(cli("schedule", out, "--expected", "0" * 64), (1, None))

    def test_worker_account_and_site_ceilings_individually(self):
        for j, (rules, workers, peak) in enumerate(
            (
                ({"per_account": 2}, 1, 1),
                ({"per_account": 1}, 3, 2),
                ({"sites": self.limits["sites"]}, 3, 2),
                ({"per_account": 2}, 4, 4),
            )
        ):
            with self.subTest(limits=rules):
                snap = run(
                    self.fleet,
                    FilesWithCounters(False),
                    self.root / f"r{j}",
                    workers=workers,
                    limits=rules,
                )
                self.assertEqual(summary(snap)["peak"], peak)

    def test_reject_inconsistent_event_sequence_even_with_changed_adjacent_checksum(
        self,
    ):
        out = self.root / "sealed"
        snap = run(self.fleet, FilesWithCounters(), out, workers=4, limits=self.limits)
        original = read_json(out / "schedule.json")
        self.assertEqual(snap["schedule"], original["events"])
        a = snap["schedule"]
        for events in (
            [],
            a[:-1],
            a + [a[-1]],
            [a[1], a[0], *a[2:]],
            [["start", False, 0], *a[1:]],
            [["start", 0, -1], *a[1:]],
            [["start", 0, False], *a[1:]],
            [["release", 0, 1], *a[1:]],
            [a[0], ["start", 1, a[1][2]], *a[2:]],
            [a[0], ["start", 2, a[1][2]], *a[2:]],
            [a[0], ["start", 3, a[0][2] - 1], *a[2:]],
            [a[0], a[1], ["start", 1, a[2][2]], *a[3:]],
        ):
            with self.subTest(events=events), self.assertRaises(ValueError):
                audit(self.fleet, snap, snap["devices"], events)
        forged = copy.deepcopy(snap)
        forged["schedule"][1][1] = 1
        data = encode(forged)
        (out / "schedule.json").write_bytes(
            encode({**original, "events": forged["schedule"]})
        )
        (out / "snapshot.json").write_bytes(data)
        (out / "snapshot.sha256").write_text(digest(data) + "\n", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "invalid transaction schedule"):
            verify(out, check_report=False)
        (out / "schedule.json").write_bytes(
            encode({**original, "plan_sha256": "0" * 64})
        )
        with self.assertRaisesRegex(ValueError, "schedule does not match"):
            verify(out, check_report=False)

    def test_rounds_skips_refresh_and_inheritance(self):
        spec = inventory(read_json(LAB / "inventory.json"))
        out = self.root / "parent"
        before = run(
            spec, Files(LAB / "before"), out, workers=6, limits=read_json(CONFIG)
        )
        data = summary(before)
        self.assertEqual(data["peak"], 3)
        self.assertEqual(data["devices"][0]["depth"], 0)
        self.assertEqual(data["devices"][0]["round"], 1)
        self.assertEqual(data["devices"][1]["round"], 2)
        self.assertEqual(data["devices"][0]["release"], 2)
        self.assertEqual(len(before["schedule"]), 12)
        # A non-seed may not enter a slot until the evidence-producing round ends.
        events = copy.deepcopy(before["schedule"])
        events[1], events[2] = events[2], events[1]
        with self.assertRaises(ValueError):
            audit(spec, before, before["devices"], events)
        after = run(
            spec,
            Files(LAB / "after"),
            self.root / "after",
            refresh=out,
            selected=("core-01", "border-01"),
        )
        self.assertEqual(after["settings"], before["settings"])
        self.assertEqual(verify(self.root / "after"), after)
        view = summary(after)
        self.assertEqual(view["processed"], 2)
        self.assertEqual(sum(d["state"] == "retained" for d in view["devices"]), 4)
        self.assertEqual({e[1] for e in after["schedule"]}, {0, 1})
        status, preview = cli(
            "plan", LAB / "inventory.json", "--refresh-from", out, "--select", "core-01"
        )
        self.assertEqual(status, 0)
        self.assertEqual(preview["schedule"]["workers"], 6)
        self.assertEqual(preview["schedule"]["limits"], before["settings"]["limits"])
        smaller = run(
            spec,
            Files(LAB / "after"),
            self.root / "override",
            refresh=out,
            selected=("core-01",),
            workers=1,
            limits={"per_account": 1},
        )
        self.assertEqual(
            smaller["settings"], {"workers": 1, "limits": {"per_account": 1}}
        )
        unobserved = [self.fleet[0], replace(self.fleet[1], seed=False)]
        skip = run(
            unobserved,
            FilesWithCounters(False),
            self.root / "skip",
            limits={"per_account": 1},
        )
        self.assertEqual(len(skip["schedule"]), 2)
        note = summary(skip)["devices"][1]
        self.assertEqual(note["state"], "not_observed")
        self.assertNotIn("start_us", note)

    def test_stop_has_no_new_admissions_and_resume_inherits_limits(self):
        stopped, restored = self.root / "stopped", self.root / "recovered"
        signal = threading.Event()
        first = FilesWithCounters(False)
        with self.assertRaises(InterruptedError):
            run(
                self.fleet,
                first,
                stopped,
                workers=1,
                limits=self.limits,
                stop=signal,
                progress=lambda *_: signal.set(),
            )
        self.assertEqual(first.order, ["sw0"])
        self.assertFalse((stopped / "schedule.json").exists())
        recover(stopped, restored)
        parent = verify(restored)
        self.assertEqual(summary(parent)["state"], "unsealed")
        self.assertNotIn("schedule", parent)
        self.assertEqual(cli("schedule", restored)[0], 2)
        more = FilesWithCounters(False)
        child = run(
            self.fleet,
            more,
            self.root / "continued",
            resume=restored,
            expected=digest(encode(parent)),
        )
        self.assertEqual(child["settings"], parent["settings"])
        self.assertEqual(set(more.order), {"sw1", "sw2", "sw3"})
        self.assertEqual(summary(child)["peak"], 1)
        self.assertEqual(summary(child)["processed"], 3)
        self.assertEqual(summary(child)["devices"][0]["state"], "retained")
        self.assertEqual(verify(self.root / "continued"), child)

    def test_no_limits_uses_original_contract(self):
        out = self.root / "standard"
        record = run(self.fleet, FilesWithCounters(False), out)
        self.assertEqual(record["settings"], {"workers": 4})
        self.assertNotIn("schedule", record)
        self.assertFalse((out / "schedule.json").exists())
        status, info = cli("schedule", out)
        self.assertEqual((status, info["state"]), (2, "unrecorded"))

    def test_plan_preflight_cli_and_bad_file_before_credentials(self):
        config = LAB / "inventory.json"
        status, plain = cli("plan", config)
        self.assertEqual(status, 0)
        self.assertIsInstance(plain, list)
        status, review = cli("plan", config, "--limits", CONFIG, "--workers", 3)
        self.assertEqual(status, 0)
        self.assertEqual(review["devices"], plain)
        args = ["--workers", 3, "--limits", CONFIG]
        status, trust = cli("preflight", config, *args)
        self.assertEqual(status, 2)
        self.assertEqual(trust["schedule"], review["schedule"])
        folder = self.root / "cli"
        status, info = cli("import", config, LAB / "before", *args, "--out", folder)
        self.assertEqual((status, info["schedule"]["peak"]), (0, 3))
        self.assertEqual(cli("schedule", folder)[1]["limits"], read_json(CONFIG))
        invalid = self.root / "invalid.json"
        with patch("getpass.getpass", side_effect=AssertionError("must not prompt")):
            for value in (
                "null",
                "[]",
                '{"per_account":1,"per_account":2}',
                '{"sites":[]}',
            ):
                invalid.write_text(value, encoding="utf-8")
                self.assertEqual(
                    cli(
                        "collect",
                        config,
                        "--username",
                        "operator",
                        "--known-hosts",
                        config,
                        "--limits",
                        invalid,
                        "--out",
                        self.root / "never",
                    ),
                    (1, None),
                )
        self.assertFalse((self.root / "never").exists())

    def test_two_run_limited_lab(self):
        dest = self.root / "pair"
        info = build_lab(dest, site_limits=True, refresh=True)
        self.assertEqual(verify_lab(dest), info)
        self.assertEqual(summary(verify(dest / "before"))["processed"], 6)
        self.assertEqual(summary(verify(dest / "after"))["processed"], 2)


if __name__ == "__main__":
    unittest.main()
