"""End-to-end IOS and IOS XE checks. Simulated inputs and loopback only."""

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import history, ios_health, report, source_plan
from relaymap.analysis import compare
from relaymap.catalog import COMMANDS, DEFAULT_DATASETS, parse, profile_commands
from relaymap.changes import changes
from relaymap.checks import columns
from relaymap.engine import SSH, Files, _validate_plan, encode, run, verify
from relaymap.inventory import inventory, read_json
from relaymap.jobs import inspect_result
from tests.test_ios_health import CLOCK, SAMPLES
from tests.test_transport import LOCAL, LocalShell

BASE = {
    "name": "example",
    "platform": ios_health.PROFILE,
    "host": "192.0.2.5",
    "datasets": ["memory", "clock", "ntp"],
}


def inputs():
    return {k: ("\n".join(v) + "\n").encode() for k, v in SAMPLES.items()}


def device(**options):
    return inventory({"devices": [{**BASE, **options}]})[0]


class Local(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def snapshot(self, name, **changes):
        out, captures = self.base / name, self.base / ("source-" + name)
        folder = captures / BASE["name"]
        folder.mkdir(parents=True)
        for key, content in {**inputs(), **changes}.items():
            (folder / (key + ".txt")).write_bytes(content)
        result = run([device()], Files(captures), out)
        self.assertEqual(verify(out), result)
        return out, result

    def test_explicit_selection_only(self):
        platform = ios_health.PROFILE
        self.assertEqual(device().commands, ios_health.COMMANDS)
        for key in ios_health.COMMANDS:
            self.assertNotIn(key, COMMANDS[platform])
            self.assertNotIn(key, DEFAULT_DATASETS[platform])
            self.assertIn(key, profile_commands(platform))
            self.assertEqual(columns(platform, key), ios_health.COLUMNS[key])
            self.assertEqual(
                source_plan.selection(platform, key), "native/cisco_ios/" + key
            )
        self.assertTrue(
            set(device(datasets=["version"]).commands).isdisjoint(ios_health.COMMANDS)
        )
        for forbidden in (
            {"transport": "nxapi"},
            {"transport": "eapi"},
            {"platform": "auto"},
        ):
            with self.assertRaises(ValueError):
                device(**forbidden)

    def test_line_endings_are_consumed_once(self):
        for key, body in inputs().items():
            ordinary = parse(ios_health.PROFILE, key, body)
            for valid in (b"\r\n", b"\r\r\n"):
                self.assertEqual(
                    parse(ios_health.PROFILE, key, body.replace(b"\n", valid)), ordinary
                )
            for invalid in (b"\r", b"\r\r\r\n", b"\r\r\r\r\n"):
                with self.assertRaisesRegex(ValueError, "unsupported_control"):
                    parse(ios_health.PROFILE, key, body.replace(b"\n", invalid))

    def test_raw_and_paged_context(self):
        path, result = self.snapshot("capture")
        rows = result["devices"][0]["results"]
        self.assertEqual([len(r["rows"]) for r in rows], [3, 1, 2])
        self.assertEqual(rows[1]["health_context"][0]["state"], "asterisk")
        for r in rows:
            self.assertEqual(len(r["rows"]), len(r["health_context"]))
            self.assertEqual(
                r["rows"],
                parse(ios_health.PROFILE, r["dataset"], inputs()[r["dataset"]]),
            )
        last = inspect_result(path, BASE["name"], "ntp", offset=1, limit=1)
        self.assertEqual(last["total"], 2)
        self.assertEqual(last["health_context"], [rows[-1]["health_context"][1]])
        self.assertIn("iosHealthEvidence", report.render(result))

    def test_markers_do_not_disappear_in_history_or_comparison(self):
        _, first = self.snapshot("a")
        _, second = self.snapshot("b", clock=("." + CLOCK + "\n").encode())
        a, b = [t["devices"][0]["results"][1] for t in (first, second)]
        self.assertEqual(a["rows"], b["rows"])
        self.assertNotEqual(history._table(a), history._table(b))
        (difference,) = compare(first, second)["changed"]
        self.assertEqual(difference["health_context_changes"], 1)
        self.assertFalse(difference["added"] or difference["removed"])
        self.assertEqual(
            changes(first, second)["summary"], {"unchanged": 2, "rows_changed": 1}
        )
        self.assertIn("iosHealthChange", report.workspace(second, first))

    def test_invalid_clock_does_not_suppress_next_table(self):
        _, result = self.snapshot("clock", clock=inputs()["clock"] * 2)
        memory, clock, peers = result["devices"][0]["results"]
        self.assertEqual(
            [v["status"] for v in (memory, clock, peers)], ["ok", "failed", "ok"]
        )
        self.assertNotIn("health_context", clock)
        self.assertEqual(clock["error"], "ambiguous_output")

    def test_old_plan_and_edited_context_rejected(self):
        path, _ = self.snapshot("source")
        plan = read_json(path / "plan.json")
        plan["versions"]["relaymap"] = "0.36.0"
        with self.assertRaisesRegex(ValueError, "compatible collector"):
            _validate_plan(plan)
        record = next(
            p
            for p in (path / "journal").glob("*.json")
            if b"health_context" in p.read_bytes()
        )
        old = record.read_bytes()
        for kind in ("remove", "wrong", "type"):
            data = json.loads(old)

            def edit(v, kind=kind):
                if isinstance(v, list):
                    for element in v:
                        edit(element)
                if isinstance(v, dict):
                    if v.get("dataset") == "memory" and "health_context" in v:
                        if kind == "remove":
                            del v["health_context"]
                        elif kind == "wrong":
                            v["health_context"][0]["state"] = "additional_pool"
                        else:
                            v["health_context"][0]["tracekey_present"] = 0
                    else:
                        for child in v.values():
                            edit(child)

            edit(data)
            changed = encode(data)
            self.assertNotEqual(changed, old)
            record.write_bytes(changed)
            try:
                with self.assertRaises(ValueError):
                    verify(path)
            finally:
                record.write_bytes(old)
        verify(path)


class Wire(unittest.TestCase):
    def test_exact_order_and_replay_while_disconnected(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for kind in ("complete", "clipped"):
            data = inputs()
            if kind == "clipped":
                data["memory"] = data["memory"].split(b"\n")[0] + b"\n"
            values = {ios_health.COMMANDS[k]: b for k, b in data.items()}
            pins, out = folder / ("keys-" + kind), folder / kind
            with LocalShell(values) as peer:
                peer.write_pins(pins)
                target = replace(device(), host=LOCAL, port=peer.port)
                result = run([target], SSH(peer.username, peer.password, pins, 10), out)
                self.assertEqual(peer.commands, list(ios_health.COMMANDS.values()))
            with patch("socket.socket", side_effect=AssertionError("offline")):
                self.assertEqual(result, verify(out))
            records = result["devices"][0]["results"]
            self.assertEqual(
                records[0]["status"], "ok" if kind == "complete" else "failed"
            )
            self.assertEqual([t["status"] for t in records[1:]], ["ok", "ok"])
            self.assertEqual([t["delivery"] for t in records], ["sent"] * 3)
            for key, expected in data.items():
                body = (out / "raw" / ("0-" + key + ".bin")).read_bytes()
                self.assertEqual(body.rstrip(b"\r\n"), expected.rstrip(b"\r\n"))
