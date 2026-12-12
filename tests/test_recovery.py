"""Crash recovery never connects. Continuation needs a new operator inventory."""

import io
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop
from relaymap.cli import main
from relaymap.connections import connections
from relaymap.engine import SSH, Files, Network, digest, encode, recover, run, verify
from relaymap.inventory import PAGING, inventory, read_json
from relaymap.jobs import job_status, preview
from relaymap.transport import SSHSession
from relaymap.vendor_api import APISession
from tests.test_evidence import LAB
from tests.test_transport import LocalShell
from tests.test_vendor_api import (
    PASSWORD,
    USER,
    encoded,
    loopback,
    make_cert,
    nx_reply,
    target,
)

ROOT = Path(__file__).resolve().parents[1]


class Cut(Files):
    def collect(self, device, limit, stop):
        for i, item in enumerate(super().collect(device, limit, stop)):
            if device.name == "floor-01" and i == 4:
                raise RuntimeError("simulated cut")
            yield item


class CrashTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out = self.root / "run"
        self.new = self.root / "recovered"
        self.finished = self.root / "continued"
        self.devices = inventory(read_json(LAB / "inventory.json"))
        self.floor = replace(self.devices[3], seed=True)

    def cut(self, devices):
        with self.assertRaisesRegex(RuntimeError, "simulated cut"):
            run(devices, Cut(LAB/"before"), self.out, workers=1)
        self.assertFalse((self.out/"snapshot.sha256").exists())

    def test_forced_child_exit_keeps_command_prefix_and_replays(self):
        # Terminate only this test's dedicated, offline subprocess. Its Python
        # finally blocks never run, as in a real application interruption.
        script = """
import os, sys
from pathlib import Path
from dataclasses import replace
from relaymap.inventory import inventory, read_json
from relaymap.engine import Files, run
folder = Path('examples/lab')
class Cut(Files):
    def collect(self, d, limit, stop):
        for index, pair in enumerate(super().collect(d, limit, stop)):
            if index == 4:
                os._exit(72)
            yield pair
dev = replace(inventory(read_json(folder/'inventory.json'))[3], seed=True)
run([dev], Cut(folder/'before'), Path(sys.argv[1]))
"""
        completed = subprocess.run([sys.executable, "-c", script, str(self.out)], cwd=ROOT,
                                   check=False, timeout=35, capture_output=True)
        self.assertEqual(completed.returncode, 72, completed.stderr.decode(errors="replace"))
        self.assertEqual(len(list((self.out/"raw").glob("*.bin"))), 4)
        self.assertFalse((self.out/"journal/0.json").exists())
        state = job_status(self.out)
        self.assertEqual(state["state"], "unsealed")
        self.assertEqual(state["devices"][0]["captured"], 4)
        self.assertEqual(state["receipts"], {"command_checkpoint": 1})
        with patch("socket.socket", side_effect=AssertionError("unexpected network")):
            snapshot = recover(self.out, self.new)
            self.assertEqual(snapshot, verify(self.new))
        d = snapshot["devices"][0]
        self.assertEqual(d["session"]["stage"], "interrupted")
        self.assertEqual([r["status"] for r in d["results"]], ["ok"]*4+["skipped"]*5)
        for r in d["results"][:4]:
            expected = (LAB / "before" / d["name"] / (r["dataset"]+".txt")).read_bytes()
            self.assertEqual(digest(expected), r["sha256"])
        self.assertEqual(job_status(self.new)["state"], "verified")
        self.assertEqual(job_status(self.out), state)

    def test_power_loss_during_next_checkpoint_does_not_destroy_previous_receipt(self):
        original = Path.replace
        checkpoints = []

        def fail(path, dest):
            if path.suffix == ".next":
                checkpoints.append(path)
                if len(checkpoints) == 3:
                    raise OSError("interrupted publish")
            return original(path, dest)

        with patch.object(Path, "replace", fail), self.assertRaisesRegex(OSError, "interrupted"):
            run([self.floor], Files(LAB/"before"), self.out)
        self.assertTrue((self.out/"journal/0.next").exists())
        record = recover(self.out, self.new)["devices"][0]
        self.assertEqual([r["status"] for r in record["results"][:3]], ["ok", "ok", "skipped"])
        self.assertEqual(len(list((self.new / "raw").iterdir())), 2)

    def test_pending_ssh_exchange_is_uncertain_and_setup_is_retained(self):
        device = replace(self.floor, host="127.0.0.1", disable_paging=True)
        keys = list(device.datasets[:2])
        setup = PAGING[device.platform]
        replies = {setup: b"", **{device.commands[k]: (LAB/"before"/device.name/(k+".txt")).read_bytes()
                                 for k in keys}}
        real_run = SSHSession.run

        def cut(session, cmd):
            body = real_run(session, cmd)
            if cmd == device.commands[keys[1]]:
                raise RuntimeError("simulated cut")
            return body

        with LocalShell(replies) as server:
            pins = self.root / "pins"
            server.write_pins(pins)
            source = SSH(server.username, server.password, pins, 4)
            with patch.object(SSHSession, "run", cut), self.assertRaises(RuntimeError):
                run([replace(device, port=server.port)], source, self.out)
            self.assertEqual(server.commands, list(replies))
        with patch("socket.socket", side_effect=AssertionError("unexpected network")):
            restored = recover(self.out, self.new)
            self.assertEqual(restored, verify(self.new))
        d = restored["devices"][0]
        self.assertEqual(d["session"]["setup"]["sha256"], digest(b""))
        self.assertEqual([r["delivery"] for r in d["results"][:3]], ["sent", "uncertain", "not_sent"])
        self.assertEqual(connections(restored)["devices"][0]["uncertain"], 1)
        self.assertTrue(connections(restored)["incomplete"])

    def test_lost_initial_session_does_not_invent_a_failed_login_or_attempt(self):
        with patch.object(SSHSession, "__enter__", side_effect=RuntimeError("simulated cut")), self.assertRaises(RuntimeError):
            run([self.floor], SSH("sim", "simulation", self.root/"pins", 1), self.out)
        restored = recover(self.out, self.new)
        self.assertEqual(restored, verify(self.new))
        summary = connections(restored)
        self.assertIsNone(summary["attempted"])
        self.assertIsNone(summary["authenticated"])
        self.assertEqual(summary["devices"][0]["sent"], 0)
        self.assertEqual(summary["outcomes"], {"interrupted": 1})

    def test_api_checkpoint_replays_request_and_envelope(self):
        server, ca = make_cert(self.root)
        raw = (LAB / "before/core-01/version.txt").read_text(encoding="utf-8")
        actual = APISession.run

        def stop(session, key):
            if key == "interfaces":
                raise RuntimeError("simulated cut")
            return actual(session, key)

        with loopback(server, lambda _: (200, "text/json", encoded(nx_reply(raw)))) as (port, requests):
            device = target(port, keys=("version", "interfaces"))
            with patch.object(APISession, "run", stop), self.assertRaises(RuntimeError):
                run([device], Network(USER, PASSWORD, None, 3, ca_file=ca), self.out)
            self.assertEqual(len(requests), 1)
        restored = recover(self.out, self.new)
        self.assertEqual(restored, verify(self.new))
        a, b = restored["devices"][0]["results"]
        self.assertEqual(a["status"], "ok")
        self.assertTrue(a["api"]["request_sha256"])
        self.assertTrue((self.new/"raw/0-version.json").exists())
        self.assertEqual(b["delivery"], "uncertain")
        for path in self.out.rglob("*"):
            if path.is_file():
                self.assertNotIn(PASSWORD.encode(), path.read_bytes())

    def test_reject_altered_checkpoint_and_substituted_plan(self):
        self.cut([self.floor])
        pending = self.out/"journal/0.progress"
        before = pending.read_bytes()
        tampered = read_json(pending)
        tampered["record"]["status"] = "complete"
        pending.write_bytes(encode(tampered))
        with self.assertRaisesRegex(ValueError, "checkpoint"):
            recover(self.out, self.new)
        self.assertEqual(job_status(self.out)["receipts"], {"receipt_unreadable": 1})
        pending.write_bytes(before)
        plan = read_json(self.out/"plan.json")
        plan["id"] = "e"*32
        (self.out/"plan.json").write_bytes(encode(plan))
        with self.assertRaisesRegex(ValueError, "checkpoint"):
            recover(self.out, self.new)
        self.assertFalse(self.new.exists())

    def test_resume_retains_only_complete_transactions_and_rechecks_discovery(self):
        self.cut(self.devices)
        restored = recover(self.out, self.new)
        self.assertEqual(restored, verify(self.new))
        sha = digest(encode(restored))
        old_manifest = (self.new/"snapshot.json").read_bytes()
        todo = preview(self.devices, self.new, expected=sha)
        self.assertEqual(todo["devices"][0]["action"], "retain_device")
        self.assertEqual(todo["devices"][0]["commands"], {})
        interrupted = [d["name"] for d in restored["devices"] if d["session"]["error"] == "interrupted"]
        seen = []

        class Watch(Files):
            def collect(self, device, limit, stop):
                seen.append(device.name)
                yield from super().collect(device, limit, stop)

        final = run(self.devices, Watch(LAB/"before"), self.finished, workers=1, resume=self.new, expected=sha)
        self.assertEqual(seen, interrupted)
        self.assertNotIn("core-01", seen)
        self.assertTrue(all(d["status"] == "complete" for d in final["devices"]))
        self.assertEqual(final, verify(self.finished))
        self.assertEqual(final["devices"][0], restored["devices"][0])
        self.assertEqual(final["continuation"]["parent_sha256"], sha)
        self.assertEqual((self.new/"snapshot.json").read_bytes(), old_manifest)
        self.assertIn(b"Continued collection", (self.finished/"report.html").read_bytes())
        self.assertFalse(list((self.finished/"journal").glob("*.progress")))

    def test_resume_never_automatically_retries_a_completed_failure(self):
        # A missing dataset is a final file-collection gap, separate from interruption.
        a, b = replace(self.devices[5], seed=True), self.floor
        with self.assertRaises(RuntimeError):
            run([a,b], Cut(LAB / "after"), self.out, workers=1)
        prior = recover(self.out, self.new)
        self.assertEqual(prior["devices"][0]["status"], "partial")
        result = run([a,b], Files(LAB / "before"), self.finished, resume=self.new)
        self.assertEqual(result["devices"][0], prior["devices"][0])
        self.assertEqual(result["devices"][1]["status"], "complete")
        self.assertEqual(verify(self.finished), result)

    def test_resume_refuses_changed_plan_source_digest_and_limit_before_network(self):
        self.cut([self.floor])
        recover(self.out, self.new)
        with patch("socket.socket", side_effect=AssertionError("unexpected network")):
            for devices, src, options in [
                ([replace(self.floor, port=2222)], Files(LAB/"before"), {}),
                ([replace(self.floor, datasets=("version",))], Files(LAB/"before"), {}),
                ([self.floor], SSH("lab", "simulation", self.root/"pins", 3), {}),
                ([self.floor], Files(LAB/"before"), {"expected":"0"*64}),
                ([self.floor], Files(LAB/"before"), {"limit":100}),
            ]:
                with self.subTest(options=options), self.assertRaises(ValueError):
                    run(devices, src, self.finished, resume=self.new, **options)
        self.assertFalse(self.finished.exists())

    def test_status_and_continue_cli(self):
        self.cut([self.floor])
        config = self.root / "input.json"
        config.write_bytes(encode({"devices": [self.floor.record()]}))
        with (patch("socket.socket", side_effect=AssertionError("network")),
              redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO())):
            self.assertEqual(main(["status", str(self.out)]), 2)
            self.assertEqual(json.loads(stdout.getvalue())["devices"][0]["parsed"], 4)
            self.assertEqual(main(["recover", str(self.out), "--out", str(self.new)]), 2)
            self.assertEqual(main(["plan", str(config), "--continue-from", str(self.new)]), 0)
            self.assertEqual(main(["import",str(config),str(LAB/"before"),"--out",str(self.finished),
                                   "--continue-from", str(self.new)]), 0)
            self.assertEqual(main(["status",str(self.finished)]), 0)

    def test_desktop_recovery_and_file_continuation_offline(self):
        self.cut(self.devices)
        events, stop = queue.Queue(), threading.Event()
        with patch("socket.socket", side_effect=AssertionError("unexpected connection")):
            request = (desktop.RECOVER, self.out, "", self.root, "", "")
            desktop.worker(events, stop, request=request)
            outcome, data = list(events.queue)[-1]
            self.assertEqual(outcome, "verified")
            recovered = data[0]
            request = (desktop.RAW, LAB/"inventory.json", LAB/"before", self.root, "", recovered)
            reviewed = desktop.prepare(*request)
            text = desktop.preview(reviewed)
            self.assertIn("Retain previous transaction. No new session.", text)
            self.assertIn("Recovery SHA-256", text)
            self.assertIn(0, reviewed.retained)
            desktop.worker(events, stop, request=request)
            outcome, data = list(events.queue)[-1]
            self.assertEqual((outcome, data[1:]), ("verified", (51, 51)))
            result = verify(data[0])
            self.assertEqual(result["continuation"]["parent_sha256"], reviewed.anchor)
            self.assertEqual(connections(result)["outcomes"]["retained"], len(reviewed.retained))

    def test_failed_continuation_approval_rechecks_parent_after_review(self):
        self.cut([self.floor])
        recover(self.out, self.new)
        original = digest(encode(verify(self.new)))
        path = self.new/"raw/0-version.bin"
        path.write_bytes(path.read_bytes()+b"\n")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            run([self.floor], Files(LAB/"before"), self.finished, expected=original, resume=self.new)
        self.assertFalse(self.finished.exists())

    def test_rejected_checkpoint_does_not_read_external_hardlinks(self):
        self.cut([self.floor])
        os.link(self.out / "journal/0.progress", self.root / "linked")
        with self.assertRaises(ValueError):
            recover(self.out, self.new)
        self.assertFalse(self.new.exists())

    def test_stop_event_cancels_backlog_without_starting_other_sessions(self):
        event, calls = threading.Event(), []

        class Cancelling(Files):
            def collect(self, device, limit, stop):
                calls.append(device.host)
                for i, result in enumerate(super().collect(device, limit, stop)):
                    if i == 2:
                        stop.set()
                    yield result

        with self.assertRaises(InterruptedError):
            run([replace(d, seed=True) for d in self.devices], Cancelling(LAB/"before"), self.out,
                stop=event, workers=1)
        self.assertEqual(len(calls), 1)
        self.assertEqual(job_status(self.out)["devices"][0]["parsed"], 2)
