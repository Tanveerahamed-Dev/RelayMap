"""Live-policy selection, custody checks and the hidden native SSH dialog."""

import copy
import gc
import json
import queue
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop, ssh_dialog, ssh_response, timings
from relaymap.engine import SSH, encode, run, verify
from relaymap.inventory import Device
from tests.ssh_samples import ORIGINAL, PROFILE, SOURCE, VERSION, sample
from tests.test_ssh_response import cli
from tests.test_transport import LOCAL, LocalShell


class ResponseRecords(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = tempfile.TemporaryDirectory()
        cls.addClassCleanup(root.cleanup)
        cls.directory = Path(root.name) / "stalled"
        cls.record = sample(cls.directory, "idle")

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_snapshot_and_command_summaries_measure_only_ssh_data(self):
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            digest = (self.directory / "snapshot.sha256").read_text().strip()
            report = cli(
                "ssh-reads",
                self.directory,
                "--expected",
                digest,
                "--device",
                "loopback",
                status=2,
            )
            self.assertEqual(report, ssh_response.report(self.record))
            self.assertEqual(report["resumed_after_prompt"], 1)
            commands = timings.summarize(self.record)["commands"]
            self.assertEqual(commands[0]["ssh_read"], report["commands"][0]["read"])
            self.assertNotIn("ssh_read", commands[-1])
            self.assertIsNone(report["commands"][2]["sha256"])
            self.assertIsNone(report["commands"][2]["body_bytes"])
            self.assertEqual(report["commands"][3]["delivery"], "not_sent")
            self.assertEqual(
                cli("replay", self.directory, status=2)["ssh_reads"]["measured"], 3
            )
            cli("ssh-reads", self.directory, "--expected", "0" * 64, status=1)
            cli("ssh-reads", self.directory, "--device", "missing", status=1)
            events = queue.Queue()
            desktop.worker(events, threading.Event(), existing=self.directory)
            self.assertIn(("ssh_attention", 1), list(events.queue))

    def test_invalid_telemetry_is_rejected_before_comparison_to_snapshot(self):
        journal = self.directory / "journal/0.json"
        original = journal.read_bytes()
        try:
            for k, v in (
                ("received", 0),
                ("received", 10**9),
                ("chunks", 0),
                ("resumed", 999),
                ("first_us", -1),
                ("first_us", True),
                ("longest_gap_us", 99_000_000),
                ("new", 1),
            ):
                data = json.loads(original)
                data["results"][0]["ssh_read"][k] = v
                journal.write_bytes(encode(data))
                with (
                    self.subTest(key=k),
                    self.assertRaisesRegex(ValueError, "inconsistent SSH"),
                ):
                    verify(self.directory)
            for index in (0, 2):
                data = json.loads(original)
                del data["results"][index]["ssh_read"]
                journal.write_bytes(encode(data))
                with self.assertRaisesRegex(ValueError, "session journal"):
                    verify(self.directory)
            data = json.loads(original)
            data["results"][3]["ssh_read"] = data["results"][0]["ssh_read"]
            journal.write_bytes(encode(data))
            with self.assertRaisesRegex(ValueError, "session journal"):
                verify(self.directory)
        finally:
            journal.write_bytes(original)
        self.assertEqual(verify(self.directory), self.record)

    def test_plan_and_row_limits_are_independently_bound(self):
        plan = self.directory / "plan.json"
        original = plan.read_bytes()
        try:
            for key, value in (("quiet_ms", 400), ("idle_ms", 900), ("total_ms", 2100)):
                data = json.loads(original)
                data["settings"]["ssh_response"][key] = value
                plan.write_bytes(encode(data))
                with self.assertRaisesRegex(ValueError, "inconsistent SSH"):
                    verify(self.directory)
            data = json.loads(original)
            del data["settings"]["ssh_response"]
            plan.write_bytes(encode(data))
            with self.assertRaisesRegex(ValueError, "invalid SSH response policy"):
                verify(self.directory)
        finally:
            plan.write_bytes(original)
        self.assertEqual(verify(self.directory), self.record)

    def test_recovery_and_carried_records_do_not_inflate_current_totals(self):
        for meta, basis in (
            ({"source": "recovery"}, "recovery"),
            (
                {
                    "continuation": {
                        "parent_id": "1" * 32,
                        "parent_sha256": "1" * 64,
                        "retained": {"0": "1" * 64},
                    }
                },
                "continued",
            ),
        ):
            old = copy.deepcopy(self.record)
            old.update(meta)
            result = ssh_response.report(old)
            self.assertEqual(
                (result["measured"], result["earlier_or_recovered"]), (0, 4)
            )
            self.assertIsNone(result["received"])
            self.assertEqual({r["basis"] for r in result["commands"]}, {basis})
            self.assertEqual(result["commands"][0]["read"]["resumed"], 1)

    def test_cli_collect_one_live_read_preserves_settings(self):
        with LocalShell({VERSION: ORIGINAL}) as shell:
            pins = self.root / "trusted"
            shell.write_pins(pins)
            config = self.root / "choice.json"
            target = Device("lab", LOCAL, PROFILE, ("version",), shell.port)
            config.write_bytes(encode({"devices": [target.record()]}))
            folder = self.root / "capture"
            with patch("relaymap.cli.getpass.getpass", return_value=shell.password):
                result = cli(
                    "collect",
                    config,
                    "--username",
                    shell.username,
                    "--known-hosts",
                    pins,
                    "--out",
                    folder,
                    "--ssh-quiet-ms",
                    220,
                    "--ssh-idle-ms",
                    1400,
                    "--ssh-response-seconds",
                    5,
                    "--login-timeout",
                    4,
                )
            self.assertEqual(shell.commands, [VERSION])
        self.assertEqual(result["ssh_reads"]["measured"], 1)
        self.assertEqual(
            cli("ssh-reads", folder)["policy"],
            {"total_ms": 5000, "quiet_ms": 220, "idle_ms": 1400},
        )
        self.assertEqual(verify(folder)["settings"]["ssh_login_seconds"], 4)

    def test_new_and_retained_responses_keep_distinct_original_limits(self):
        from relaymap.refresh import assert_lineage
        from tests.test_account_wire import HOST2
        from tests.test_refresh_wire import RepeatShell

        start = self.root / "start"
        after = self.root / "after"
        a, b = self.root / "one", self.root / "two"
        with LocalShell({VERSION: ORIGINAL}) as first:
            first.write_pins(a)
            with patch("tests.test_transport.LOCAL", HOST2):
                second = RepeatShell({VERSION: ORIGINAL})
                second.listener.settimeout(15)
                second.write_pins(b)
            a.write_bytes(a.read_bytes() + b.read_bytes())
            devices = [
                Device("first", LOCAL, PROFILE, ("version",), first.port),
                Device("second", HOST2, PROFILE, ("version",), second.port),
            ]
            with second:
                old = run(
                    devices,
                    SSH(
                        first.username,
                        first.password,
                        a,
                        6,
                        ssh_policy=ssh_response.limits(6, quiet=350),
                    ),
                    start,
                )
                new = run(
                    devices,
                    SSH(
                        first.username,
                        first.password,
                        b,
                        6,
                        ssh_policy=ssh_response.limits(6, quiet=620, idle=2000),
                    ),
                    after,
                    refresh=start,
                    selected=["second"],
                )
                self.assertEqual(first.commands, [VERSION])
                self.assertEqual(second.commands, [VERSION, VERSION])
        self.assertEqual(verify(after), new)
        self.assertEqual(assert_lineage(old, new)["retained_verified"], 1)
        view = ssh_response.report(new)
        self.assertEqual((view["measured"], view["earlier_or_recovered"]), (1, 1))
        self.assertEqual(
            [r["basis"] for r in view["commands"]], ["retained", "selected"]
        )
        self.assertEqual(
            [r["read"]["limits"]["quiet_ms"] for r in view["commands"]], [350, 620]
        )
        self.assertEqual(view["received"], view["commands"][1]["read"]["received"])


@unittest.skipUnless(desktop.tk, "Tk unavailable")
class PolicyWindow(unittest.TestCase):
    def setUp(self):
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("no connections"))
        )
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = desktop.tk.Tk()
        self.root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(self.root.destroy)

    def test_form_grace_interval_and_invalid_timings(self):
        def act(win, *_):
            win.withdraw()
            self.assertEqual(win.quiet.get(), "500")
            win.idle.set("100")
            self.assertFalse(win.validate())
            win.quiet.set("none")
            self.assertFalse(win.validate())
            win.seconds.set("66")
            win.idle.set("1500")
            win.quiet.set("700")
            win.ok()

        with (
            patch.object(
                desktop.simpledialog.Dialog, "wait_visibility", lambda *_: None
            ),
            patch.object(desktop.simpledialog.Dialog, "grab_set", lambda *_: None),
            patch.object(desktop.simpledialog.Dialog, "wait_window", act),
        ):
            selected = ssh_dialog.choose(self.root)
        self.assertEqual(
            selected, ssh_response.limits(20, seconds=66, idle=1500, quiet=700)
        )

    def test_live_review_carries_exact_limits_only_to_ssh(self):
        app = desktop.Desktop(self.root)
        app.select(desktop.LIVE)
        self.assertTrue(app.ssh_button.grid_info())
        settings = ssh_response.limits(20, seconds=100, quiet=700, idle=2000)
        with patch("relaymap.ssh_dialog.choose", return_value=settings):
            app.ssh_button.invoke()
        pins = self.folder / "pins"
        pins.write_text("# no connection during review\n")
        app.values["out"].set(str(self.folder))
        app.values[desktop.LIVE].set(str(pins))
        app.values["inventory"].set(str(SOURCE.parent.parent / "inventory.json"))
        with patch.object(app, "launch") as start:
            app.start()
        self.assertTrue(app.ssh_button.instate(["disabled"]))
        selected = desktop.prepare(*start.call_args.kwargs["request"])
        self.assertEqual(selected.ssh_policy, settings)
        self.assertIn("total 100000 ms", desktop.preview(selected))
        self.assertIn("silence 2000 ms", desktop.preview(selected))
        self.assertIn("prompt wait 700 ms", desktop.preview(selected))
        app.finish("done")
        with patch("relaymap.ssh_dialog.choose", return_value=ssh_response.limits(20)):
            app.ssh_button.invoke()
        self.assertIsNone(app.ssh_policy)
        app.select(desktop.RAW)
        self.assertFalse(app.ssh_button.grid_info())
