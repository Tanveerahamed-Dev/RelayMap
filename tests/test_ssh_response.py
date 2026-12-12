"""Check local response timers and observations, with loopback SSH only."""

import io
import json
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from relaymap import ssh_response
from relaymap.cli import main
from relaymap.engine import SSH, Files, encode, run, verify
from relaymap.inventory import Device
from relaymap.transport import SSHSession
from tests.ssh_samples import (
    ORIGINAL,
    PROFILE,
    SOURCE,
    SPLIT,
    VERSION,
    pause_inside,
    sample,
)
from tests.test_transport import LOCAL, PROMPT, LocalShell


def cli(*args, status=0):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stderr(err), redirect_stdout(out):
        result = main([str(a) for a in args])
    if result != status:
        raise AssertionError((result, status, err.getvalue()))
    return json.loads(out.getvalue()) if status != 1 else err.getvalue()


class ResponseInputs(unittest.TestCase):
    def test_limits_are_strict_separate_and_round_trip(self):
        policy = ssh_response.limits(4, seconds=12, idle=1300, quiet=620)
        self.assertEqual(
            policy.record(), {"total_ms": 12000, "quiet_ms": 620, "idle_ms": 1300}
        )
        self.assertEqual(ssh_response.load(policy.record()), policy)
        self.assertEqual(
            ssh_response.limits(20).record(),
            {"total_ms": 20000, "quiet_ms": 500, "idle_ms": None},
        )
        for invalid in (
            {"seconds": 0},
            {"seconds": True},
            {"seconds": 10801},
            {"quiet": 99},
            {"quiet": 5001},
            {"quiet": False},
            {"quiet": 1000, "seconds": 1},
            {"idle": 330},
            {"idle": 6000},
            {"idle": 500.0},
            {"idle": True},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                ssh_response.limits(5, **invalid)
        for invalid in (True, None, "", float("nan"), float("inf"), -1):
            with self.assertRaises(ValueError):
                ssh_response.limits(invalid)
        for invalid in ({}, None, [], {**policy.record(), "exec": "unknown"}):
            with self.assertRaises(ValueError):
                ssh_response.load(invalid)

    def test_selection_and_preflight_do_not_guess_ssh_for_files_or_only_https(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch("socket.socket", side_effect=AssertionError("local only")),
        ):
            fleet = SOURCE.parent.parent / "inventory.json"
            flags = (
                "--ssh-response-seconds",
                65,
                "--ssh-idle-ms",
                2500,
                "--ssh-quiet-ms",
                650,
            )
            plan = cli("plan", fleet, *flags)
            self.assertEqual(plan["ssh_response"]["total_ms"], 65000)
            review = cli("preflight", fleet, *flags, status=2)
            self.assertEqual(review["ssh_response"], plan["ssh_response"])
            cli(
                "import",
                fleet,
                SOURCE.parent,
                "--out",
                Path(root) / "rejected",
                *flags,
                status=1,
            )
            self.assertFalse((Path(root) / "rejected").exists())
            config = Path(root) / "https.json"
            config.write_bytes(
                encode(
                    {
                        "devices": [
                            Device(
                                "only",
                                "192.0.2.5",
                                "arista_eos",
                                ("version",),
                                port=443,
                                transport="eapi",
                            ).record()
                        ]
                    }
                )
            )
            cli("plan", config, *flags, status=1)
            with patch(
                "relaymap.cli.getpass.getpass", side_effect=AssertionError("no prompt")
            ):
                cli(
                    "collect",
                    fleet,
                    "--ssh-idle-ms",
                    400,
                    "--out",
                    Path(root) / "refused",
                    status=1,
                )

    def test_no_invented_statistics_for_file_import(self):
        with tempfile.TemporaryDirectory() as root:
            device = Device("floor-01", "192.0.2.11", PROFILE, ("version",))
            data = run([device], Files(SOURCE.parent), Path(root) / "plain")
            self.assertNotIn("ssh_response", data["settings"])
            self.assertNotIn("ssh_read", data["devices"][0]["results"][0])
            with self.assertRaisesRegex(ValueError, "no SSH"):
                ssh_response.report(data)


class SSHStreams(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pins = self.root / "pins"

    def drive(
        self, callback, *, quiet=500, idle=850, timeout=2, echo=True, limit=65536
    ):
        stop = threading.Event()

        def serve(channel):
            callback(channel, stop)

        with LocalShell({VERSION: serve}, echo=echo) as server:
            server.write_pins(self.pins)
            policy = ssh_response.limits(8, seconds=timeout, quiet=quiet, idle=idle)
            host = Device("test", LOCAL, PROFILE, ("version", "arp"), server.port)
            try:
                result = run(
                    [host],
                    SSH(
                        server.username,
                        server.password,
                        self.pins,
                        6,
                        ssh_policy=policy,
                    ),
                    self.root / "test",
                    limit=limit,
                )
            finally:
                stop.set()
            self.assertEqual(server.commands, [VERSION])
        self.assertEqual(result, verify(self.root / "test"))
        return result["devices"][0]["results"]

    def test_default_preserves_literal_prompt_like_line_and_continuation(self):
        with LocalShell({VERSION: pause_inside}) as server:
            server.write_pins(self.pins)
            with SSHSession(
                LOCAL,
                server.port,
                server.username,
                server.password,
                self.pins,
                5,
                65536,
                routing_profile=PROFILE,
            ) as conn:
                body = conn.run(VERSION)
                self.assertEqual(body, SPLIT)
                self.assertTrue(conn.last_read["received"] > len(body))
                self.assertEqual(conn.last_read["resumed"], 1)
                self.assertEqual(conn.last_read["limits"]["quiet_ms"], 500)
                self.assertGreater(conn.last_read["longest_gap_us"], 160000)

    def test_idle_before_first_byte_has_zero_chunks_and_no_unsent_work(self):
        first, other = self.drive(lambda _channel, stop: stop.wait(4), echo=False)
        self.assertEqual(first["error"], "ssh_idle_timeout")
        self.assertEqual(first["ssh_read"]["chunks"], 0)
        self.assertEqual(first["ssh_read"]["received"], 0)
        self.assertIsNone(first["ssh_read"]["first_us"])
        self.assertIsNone(first["sha256"])
        self.assertEqual(other["delivery"], "not_sent")
        self.assertNotIn("ssh_read", other)
        self.assertFalse(list((self.root / "test/raw").iterdir()))

    def test_waiting_for_final_quiet_time_must_fit_inside_total_budget(self):
        def late(channel, stop):
            stop.wait(0.75)
            channel.sendall(ORIGINAL + PROMPT)
            stop.wait(3)

        row, _ = self.drive(late, timeout=1, idle=None)
        self.assertEqual(row["error"], "timeout")
        self.assertIsNone(row["sha256"])

    def test_data_progress_restarts_idle_but_never_the_total_timer(self):
        snap = sample(self.root / "continuous", "deadline")
        last = snap["devices"][0]["results"][2]
        self.assertGreater(last["ssh_read"]["chunks"], 3)
        self.assertEqual(last["delivery"], "sent")
        self.assertIsNone(last["sha256"])
        self.assertEqual(last["rows"], [])
        self.assertNotIn("processing", last)
        self.assertLess(last["elapsed_ms"], 4500)

    def test_clock_continues_when_streaming_slower_than_its_first_idle_budget(self):
        def slow(channel):
            for start in range(0, len(ORIGINAL), 65):
                time.sleep(0.16)
                channel.sendall(ORIGINAL[start : start + 65])
            channel.sendall(PROMPT)

        with LocalShell({VERSION: slow}) as server:
            server.write_pins(self.pins)
            policy = ssh_response.limits(1, seconds=4, idle=650, quiet=400)
            host = Device("slow", LOCAL, PROFILE, ("version",), server.port)
            result = run(
                [host],
                SSH(
                    server.username,
                    server.password,
                    self.pins,
                    1,
                    login_timeout=6,
                    ssh_policy=policy,
                ),
                self.root / "live",
            )
            self.assertEqual(result["devices"][0]["status"], "complete")
            self.assertEqual(result["settings"]["ssh_login_seconds"], 6)
            self.assertEqual(result["settings"]["exchange_seconds"], 1)
            row = result["devices"][0]["results"][0]
            self.assertGreater(row["elapsed_ms"], 1000)
            self.assertGreater(row["ssh_read"]["chunks"], 3)
            self.assertEqual(
                (self.root / "live/raw/0-version.bin").read_bytes(), ORIGINAL
            )

    def test_password_reflection_stores_neither_body_nor_counts(self):
        def reflect(channel, stop):
            channel.sendall(LocalShell.password.encode() + b"\r\n" + PROMPT)
            stop.wait(4)

        first, _ = self.drive(reflect)
        self.assertEqual(first["error"], "credential_reflected")
        self.assertNotIn("ssh_read", first)
        self.assertFalse(list((self.root / "test/raw").iterdir()))
        self.assertNotIn(
            LocalShell.password, (self.root / "test/snapshot.json").read_text()
        )

    def test_body_limit_and_pager_still_stop_the_stream(self):
        for name, value, reason in (
            ("pager", b"--More--", "pager"),
            ("overflow", b"x" * 1000, "output_limit"),
        ):
            with self.subTest(reason=reason), LocalShell({VERSION: value}) as server:
                server.write_pins(self.pins)
                host = Device("test", LOCAL, PROFILE, ("version", "arp"), server.port)
                result = run(
                    [host],
                    SSH(server.username, server.password, self.pins, 5),
                    self.root / name,
                    limit=256,
                )
                self.assertEqual(server.commands, [VERSION])
                self.assertEqual(result, verify(self.root / name))
                self.assertEqual(result["devices"][0]["results"][0]["error"], reason)
                self.assertFalse(list((self.root / name / "raw").iterdir()))
