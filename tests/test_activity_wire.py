"""Live progress with ephemeral loopback servers. Approved public requests only."""

import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import patch

from relaymap import (
    activity,
    catalyst_capture,
    catalyst_contract,
    manager_capture,
    meraki_capture,
)
from relaymap.catalyst_input import Center
from relaymap.engine import SSH, Network, run, verify
from relaymap.inventory import Device
from relaymap.jobs import job_status
from relaymap.manager_input import Manager
from relaymap.meraki_contract import DEVICES
from relaymap.meraki_input import Dashboard
from relaymap.transport import SSHSession
from relaymap.vendor_api import tls_context
from tests import catalyst_samples as center
from tests import manager_samples as manager
from tests import test_meraki_https as dashboard
from tests.ssh_samples import ORIGINAL, PROFILE, VERSION
from tests.test_route_limits_wire import SPINE, nx_answer, replies
from tests.test_transport import LOCAL, PROMPT, LocalShell
from tests.test_vendor_api import PASSWORD, USER, loopback, make_cert


class ActivityLoopback(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.out = self.path / "result"
        self.board = activity.Board()

    def check(self, expected, forbidden=()):
        before = self.board.frame()
        self.assertEqual(before.phase, "sealed")
        self.assertFalse(before.degraded)
        with activity.observe(self.board):
            self.assertEqual(verify(self.out), expected)
        self.assertEqual(self.board.frame(), before)
        data = json.dumps(asdict(before))
        for value in (
            LOCAL,
            "private-target",
            "networkId",
            "system_ip",
            "/dataservice",
            "/api/v1",
            *forbidden,
        ):
            self.assertNotIn(value, data)
        for e in before.recent:
            if e.stage in activity.PENDING:
                self.assertIsNone(e.delivery)
        return before

    def test_hold_one_reviewed_ssh_reply_while_the_display_reads(self):
        pending, release = threading.Event(), threading.Event()

        def hold(channel):
            pending.set()
            if not release.wait(6):
                raise AssertionError("reader didn't release simulated response")
            channel.sendall(ORIGINAL + b"\r\n" + PROMPT)

        with (
            LocalShell({VERSION: hold}) as server,
            ThreadPoolExecutor(max_workers=1) as executor,
        ):
            pins = self.path / "pins"
            server.write_pins(pins)
            device = Device("private-target", LOCAL, PROFILE, ("version",), server.port)
            source = SSH(server.username, server.password, pins, 10)
            job = executor.submit(
                activity.run_with, self.board, run, [device], source, self.out
            )
            try:
                self.assertTrue(pending.wait(8))
                first = self.board.frame()
                self.assertEqual(first.phase, "collecting")
                self.assertEqual(first.rows[0].stage, "command_pending")
                self.assertEqual(first.rows[0].operation, "version")
                self.assertEqual(
                    (
                        first.totals()["accepted"],
                        first.totals()["stored"],
                        first.totals()["pending"],
                    ),
                    (0, 0, 1),
                )
                self.assertIsNone(first.rows[0].delivery)
                self.assertEqual(job_status(self.out)["state"], "unsealed")
                for _ in range(64):
                    self.assertEqual(self.board.frame().sequence, first.sequence)
                self.assertFalse((self.out / "snapshot.sha256").exists())
            finally:
                release.set()
            snap = job.result(10)
            self.assertEqual(server.commands, [VERSION])
            self.assertEqual(server.auth_attempts, ["password"])
        view = self.check(snap, (server.password, server.username, VERSION))
        self.assertEqual(view.totals()["accepted"], 1)
        self.assertEqual(
            [e.stage for e in view.recent],
            [
                "begin",
                "queued",
                "starting",
                "opening",
                "command_pending",
                "processing",
                "parsed",
                "closing",
                "complete",
                "sealed",
            ],
        )
        completion = next(e for e in view.recent if e.stage == "parsed")
        self.assertEqual(completion.delivery, "sent")
        self.assertTrue((self.out / "journal" / "0.json").is_file())

    def test_failure_during_session_setup_leaves_no_pending_approval(self):
        from relaymap.inventory import PAGING

        with LocalShell({PAGING[PROFILE]: b"unrecognized setup result"}) as server:
            pins = self.path / "pins"
            server.write_pins(pins)
            device = Device(
                "private-target",
                LOCAL,
                PROFILE,
                ("version",),
                server.port,
                disable_paging=True,
            )
            snap = activity.run_with(
                self.board,
                run,
                [device],
                SSH(server.username, server.password, pins, 8),
                self.out,
            )
            self.assertEqual(server.commands, [PAGING[PROFILE]])
        view = self.check(snap, (server.password, "unrecognized setup result"))
        stages = [e.stage for e in view.recent]
        self.assertIn("setup_pending", stages)
        self.assertIn("setup_failed", stages)
        self.assertNotIn("command_pending", stages)
        self.assertEqual((view.rows[0].stage, view.rows[0].skipped), ("failed", 1))

    def test_direct_nxapi_pending_counts_follow_actual_dispatch_and_guard(self):
        context, ca = make_cert(self.path)
        data = replies(SPINE)
        response = nx_answer(data)
        stages = []

        def send(request):
            stages.append(self.board.frame().rows[0].stage)
            return response(request)

        with loopback(context, send) as (port, calls):
            device = replace(SPINE, host=LOCAL, port=port, transport="nxapi")
            snap = activity.run_with(
                self.board,
                run,
                [device],
                Network(USER, PASSWORD, None, 8, ca_file=ca),
                self.out,
            )
        view = self.check(snap, (PASSWORD, "BLUE", *data))
        self.assertEqual(len(calls), 5)
        self.assertEqual(stages, ["command_pending"] * 5)
        self.assertEqual(
            [json.loads(p[3])["ins_api"]["input"] for p in calls], list(data)
        )
        self.assertEqual(view.totals()["skipped"], 1)
        self.assertEqual(view.totals()["stored"], 5)
        self.assertEqual(
            sum(e.stage == "command_pending" for e in view.recent), len(calls)
        )

    def test_catalyst_ten_receipts_follow_http_not_response_projections(self):
        context, ca = make_cert(self.path)
        raw = center.pages()
        pending = []

        def answer(n, path):
            expected, file = center.ORDER[n]
            self.assertEqual(path, expected)
            row = self.board.frame().rows[0]
            pending.append((row.stage, row.slot, row.stored))
            return raw[file]

        with center.server(context, answer) as (port, calls):
            chosen = replace(center.SCOPE, controller=center.LOOPBACK, port=port)
            client = Center(chosen, center.MARKER, ca_file=ca, timeout=6)
            snap = activity.run_with(
                self.board,
                catalyst_capture.collect,
                chosen,
                client,
                self.out,
                expected=catalyst_contract.plan(chosen)["plan_sha256"],
            )
        self.assertIsNone(client._token)
        view = self.check(snap, (center.MARKER,))
        self.assertEqual(len(calls), 10)
        self.assertEqual(pending, [("request_pending", i, i - 1) for i in range(1, 11)])
        self.assertEqual(view.totals()["stored"], 10)
        self.assertEqual(len(snap["devices"]), 3)
        self.assertEqual(sum(e.stage == "receipt" for e in view.recent), 10)

    def test_manager_thirteen_receipts_no_system_ids(self):
        context, ca = make_cert(self.path)
        with manager.server(context, manager.responses().__getitem__) as (port, calls):
            scope = replace(manager.DRAFT, manager=manager.HOST, port=port)
            client = Manager(scope, manager.TOKEN, ca_file=ca, timeout=6)
            snap = activity.run_with(
                self.board, manager_capture.collect, scope, client, self.out
            )
        view = self.check(snap, (manager.TOKEN, *manager.SYSTEMS))
        self.assertEqual(len(calls), 13)
        self.assertEqual(view.rows[0].processed, 13)
        self.assertEqual(view.rows[0].stored, 13)
        self.assertEqual(
            [e.operation for e in view.recent if e.stage == "request_pending"],
            [r["table"] for r in snap["manager"]["receipts"]],
        )

    def test_dashboard_refusal_is_a_receipt_without_response(self):
        context, ca = make_cert(self.path)
        with dashboard.serve(context, [(403, {}, b"")]) as calls:
            source = Dashboard(dashboard.TOKEN)
            source._context = tls_context(ca)
            snap = activity.run_with(
                self.board,
                meraki_capture.collect,
                dashboard.simulation(DEVICES),
                source,
                self.out,
            )
        self.assertIsNone(source._token)
        view = self.check(snap, (dashboard.TOKEN, dashboard.NETWORK))
        self.assertEqual(len(calls), 1)
        self.assertEqual(view.rows[0].stage, "partial")
        self.assertEqual(
            (view.rows[0].processed, view.rows[0].stored, view.rows[0].failed),
            (1, 0, 1),
        )
        self.assertEqual(
            [r.stage for r in view.recent if r.slot == 1],
            ["request_pending", "receipt_issue"],
        )

    def test_abrupt_loss_retains_the_pending_signal_without_claiming_delivery(self):
        with LocalShell({VERSION: ORIGINAL}) as server:
            pins = self.path / "pins"
            server.write_pins(pins)
            device = Device("private-target", LOCAL, PROFILE, ("version",), server.port)
            source = SSH(server.username, server.password, pins, 8)
            with (
                patch.object(SSHSession, "run", side_effect=InterruptedError),
                self.assertRaises(InterruptedError),
            ):
                activity.run_with(self.board, run, [device], source, self.out)
            self.assertEqual(server.commands, [])
        frame = self.board.frame()
        self.assertEqual(frame.phase, "stopped")
        self.assertEqual(frame.rows[0].stage, "interrupted")
        self.assertEqual(frame.rows[0].uncertain, 1)
        self.assertEqual(frame.rows[0].delivery, "uncertain")
        self.assertEqual(frame.rows[0].processed, 0)
        self.assertEqual(frame.totals()["finished"],0)
        self.assertFalse((self.out / "snapshot.sha256").exists())
