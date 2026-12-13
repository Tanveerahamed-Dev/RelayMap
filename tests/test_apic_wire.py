"""Transport tests use an ephemeral TLS listener and an unissued marker only."""

import json
import queue
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import activity, batch, batch_plan, desktop
from relaymap import apic_contract as api
from relaymap import apic_desktop as pane
from relaymap.apic_capture import collect
from relaymap.apic_input import Controller
from relaymap.engine import digest, encode, verify
from relaymap.inventory import read_json
from tests.apic_samples import EXAMPLE, HOME, classes, scope
from tests.catalyst_samples import LOOPBACK, MARKER, server
from tests.test_scheduling import cli
from tests.test_vendor_api import make_cert


class APICWire(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.context, self.ca = make_cert(self.root)
        self.replies = classes()
        self.output = self.root / "output"
        self.keys = read_json(HOME / "scope.json")["classes"]
        self.paths = [
            "/api/node/class/fvTenant.json"
            if k == "fvTenant"
            else "/api/class/" + k + ".json"
            for k in self.keys
        ]

    def reply(self, i, path):
        self.assertEqual(path, self.paths[i])
        return self.replies[self.keys[i]]

    def capture(self, reply=None, *, context=None, timeout=5, target=None):
        out = target or self.output
        with server(context or self.context, reply or self.reply) as (port, events):
            selected = scope(host=LOOPBACK, port=port)
            session = Controller(selected, MARKER, ca_file=self.ca, timeout=timeout)
            board = activity.Board()
            with activity.observe(board):
                snap = collect(
                    selected, session, out, expected=api.review(selected)["plan_sha256"]
                )
            self.assertIsNone(session._token)
            self.assertEqual(session._remaining, [])
            self.assertFalse(board.degraded)
        for n, (path, *values) in enumerate(events):
            self.assertEqual(path, self.paths[n])
            self.assertEqual(
                values,
                [
                    False,
                    "application/json",
                    None,
                    "APIC-cookie=" + MARKER,
                    None,
                    f"{LOOPBACK}:{port}",
                ],
            )
        self.assertNotIn(MARKER, repr(board.frame()))
        for file in out.rglob("*"):
            if file.is_file():
                self.assertNotIn(MARKER.encode(), file.read_bytes())
        with patch("socket.socket", side_effect=AssertionError("no live replay")):
            self.assertEqual(verify(out), snap)
        return snap, events

    def test_exact_eleven_gets_order_no_authorization_body_or_query(self):
        snap, calls = self.capture()
        self.assertEqual([r[0] for r in calls], self.paths)
        self.assertEqual(len(calls), 11)
        self.assertEqual(
            snap["settings"], {"timeout": 5, "ca_sha256": digest(self.ca.read_bytes())}
        )
        meta = snap["apic"]
        self.assertTrue(meta["incomplete"])
        self.assertIsNone(meta["halt"])
        self.assertEqual(len(meta["objects"]), 36)
        self.assertEqual(meta["groups"], [])
        self.assertEqual(len(meta["endpoints"]), 5)
        self.assertEqual(
            [r["assessment"] for r in meta["endpoints"]].count("observed_only"), 2
        )
        self.assertEqual(sum(e["bound"] for e in meta["endpoints"]), 0)
        for receipt, key in zip(meta["receipts"], self.keys, strict=True):
            self.assertEqual(receipt["input_sha256"], digest(self.replies[key]))
            self.assertEqual(receipt["http_status"], 200)
        self.assertTrue(all(not d["session"]["attempted"] for d in snap["devices"]))

    def test_denial_redirect_rate_limit_stop_with_no_retry_or_follow(self):
        for code, error in (
            (403, "api_access_denied"),
            (401, "api_access_denied"),
            (302, "api_redirect"),
            (429, "rate_limited"),
            (503, "api_http_status"),
        ):
            with self.subTest(status=code):

                def reply(i, path, code=code):
                    if i == 1:
                        return code, MARKER.encode(), {"Location": self.paths[0]}
                    return self.reply(i, path)

                snap, calls = self.capture(reply, target=self.root / str(code))
                self.assertEqual(len(calls), 2)
                self.assertEqual(snap["apic"]["halt"], error)
                self.assertEqual(len(snap["devices"]), 5)
                last = snap["apic"]["receipts"][-1]
                self.assertEqual(last["http_status"], code)
                self.assertIsNone(last["input_sha256"])
                self.assertFalse(
                    (self.root / str(code) / "projections" / "2.json").exists()
                )

    def test_cookie_reflection_raw_and_escaped_values_are_both_refused(self):
        original = self.replies[self.keys[0]]
        for i, token in enumerate((MARKER, MARKER.replace("s", "\\u0073"))):
            body = original.replace(b"spine-201", token.encode())
            snap, calls = self.capture(
                lambda *_, body=body: body, target=self.root / str(i)
            )
            self.assertEqual(
                (len(calls), snap["apic"]["halt"]), (1, "sensitive_response")
            )
            self.assertEqual(snap["devices"], [])
            self.assertEqual(snap["apic"]["stored_bytes"], 0)

    def test_count_reconciliation_invalid_json_and_no_pagination(self):
        valid = self.replies[self.keys[0]]
        missing = json.loads(valid)
        del missing["totalCount"]
        mismatch = encode({**missing, "totalCount": "6"})
        cases = [
            ("invalid_count", encode({**missing, "totalCount": 5}), {}),
            ("count_mismatch", mismatch, {}),
            ("unsupported_envelope", encode(missing), {}),
            ("invalid_json", valid[:-2], {}),
            (
                "unsupported_pagination",
                valid,
                {"Link": "<" + self.paths[0] + '>; rel="next"'},
            ),
            ("api_encoding", valid, {"Content-Encoding": "gzip"}),
            ("api_content_type", valid, {"Content-Type": "text/html"}),
            ("api_content_type", valid, {"Content-Type": "text/json"}),
            ("output_limit", valid, {"Content-Length": str(api.CAPTURE_LIMIT + 1)}),
            ("api_incomplete", valid, {"Content-Length": str(len(valid) + 1)}),
        ]
        for i, (reason, raw, headers) in enumerate(cases):
            with self.subTest(reason=reason):
                snap, calls = self.capture(
                    lambda *_, raw=raw, headers=headers: (200, raw, headers),
                    target=self.root / str(i),
                )
                self.assertEqual((len(calls), snap["apic"]["halt"]), (1, reason))
                self.assertFalse(snap["devices"])

    def test_timeout_and_certificate_mismatch_never_retry(self):
        def slow(*_):
            time.sleep(1.5)
            return self.replies[self.keys[0]]

        snap, calls = self.capture(slow, timeout=1)
        self.assertEqual((len(calls), snap["apic"]["halt"]), (1, "timeout"))
        wrong, self.ca = make_cert(self.root, address="127.0.0.2")
        snap, calls = self.capture(context=wrong, target=self.root / "wrong")
        self.assertEqual(
            (len(calls), snap["apic"]["halt"]), (0, "certificate_rejected")
        )

    def test_scope_pin_session_value_and_order_checked_before_dispatch(self):
        with server(self.context, self.reply) as (port, calls):
            choice = scope(host=LOOPBACK, port=port)
            for bad in (
                MARKER + ";second",
                MARKER + "\r\n",
                MARKER + " ",
                None,
                "x",
                "x" * 8193,
            ):
                with self.assertRaises(ValueError):
                    Controller(choice, bad, ca_file=self.ca)
            for args in ({}, {"expected": "f" * 64}):
                session = Controller(choice, MARKER, ca_file=self.ca)
                with self.assertRaises(ValueError):
                    collect(choice, session, self.output, **args)
                self.assertIsNone(session._token)
            for other, key in (
                (replace(choice, port=port + 1), self.keys[0]),
                (choice, self.keys[1]),
            ):
                session = Controller(choice, MARKER, ca_file=self.ca)
                with self.assertRaises(ValueError):
                    session.read(other, key, threading.Event())
                self.assertIsNone(session._token)
            self.assertFalse(calls)
            self.assertFalse(self.output.exists())

    def test_cli_requires_review_then_uses_frozen_scope(self):
        config = self.root / "scope.json"
        with server(self.context, self.reply) as (port, calls):
            choice = scope([self.keys[0]], host=LOOPBACK, port=port)
            config.write_bytes(encode(choice.record()))
            rc, review = cli("apic", "plan", config)
            self.assertEqual(rc, 0)
            args = [
                "apic",
                "collect",
                config,
                "--out",
                self.output,
                "--ca-file",
                self.ca,
                "--plan-sha256",
            ]
            with patch("getpass.getpass", return_value=MARKER) as ask:
                self.assertEqual(cli(*args, "e" * 64)[0], 1)
                ask.assert_not_called()
                self.assertFalse(calls)
                rc, result = cli(*args, review["plan_sha256"])
                ask.assert_called_once()
            self.assertEqual((rc, result["devices"], len(calls)), (0, 5, 1))
            self.assertNotIn(MARKER, repr(result))
            self.assertEqual(verify(self.output)["scope"], choice.record())

    def test_desktop_review_does_not_connect_until_approved_and_ca_stays_bound(self):
        with server(self.context, self.reply) as (port, calls):
            chosen = scope(self.keys[:2], host=LOOPBACK, port=port)
            file = pane.save(chosen, self.root / "selected.json")
            events = queue.Queue()
            stop = threading.Event()
            desktop.worker(
                events,
                stop,
                request=(
                    desktop.APIC,
                    pane.LIVE,
                    str(file),
                    "",
                    str(self.root),
                    str(self.ca),
                ),
            )
            key, plan = events.get_nowait()
            self.assertEqual(key, "review")
            self.assertFalse(plan.output.exists())
            self.assertTrue(events.empty())
            text = desktop.preview(plan)
            self.assertIn("GET " + self.paths[0], text)
            self.assertIn("GET " + self.paths[1], text)
            self.assertIn(plan.pin, text)
            self.assertIn(digest(self.ca.read_bytes()), text)
            self.assertNotIn(self.paths[2], text)
            self.assertNotIn(MARKER, text)
            self.assertEqual(calls, [])
            file.write_bytes(encode(scope().record()))
            desktop.worker(events, stop, plan=plan, credentials=(MARKER,))
            self.assertEqual(len(calls), 2)
            self.assertEqual(verify(plan.output)["scope"], chosen.record())
            self.assertNotIn(MARKER, repr(events.queue))
            self.assertEqual(events.queue[-1][0], "verified")
            other = replace(plan, output=self.root / "other")
            make_cert(self.root)
            with self.assertRaises(ValueError):
                pane.run(other, (MARKER,), stop, events)
            self.assertEqual(len(calls), 2)
            self.assertFalse(other.output.exists())

    def test_mixed_live_and_export_preserve_credentials_origins_and_plan(self):
        with server(self.context, self.reply) as (port, calls):
            choice = scope(self.keys[:2], host=LOOPBACK, port=port)
            file = pane.save(choice, self.root / "scope.json")
            entry = {
                "name": "Leaf",
                "type": "apic",
                "plan": str(file),
                "live": True,
                "ca_file": str(self.ca),
            }
            job = {"name": "Archive", "type": "apic_export", "files": str(EXAMPLE)}

            def prepare(second):
                return batch_plan.compile_plan(
                    {"parallel": 2, "jobs": [entry, second]}, self.root
                )

            with self.assertRaises(ValueError):
                prepare({**entry, "name": "Duplicate"})
            with self.assertRaises(ValueError):
                prepare({**job, "live": True})
            in_memory = prepare(job)
            with self.assertRaises(ValueError):
                batch.collect(
                    in_memory,
                    self.output,
                    expected=in_memory.digest,
                    allow_live=True,
                    credential=lambda _: MARKER,
                )
            config = self.root / "batch.json"
            config.write_bytes(encode({"parallel": 2, "jobs": [entry, job]}))
            plan = batch_plan.load(config)
            self.assertEqual(plan.digest, in_memory.digest)
            prompts = []

            def ask(item):
                prompts.append(item.name)
                return MARKER

            for options in ({"allow_live": True}, {"expected": plan.digest}):
                with self.assertRaises(ValueError):
                    batch.collect(plan, self.output, credential=ask, **options)
            self.assertEqual((prompts, calls), ([], []))
            result = batch.collect(
                plan, self.output, expected=plan.digest, credential=ask, allow_live=True
            )
            self.assertEqual((prompts, len(calls)), (["Leaf"], 2))
            self.assertEqual(batch.verify_batch(self.output), result)
            self.assertEqual(result["summary"]["receipts"], 3)
            self.assertEqual(result["summary"]["stored_replies"], 3)
            self.assertNotIn(MARKER, repr(result))
            self.assertNotIn(MARKER, repr(plan.preview()))
