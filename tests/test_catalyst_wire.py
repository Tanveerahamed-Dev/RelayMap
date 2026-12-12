"""Read-only TLS on loopback. Check the complete application request path."""

import json
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import catalyst_contract as api
from relaymap.catalyst_capture import collect
from relaymap.catalyst_input import Center
from relaymap.connections import connections
from relaymap.engine import digest, encode, verify
from relaymap.history import build, verify_history
from tests.catalyst_samples import LOOPBACK, MARKER, ORDER, PLAN, SCOPE, pages, server
from tests.test_scheduling import cli
from tests.test_vendor_api import make_cert


class CenterTLS(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.context, self.ca = make_cert(self.path)
        self.replies = pages()
        self.out = self.path / "result"

    def answer(self, index, path):
        route, file = ORDER[index]
        self.assertEqual(path, route)
        return self.replies[file]

    def check_files(self, folder):
        for f in folder.rglob("*"):
            if f.is_file():
                self.assertNotIn(MARKER.encode(), f.read_bytes(), f.name)

    def acquire(
        self, respond=None, *, scope=SCOPE, timeout=5, folder=None, context=None
    ):
        folder = folder or self.out
        with server(context or self.context, respond or self.answer) as (port, events):
            chosen = replace(scope, controller=LOOPBACK, port=port)
            center = Center(chosen, MARKER, ca_file=self.ca, timeout=timeout)
            result = collect(
                chosen, center, folder, expected=api.plan(chosen)["plan_sha256"]
            )
        self.assertIsNone(center._token)
        self.check_files(folder)
        self.assertEqual(verify(folder), result)
        for _, *fields in events:
            self.assertEqual(
                fields,
                [True, "application/json", None, None, None, f"{LOOPBACK}:{port}"],
            )
        return result, events

    def test_ten_bodyless_gets_two_types_of_page_and_exact_source_rows(self):
        result, calls = self.acquire()
        self.assertEqual([c[0] for c in calls], [r for r, _ in ORDER])
        meta = result["catalyst"]
        self.assertEqual(
            (len(result["devices"]), len(result["links"]), meta["review"]), (3, 2, 4)
        )
        for n, (event, (route, file)) in enumerate(
            zip(meta["receipts"], ORDER, strict=True), 1
        ):
            self.assertEqual(
                (event["ordinal"], event["path"], event["http_status"]), (n, route, 200)
            )
            self.assertEqual(event["response_sha256"], digest(self.replies[file]))
            self.assertEqual(
                (self.out / "responses" / f"{n}.json").read_bytes(), self.replies[file]
            )
        conn = connections(result)
        self.assertEqual((conn["attempted"], conn["authenticated"]), (0, 0))
        self.assertEqual(conn["outcomes"], {"controller_observation": 3})
        self.assertEqual(result["settings"]["ca_sha256"], digest(self.ca.read_bytes()))
        with patch("socket.socket", side_effect=AssertionError("no online replay")):
            folder = self.path / "history"
            book = build(self.out, folder)
            self.assertEqual(book["runs"][0]["requests"], 10)
            self.assertEqual(book["runs"][0]["family"], "catalyst_https")
            self.assertEqual(verify_history(folder, source=self.out), book)

    def test_no_plan_changed_plan_and_unplanned_paths_fail_before_get(self):
        with server(self.context, self.answer) as (port, events):
            chosen = replace(SCOPE, controller=LOOPBACK, port=port)
            for proof in (None, "0" * 64, api.plan(SCOPE)["plan_sha256"]):
                client = Center(chosen, MARKER, ca_file=self.ca)
                with self.assertRaises(ValueError):
                    collect(chosen, client, self.out, expected=proof)
                self.assertIsNone(client._token)
            stop = threading.Event()
            client = Center(chosen, MARKER, ca_file=self.ca)
            with self.assertRaises(ValueError):
                client._exchange(api.PATHS["topology"], stop)
            with self.assertRaises(ValueError):
                client.read(chosen, api.Request("topology", "snapshot"), stop)
            self.assertIsNone(client._token)
            self.assertFalse(events)
            self.assertFalse(self.out.exists())

    def test_transport_independently_refuses_reuse_and_further_requests_after_halt(
        self,
    ):
        with server(self.context, self.answer) as (port, events):
            stop = threading.Event()
            chosen = replace(SCOPE, controller=LOOPBACK, port=port)
            first = api.Request("device_count", "before")
            client = Center(chosen, MARKER, ca_file=self.ca)
            self.assertEqual(client.read(chosen, first, stop)[1], 200)
            for action in (first, api.Request("devices", "page", 1, 2)):
                with self.assertRaises(ValueError):
                    client.read(chosen, action, stop)
            self.assertEqual(len(events), 1)
        with server(self.context, self.answer) as (port, events):
            chosen = replace(SCOPE, controller=LOOPBACK, port=port, max_devices=1)
            client = Center(chosen, MARKER, ca_file=self.ca)
            client.read(chosen, first, stop)
            with self.assertRaises(ValueError):
                client.read(chosen, api.Request("devices", "page", 1, 1), stop)
            self.assertEqual(len(events), 1)

    def test_certificate_rejected_before_headers(self):
        invalid, self.ca = make_cert(self.path, address="127.0.0.2")
        result, calls = self.acquire(context=invalid)
        self.assertFalse(calls)
        self.assertEqual(result["catalyst"]["halt"], "certificate_rejected")
        self.assertFalse(list((self.out / "responses").iterdir()))

    def test_no_redirect_followup_retries_error_body_or_header_secrets(self):
        for status, code in (
            (302, "api_redirect"),
            (401, "api_access_denied"),
            (403, "api_access_denied"),
            (429, "rate_limited"),
            (503, "api_http_status"),
        ):

            def reply(i, path, status=status):
                if i == 0:
                    return self.answer(i, path)
                return (
                    status,
                    MARKER.encode(),
                    {"Location": api.PATHS["topology"], "Retry-After": "1"},
                )

            folder = self.path / f"limit{status}"
            with self.subTest(status=status):
                result, calls = self.acquire(reply, folder=folder)
                self.assertEqual(len(calls), 2)
                meta = result["catalyst"]
                self.assertEqual(
                    (meta["halt"], meta["receipts"][-1]["http_status"]), (code, status)
                )
                self.assertFalse(result["devices"])
                self.assertEqual(
                    [p.name for p in (folder / "responses").iterdir()], ["1.json"]
                )

    def test_invalid_content_rejects_the_full_response_and_stops(self):
        sample = self.replies["device_count-before.json"]
        for i, (body, headers, reason) in enumerate(
            (
                (sample, {"Content-Type": "text/plain"}, "api_content_type"),
                (sample, {"Content-Encoding": "gzip"}, "api_encoding"),
                (
                    sample,
                    {"Link": "<" + api.PATHS["devices"] + ">; rel=next"},
                    "unsupported_pagination",
                ),
                (sample, {"Content-Length": str(len(sample) + 10)}, "api_incomplete"),
                (sample, {"Content-Length": str(api.MAX_FILE + 1)}, "output_limit"),
                (sample, {"Transfer-Encoding": "chunked"}, "api_framing"),
                (b"{", {}, "invalid_json"),
            )
        ):
            with self.subTest(reason=reason):
                root = self.path / f"forbid{i}"
                state, calls = self.acquire(
                    lambda *_, data=body, fields=headers: (200, data, fields),
                    folder=root,
                )
                self.assertEqual((len(calls), state["catalyst"]["halt"]), (1, reason))
                self.assertFalse(list((root / "responses").iterdir()))

    def test_verbatim_and_json_escaped_reflection_in_a_valid_field_are_not_persisted(
        self,
    ):
        for escaped in (False, True):

            def reply(i, path, escaped=escaped):
                data = self.answer(i, path)
                if i != 1:
                    return data
                values = json.loads(data)
                values["response"][1]["hostname"] = MARKER
                raw = encode(values)
                return raw.replace(b"simulated", b"\\u0073imulated") if escaped else raw

            root = self.path / f"marker{escaped}"
            result, calls = self.acquire(reply, folder=root)
            self.assertEqual(
                (len(calls), result["catalyst"]["halt"]), (2, "sensitive_response")
            )
            self.assertFalse((root / "responses" / "2.json").exists())

    def test_short_inventory_approval_has_no_interface_or_topology_transport(self):
        state, events = self.acquire(
            scope=replace(SCOPE, max_interfaces=0, topology=False)
        )
        self.assertEqual(len(events), 4)
        self.assertFalse(state["catalyst"]["incomplete"])
        self.assertEqual(state["links"], [])
        self.assertTrue(all(d["datasets"] == ["devices"] for d in state["devices"]))

    def test_absolute_timeout_even_when_controller_sends_small_increments(self):
        def slow(handler):
            handler.send_response(200)
            handler.send_header("Content-Length", "200")
            handler.send_header("Content-Type", "application/json")
            handler.end_headers()
            for _ in range(30):
                handler.wfile.write(b" ")
                time.sleep(0.06)

        state, calls = self.acquire(lambda *_: slow, timeout=1)
        self.assertEqual((len(calls), state["catalyst"]["halt"]), (1, "timeout"))
        self.assertFalse(list((self.out / "responses").iterdir()))

    def test_cli_refuses_pin_drift_before_secret_and_reuses_only_selected_origin(self):
        with server(self.context, self.answer) as (port, events):
            path = self.path / "selected.json"
            chosen = replace(SCOPE, controller=LOOPBACK, port=port)
            path.write_bytes(encode(chosen.record()))
            rc, proposal = cli("catalyst", "plan", path)
            self.assertEqual(rc, 0)

            def run(pin):
                return cli(
                    "catalyst",
                    "collect",
                    path,
                    "--out",
                    self.out,
                    "--plan-sha256",
                    pin,
                    "--ca-file",
                    self.ca,
                )

            with patch("getpass.getpass", return_value=MARKER) as ask:
                self.assertEqual(run("0" * 64)[0], 1)
                ask.assert_not_called()
                self.assertFalse(events)
                rc, summary = run(proposal["plan_sha256"])
                self.assertEqual(
                    (rc, summary["receipts"], summary["review_items"]), (2, 10, 4)
                )
                ask.assert_called_once()
                self.assertEqual(len(events), 10)
            self.check_files(self.out)
            self.assertEqual(verify(self.out)["scope"], chosen.record())

    def test_example_address_never_prompts_for_credentials(self):
        with patch("getpass.getpass", side_effect=AssertionError("must not prompt")):
            code, _ = cli(
                "catalyst",
                "collect",
                PLAN,
                "--out",
                self.out,
                "--plan-sha256",
                api.plan(SCOPE)["plan_sha256"],
            )
        self.assertEqual(code, 1)
        self.assertFalse(self.out.exists())
