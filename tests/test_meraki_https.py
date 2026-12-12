"""TLS loopback tests for the client. Never request a real Dashboard or use any external token."""

import http.client
import json
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from relaymap.engine import verify
from relaymap.meraki_capture import collect
from relaymap.meraki_contract import (
    DEVICES,
    HOST,
    NEIGHBORS,
    Request,
    parse_scope,
)
from relaymap.meraki_input import Dashboard
from relaymap.vendor_api import tls_context
from tests.test_meraki_contract import BASE_OPERATIONS, DEMO
from tests.test_vendor_api import make_cert

TOKEN = "simulation-only-never-authorized"
NETWORK = "DEMO-NORTH"
DEMO_DATA = DEMO / "responses" / NETWORK
CURSOR = "opaque+example/only"


def simulation(*operations, networks=(NETWORK,)):
    return parse_scope(
        {
            "organizationId": "LOCAL-ONLY",
            "networkIds": list(networks),
            "operations": list(operations) or list(BASE_OPERATIONS),
        }
    )


@contextmanager
def serve(context, replies):
    seen = []
    errors = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            seen.append(
                (
                    self.path,
                    self.headers.get_all("Authorization") == ["Bearer " + TOKEN],
                    self.headers["Accept"],
                    self.headers["Content-Length"],
                    self.headers["Cookie"],
                )
            )
            try:
                status, headers, body = replies[len(seen) - 1]
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                if "Content-Type" not in headers:
                    self.send_header("Content-Type", "application/json")
                if "Content-Length" not in headers:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except OSError:
                pass
            except Exception as exc:  # noqa: BLE001 - return server assertions to the test thread
                errors.append(exc)

    real = http.client.HTTPSConnection
    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        thread.start()

        def connection(host, port, *, timeout, context):
            if host != HOST or port != 443 or timeout != 20:
                raise AssertionError("unexpected connection target")
            return real(
                "127.0.0.1", server.server_port, timeout=timeout, context=context
            )

        try:
            with patch("relaymap.meraki_input.HTTPSConnection", side_effect=connection):
                yield seen
        finally:
            server.shutdown()
            thread.join(3)
        if errors:
            raise errors[0]


class MerakiTlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.server, cls.ca = make_cert(cls.root)
        cls.data = json.loads((DEMO_DATA / DEVICES / "1.json").read_bytes())

    def simulate(self, scope, replies, *, trust=True):
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            folder = Path(tmp) / "capture"
            with serve(self.server, replies) as seen:
                source = Dashboard(TOKEN)
                if trust:
                    source._context = tls_context(self.ca)
                captured = collect(scope, source, folder)
                self.assertIsNone(source._token)
                self.assertEqual(captured["source"], "meraki_https")
                self.assertEqual(len(seen), len(replies))
                self.assertTrue(
                    all(
                        request[1:] == (True, "application/json", None, None)
                        for request in seen
                    )
                )
            with patch(
                "relaymap.meraki_input.HTTPSConnection",
                side_effect=AssertionError("replay must be offline"),
            ):
                rebuilt = verify(folder)
            self.assertEqual(captured, rebuilt)
            for file in folder.rglob("*"):
                if not file.is_file():
                    continue
                data = file.read_bytes()
                for secret in (
                    TOKEN,
                    CURSOR,
                    "PRIVATE-SIMULATION",
                    "Set-Cookie",
                    "Authorization",
                ):
                    self.assertNotIn(secret.encode(), data, file.name)
            return [r[0] for r in seen], captured

    def test_seven_get_operations_and_conditional_device_requests(self):
        scope = simulation()
        page = lambda *parts: (DEMO_DATA.joinpath(*parts) / "1.json").read_bytes()
        expected = []
        payload = []
        for op in scope.operations[:4]:
            expected.append(Request(scope, op, NETWORK).relative())
            payload.append((200, {}, page(op)))
        for record in self.data:
            serial = record["serial"]
            for op in scope.operations[4:]:
                if record["productType"] == "wireless" and op != NEIGHBORS:
                    continue
                expected.append(Request(scope, op, NETWORK, serial).relative())
                payload.append((200, {}, page(serial, op)))
        paths, snapshot = self.simulate(scope, payload)
        self.assertEqual(paths, expected)
        self.assertEqual(len(paths), 11)
        self.assertEqual(
            {r["operation"] for r in snapshot["controller"]["requests"]}, set(BASE_OPERATIONS)
        )
        self.assertTrue(
            all(r["http_status"] == 200 for r in snapshot["controller"]["requests"])
        )
        self.assertTrue(all(not d["session"]["attempted"] for d in snapshot["devices"]))

    def test_link_uses_only_trusted_cursor_with_exact_original_filter_and_no_cookie(
        self,
    ):
        scope = simulation(DEVICES)
        req = Request(scope, DEVICES, NETWORK)
        url = "https://" + HOST + req.relative(CURSOR)
        record = {**self.data[0], "notes": "PRIVATE-SIMULATION"}
        first = {"Link": f'<{url}>; rel="next"', "Set-Cookie": "PRIVATE-SIMULATION"}
        paths, snapshot = self.simulate(
            scope,
            [
                (200, first, json.dumps([record]).encode()),
                (200, {}, json.dumps(self.data[1:]).encode()),
            ],
        )
        self.assertEqual(paths, [req.relative(), req.relative(CURSOR)])
        events = snapshot["controller"]["requests"]
        self.assertEqual(events[0]["next_sha256"], events[1]["request_sha256"])
        self.assertEqual(
            [d["results"][0]["request"] for d in snapshot["devices"]], [1, 2, 2]
        )
        self.assertEqual(
            [d["results"][0]["source_rows"] for d in snapshot["devices"]],
            [[1], [1], [2]],
        )
        self.assertFalse(snapshot["controller"]["incomplete"])
        self.assertNotEqual(events[0]["response_sha256"], events[0]["received_sha256"])

    def test_no_token_sent_before_certificate_check(self):
        paths, snapshot = self.simulate(simulation(), [], trust=False)
        self.assertEqual(paths, [])
        self.assertEqual(snapshot["controller"]["halt"], "certificate_rejected")
        self.assertTrue(snapshot["controller"]["incomplete"])

    def test_access_rate_redirect_scope_and_reflection_halt_all_remaining_networks(
        self,
    ):
        scope = simulation(networks=(NETWORK, "DEMO-SOUTH"))
        query = Request(scope, DEVICES, NETWORK)
        url = "https://outside.invalid" + query.relative(CURSOR)
        private = b"PRIVATE-SIMULATION"
        escaped = (
            json.dumps([{**self.data[0], "name": TOKEN}])
            .replace("simulation", r"\u0073imulation")
            .encode()
        )
        for code, status, headers, body in (
            ("api_access_denied", 401, {}, private),
            ("api_access_denied", 403, {}, private),
            ("rate_limited", 429, {"Retry-After": "32"}, private),
            ("api_redirect", 302, {"Location": url}, private),
            ("untrusted_page_link", 200, {"Link": f"<{url}>; rel=next"}, b"[]"),
            ("credential_reflection", 200, {}, TOKEN.encode()),
            ("credential_reflection", 200, {}, escaped),
            (
                "response_outside_network",
                200,
                {},
                json.dumps([{**self.data[0], "networkId": "OTHER"}]).encode(),
            ),
        ):
            with self.subTest(code=code, status=status):
                paths, snapshot = self.simulate(scope, [(status, headers, body)])
                self.assertEqual(paths, [query.relative()])
                controller = snapshot["controller"]
                self.assertEqual(controller["halt"], code)
                (event,) = controller["requests"]
                self.assertEqual((event["error"], event["http_status"]), (code, status))
                self.assertEqual(event["retry_after"], 32 if status == 429 else None)
                self.assertIsNone(event["response_sha256"])
                self.assertEqual(snapshot["devices"], [])

    def test_incomplete_or_non_json_http_body_is_not_projected(self):
        for error, headers, body in (
            ("api_content_type", {"Content-Type": "text/html"}, b"[]"),
            ("api_encoding", {"Content-Encoding": "gzip"}, b"[]"),
            ("api_incomplete", {"Content-Length": "20"}, b"[]"),
            ("invalid_response_json", {}, b"["),
            ("api_framing", {"Content-Length": "bad"}, b"[]"),
        ):
            with self.subTest(error=error):
                _, snapshot = self.simulate(simulation(DEVICES), [(200, headers, body)])
                (event,) = snapshot["controller"]["requests"]
                self.assertEqual(event["error"], error)
                self.assertIsNone(event["response_sha256"])
                self.assertTrue(snapshot["controller"]["incomplete"])

    def test_pre_cancelled_and_demo_run_never_connect(self):
        with patch(
            "relaymap.meraki_input.HTTPSConnection",
            side_effect=AssertionError("forbidden"),
        ):
            event = threading.Event()
            event.set()
            source = Dashboard(TOKEN)
            with self.assertRaises(InterruptedError):
                collect(simulation(), source, self.root / "cancellation", stop=event)
            self.assertIsNone(source._token)
            self.assertFalse((self.root / "cancellation" / "snapshot.sha256").exists())
            source = Dashboard(TOKEN)
            demo = parse_scope(json.loads((DEMO / "scope.json").read_bytes()))
            with self.assertRaisesRegex(ValueError, "offline"):
                collect(demo, source, self.root / "demo")
            self.assertIsNone(source._token)
            self.assertFalse((self.root / "demo").exists())
