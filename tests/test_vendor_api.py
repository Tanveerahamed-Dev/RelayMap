"""TLS loopback only. Wire shapes and response sources are in docs/vendor-api.md."""

import base64
import contextlib
import datetime as dt
import hashlib
import ipaddress
import json
import socket
import ssl
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from relaymap.catalog import CATALOG
from relaymap.inventory import Device
from relaymap.transport import TransportError
from relaymap.vendor_api import APISession, decode, receipt, request_body, tls_context
from tests.test_catalog import EOS, NX

VERSION = CATALOG["arista_eos"]["version"]
REQ = "a" * 32
USER = "lab"
PASSWORD = "simulation-only"
BASIC = base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()


def encoded(data):
    return json.dumps(data, separators=(",", ":")).encode()


def nx_reply(body, command=VERSION):
    # Cisco node-utils response hierarchy and Ansible NX-OS cli_show_ascii fixture.
    return {"ins_api": {"type": "cli_show_ascii", "version": "1.0", "sid": "eoc", "outputs": {
        "output": {"input": command, "msg": "Success", "code": "200", "body": body}}}}


def eos_reply(body, req=REQ):
    # ANTA's tests/units/asynceapi/test__models.py text-mode response.
    return {"jsonrpc": "2.0", "id": req, "result": [{"output": body}]}


def make_cert(directory, address="127.0.0.1"):
    """Generate a disposable CA and server key. Never read workstation credentials."""
    root_key = ec.generate_private_key(ec.SECP256R1())
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.UTC)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "RelayMap loopback CA")])
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.invalid")])
    base = x509.CertificateBuilder().issuer_name(ca_name).not_valid_before(
        now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1))
    ca = base.subject_name(ca_name).public_key(root_key.public_key()).serial_number(
        x509.random_serial_number()).add_extension(
        x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(root_key, hashes.SHA256())
    cert = base.subject_name(name).public_key(key.public_key()).serial_number(
        x509.random_serial_number()).add_extension(
        x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(address))]), critical=False
    ).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
                    ).sign(root_key, hashes.SHA256())
    ca_path = directory / "ca.pem"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    pub = directory / "server.pem"
    pub.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    secret = directory / "key.pem"
    secret.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pub, secret)
    return ctx, ca_path


@contextlib.contextmanager
def loopback(server_context, respond):
    requests = []
    errors = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            packet = self.rfile.read(int(self.headers["Content-Length"]))
            requests.append((self.path, self.headers["Authorization"] == f"Basic {BASIC}",
                             self.headers["Content-Type"], packet))
            try:
                value = respond(json.loads(packet))
                if callable(value):
                    value(self)
                    return
                status, media, data = value
                self.send_response(status)
                self.send_header("Content-Type", media)
                if status == 302:
                    self.send_header("Location", "/")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except (OSError, ssl.SSLError):
                pass
            except Exception as exc:  # noqa: BLE001 - propagate unexpected server errors to test
                errors.append(exc)

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = server_context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
        thread.start()
        try:
            yield server.server_port, requests
        finally:
            server.shutdown()
            thread.join(3)
        if errors:
            raise errors[0]


def target(port, platform="cisco_nxos", transport="nxapi", keys=("version",)):
    return Device("simulated", "127.0.0.1", platform, keys, port, transport=transport)


class WireTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.server, ca = make_cert(self.root)
        self.context = tls_context(ca)

    def client(self, device, limit=65536, seconds=3):
        return APISession(device, USER, PASSWORD, self.context, seconds, limit)

    def test_cisco_text_and_receipt(self):
        data = encoded(nx_reply(NX.decode()))
        with (
            loopback(self.server, lambda _: (200, "text/json", data)) as (port, requests),
            self.client(target(port)) as session,
        ):
            reply = session.run("version")
            self.assertTrue(session.attempted and session.authenticated)
            self.assertEqual(session.http_status, 200)
        self.assertEqual(reply.body, NX)
        self.assertEqual(reply.envelope, data)
        self.assertEqual(requests, [("/ins", True, "application/json",
                                    (b'{"ins_api":{"version":"1.0","type":"cli_show_ascii","chunk":"0",'
                                     b'"sid":"1","input":"show version","output_format":"json"}}'))])
        meta = receipt("nxapi", "version", reply)
        self.assertEqual(meta["request_sha256"], hashlib.sha256(requests[0][3]).hexdigest())
        self.assertEqual(meta["response_sha256"], hashlib.sha256(data).hexdigest())

    def test_eos_text_and_exact_id(self):
        def respond(request):
            data = eos_reply(EOS.decode(), request["id"])
            return 200, "application/json; charset=UTF-8", encoded(data)

        device_name = "arista_eos"
        with (
            loopback(self.server, respond) as (port, requests),
            self.client(target(port, device_name, "eapi")) as session,
        ):
            reply = session.run("version")
            self.assertEqual(reply.body, EOS)
            self.assertRegex(reply.request_id, r"^[0-9a-f]{32}$")
        self.assertEqual(requests[0][:3], ("/command-api", True, "application/json-rpc"))
        self.assertEqual(json.loads(requests[0][3]),
                         {"jsonrpc": "2.0", "method": "runCmds",
                          "params": {"version": 1, "cmds": [VERSION], "format": "text"},
                          "id": reply.request_id})

    def test_wrong_ip_certificate_fails_before_credentials(self):
        server, ca = make_cert(self.root, "192.0.2.2")
        self.context = tls_context(ca)
        with (
            loopback(server, lambda _: (200, "application/json", b"{}")) as (port, requests),
            self.client(target(port)) as session,
        ):
            with self.assertRaisesRegex(TransportError, "certificate_rejected"):
                session.run("version")
            self.assertEqual(session.stage, "tls")
            self.assertEqual(session.sent, "not_sent")
            self.assertEqual(requests, [])

    def test_refuse_untrusted_chain_before_http(self):
        _, other = make_cert(self.root)
        self.context = tls_context(other)
        with (
            loopback(self.server, lambda _: (200, "application/json", b"{}")) as (port, requests),
            self.client(target(port)) as session,
            self.assertRaisesRegex(TransportError, "certificate_rejected"),
        ):
            session.run("version")
        self.assertFalse(requests)

    def test_only_declared_catalog_entries_and_secure_context(self):
        with patch.object(socket, "socket") as create:
            with self.client(target(443)) as session, self.assertRaisesRegex(TransportError, "invalid_command"):
                session.run("interfaces")
            with self.assertRaises(ValueError):
                request_body("eapi", "../invalid", REQ)
            self.context.check_hostname = False
            with self.assertRaisesRegex(TransportError, "invalid_settings"):
                self.client(target(443))
            create.assert_not_called()

    def test_transport_error_codes_no_redirect_or_auth_retries(self):
        for status, mime, payload, code in [
            (302, "text/plain", b"", "api_redirect"),
            (401, "application/json", b"{}", "api_access_denied"),
            (403, "application/json", b"{}", "api_access_denied"),
            (500, "application/json", b"{}", "api_http_status"),
            (200, "text/xml", b"<x/>", "api_content_type"),
            (200, "application/json", encoded(nx_reply(BASIC)), "api_credential_reflected"),
            (200, "application/json", b"x" * 600, "output_limit"),
        ]:
            with (
                self.subTest(code=code),
                loopback(self.server, lambda _, reply=(status, mime, payload): reply) as (port, requests),
                self.client(target(port), limit=512) as session,
                self.assertRaisesRegex(TransportError, f"^{code}$"),
            ):
                session.run("version")
            self.assertEqual(len(requests), 1)

    def test_absolute_deadline_with_trickling_response(self):
        def slow(handler):
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", "80")
            handler.end_headers()
            for _ in range(80):
                handler.wfile.write(b"a")
                time.sleep(.03)

        with loopback(self.server, lambda _: slow) as (port, _), self.client(target(port), seconds=.45) as session:
            start = time.monotonic()
            with self.assertRaisesRegex(TransportError, "^timeout$"):
                session.run("version")
            self.assertLess(time.monotonic() - start, 1.8)

    def test_ambiguous_or_incomplete_http(self):
        for lengths, expected in [([], "api_framing"), (["8", "8"], "api_framing"),
                                  (["-1"], "api_framing"), (["20"], "api_incomplete")]:
            def serve(handler, lengths=lengths):
                handler.send_response(200)
                handler.send_header("Content-Type", "application/json")
                for length in lengths:
                    handler.send_header("Content-Length", length)
                handler.end_headers()
                handler.wfile.write(b"{}")
            with (
                self.subTest(lengths=lengths),
                loopback(self.server, lambda _, respond=serve: respond) as (port, _),
                self.client(target(port)) as session,
                self.assertRaisesRegex(TransportError, expected),
            ):
                session.run("version")

    def test_no_cross_command_coercion(self):
        for kind, bad, error in [
            ("eapi", eos_reply("a", "wrong"), "api_id_mismatch"),
            ("eapi", {**eos_reply("a"), "result": []}, "api_result_count"),
            ("eapi", {**eos_reply("a"), "result": [{"output": "a"}, {"output": "b"}]}, "api_result_count"),
            ("eapi", {**eos_reply("a"), "error": {}}, "api_shape"),
            ("eapi", {**eos_reply("a"), "result": [{"output": "a", "warnings": ["example"]}]},
             "api_command_warning"),
            ("eapi", eos_reply({}), "api_text_required"),
            ("nxapi", nx_reply("a", CATALOG["cisco_nxos"]["ports"]), "api_command_mismatch"),
            ("nxapi", nx_reply({}), "api_text_required"),
            ("nxapi", {"ins_api": {**nx_reply("a")["ins_api"], "sid": "1"}}, "unsupported_nxapi_response"),
        ]:
            with self.subTest(kind=kind, reason=error), self.assertRaisesRegex(TransportError, error):
                decode(kind, "version", REQ if kind == "eapi" else None, encoded(bad))
        record = nx_reply("sample")
        output = record["ins_api"]["outputs"]["output"]
        record["ins_api"]["outputs"]["output"] = [output]
        self.assertEqual(decode("nxapi", "version", None, encoded(record)), b"sample")
        output["code"] = "400"
        with self.assertRaisesRegex(TransportError, "api_command_rejected"):
            decode("nxapi", "version", None, encoded(record))
        with self.assertRaisesRegex(TransportError, "api_invalid_json"):
            decode("eapi", "version", REQ, b'{"id":1,"id":2}')
