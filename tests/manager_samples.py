"""Test helpers for the public DevNet shapes, with synthetic values only."""

import contextlib
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from relaymap import manager_contract as contract
from relaymap.engine import encode
from relaymap.inventory import read_json

ASSETS = Path(__file__).resolve().parents[1] / "examples" / "manager"
PLAN = ASSETS / "scope.json"
DATA = ASSETS / "export.json"
SAMPLE = read_json(DATA)
DRAFT = contract.parse_scope(read_json(PLAN))
HOST = "127.0.0.1"
TOKEN = "unit-tests-only.not-issued.loopback"
SYSTEMS = DRAFT.system_ips


def responses(data=None, scope=DRAFT):
    """Repackage only the data member read by the pinned Cisco DevNet exporter."""
    data = SAMPLE if data is None else data
    result = {contract.PATHS["devices"]: encode({"data": data["devices"]})}
    for address in scope.system_ips:
        for key in scope.tables:
            result[contract.path(scope, key, address)] = encode(
                {"data": data[key].get(address, [])}
            )
    return result


def make_inputs(folder, scope=DRAFT, data=None):
    root = Path(folder)
    root.mkdir()
    prepared = responses(data, scope)
    (root / "devices.json").write_bytes(prepared[contract.PATHS["devices"]])
    for ip in scope.system_ips:
        (root / ip).mkdir()
        for key in scope.tables:
            path = root / contract.file_name(key, ip)
            path.write_bytes(prepared[contract.path(scope, key, ip)])
    return root


@contextlib.contextmanager
def server(context, respond):
    captured = []
    errors = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            captured.append(
                (
                    self.path,
                    self.headers.get("Authorization") == "Bearer " + TOKEN,
                    self.headers.get("Content-Type"),
                    self.headers.get("Content-Length"),
                    self.headers.get("Cookie"),
                    self.headers.get("X-XSRF-TOKEN"),
                )
            )
            try:
                reply = respond(self.path)
                if callable(reply):
                    reply(self)
                    return
                if isinstance(reply, bytes):
                    code, body, fields = 200, reply, {}
                else:
                    code, body, fields = reply
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for k, value in fields.items():
                    self.send_header(k, value)
                self.end_headers()
                self.wfile.write(body)
            except OSError:
                return
            except Exception as exc:  # noqa: BLE001 - propagate simulator exceptions to the test thread
                errors.append(exc)

    with HTTPServer((HOST, 0), Handler) as instance:
        instance.socket = context.wrap_socket(instance.socket, server_side=True)
        worker = threading.Thread(
            target=instance.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        worker.start()
        try:
            yield instance.server_port, captured
        finally:
            instance.shutdown()
            worker.join(3)
            assert not worker.is_alive()
        if errors:
            raise errors[0]
