"""Only synthetic Catalyst Center data, a fresh loopback port and an unissued marker."""

import contextlib
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from relaymap import catalyst_contract as api
from relaymap.inventory import read_json

HERE = Path(__file__).resolve().parents[1] / "examples" / "catalyst"
PLAN = HERE / "scope.json"
SCOPE = api.parse_scope(read_json(PLAN))
PIN = api.plan(SCOPE)["plan_sha256"]
LOOPBACK = "127.0.0.1"
MARKER = "simulated.local.challenge.only"


def pages():
    return {
        p.name: p.read_bytes() for p in HERE.glob("*.json") if p.name != "scope.json"
    }


def alter(files, key, mutate):
    data = json.loads(files[key])
    mutate(data["response"])
    files[key] = json.dumps(data).encode()


def bodies(directory, files=None):
    directory.mkdir()
    for k, v in (pages() if files is None else files).items():
        (directory / k).write_bytes(v)
    return directory


# Keep the expected sequence independent of the application's Cursor.
STEPS = [
    ("device_count", "", "device_count-before.json"),
    ("devices", "?offset=1&limit=2", "devices-1.json"),
    ("devices", "?offset=3&limit=1", "devices-3.json"),
    ("device_count", "", "device_count-after.json"),
    ("interface_count", "", "interface_count-before.json"),
    ("interfaces", "?offset=1&limit=2", "interfaces-1.json"),
    ("interfaces", "?offset=3&limit=2", "interfaces-3.json"),
    ("interfaces", "?offset=5&limit=1", "interfaces-5.json"),
    ("interface_count", "", "interface_count-after.json"),
    ("topology", "", "topology.json"),
]
ORDER = [(api.PATHS[key] + query, file) for key, query, file in STEPS]


@contextlib.contextmanager
def server(context, respond):
    errors, events = [], []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            index = len(events)
            events.append(
                (
                    self.path,
                    self.headers.get_all(api.HEADER) == [MARKER],
                    self.headers.get("Content-Type"),
                    self.headers.get("Content-Length"),
                    self.headers.get("Cookie"),
                    self.headers.get("Authorization"),
                    self.headers.get("Host"),
                )
            )
            try:
                item = respond(index, self.path)
                if callable(item):
                    item(self)
                    return
                if isinstance(item, bytes):
                    item = (200, item, {})
                code, blob, headers = item
                self.send_response(code)
                values = {
                    "Content-Type": "application/json",
                    "Content-Length": str(len(blob)),
                    **headers,
                }
                for k, v in values.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(blob)
            except OSError:
                return

    class Loopback(HTTPServer):
        def handle_error(self, request, client_address):
            import sys

            errors.append(sys.exception())

    with Loopback((LOOPBACK, 0), Handler) as server_:
        server_.socket = context.wrap_socket(server_.socket, server_side=True)
        worker = threading.Thread(
            target=server_.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        worker.start()
        try:
            yield server_.server_port, events
        finally:
            server_.shutdown()
            worker.join(3)
            assert not worker.is_alive()
            if errors:
                raise errors[0]
