"""Two documented HTTPS CLI transports. See docs/vendor-api.md for wire sources."""

import base64
import hashlib
import http.client
import ipaddress
import json
import math
import re
import socket
import ssl
import threading
import time
import uuid
from contextlib import suppress
from dataclasses import dataclass

from . import route_limits, scopes, tree_scopes
from .catalog import command_for
from .inventory import API_PROFILES, read_file, validate_host
from .transport import TransportError

# No inventory-supplied URL, command, path, HTTP header or payload.
ENDPOINTS = {
    "nxapi": ("/ins", "application/json"),
    "eapi": ("/command-api", "application/json-rpc"),
}


def _command(transport, dataset):
    try:
        return command_for(API_PROFILES[transport],dataset)
    except (KeyError, TypeError):
        raise ValueError("unsupported API transport or dataset") from None


def request_body(transport, dataset, request_id=None):
    """Encode the single-command request. Preserve NX-API request key order."""
    command = _command(transport, dataset)
    if transport == "nxapi":
        if request_id is not None:
            raise ValueError("NX-API adapter does not use JSON-RPC IDs")
        body = {"ins_api": {"version": "1.0", "type": "cli_show_ascii", "chunk": "0",
                            "sid": "1", "input": command, "output_format": "json"}}
    else:
        if not isinstance(request_id, str) or not re.fullmatch("[0-9a-f]{32}", request_id):
            raise ValueError("invalid local request identifier")
        body = {"jsonrpc": "2.0", "method": "runCmds",
                "params": {"version": 1, "cmds": [command], "format": "text"},
                "id": request_id}
    return json.dumps(body, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _unique(items):
    data = dict(items)
    if len(data) != len(items):
        raise ValueError
    return data


def _invalid(_value):
    raise ValueError


def _one(items):
    if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
        raise TransportError("api_result_count")
    return items[0]


def _nxapi_text(data, command):
    if not isinstance(data, dict) or set(data) != {"ins_api"}:
        raise TransportError("api_shape")
    reply = data["ins_api"]
    if (not isinstance(reply, dict) or reply.get("type") != "cli_show_ascii"
            or reply.get("version") != "1.0" or reply.get("sid") != "eoc"
            or reply.keys() - {"version", "type", "sid", "outputs"}):
        raise TransportError("unsupported_nxapi_response")
    outputs = reply.get("outputs")
    if not isinstance(outputs, dict) or set(outputs) != {"output"}:
        raise TransportError("api_shape")
    result = outputs["output"]
    if isinstance(result, list):
        result = _one(result)
    if not isinstance(result, dict):
        raise TransportError("api_shape")
    if result.get("input") != command:
        raise TransportError("api_command_mismatch")
    if result.get("code") != "200" or result.get("clierror"):
        raise TransportError("api_command_rejected")
    if result.keys() - {"input", "msg", "code", "body", "clierror"}:
        raise TransportError("api_shape")
    return result.get("body")


def _eapi_text(data, request_id):
    if not isinstance(data, dict) or data.get("jsonrpc") != "2.0":
        raise TransportError("api_shape")
    if not request_id or data.get("id") != request_id:
        raise TransportError("api_id_mismatch")
    if "error" in data:
        if "result" in data or not isinstance(data["error"], dict):
            raise TransportError("api_shape")
        raise TransportError("api_command_rejected")
    if set(data) != {"jsonrpc", "id", "result"}:
        raise TransportError("api_shape")
    result = _one(data["result"])
    if result.get("warnings"):
        raise TransportError("api_command_warning")
    if result.keys() - {"output", "warnings"}:
        raise TransportError("api_shape")
    return result.get("output")


def decode(transport, dataset, request_id, payload):
    """Require a positive response and exactly one requested command result."""
    command = _command(transport, dataset)
    try:
        data = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique,
                          parse_constant=_invalid, parse_float=_invalid)
        text = _nxapi_text(data, command) if transport == "nxapi" else _eapi_text(data, request_id)
        if not isinstance(text, str):
            raise TransportError("api_text_required")
        return text.encode("utf-8")
    except (ValueError, RecursionError):
        raise TransportError("api_invalid_json") from None


def tls_context(ca_file=None):
    """The peer must present a chain trusted for the exact inventory IP."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if ca_file is None:
        ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
    else:
        try:
            material = ca_file if isinstance(ca_file, bytes) else read_file(ca_file, 4 << 20)
            ctx.load_verify_locations(cadata=material.decode("ascii"))
        except (OSError, ValueError):
            raise ValueError("cannot load the selected PEM CA bundle") from None
    return ctx


def _read_reply(response, limit):
    if response.status in (401, 403):
        raise TransportError("api_access_denied")
    if 300 <= response.status < 400:
        raise TransportError("api_redirect")
    if response.status != 200:
        raise TransportError("api_http_status")
    if response.getheader("Content-Encoding", "identity").lower() != "identity":
        raise TransportError("api_encoding")
    media = response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
    if media not in {"application/json", "text/json", "application/json-rpc"}:
        raise TransportError("api_content_type")
    lengths = response.headers.get_all("Content-Length", [])
    encodings = response.headers.get_all("Transfer-Encoding", [])
    if encodings:
        if lengths or len(encodings) != 1 or encodings[0].lower() != "chunked" or not response.chunked:
            raise TransportError("api_framing")
    elif len(lengths) != 1 or not re.fullmatch("[0-9]{1,12}", lengths[0]):
        raise TransportError("api_framing")
    elif int(lengths[0]) > limit:
        raise TransportError("output_limit")
    data = response.read(limit + 1)
    if len(data) > limit:
        raise TransportError("output_limit")
    if lengths and len(data) != int(lengths[0]):
        raise TransportError("api_incomplete")
    return data


@dataclass(frozen=True)
class Reply:
    body: bytes
    envelope: bytes
    request_id: str | None


def receipt(transport, key, reply):
    """Persist only public request material and digests. Never retain HTTP headers."""
    return {"request_id": reply.request_id,
            "request_sha256": hashlib.sha256(request_body(transport, key, reply.request_id)).hexdigest(),
            "response_sha256": hashlib.sha256(reply.envelope).hexdigest()}


class APISession:
    """One explicit verified HTTPS exchange per command. No redirects, retries or proxies."""

    def __init__(self, device, username, password, context, timeout, limit):
        if API_PROFILES.get(device.transport) != device.platform:
            raise TransportError("invalid_settings")
        if (not isinstance(context, ssl.SSLContext) or context.verify_mode != ssl.CERT_REQUIRED
                or not context.check_hostname or type(device.port) is not int
                or not 1 <= device.port <= 65535 or not isinstance(username, str)
                or not isinstance(password, str) or not username or ":" in username or not password
                or any(ord(c) < 32 or ord(c) == 127 for c in username + password)
                or type(limit) is not int or limit < 1 or type(timeout) not in (int, float)
                or not math.isfinite(timeout) or not 0 < timeout <= 86400):
            raise TransportError("invalid_settings")
        self.host = validate_host(device.host)
        try:
            tree_scopes.validate(device.datasets,device.platform)
            self._trees=tree_scopes.QueryGate(device.platform,tree_scopes.selections(device.datasets))
            scopes.validate_scopes(device.datasets,device.platform)
            self._routes = scopes.RouteGate(device.platform, (k for k in device.datasets if scopes.name_of(k)),
                                             route_limits.limits_for(device))
        except (ValueError,TypeError,KeyError):
            raise TransportError("invalid_settings") from None
        self.device = device
        self._context = context
        self._credentials = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
        self._marker=password.encode("utf-8")
        self._timeout, self._limit = timeout, limit
        self.stage, self.sent = "initialize", "not_sent"
        self.attempted = self.authenticated = False
        self.http_status = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._trees.close()
        self._routes.close()
        self._credentials = self._marker = None

    def run(self, key):
        self.stage, self.sent, self.http_status = "dispatch", "not_sent", None
        if self._credentials is None or key not in self.device.datasets:
            raise TransportError("invalid_command")
        protocol = self.device.transport
        literal = _command(protocol,key)
        if not self._trees.admit(literal) or not self._routes.admit(literal):
            raise TransportError("invalid_command")
        path, content_type = ENDPOINTS[protocol]
        request_id = uuid.uuid4().hex if protocol == "eapi" else None
        body = request_body(protocol, key, request_id)
        family = socket.AF_INET if ipaddress.ip_address(self.host).version == 4 else socket.AF_INET6
        deadline = time.monotonic() + self._timeout
        expired = threading.Event()
        conn = http.client.HTTPConnection(self.host, self.device.port, timeout=self._timeout)
        # The HTTP client is handed only the already verified TLS socket. Disable
        # its implicit (plaintext) reconnect path even on transport failure.
        conn.auto_open = 0
        tls = None
        alarm = None
        result = None
        try:
            self.stage = "socket"
            with socket.socket(family, socket.SOCK_STREAM) as raw:
                raw.settimeout(self._timeout)
                self.stage, self.attempted = "connect", True
                raw.connect((self.host, self.device.port))
                self.stage = "tls"
                tls = self._context.wrap_socket(raw, server_hostname=self.host,
                                                do_handshake_on_connect=False)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TransportError("timeout")

                def abort():
                    expired.set()
                    with suppress(OSError):
                        tls.shutdown(socket.SHUT_RDWR)

                alarm = threading.Timer(remaining, abort)
                alarm.daemon = True
                alarm.start()
                tls.settimeout(remaining)
                tls.do_handshake()
                if expired.is_set() or time.monotonic() >= deadline:
                    raise TransportError("timeout")
                conn.sock = tls
                self.stage, self.sent = "request", "uncertain"
                conn.request("POST", path, body=body, headers={
                    "Authorization": f"Basic {self._credentials}",
                    "Content-Type": content_type, "Connection": "close"})
                self.stage, self.sent = "response", "sent"
                with conn.getresponse() as response:
                    self.http_status = response.status
                    payload = _read_reply(response, self._limit)
                self.stage = "envelope"
                text = decode(protocol, key, request_id, payload)
                # A reflected secret must never enter the response store.
                if (self._credentials.encode("ascii") in payload or self._credentials.encode("ascii") in text
                        or self._marker in payload or self._marker in text):
                    raise TransportError("api_credential_reflected")
                if len(text) > self._limit:
                    raise TransportError("output_limit")
                self.authenticated = True
                result = Reply(text, payload, request_id)
        except TransportError as exc:
            code = exc.code
        except ssl.SSLCertVerificationError:
            code = "certificate_rejected"
        except TimeoutError:
            code = "timeout"
        except ssl.SSLError:
            code = "tls_failed"
        except http.client.IncompleteRead:
            code = "api_incomplete"
        except (OSError, http.client.HTTPException):
            code = "disconnected"
        finally:
            if alarm:
                alarm.cancel()
                alarm.join()
            conn.close()
            if tls:
                tls.close()
        if expired.is_set() or time.monotonic() >= deadline:
            raise TransportError("timeout")
        if result is None:
            raise TransportError(code)
        self._trees.observe(literal, result.body)
        self._routes.observe(literal, result.body)
        return result
