"""Cisco SD-WAN Manager file and verified HTTPS readers. No login or token exchange."""

import hashlib
import http.client
import re
import ssl
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path

from . import manager_contract as api
from .inventory import read_file
from .storage import local_folder
from .transport import TransportError
from .vendor_api import _read_reply, tls_context


class Failed(ValueError):
    def __init__(self, code, status=None):
        self.code = code
        self.status = status
        super().__init__(code)


@dataclass(frozen=True)
class Export:
    path: Path
    mode = "manager_export"

    def read(self, scope, table, address, stop):
        if stop.is_set():
            raise InterruptedError
        api.require(scope is None and table == "export" and address is None)
        return read_file(self.path, api.MAX_EXPORT), None


@dataclass(frozen=True)
class Responses:
    folder: Path
    mode = "manager_files"

    def read(self, scope, table, address, stop):
        if stop.is_set():
            raise InterruptedError
        api.path(scope, table, address)
        source = local_folder(self.folder) / api.file_name(table, address)
        try:
            return read_file(source, api.MAX_FILE), None
        except FileNotFoundError:
            raise Failed("missing_response") from None
        except (ValueError, OSError):
            raise Failed("unsafe_or_large_response") from None


class Manager:
    """One configured origin. GETs use only the preselected path and system ID."""

    mode = "manager_https"

    def __init__(self, scope, token, *, ca_file=None, timeout=20):
        from .acquire import digest

        scope = api.parse_scope(scope.record())
        api.live_host(scope)
        if (
            not isinstance(token, str)
            or not 1 <= len(token) <= 8192
            or not re.fullmatch(r"[-A-Za-z0-9._~+/]+=*", token)
        ):
            raise ValueError("a Manager bearer token is required")
        if type(timeout) is not int or not 1 <= timeout <= 180:
            raise ValueError("choose an exchange timeout from 1 to 180 seconds")
        ca = read_file(Path(ca_file), 4 << 20) if ca_file is not None else None
        self.context = tls_context(ca)
        self.ca_digest = digest(ca) if ca else None
        self.scope = scope
        self._token = token
        self.timeout = timeout
        self._remaining = deque([(api.DEVICES, None)])
        self._inventory_digest = None

    def close(self):
        self._remaining.clear()
        self._inventory_digest = None
        self._token = None

    def authorize(self, body):
        """Independently require unique, active owners for the reviewed follow-ups."""
        if (
            self._remaining
            or not self._token
            or not isinstance(body, bytes)
            or self._inventory_digest != hashlib.sha256(body).digest()
        ):
            raise Failed("invalid_manager_sequence")
        self._inventory_digest = None
        inventory = api.project(
            api.DEVICES, api.payload(self.unpack(body), api.DEVICES)
        )
        allowed = {r["system-ip"]: r for r in inventory}
        for addr in self.scope.system_ips:
            device = allowed.get(addr)
            for key in self.scope.tables:
                if api.eligible(device, key) is None:
                    self._remaining.append((key, addr))

    def unpack(self, body):
        return api.decode(body, self._token)

    def read(self, scope, table, address, stop):
        if (
            not self._token
            or scope != self.scope
            or not self._remaining
            or (table, address) != self._remaining[0]
        ):
            raise Failed("invalid_manager_sequence")
        self._remaining.popleft()
        if stop.is_set():
            raise InterruptedError
        if (
            self.context.verify_mode != ssl.CERT_REQUIRED
            or not self.context.check_hostname
        ):
            raise Failed("certificate_rejected")
        target = api.path(self.scope, table, address)
        endpoint = http.client.HTTPSConnection(
            scope.manager, scope.port, timeout=self.timeout, context=self.context
        )
        endpoint.auto_open = 0
        status = None
        timer = None
        expired = threading.Event()
        deadline = time.perf_counter() + self.timeout
        try:
            endpoint.connect()
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise TimeoutError
            if stop.is_set():
                raise InterruptedError
            sock = endpoint.sock
            if not isinstance(sock, ssl.SSLSocket):
                raise Failed("tls_failed")

            def expire():
                expired.set()
                try:
                    sock.shutdown(2)
                except OSError:
                    pass

            timer = threading.Timer(remaining, expire)
            timer.daemon = True
            timer.start()
            # The Cisco JWT guide requires the XSRF token for POST. This
            # adapter performs only bodyless GET requests, without redirects.
            endpoint.request(
                "GET",
                target,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer " + self._token,
                    "Connection": "close",
                },
            )
            with endpoint.getresponse() as response:
                status = response.status
                if status == 429:
                    raise Failed("rate_limited", status)
                body = _read_reply(response, api.MAX_FILE)
                if (
                    response.getheader("Content-Type", "")
                    .split(";", 1)[0]
                    .strip()
                    .lower()
                    != "application/json"
                ):
                    raise Failed("api_content_type", status)
                if response.getheader("Link") is not None:
                    raise Failed("unsupported_pagination", status)
                if self._token.encode("ascii") in body:
                    raise Failed("sensitive_manager_response", status)
                if expired.is_set() or time.perf_counter() >= deadline:
                    raise Failed("timeout", status)
            if table == api.DEVICES:
                self._inventory_digest = hashlib.sha256(body).digest()
            return body, status
        except (Failed, InterruptedError):
            raise
        except TransportError as exc:
            reason = exc.code
        except ssl.SSLCertVerificationError:
            reason = "certificate_rejected"
        except TimeoutError:
            reason = "timeout"
        except ssl.SSLError:
            reason = "tls_failed"
        except http.client.IncompleteRead:
            reason = "api_incomplete"
        except (OSError, http.client.HTTPException):
            reason = "disconnected"
        finally:
            if timer:
                timer.cancel()
                timer.join()
            endpoint.close()
        raise Failed("timeout" if expired.is_set() else reason, status)
