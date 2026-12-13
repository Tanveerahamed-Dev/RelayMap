"""One existing APIC session on one reviewed HTTPS origin. No login or retry."""

import http.client
import re
import ssl
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from . import apic_contract as api
from .acquire import digest
from .inventory import read_file
from .transport import TransportError
from .vendor_api import _read_reply, tls_context

NETWORK_ERRORS = {
    "certificate_rejected",
    "tls_failed",
    "rate_limited",
    "timeout",
    "api_incomplete",
    "disconnected",
    "api_access_denied",
    "api_redirect",
    "api_http_status",
    "api_encoding",
    "api_content_type",
    "api_framing",
    "output_limit",
    "unsupported_pagination",
}
LOCAL_ERRORS = {"missing_input", "unreadable_input"}


class Failure(ValueError):
    def __init__(self, code, status=None):
        self.code = code
        self.status = status
        super().__init__(code)


def _local(path, key, stop):
    if stop.is_set():
        raise InterruptedError
    try:
        raw = read_file(path, api.CAPTURE_LIMIT)
    except FileNotFoundError:
        raise Failure("missing_input") from None
    except (OSError, ValueError):
        raise Failure("unreadable_input") from None
    return raw, api.project(raw, key)


@dataclass(frozen=True)
class Export:
    path: Path
    mode = api.EXPORT

    def read(self, scope, key, stop):
        if scope is not None or key is not None:
            raise ValueError("single export only")
        return _local(self.path, None, stop)


@dataclass(frozen=True)
class Responses:
    folder: Path
    mode = api.FILES

    def read(self, scope, key, stop):
        if key not in scope.classes or key not in api.PATHS:
            raise ValueError("outside the APIC file plan")
        return _local(self.folder / (key + ".json"), key, stop)


class Controller:
    mode = api.LIVE

    def __init__(self, scope, token, *, timeout=20, ca_file=None):
        self.scope = api.parse_scope(scope.record())
        api.live_host(self.scope)
        # Conservative printable subset of a single cookie value. No header text or second cookie.
        if (
            not isinstance(token, str)
            or not 8 <= len(token) <= 8192
            or not re.fullmatch(r"[A-Za-z0-9+_/.~=-]+", token)
        ):
            raise ValueError("provide one existing APIC session value")
        if type(timeout) is not int or not 1 <= timeout <= 180:
            raise ValueError("use an exchange limit of 1 to 180 seconds")
        authority = read_file(Path(ca_file), 4 << 20) if ca_file is not None else None
        self.context = tls_context(authority)
        self.ca_digest = digest(authority) if authority is not None else None
        self.timeout = timeout
        self._remaining = list(self.scope.classes)
        self._token = token
        self._lock = threading.Lock()

    def close(self):
        self._token = None
        self._remaining.clear()

    def read(self, scope, key, stop):
        if not self._lock.acquire(blocking=False):
            raise ValueError("concurrent APIC reads are not allowed")
        try:
            if (
                type(scope) is not api.Scope
                or scope != self.scope
                or not self._remaining
                or key != self._remaining[0]
                or key not in api.PATHS
                or not self._token
            ):
                raise ValueError("request outside the reviewed APIC sequence")
            if stop.is_set():
                raise InterruptedError
            raw = self._get(key, stop)
            chosen = api.project(raw, key, secret=self._token)
            self._remaining.pop(0)
            return raw, chosen
        except BaseException:
            self.close()
            raise
        finally:
            self._lock.release()

    def _get(self, key, stop):
        if (
            not self._lock.locked()
            or not self._remaining
            or self._remaining[0] != key
            or not self._token
        ):
            raise ValueError("unplanned APIC exchange")
        if (
            self.context.verify_mode != ssl.CERT_REQUIRED
            or not self.context.check_hostname
        ):
            raise Failure("certificate_rejected")
        connection = http.client.HTTPSConnection(
            self.scope.controller,
            self.scope.port,
            context=self.context,
            timeout=self.timeout,
        )
        connection.auto_open = 0
        expiry = threading.Event()
        deadline = time.perf_counter() + self.timeout
        timer = None
        status = None
        try:
            connection.connect()
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise TimeoutError
            if stop.is_set():
                raise InterruptedError
            sock = connection.sock
            if not isinstance(sock, ssl.SSLSocket):
                raise Failure("tls_failed")

            def end():
                expiry.set()
                try:
                    sock.shutdown(2)
                except OSError:
                    pass

            timer = threading.Timer(remaining, end)
            timer.daemon = True
            timer.start()
            sock.settimeout(remaining)
            connection.request(
                "GET",
                api.PATHS[key],
                headers={
                    "Cookie": api.SESSION_NAME + "=" + self._token,
                    "Content-Type": "application/json",
                    "Connection": "close",
                },
            )
            with connection.getresponse() as response:
                status = response.status
                if status == 429:
                    raise Failure("rate_limited", status)
                raw = _read_reply(response, api.CAPTURE_LIMIT)
                if (
                    response.getheader("Content-Type", "")
                    .split(";", 1)[0]
                    .strip()
                    .lower()
                    != "application/json"
                ):
                    raise Failure("api_content_type", status)
                if response.getheader("Link") is not None:
                    raise Failure("unsupported_pagination", status)
                if expiry.is_set() or time.perf_counter() >= deadline:
                    raise TimeoutError
            return raw
        except (Failure, InterruptedError):
            raise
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
            if timer:
                timer.cancel()
                timer.join()
            connection.close()
        raise Failure("timeout" if expiry.is_set() else code, status)
