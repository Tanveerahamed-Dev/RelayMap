"""One read-only Catalyst Center origin, or individual pre-recorded JSON files."""

import http.client
import re
import ssl
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from . import catalyst_contract as api
from .acquire import digest
from .inventory import read_file
from .storage import local_folder
from .transport import TransportError
from .vendor_api import _read_reply, tls_context

OFFLINE = "catalyst_files"
LIVE = "catalyst_https"
LOCAL_ERRORS = {"missing_response", "unsafe_or_large_response"}
TLS_ERRORS = {
    "certificate_rejected",
    "tls_failed",
    "rate_limited",
    "timeout",
    "disconnected",
    "api_incomplete",
    "api_access_denied",
    "api_redirect",
    "api_http_status",
    "api_encoding",
    "api_content_type",
    "api_framing",
    "output_limit",
    "unsupported_pagination",
    "sensitive_response",
}


class Failure(ValueError):
    def __init__(self, code, status=None):
        self.code = code
        self.status = status
        super().__init__(code)


@dataclass(frozen=True)
class Responses:
    folder: Path
    mode = OFFLINE

    def read(self, scope, request, stop):
        if stop.is_set():
            raise InterruptedError
        if type(request) is not api.Request:
            raise ValueError("invalid local Catalyst Center request")
        try:
            raw = read_file(
                local_folder(self.folder) / request.filename(), api.MAX_FILE
            )
        except FileNotFoundError:
            raise Failure("missing_response") from None
        except (ValueError, OSError):
            raise Failure("unsafe_or_large_response") from None
        return raw, None


class Center:
    """The transport independently checks both request sequence and response contract."""

    mode = LIVE

    def __init__(self, scope, token, *, timeout=20, ca_file=None):
        self.scope = api.parse_scope(scope.record())
        api.live_host(self.scope)
        if (
            not isinstance(token, str)
            or not 8 <= len(token) <= 8192
            or not re.fullmatch(r"[!-~]+", token)
        ):
            raise ValueError("a printable Catalyst Center access token is required")
        if type(timeout) is not int or not 1 <= timeout <= 180:
            raise ValueError("choose a controller timeout from 1 to 180 seconds")
        raw = read_file(Path(ca_file), 4 << 20) if ca_file is not None else None
        self.context = tls_context(raw)
        self.ca_digest = digest(raw) if raw is not None else None
        self.timeout = timeout
        self._cursor = api.Cursor(self.scope)
        self._token = token
        self._used = 0
        self._lock = threading.Lock()

    def close(self):
        self._token = None
        self._cursor.stop("closed")

    def read(self, scope, request, stop):
        if not self._lock.acquire(blocking=False):
            raise ValueError("concurrent Catalyst Center access is not allowed")
        try:
            if (
                not self._token
                or type(scope) is not api.Scope
                or self.scope != scope
                or type(request) is not api.Request
                or request != self._cursor.pending
            ):
                raise ValueError(
                    "request differs from the reviewed Catalyst Center sequence"
                )
            if stop.is_set():
                raise InterruptedError
            raw, status = self._exchange(request.path(), stop)
            try:
                value = api.project(request.key, raw, self._token)
                self._used += len(raw)
                api.require(self._used <= api.MAX_TOTAL, "response_limit")
            except api.Refusal as exc:
                raise Failure(str(exc), status) from None
            self._cursor.consume(request, value)
            return raw, status
        except BaseException:
            self.close()
            raise
        finally:
            self._lock.release()

    def _exchange(self, path, stop):
        pending = self._cursor.pending
        if (
            not self._lock.locked()
            or not self._token
            or pending is None
            or path != pending.path()
        ):
            raise ValueError("unplanned Catalyst Center exchange")
        if (
            self.context.verify_mode != ssl.CERT_REQUIRED
            or not self.context.check_hostname
        ):
            raise Failure("certificate_rejected")
        endpoint = http.client.HTTPSConnection(
            self.scope.controller,
            self.scope.port,
            context=self.context,
            timeout=self.timeout,
        )
        endpoint.auto_open = 0
        expired = threading.Event()
        deadline = time.perf_counter() + self.timeout
        timer = status = None
        try:
            endpoint.connect()
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise TimeoutError
            if stop.is_set():
                raise InterruptedError
            sock = endpoint.sock
            if not isinstance(sock, ssl.SSLSocket):
                raise Failure("tls_failed")

            def abort():
                expired.set()
                try:
                    sock.shutdown(2)
                except OSError:
                    pass

            timer = threading.Timer(remaining, abort)
            timer.daemon = True
            timer.start()
            sock.settimeout(remaining)
            # Cisco DevNet's Devices guide supplies the two application headers.
            # No token minting, request body, redirect, external URL or retry.
            endpoint.request(
                "GET",
                path,
                headers={
                    api.HEADER: self._token,
                    "Content-Type": "application/json",
                    "Connection": "close",
                },
            )
            with endpoint.getresponse() as response:
                status = response.status
                if status == 429:
                    raise Failure("rate_limited", status)
                raw = _read_reply(response, api.MAX_FILE)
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
                if self._token.encode("ascii") in raw:
                    raise Failure("sensitive_response", status)
                if expired.is_set() or time.perf_counter() >= deadline:
                    raise TimeoutError
            return raw, status
        except (Failure, InterruptedError):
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
        raise Failure("timeout" if expired.is_set() else reason, status)
