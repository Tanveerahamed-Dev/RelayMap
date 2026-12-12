"""Two sources for the same Dashboard v1 GET plan. No device address is dialed."""

import http.client
import re
import ssl
import threading
import time
from dataclasses import dataclass
from http.client import HTTPSConnection

from .inventory import read_file
from .meraki_contract import HOST, PER_DEVICE, ContractError
from .storage import local_folder
from .transport import TransportError
from .vendor_api import _read_reply, tls_context

MAX_RESPONSE = 8 << 20
MAX_BODY_TOTAL = 128 << 20


class InputError(ValueError):
    def __init__(self, code, http_status=None, retry_seconds=None):
        self.code = code
        self.http_status = http_status
        self.retry_seconds = retry_seconds
        super().__init__(code)


@dataclass(frozen=True)
class Packet:
    payload: bytes
    link: str | None = None
    status: int | None = None


class Responses:
    """One JSON file for each received page, optional separate HTTP Link value."""

    mode = "meraki_files"

    def __init__(self, folder):
        self.folder = local_folder(folder)

    def read(self, request, cursor, page, stop):
        if stop.is_set():
            raise InterruptedError
        folder = self.folder / request.network
        if request.operation in PER_DEVICE:
            folder = folder / request.serial
        elif request.stack_id is not None:
            folder = folder / "stacks" / request.stack_id
        folder = folder / request.operation
        try:
            payload = read_file(folder / f"{page}.json", MAX_RESPONSE)
            try:
                link = read_file(folder / f"{page}.link", 16384).decode("ascii").strip()
            except FileNotFoundError:
                link = None
        except FileNotFoundError:
            raise InputError("missing_response") from None
        except (ValueError, OSError):
            raise InputError("unsafe_response") from None
        return Packet(payload, link)


class Dashboard:
    """Serial GETs to the spec's global TLS hostname. No redirects or credential retries."""

    mode = "meraki_https"

    def __init__(self, token):
        if (
            not isinstance(token, str)
            or len(token) > 8192
            or not re.fullmatch(r"[-A-Za-z0-9._~+/]+=*", token)
        ):
            raise ValueError("an access token is required")
        self._token = token
        self._context = tls_context()
        self._earliest = 0.0

    def close(self):
        self._token = None

    def read(self, request, cursor, page, stop):
        if not self._token:
            raise InputError("closed_session")
        if (
            self._context.verify_mode != ssl.CERT_REQUIRED
            or not self._context.check_hostname
        ):
            raise InputError("certificate_rejected")
        if stop.wait(max(0, self._earliest - time.monotonic())):
            raise InterruptedError
        self._earliest = time.monotonic() + 0.25
        path = request.relative(cursor)
        session = HTTPSConnection(HOST, 443, timeout=20, context=self._context)
        session.auto_open = 0
        deadline = time.monotonic() + 30
        expired = threading.Event()
        timer = None
        status = None
        try:
            # Complete verified TLS before constructing a request containing credentials.
            session.connect()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            if stop.is_set():
                raise InterruptedError
            sock = session.sock

            def cancel():
                expired.set()
                try:
                    sock.shutdown(2)
                except OSError:
                    pass

            timer = threading.Timer(remaining, cancel)
            timer.daemon = True
            timer.start()
            session.request(
                "GET",
                path,
                headers={
                    "Accept": "application/json",
                    "Authorization": "Bearer " + self._token,
                    "Connection": "close",
                },
            )
            with session.getresponse() as response:
                status = response.status
                if status == 429:
                    value = response.getheader("Retry-After", "")
                    seconds = int(value) if re.fullmatch("[0-9]{1,8}", value) else None
                    raise InputError("rate_limited", status, seconds)
                data = _read_reply(response, MAX_RESPONSE)
                if (
                    response.getheader("Content-Type").split(";", 1)[0].strip().lower()
                    != "application/json"
                ):
                    raise InputError("api_content_type", status)
                link = response.getheader("Link")
                if expired.is_set() or time.monotonic() >= deadline:
                    raise TimeoutError
                if self._token.encode() in data or link and self._token in link:
                    raise InputError("credential_reflection", status)
                return Packet(data, link, status)
        except (InterruptedError, InputError, ContractError):
            raise
        except TransportError as exc:
            code = exc.code
        except ssl.SSLCertVerificationError:
            code = "certificate_rejected"
        except TimeoutError:
            code = "timeout"
        except ssl.SSLError:
            code = "tls_failed"
        except (OSError, http.client.HTTPException):
            code = "api_transport"
        finally:
            if timer is not None:
                timer.cancel()
                timer.join()
            session.close()
        if expired.is_set() or time.monotonic() >= deadline:
            code = "timeout"
        raise InputError(code, status)

    def check_selected(self, payload):
        # Reject an echo even if JSON escaping obscured it in the original bytes.
        if self._token and self._token.encode() in payload:
            raise InputError("credential_reflection", 200)
