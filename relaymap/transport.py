"""One host-key-pinned, non-escalating SSH shell per inventory device."""

import base64
import hmac
import io
import ipaddress
import logging
import re
import socket
import threading
import time
from contextlib import contextmanager, suppress
from pathlib import Path

from . import route_limits, routeros_tables, ssh_response, tree_scopes
from .catalog import COMMANDS, PAGER, profile_commands
from .inventory import (
    DETECTABLE,
    PAGING,
    SHARED,
    identify,
    read_file,
    version_branches,
    version_command,
)
from .scopes import RouteGate, validate_scopes


class TransportError(Exception):
    """A fixed diagnostic code safe for reports, without device text or credentials."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


# Interactive CLI framing is a heuristic. Require the same final, isolated prompt
# or the next ExtremeXOS line number, then wait for silence. No probes or keys.
_PROMPT = re.compile(rb"(?:[A-Za-z0-9_][A-Za-z0-9_./:@-]{0,190} ?[#>]|<[A-Za-z0-9_.:/-]{1,190}>)")
_EXOS = re.compile(rb"((?:\* )?[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127})\.([1-9][0-9]{0,8}) ([#>=])")
_PROFILE_PROMPTS = {
    routeros_tables.PROFILE: re.compile(rb"\[[A-Za-z0-9._-]{1,64}@[A-Za-z0-9._-]{1,64}\] >"),
    "cisco_wlc_ssh": re.compile(rb"\((?:Cisco Controller|[A-Za-z0-9_.-]{1,64})\) >"),
    "aruba_os": re.compile(rb"\([A-Za-z0-9_.-]{1,64}\) \[[A-Za-z0-9_./:-]{1,128}\] #"),
    "extreme_exos": _EXOS,
}
_QUIET = 0.1
PINS_LIMIT = 8 << 20
_APPROVED = frozenset(PAGING.values()).union(*(c.values() for p,c in COMMANDS.items() if p!=routeros_tables.PROFILE))
_LOG = logging.getLogger(__name__ + ".wire")
_LOG.addHandler(logging.NullHandler())
_LOG.propagate = False


class HostPins:
    """A run-local index of explicit trusted entries. Never enroll a discovered key."""

    def __init__(self, material):
        self._literal={}
        self._hashed=[]
        self._invalid=False
        if not isinstance(material,bytes) or len(material)>PINS_LIMIT:
            self._invalid=True
            return
        try:
            self._load(material)
        except (ValueError, UnicodeError):
            self._invalid=True
            self._literal.clear()
            self._hashed.clear()

    def _load(self, material):
        with io.TextIOWrapper(io.BytesIO(material), encoding="utf-8-sig") as stream:
            for line in stream:
                fields = line.split(None,3)
                if not fields or fields[0].startswith("#"):
                    continue
                if fields[0].startswith("@") or len(fields) < 3:
                    raise ValueError
                item=(fields[1],fields[2])
                for name in fields[0].split(","):
                    if name.startswith("|1|"):
                        self._hashed.append((name,item))
                    else:
                        self._literal.setdefault(name,[]).append(item)

    def entries(self,ssh,target):
        if self._invalid:
            raise ValueError
        yield from self._literal.get(target,())
        for name,item in self._hashed:
            if hmac.compare_digest(ssh.HostKeys.hash_host(target,name),name):
                yield item


def pin_target(host,port):
    return host if port==22 else f"[{host}]:{port}"


def _pins(ssh, filename, target):
    """Only exact IP or hashed IP pins. Reject markers and conflicting keys."""
    pins = {}
    try:
        if isinstance(filename,HostPins):
            index=filename
        else:
            snapshot=filename if isinstance(filename,bytes) else read_file(Path(filename),PINS_LIMIT)
            index=HostPins(snapshot)
        for kind,encoded in index.entries(ssh,target):
            raw = base64.b64decode(encoded, validate=True)
            key = ssh.PKey.from_type_string(kind, raw)
            if key.get_name() != kind or key.asbytes() != raw:
                raise ValueError
            if kind in pins and pins[kind] != key:
                raise ValueError
            pins[kind] = key
    except Exception:  # noqa: BLE001 - malformed key details must stay out of logs
        raise TransportError("invalid_known_hosts") from None
    if not pins:
        raise TransportError("unknown_host_key")
    return pins


def _matches_prompt(prompt, expected, profile):
    if expected is None:
        extra = _PROFILE_PROMPTS.get(profile)
        if profile==routeros_tables.PROFILE:
            # Only a plain RouterOS root prompt. No submenu navigation,
            # cursor control emulation or addition to the login name.
            return bool(extra.fullmatch(prompt))
        return bool(_PROMPT.fullmatch(prompt) or (extra and extra.fullmatch(prompt)))
    if profile == "extreme_exos" and (previous := _EXOS.fullmatch(expected)):
        current = _EXOS.fullmatch(prompt)
        return bool(current and previous[1] == current[1] and previous[3] == current[3]
                    and int(current[2]) == int(previous[2]) + 1)
    return prompt == expected


def _read(channel, limit, deadline, expected=None, profile=None, *, policy=None, reading=None):
    data = bytearray()
    # Keep the initial login prompt on its existing timer. Response quiet
    # time and a separate inactivity limit start only after dispatch.
    quiet=policy.quiet_ms/1000 if policy is not None else _QUIET
    idle=policy.idle_ms/1000 if policy is not None and policy.idle_ms is not None else None
    last=time.perf_counter()
    while True:
        # Bound the prompt check even for a very long, unterminated line.
        tail = data[-512:].rstrip(b" \t\r\n")
        start = max(tail.rfind(b"\r"), tail.rfind(b"\n")) + 1
        prompt = bytes(tail[start:])
        matched = (start or len(data) <= 512) and _matches_prompt(prompt, expected, profile)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TransportError("timeout")
        silent=time.perf_counter()-last
        if matched and silent>=quiet:
            if getattr(channel,"closed",False):
                raise TransportError("disconnected")
            ready=getattr(channel,"recv_ready",None)
            if ready is None or not ready():
                boundary = max(0, len(data) - 512) + start
                return prompt, bytes(data[:boundary])
        if not matched and idle is not None and silent>=idle:
            raise TransportError("ssh_idle_timeout")
        interval=quiet if matched else idle
        wait=remaining if interval is None else min(remaining,max(0.001,interval-silent))
        channel.settimeout(wait)
        try:
            part = channel.recv(min(32768, limit - len(data) + 1))
        except TimeoutError:
            if interval is None or wait>=remaining:
                raise TransportError("timeout") from None
            continue
        if not part:
            raise TransportError("disconnected")
        if len(data) + len(part) > limit:
            raise TransportError("output_limit")
        if reading is not None:
            reading.note(part,matched)
        last=time.perf_counter()
        if PAGER.search(data[-32:] + part):
            raise TransportError("pager")
        data.extend(part)


def _abort(sock):
    with suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)
    sock.close()


class SSHSession:
    """Single-use, single-threaded. Timeout and wire byte limit apply per exchange."""

    def __init__(self, host, port, username, password, known_hosts, timeout, max_bytes,
                 *, login_timeout=None, routing_profile=None, route_keys=(), identity=None, branches=(),
                 vlan_keys=(), reviewed=None, ssh_policy=None):
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            raise TransportError("invalid_host") from None
        if (not isinstance(host, str) or "%" in host or addr.is_multicast
                or addr.is_unspecified or str(addr) == "255.255.255.255"):
            raise TransportError("invalid_host")
        if (type(port) is not int or not 1 <= port <= 65535
                or type(max_bytes) is not int or max_bytes < 1
                or type(timeout) not in (int, float) or not 0 < timeout <= 86400
                or not isinstance(username, str) or not username.strip()
                or identity is None and (not isinstance(password, str) or not password)
                or identity is not None and password is not None):
            raise TransportError("invalid_settings")
        if identity is not None:
            import paramiko
            if not isinstance(identity,paramiko.PKey) or not identity.can_sign():
                raise TransportError("invalid_settings")
        self.host, self.port, self.username = str(addr), port, username
        self._password, self._known_hosts = password, known_hosts
        self._identity=identity
        self._marker=password.encode("utf-8") if password else None
        self._timeout, self._limit = timeout, max_bytes
        try:
            self._response=ssh_response.limits(timeout) if ssh_policy is None else ssh_response.load(ssh_policy.record())
        except (AttributeError,TypeError,ValueError):
            raise TransportError("invalid_settings") from None
        self.last_read=None
        self._profile = routing_profile
        self._sequence = None
        self._probe = None
        self._branches = None
        fixed = _APPROVED
        if branches:
            if routing_profile!="auto" or route_keys:
                raise TransportError("invalid_settings")
            try:
                approved=version_branches({p:list(keys) for p,keys in branches})
                if approved!=branches:
                    raise ValueError
            except (KeyError,TypeError,ValueError):
                raise TransportError("invalid_settings") from None
            self._branches=dict(approved)
            self._sequence=(version_command(tuple(self._branches)),)
            fixed=frozenset(self._sequence)
        elif routing_profile == "auto":
            fixed = frozenset(COMMANDS[p][key] for p in DETECTABLE for key in SHARED)
        elif routing_profile is not None:
            if routing_profile not in COMMANDS:
                raise TransportError("invalid_settings")
            approved = profile_commands(routing_profile) if reviewed is not None else COMMANDS[routing_profile]
            fixed = frozenset(approved.values())
            if routing_profile in PAGING:
                fixed = fixed.union([PAGING[routing_profile]])
        try:
            self._trees = tree_scopes.QueryGate(routing_profile,vlan_keys)
            limits = route_limits.limits_for(reviewed) if reviewed is not None else ()
            self._routes = RouteGate(routing_profile, route_keys, limits)
            if reviewed is not None:
                validate_scopes(reviewed.datasets, routing_profile)
        except (KeyError, TypeError, ValueError):
            raise TransportError("invalid_settings") from None
        self._approved = fixed.union(self._trees.requests, self._routes.requests, self._routes.summaries)
        if reviewed is not None:
            # A catalog entry can exist without being selected for this
            # transaction. Intersect with the frozen device plan before login.
            if (reviewed.host!=host or reviewed.port!=port or reviewed.platform!=routing_profile
                    or reviewed.transport!="ssh" or reviewed.branches!=branches):
                raise TransportError("invalid_settings")
            planned=set(reviewed.commands.values())
            if reviewed.disable_paging:
                planned.add(PAGING[routing_profile])
            if reviewed.platform=="auto" and not branches:
                planned.update(COMMANDS[p][key] for p in reviewed.candidates for key in reviewed.datasets)
            if not planned<=self._approved:
                raise TransportError("invalid_settings")
            self._approved=frozenset(planned)
        self._login_timeout = self._timeout if login_timeout is None else login_timeout
        if type(self._login_timeout) not in (float, int) or not 0 < self._login_timeout <= 86400:
            raise TransportError("invalid_settings")
        self._family = socket.AF_INET if addr.version == 4 else socket.AF_INET6
        self._sock = self._transport = self._channel = None
        self.stage = "initialize"
        self.attempted = self.authenticated = False
        self.sent = "not_sent"

    @contextmanager
    def _bounded(self, seconds=None):
        # Paramiko 4 Channel.get_pty/invoke_shell wait for an event without
        # consulting channel.settimeout. Interrupt the socket on a hard deadline.
        seconds = self._timeout if seconds is None else seconds
        deadline = time.monotonic() + seconds
        expired = threading.Event()
        sock = self._sock

        def expire():
            # Record the cause before shutdown wakes a reader with an OS error.
            expired.set()
            _abort(sock)

        alarm = threading.Timer(seconds, expire)
        alarm.daemon = True
        alarm.start()
        try:
            yield deadline
            code = None
        except TransportError as exc:
            code = exc.code
        except TimeoutError:
            code = "timeout"
        except self._ssh.AuthenticationException:
            code = "authentication_failed"
        except (EOFError, OSError):
            code = "disconnected"
        except Exception:  # noqa: BLE001 - sanitize library errors at the transport boundary
            code = "ssh_error"
        finally:
            alarm.cancel()
            # Never let a callback from one exchange close the next one.
            alarm.join()
        if expired.is_set() or time.monotonic() >= deadline:
            code = "timeout"
        if code is None:
            return
        self.close()
        raise TransportError(code)

    def __enter__(self):
        try:
            import paramiko as ssh
        except ImportError:
            raise TransportError("missing_paramiko") from None
        self._ssh = ssh
        if self._password is None and self._identity is None:
            raise TransportError("session_closed")
        password, self._password = self._password, None
        identity,self._identity=self._identity,None
        target = pin_target(self.host,self.port)
        self.stage = "known_hosts"
        pins = _pins(ssh, self._known_hosts, target)
        self.stage = "socket"
        try:
            self._sock = socket.socket(self._family, socket.SOCK_STREAM)
        except OSError:
            raise TransportError("socket_error") from None
        with self._bounded(self._login_timeout) as deadline:
            self._sock.settimeout(self._login_timeout)
            self.stage = "connect"
            self.attempted = True
            self._sock.connect((self.host, self.port))
            self.stage = "negotiation"
            t = self._transport = ssh.Transport(self._sock)
            t.set_log_channel(_LOG.name)
            t.banner_timeout = t.auth_timeout = self._login_timeout
            options = t.get_security_options()
            options.key_types = tuple(sorted(
                options.key_types,
                key=lambda k: k not in pins and not (
                    k.startswith("rsa-sha2-") and "ssh-rsa" in pins
                ),
            ))
            t.start_client(timeout=self._login_timeout)
            self.stage = "host_key"
            key = t.get_remote_server_key()
            if pins.get(key.get_name()) != key:
                raise TransportError("host_key_mismatch")
            self.stage = "authentication"
            if identity is not None:
                t.auth_publickey(self.username, identity)
            else:
                t.auth_password(self.username, password, fallback=False)
            if not t.is_authenticated():
                raise TransportError("authentication_failed")
            self.authenticated = True
            self.stage = "shell"
            channel = self._channel = t.open_session(timeout=self._login_timeout)
            channel.set_combine_stderr(True)
            channel.get_pty(width=1024 if self._profile==routeros_tables.PROFILE else 256, height=1000)
            channel.invoke_shell()
            self.stage = "prompt"
            self._prompt, _ = _read(channel, self._limit, deadline, profile=self._profile)
        self.stage = "ready"
        return self

    def bind_profile(self, profile):
        """Recheck the returned bytes before unlocking one ordered follow-up list."""
        if not self._branches or self._probe is None or profile not in self._branches:
            raise TransportError("invalid_command")
        body,self._probe=self._probe,None
        try:
            detected=identify(body,tuple(self._branches))
        except ValueError:
            raise TransportError("invalid_command") from None
        if detected!=profile:
            raise TransportError("invalid_command")
        self._sequence=tuple(COMMANDS[profile][key] for key in self._branches[profile])
        self._approved=frozenset(self._sequence)
        self._branches=None
        self._profile=profile

    def run(self, command: str) -> bytes:
        """Send one caller-approved line. The collection plan owns authorization."""
        self.sent = "not_sent"
        self.last_read=None
        if self._channel is None:
            raise TransportError("session_closed")
        self.stage = "dispatch"
        if (not isinstance(command,str) or command not in self._approved
                or not self._trees.admit(command) or not self._routes.admit(command)):
            raise TransportError("invalid_command")
        seconds=self._response.total_ms/1000
        with self._bounded(seconds) as deadline:
            if (self._sequence is not None and (not self._sequence or command!=self._sequence[0])
                    or not re.fullmatch(r"[!-~][ -~]{0,249}", command)):
                raise TransportError("invalid_command")
            if self._sequence is not None:
                self._sequence=self._sequence[1:]
            wire = command.encode("ascii")
            if self._channel.recv_ready():
                raise TransportError("unexpected_output")
            self._channel.settimeout(seconds)
            self.sent = "uncertain"
            self._channel.sendall(wire + b"\n")
            self.sent = "sent"
            self.stage = "response"
            reading=ssh_response.Reading()
            try:
                self._prompt, body = _read(self._channel, self._limit, deadline, self._prompt, self._profile,
                                           policy=self._response,reading=reading)
            except TransportError as exc:
                if exc.code in ("timeout","ssh_idle_timeout","disconnected","pager","output_limit"):
                    self.last_read=reading.record(self._response)
                raise
            # Remove only an exact first-line echo. Preserve response spacing,
            # undecodable bytes, and line endings for independent replay.
            echo = re.match(rb"(?:\r\r?\n|\r|\n)", body[len(wire):len(wire) + 3])
            if body.startswith(wire) and echo:
                body = body[len(wire) + echo.end():]
            if self._marker and self._marker in body:
                raise TransportError("credential_reflected")
            self.last_read=reading.record(self._response)
            if self._branches is not None:
                self._probe=body
            self._trees.observe(command, body)
            self._routes.observe(command, body)
            return body

    def close(self):
        self._trees.close()
        self._routes.close()
        self._probe = self._branches = self._sequence = None
        self._password = self._identity = self._marker = self._channel = None
        if self._transport is not None:
            with suppress(Exception):
                self._transport.close()
            self._transport = None
        if self._sock is not None:
            with suppress(OSError):
                self._sock.close()
            self._sock = None

    def __exit__(self, *_):
        self.close()
