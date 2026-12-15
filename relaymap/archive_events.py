"""Recover bounded transcripts from already saved, independently attributed logs.

Only the exact envelope shapes documented in docs/archives.md are considered.
No string read here is sent to a transport.
"""

import re
from dataclasses import dataclass

from . import archive_signals
from .archive_match import classify
from .archive_reader import MAX_EVENTS, MAX_LINE, decode, ensure, sha, text

_STRUCTURED = re.compile(r"structured-[0-9]+\.json\.gz")
_LEGACY = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z_discovery_(ssh|telnet)\.gz"
)
_MARKER = re.compile(
    rb"\r?([A-Za-z0-9_][A-Za-z0-9_./:@-]{0,190}[#>] ?)\x07([^\r\n\x07]{1,1024})\r"
)
_COMMAND_ID = re.compile(
    r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"
)
_PROTOCOL = {"ssh": "SSH", "telnet": "Telnet"}


@dataclass(frozen=True)
class Event:
    line: int
    last: int
    digest: str
    name: str
    match: str
    dataset: str | None
    positions: tuple
    error: str | None
    frame: str | None = None
    body: bytes | None = None
    elapsed: int | None = None
    signal: str | None = None


def kind(path, connection):
    basename = path.rsplit("/", 1)[-1]
    if _STRUCTURED.fullmatch(basename):
        return "structured"
    legacy = _LEGACY.fullmatch(basename)
    if legacy and legacy[1] == connection:
        return "legacy"
    return "unknown"


def _bytes(raw):
    try:
        return raw.encode("utf-8")
    except UnicodeError:
        raise ValueError("invalid transcript encoding") from None


def _frame(raw, prompt, name, profile, dataset):
    if not (
        isinstance(raw, str)
        and isinstance(prompt, str)
        and text(prompt.rstrip(" "), 256)
    ):
        return "missing_frame", None, None
    head, separator, rest = raw.partition("\n")
    if not separator:
        return "missing_echo", None, None
    # A terminal bell can precede the echo. Accept only reviewed end-of-line forms.
    prefix = head.removeprefix("\x07")
    if not prefix.startswith(name) or prefix[len(name) :] not in (
        "\r",
        " \r",
        "\r\r",
        "\r\x00\r",
    ):
        return "echo_mismatch", None, None
    prompt = prompt.rstrip(" ")
    data, separator, tail = rest.rpartition("\n")
    label = "echo_prompt"
    tail = tail.rstrip(" ")
    if (
        profile == "arista_eos"
        and dataset == "version"
        and tail == "\r\x1b[K\x1b[?1l\x1b>" + prompt
    ):
        # The two matching terminal mode boundaries occur as a pair.
        opening = "\x1b[?1h\x1b=\r"
        if not data.startswith(opening):
            return "unpaired_terminal_modes", None, None
        data = data[len(opening) :]
        label = "paired_terminal_modes"
    elif profile == "cisco_xr" and tail == "\r\x1b[K" + prompt:
        label = "xr_clear_line"
    elif tail not in (prompt, "\r" + prompt):
        return "prompt_mismatch", None, None
    if not separator:
        return "empty_output", label, b""
    if profile == "cisco_xr" and data.startswith("\r"):
        data = data[1:]
        label += "_leading_cr"
    # Do not silently join two captured interactions or trust a clipped page.
    if any(line.strip("\r ") == prompt for line in data.split("\n")):
        return "ambiguous_prompt", None, None
    return None, label, _bytes(data + "\n")


def _structured(raw, record, family, profile, stop):
    used = set()
    events = []
    start = 0
    number = 0
    while start < len(raw):
        number += 1
        if stop and number % 128 == 1:
            stop()
        end = raw.find(b"\n", start)
        if end < 0:
            end = len(raw)
        ensure(end - start <= MAX_LINE, "archive log line too large")
        line = raw[start:end]
        start = end + 1
        if not line.strip():
            continue
        message = decode(line)
        ensure(isinstance(message, dict), "invalid JSON Lines record")
        if message.get("messageSubType") != "cliSession":
            continue
        ensure(
            message.get("messageType") == "cli"
            and message.get("vTaskId") == record["vTaskId"]
            and message.get("host") == record["ip"]
            and message.get("protocol") == _PROTOCOL[record["connType"]],
            "session_identity_conflict",
        )
        command = message.get("command")
        ensure(isinstance(command, dict), "malformed_session")
        identity = command.get("id")
        ensure(
            isinstance(identity, str)
            and _COMMAND_ID.fullmatch(identity)
            and identity not in used,
            "ambiguous_command_identity",
        )
        used.add(identity)
        name = command.get("name")
        ensure(
            isinstance(name, str) and 0 < len(name) <= 65536, "malformed_command_name"
        )
        _bytes(name)
        match, key, positions = classify(family, name)
        frame = body = error = None
        if "error" not in message:
            error = "delivery_unknown"
        elif message["error"] is not None:
            error = "reported_error"
        else:
            try:
                error, frame, body = _frame(
                    command.get("responseRaw"),
                    command.get("prompt"),
                    name,
                    profile,
                    key,
                )
            except ValueError:
                if key:
                    raise
                error = "invalid_frame"
        signal = None
        if not key:
            signal = archive_signals.screen(family, profile, name, error, body)
            body = None
        timing = message.get("elapsed")
        duration = None
        if isinstance(timing, dict):
            a = timing.get("responseStartMs")
            b = timing.get("responseEndMs")
            if type(a) is int and type(b) is int and 0 <= a <= b <= 86400000:
                duration = b
        events.append(
            Event(
                number,
                number,
                sha(line),
                name,
                match,
                key,
                positions,
                error,
                frame,
                body,
                duration,
                signal,
            )
        )
        ensure(len(events) <= MAX_EVENTS, "too many command records")
    return events


def _legacy(raw, family, profile, stop):
    """Only pair an echoed line with the next same-prompt marker, never EOF."""
    events = []
    prior = None
    number = 0
    start = 0
    while start < len(raw):
        number += 1
        if stop and number % 128 == 1:
            stop()
        end = raw.find(b"\n", start)
        if end < 0:
            end = len(raw)
        ensure(end - start <= MAX_LINE, "archive log line too large")
        line = raw[start:end]
        boundary = start
        start = end + 1
        if b"\x07" not in line:
            continue
        marker = _MARKER.fullmatch(line)
        if prior:
            events.append(
                _legacy_event(prior, marker, raw, boundary, number - 1, family, profile)
            )
            ensure(len(events) <= MAX_EVENTS, "too many transcript markers")
        prior = None
        if marker and profile in ("cisco_ios", "cisco_asa"):
            prior = (number, boundary, start, marker[1], marker[2])
    if prior:
        events.append(
            _legacy_event(prior, None, raw, len(raw), number, family, profile)
        )
    return events


def _legacy_event(prior, marker, raw, end, last, family, profile):
    line, start, head, prompt, literal = prior
    try:
        name = literal.decode("ascii").rstrip(" ")
    except UnicodeError:
        name = ""
    match, key, positions = classify(family, name, legacy=True)
    frame = body = error = None
    if not marker or marker[1] != prompt:
        error = "unconfirmed_boundary"
    elif end - head > MAX_LINE:
        error = "response_limit"
    else:
        body = raw[head:end]
        frame = "paired_markers"
        if any(v.strip(b"\r ") == prompt.rstrip(b" ") for v in body.split(b"\n")):
            error = "ambiguous_prompt"
            body = None
    signal = None
    if not key:
        signal = archive_signals.screen(family, profile, name, error, body)
        body = None
    return Event(
        line,
        last,
        sha(raw[start:end]),
        name,
        match,
        key,
        positions,
        error,
        frame,
        body,
        signal=signal,
    )


def events(raw, format_name, record, family, profile, stop=None):
    if format_name == "structured":
        return _structured(raw, record, family, profile, stop)
    if format_name == "legacy":
        return _legacy(raw, family, profile, stop)
    raise ValueError("unknown_archive_log")
