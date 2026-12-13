"""Strict IOS and IOS XE health observations. Sources in docs/ios-health.md.

Rows preserve displayed cells as strings. Diagnostics describe one display
at a time and never establish clock accuracy, reachability or memory health.
"""

import datetime
import ipaddress
import re
from collections import Counter

PROFILE = "cisco_ios"
COMMANDS = {
    "memory": "show memory statistics",
    "clock": "show clock",
    "ntp": "show ntp associations",
}
COLUMNS = {
    "memory": ("name", "head", "total", "used", "free", "lowest", "largest"),
    "clock": ("time", "timezone", "dayweek", "month", "day", "year"),
    "ntp": (
        "mode_code",
        "configured",
        "remote",
        "refid",
        "stratum",
        "receive_time",
        "poll",
        "reach",
        "delay",
        "offset",
        "disp",
    ),
}

_MEMORY_HEADER = "Head Total(b) Used(b) Free(b) Lowest(b) Largest(b)"
_POOLS = {"Processor", "I/O", "Driver te", "lsmpi_io"}
_TRACE = re.compile(r"Tracekey *: +[0-9]#[0-9a-fA-F]{32}")
_WEEK = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTH = (
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)
_CLOCK = re.compile(
    r"([*.]?)([0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}) ([A-Za-z][A-Za-z0-9_]{0,15}) ([A-Za-z]{3}) ([A-Za-z]{3}) ([0-9]{1,2}) ([0-9]{4})"
)

_NTP_HEADER = "address ref clock st when poll reach delay offset disp"
# A symbol can mean different things in different IOS legends. Each entry
# is bound to the complete line in the source that supplied its labels.
_LEGENDS = {
    "* sys.peer, # selected, + candidate, - outlyer, x falseticker, ~ configured": "sys_peer",
    "* master (synced), # master (unsynced), + selected, - candidate, ~ configured": "master",
}
_REMOTE = re.compile(r"([*#+x-]?)(~?)([0-9.]+)")
_REFERENCE = {".INIT.", ".STEP.", ".LOCL."}


def _need(condition, code="incomplete_output"):
    if not condition:
        raise ValueError(code)


def _uint(value, maximum):
    _need(
        0 < len(value) <= 20 and value.isdecimal() and int(value) <= maximum,
        "invalid_value",
    )
    return int(value)


def _memory(lines):
    trace = bool(_TRACE.fullmatch(lines[0]))
    if trace:
        lines = lines[1:]
    _need(lines and lines[0] == _MEMORY_HEADER, "unrecognized_output")
    _need(1 < len(lines) <= len(_POOLS) + 1)
    rows, notes, names = [], [], set()
    for line in lines[1:]:
        # Only the first column can contain embedded spaces.
        fields = line.rsplit(" ", 6)
        _need(len(fields) == 7)
        name, head, *counters = fields
        _need(name in _POOLS and name not in names, "ambiguous_output")
        names.add(name)
        _need(re.fullmatch(r"[0-9A-Fa-f]{1,16}", head), "invalid_value")
        total, used, free, low, large = (_uint(n, 2**64 - 1) for n in counters)
        _need(used + free == total and low <= free and large <= free, "invalid_value")
        rows.append(dict(zip(COLUMNS["memory"], fields, strict=True)))
        notes.append(
            {
                "state": "processor_pool" if name == "Processor" else "additional_pool",
                "tracekey_present": trace,
            }
        )
    _need("Processor" in names)
    return rows, notes


def _clock(lines):
    _need(len(lines) == 1, "ambiguous_output")
    match = _CLOCK.fullmatch(lines[0])
    _need(match, "unrecognized_output")
    marker, *fields = match.groups()
    stamp, _, weekday, month, day, year = fields
    # Avoid a locale-dependent parser or interpreting a zone abbreviation as
    # a UTC offset. Validate the displayed calendar and clock independently.
    # Some ISO parsers normalize 24:00:00 to the next day's midnight.
    _need(int(stamp[:2]) < 24, "invalid_value")
    try:
        date = datetime.date(int(year), _MONTH.index(month) + 1, int(day))
        datetime.time.fromisoformat(stamp)
    except ValueError:
        raise ValueError("invalid_value") from None
    _need(weekday == _WEEK[date.weekday()], "invalid_value")
    state = {"*": "asterisk", ".": "period", "": "unmarked"}[marker]
    return [dict(zip(COLUMNS["clock"], fields, strict=True))], [
        {"state": state, "marker": marker}
    ]


def _ntp(lines):
    _need(lines[0] == _NTP_HEADER, "unrecognized_output")
    _need(len(lines) >= 3 and lines[-1] in _LEGENDS)
    roles = dict(item.split(" ", 1) for item in lines[-1].split(", "))
    rows, notes = [], []
    starred = set()
    for line in lines[1:-1]:
        fields = line.split()
        _need(len(fields) == 9)
        marker = _REMOTE.fullmatch(fields[0])
        _need(marker, "invalid_value")
        mode, configured, remote = marker.groups()
        _need(not mode or mode in roles, "invalid_value")
        if mode == "*":
            starred.add(remote)
            _need(len(starred) == 1, "ambiguous_output")
        refid, stratum, when, poll, reach, delay, offset, disp = fields[1:]
        # Local representation bound. No vendor-specific maximum is assumed.
        _need(max(len(delay), len(offset), len(disp)) <= 16, "invalid_value")
        try:
            ipaddress.IPv4Address(remote)
            if refid not in _REFERENCE:
                ipaddress.IPv4Address(refid)
        except ValueError:
            raise ValueError("invalid_value") from None
        _uint(stratum, 16)
        if when != "-":
            _uint(when, 2**32 - 1)
        _need(_uint(poll, 2**32 - 1) > 0, "invalid_value")
        _need(
            re.fullmatch(r"[0-7]{1,3}", reach) and int(reach, 8) <= 255, "invalid_value"
        )
        _need(re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", delay), "invalid_value")
        _need(re.fullmatch(r"-?[0-9]+(?:\.[0-9]+)?", offset), "invalid_value")
        # Preserve the documented, full-width token only. Do not assume a
        # different trailing point is complete or add any missing digits.
        _need(
            disp == "15937." or re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", disp),
            "invalid_value",
        )
        cells = (mode, configured, remote, *fields[1:])
        rows.append(dict(zip(COLUMNS["ntp"], cells, strict=True)))
        notes.append(
            {
                "state": "reach_zero" if int(reach, 8) == 0 else "reach_nonzero",
                "legend": _LEGENDS[lines[-1]],
                "role": roles.get(mode),
            }
        )
    return rows, notes


def _read(dataset, text):
    _need(isinstance(dataset, str) and dataset in COMMANDS, "unsupported_dataset")
    _need(isinstance(text, str) and text.strip(), "empty_output")
    text = text.replace("\r\r\n", "\n").replace("\r\n", "\n")
    _need(not re.search(r"[^\x20-\x7e\t\n]", text), "unsupported_control")
    lines = []
    for line in text.split("\n"):
        _need(len(line) <= 4096, "line_too_long")
        if line.strip():
            lines.append(" ".join(line.split()))
    return {"memory": _memory, "clock": _clock, "ntp": _ntp}[dataset](lines)


def requested(item):
    return item.get("platform") == PROFILE and any(
        key in COMMANDS for key in item.get("datasets", ())
    )


def parse(dataset, text):
    """Return the full ordered table or raise a fixed, value-free error."""
    return _read(dataset, text)[0]


def contextual_rows(table):
    return zip(table["health_context"], table["rows"], strict=True)


def role_change(left, right):
    """Only compare annotation sets attached to otherwise identical cells."""
    if "health_context" not in left or "health_context" not in right:
        return {}

    def group(table):
        seen = {}
        for context, row in contextual_rows(table):
            key = tuple(sorted(row.items()))
            seen.setdefault(key, Counter())[tuple(sorted(context.items()))] += 1
        return seen

    before, after = group(left), group(right)
    changed = 0
    for key in before.keys() & after.keys():
        a, b = before[key], after[key]
        changed += min((a - b).total(), (b - a).total())
    return {"health_context_changes": changed} if changed else {}


def annotations(dataset, text, rows):
    """Corroborate the supplied rows before attaching local observations."""
    projected, notes = _read(dataset, text)
    _need(rows == projected, "incomplete_output")
    return notes
