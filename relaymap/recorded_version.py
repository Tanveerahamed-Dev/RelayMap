"""Offline recovery for one complete IOS Linux experimental version layout.

The same original response must have failed the ordinary NTC version binding
with incomplete_output. Populate two otherwise empty header captures only.
See docs/recorded-version.md for source boundaries and release limitations.
"""

import hashlib
import io
import re
from datetime import date, time

import textfsm

from . import catalog

_PROFILE = "cisco_ios"
_TEMPLATE = "00ec4a1fabf7f83781c85c205ae8656b5fbee4abff5a30c1d19783d7e218303e"
# The 27-line display includes a restart line and the public notice. The
# 26-line display has two redacted contact lines. Qualify only the observed
# pairs. Never infer a missing restart by accepting a shortened public form.
_NOTICES = {
    27: "a949e0f037ba7b53b6b831fe4d5bb9c1727cf0ae4feb59653c44a8656bf36323",
    26: "969d104c8ed7671210200d3ab33116a1689109024b8e92e8d2bc53d6404433c2",
}
_HEADER = re.compile(
    r"Cisco IOS Software, Linux Software \((I86BI_LINUX(?:L2)?-[A-Z0-9_]{1,64}-M)\), "
    r"Experimental Version ([1-9][0-9]\.[0-9]\(([0-9]{8}):([0-9]{6})\)) "
    r"\[[A-Za-z0-9][A-Za-z0-9_.-]{0,95} [1-9][0-9]{0,5}\]"
)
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
_COMPILED = re.compile(
    r"Compiled ([A-Za-z]{3}) ([0-9]{2})-([A-Za-z]{3})-([0-9]{2}) "
    r"([0-9]{2}):([0-9]{2}) by [a-zA-Z0-9_-]{1,64}"
)
_RESTART = re.compile(
    r"System restarted at (([0-9]{2}):([0-9]{2}):([0-9]{2}) "
    r"[a-zA-Z]{3} ([A-Za-z]{3}) ([A-Za-z]{3}) ([0-9]{1,2}) ([0-9]{4}))"
)
_UPTIME = re.compile(
    r"([A-Za-z][A-Za-z0-9._-]{0,127}) uptime is "
    r"((?:([1-6]) days?, )?([0-9]{1,2}) hours?, ([0-9]{1,2}) minutes?)"
)


def _need(value):
    if not value:
        raise ValueError("unconfirmed_version")


def _capture(expression, value):
    found = re.fullmatch(expression, value)
    _need(found)
    return found.groups("")


def _display(body):
    if not 0 < len(body) <= 16384 or catalog.PAGER.search(body):
        return None
    source = re.sub(rb"\r{1,2}\n", b"\n", body).decode("ascii")
    if re.search(r"[^\x20-\x7e\n]", source) or catalog._REJECTION.search(source):
        return None
    lines = [line for line in source.split("\n") if line.strip()]
    if len(lines) not in (12, 26, 27) or any(len(line) > 512 for line in lines):
        return None
    return source, lines


def _observed(lines):
    image, version, day, clock = _capture(_HEADER, lines[0])
    # These are the only verified profile/format pairs. A removed block
    # cannot silently reclassify a long display as a short one.
    extended = len(lines) > 12
    _need(image.startswith("I86BI_LINUXL2-") == extended)
    built = date(int(day[:4]), int(day[4:6]), int(day[6:]))
    time(int(clock[:2]), int(clock[2:4]), int(clock[4:]))
    start, end = _capture(
        r"Copyright \(c\) ([0-9]{4})-([0-9]{4}) by Cisco Systems, Inc\.", lines[1]
    )
    _need(0 < int(start) <= int(end))
    week, n, month, yy, hour, minutes = _capture(_COMPILED, lines[2])
    # Only the observed modern calendar form is accepted. Emit no patched
    # dates or inferred clock values.
    compiled = date(2000 + int(yy), _MONTH.index(month) + 1, int(n))
    _need(week == _WEEK[compiled.weekday()] and built <= compiled)
    time(int(hour), int(minutes))
    _need(lines[3] == "ROM: Bootstrap program is Linux")
    host, uptime, days, hours, mins = _capture(_UPTIME, lines[4])
    _need(
        all(
            part and part[0].isalnum() and part[-1].isalnum()
            for part in host.split(".")
        )
    )
    _need(int(hours) < 24 and int(mins) < 60)
    for value, unit in re.findall(r"([0-9]+) (days?|hours?|minutes?)", uptime):
        _need(value == str(int(value)) and (int(value) == 1) != unit.endswith("s"))
    _need(lines[5] == "System returned to ROM by reload at 0")
    pos = 6
    restarted = ""
    if len(lines) == 27:
        restarted, h, m, s, week, month, n, year = _capture(_RESTART, lines[pos])
        calendar = date(int(year), _MONTH.index(month) + 1, int(n))
        _need(week == _WEEK[calendar.weekday()] and calendar >= compiled)
        time(int(h), int(m), int(s))
        pos += 1
    (path,) = _capture(r'System image file is "unix:(/[a-zA-Z0-9_./-]+)"', lines[pos])
    _need(not any(p in ("", ".", "..") for p in path[1:].split("/")))
    pos += 1
    reason = "reload at 0"
    if extended:
        _need(lines[pos] == "Last reload reason: Unknown reason")
        reason = lines[pos].partition(": ")[2]
        pos += 1
        notice = "\n".join(lines[pos : pos + 12]).encode("ascii")
        _need(hashlib.sha256(notice).hexdigest() == _NOTICES[len(lines)])
        pos += 12
    _capture(
        r"Linux Unix \(Intel-x86\) processor with [1-9][0-9]{0,9}K bytes of memory\.",
        lines[pos],
    )
    (serial,) = _capture(r"Processor board ID ([0-9]{8})", lines[pos + 1])
    _need(int(serial) > 0)
    ordinary, suffix = _capture(
        r"([1-9][0-9]{0,5}) Ethernet interface(s?)", lines[pos + 2]
    )
    _need(bool(suffix) == (ordinary != "1"))
    pos += 3
    if extended:
        virtual, suffix = _capture(
            r"([1-9][0-9]{0,5}) Virtual Ethernet interface(s?)", lines[pos]
        )
        _need(bool(suffix) == (virtual != "1"))
        pos += 1
    _capture(r"[1-9][0-9]{0,9}K bytes of NVRAM\.", lines[pos])
    # A shortened arbitrary hexadecimal tail could still look like a value.
    # Bind only the explicit end marker seen in these layouts.
    (register,) = _capture(r"Configuration register is (0x0)", lines[pos + 1])
    _need(pos + 2 == len(lines))
    return {
        "software_image": image,
        "version": version,
        "release": "",
        "rommon": "Bootstrap",
        "hostname": host,
        "uptime": uptime,
        "uptime_years": "",
        "uptime_weeks": "",
        "uptime_days": days,
        "uptime_hours": hours,
        "uptime_minutes": mins,
        "reload_reason": reason,
        "running_image": path,
        "hardware": [],
        "serial": [serial],
        "config_register": register,
        "mac_address": [],
        "restarted": restarted,
    }


def recover(profile, body, reason):
    """Return the pinned row shape or None to retain the original failure."""
    if (
        type(profile) is not str
        or profile != _PROFILE
        or type(reason) is not str
        or reason != "incomplete_output"
        or type(body) is not bytes
    ):
        return None
    try:
        display = _display(body)
        if not display:
            return None
        source, lines = display
        expected = _observed(lines)
        template = catalog._template(profile, "version")
        _need(hashlib.sha256(template.encode("utf-8")).hexdigest() == _TEMPLATE)
        native = textfsm.TextFSM(io.StringIO(template))
        (captured,) = native.ParseTextToDicts(source.strip("\n"))
        row = {field.lower(): value for field, value in captured.items()}
        _need(tuple(row) == tuple(expected))
        for field in ("software_image", "version"):
            _need(row[field] == "")
            row[field] = expected[field]
        _need(row == expected)
        catalog._verify_shape(profile, "version", source, [row])
        catalog._verify_values(profile, "version", [row])
        return [row]
    except (
        ValueError,
        IndexError,
        KeyError,
        OSError,
        ImportError,
        textfsm.TextFSMError,
        textfsm.TextFSMTemplateError,
    ):
        return None
