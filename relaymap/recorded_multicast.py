"""Offline IOS multicast evidence. No transport, request creation or endpoint discovery.

Capture keys follow Cisco Genie. Keep the original address, interface and
timer spellings and never infer a routing scope. See docs/recorded-multicast.md.
"""

import ipaddress
import re
from collections import defaultdict, deque

from .archive_reader import MAX_LINE, encoded, sha
from .catalog import _REJECTION, PAGER

PEERS = "pim_neighbors"
INTERFACES = "pim_interfaces"
GROUPS = "igmp_groups"
COLUMNS = {
    PEERS: ("nei_address", "intf", "uptime", "expires", "ver", "dr_prio", "mode"),
    INTERFACES: (
        "address",
        "interface",
        "version",
        "mode",
        "nbr_count",
        "query_interval",
        "dr_priority",
        "dr_address",
    ),
    GROUPS: (
        "intf",
        "group",
        "flags",
        "up_time",
        "group_mode",
        "expire",
        "last_reporter",
    ),
}
# A source has its own up_time, independent of the membership up_time.
SOURCE_COLUMNS = ("source", "up_time", "v3_exp", "csr_exp", "forward", "source_flags")
_SAVED = {
    "97524496e3ec7256d273afdabac5c3d61a37b93a27ca7dbffd228e391240fb30": PEERS,
    "265530d9429d15945034959732c749ea0489c00789576dab12d90e2ecbb9ecf2": INTERFACES,
    "296804b67c5f89502e4a75e6271b270dfa42e5b80358c34f2532ef072663b9f1": GROUPS,
}

# Avoid guessing whether two different interface spellings are aliases.
_NUM = r"(?:0|[1-9][0-9]{0,9})"
_PORT = re.compile(
    rf"(?:(?:GigabitEthernet|TwentyFiveGigE){_NUM}(?:/{_NUM}){{0,7}}(?:\.{_NUM})?"
    rf"|(?:Port-channel|LISP){_NUM}(?:\.{_NUM})?"
    rf"|(?:Loopback|Tunnel|Vlan){_NUM})"
)
_CLOCK = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]")
_UP = re.compile(rf"(?:{_NUM}d(?:[01]?[0-9]|2[0-3])h|{_NUM}w[0-6]d)")
_NEIGHBORS = (
    "PIM Neighbor Table",
    "Mode: B - Bidir Capable, DR - Designated Router, N - Default DR Priority,",
    "      P - Proxy Capable, S - State Refresh Capable, G - GenID Capable,",
    "      L - DR Load-balancing Capable",
    "Neighbor          Interface                Uptime/Expires    Ver   DR",
    "Address                                                            Prio/Mode",
)
_HEADING = (
    "Address          Interface                Ver/   Nbr    Query  DR         DR"
)
_UNITS = "Mode   Count  Intvl  Prior"
_FLAGS = (
    "Flags: L - Local, U - User, SG - Static Group, VG - Virtual Group,",
    "SS - Static Source, VS - Virtual Source,",
    "Ac - Group accounted towards access control limit",
)
_SOURCE_HEAD = (
    "Group source list: (C - Cisco Src Report, U - URD, R - Remote, S - Static,",
    "V - Virtual, M - SSM Mapping, L - Local,",
    "Ac - Channel accounted towards access control limit)",
    "Source Address Uptime v3 Exp CSR Exp Fwd Flags",
)
# Only combinations present in reviewed displays. These are local acceptance
# constraints, not a complete enumeration of platform behavior.
_EXCLUDE = {"", "Ac", "L U", "L U SG"}
_EMPTY = {"L U", "SG", "VG"}
_SOURCED = {"L": "L", "SS": "S", "SSM SS": "S", "SSM": "R"}


def identify(family, name):
    """Only a complete observed digest in its reviewed family selects a reader."""
    if (
        family in ("cisco@ios", "cisco@ios-xe")
        and type(name) is str
        and 0 < len(name) <= 1024
        and name.isascii()
    ):
        return _SAVED.get(sha(name.encode("ascii")))
    return None


def _need(condition, code="incomplete_multicast_display"):
    if not condition:
        raise ValueError(code)


def _uint(text, minimum=0):
    _need(
        re.fullmatch(_NUM, text) and minimum <= int(text) < 2**32,
        "invalid_value",
    )


def _address(value, *, group=False, zero=False):
    if zero and value == "0.0.0.0":
        return
    try:
        parsed = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError("invalid_value") from None
    if group:
        _need(parsed.is_multicast and value != "224.0.0.0", "invalid_value")
    else:
        _need(0 < parsed.packed[0] < 224 and not parsed.is_loopback, "invalid_value")


def _uptime(value):
    if not _CLOCK.fullmatch(value):
        _need(_UP.fullmatch(value), "invalid_value")
        # A local representation bound, not a device counter limit.
        _need(int(re.split("[wd]", value, maxsplit=1)[0]) <= 9999, "invalid_value")


def _port(name):
    _need(len(name) <= 96 and _PORT.fullmatch(name), "unrecognized_multicast_interface")
    if name.startswith("Vlan"):
        _need(1 <= int(name[4:]) <= 4094, "invalid_value")
    for field in re.findall(r"[0-9]+", name):
        _uint(field)


def _fields(line, positions, *, extra=False):
    values = list(re.finditer(r"\S+", line))
    _need(len(values) >= len(positions) and (extra or len(values) == len(positions)))
    _need(all(values[i].start() == column for i, column in enumerate(positions)))
    return [m[0] for m in values]


def _interfaces(lines):
    # The old, narrower second DR heading was observed only without rows.
    if lines == [_HEADING[:70] + "DR", " " * 42 + _UNITS]:
        raise ValueError("multicast_heading_only")
    _need(
        len(lines) >= 2
        and lines[0] == _HEADING
        and lines[1] in (" " * 38 + _UNITS, " " * 42 + _UNITS)
    )
    _need(len(lines) > 2, "multicast_heading_only")
    rows, notes, names = [], [], set()
    for line in lines[2:]:
        address, port, role, count, interval, priority, designated = _fields(
            line, (0, 17, 42, 49, 56, 63, 74)
        )
        _port(port)
        _need(port not in names, "ambiguous_multicast_interface")
        names.add(port)
        _address(address)
        _address(designated, zero=True)
        found = re.fullmatch(r"v(2)/(S|D|SD)", role)
        _need(found)
        _uint(count)
        _uint(interval, 1)
        _uint(priority)
        cells = (address, port, *found.groups(), count, interval, priority, designated)
        rows.append(dict(zip(COLUMNS[INTERFACES], cells, strict=True)))
        if designated == "0.0.0.0":
            marker = "dr_address_zero"
        elif designated == address:
            marker = "dr_address_matches"
        else:
            marker = "dr_address_differs"
        notes.append({"state": marker})
    return rows, notes


def _peer_map(rows):
    """Validate parsed peer evidence and group it by the exact printed port."""
    _need(
        type(rows) is list and 0 < len(rows) <= MAX_LINE // 70,
        "pim_neighbors_unavailable",
    )
    owners = defaultdict(dict)
    designated = {}
    for row in rows:
        _need(
            type(row) is dict
            and row.keys() == set(COLUMNS[PEERS])
            and all(type(v) is str and len(v) <= 32 for v in row.values()),
            "pim_neighbors_invalid",
        )
        port = row["intf"]
        address = row["nei_address"]
        _address(address)
        _port(port)
        _need(address not in owners[port], "ambiguous_multicast_neighbor")
        _uptime(row["uptime"])
        _need(_CLOCK.fullmatch(row["expires"]), "invalid_value")
        _need(row["ver"] == "v2")
        priority, mode = row["dr_prio"], row["mode"]
        _uint(priority)
        # An unmarked zero-priority display is separately attested. Do not
        # accept a clipped positive-priority row ending at the slash.
        _need(
            (not mode and priority == "0")
            or mode in ("G", "S P G", "DR S P G", "DR B S P G")
        )
        if "DR" in mode.split():
            _need(port not in designated, "ambiguous_multicast_designation")
            designated[port] = address
        owners[port][address] = row
    return owners, designated


def _peers(lines):
    # The older five-line legend appeared only without data.
    if len(lines) == 5 and lines == [
        *_NEIGHBORS[:2],
        _NEIGHBORS[2].rstrip(","),
        *_NEIGHBORS[4:],
    ]:
        raise ValueError("multicast_heading_only")
    _need(tuple(lines[:6]) == _NEIGHBORS)
    _need(len(lines) > 6, "multicast_heading_only")
    rows, notes = [], []
    for line in lines[6:]:
        address, port, timers, version, priority, slash, *flags = _fields(
            line, (0, 18, 43, 61, 67, 69), extra=True
        )
        uptime, _, expires = timers.partition("/")
        mode = " ".join(flags)
        _need(slash == "/" and line[69:] == ("/ " + mode if mode else "/"))
        cells = (address, port, uptime, expires, version, priority, mode)
        rows.append(dict(zip(COLUMNS[PEERS], cells, strict=True)))
        notes.append({"state": "dr_marker" if "DR" in flags else "no_dr_marker"})
    _peer_map(rows)
    return rows, notes


def confirm_interfaces(body, rows, event, prior):
    """Corroborate a saved PIM interface display with the preceding peer display.

    The archive reviewer establishes same-device identity and prior event
    acceptance. Neither the digest nor a bare parsed list makes that claim.
    """
    _need(
        type(event) is int
        and event > 1
        and type(prior) is dict
        and type(prior.get("event")) is int
        and prior["event"] == event - 1,
        "pim_neighbors_unavailable",
    )
    _need(set(prior) == {"event", "rows", "rows_sha256"}, "pim_neighbors_invalid")
    _need(rows == parse(INTERFACES, body), "multicast_projection_mismatch")
    owners, designated = _peer_map(prior["rows"])
    pin = sha(encoded(prior["rows"]))
    _need(prior["rows_sha256"] == pin, "pim_neighbors_digest")
    for row in rows:
        port = row["interface"]
        contacts = owners.pop(port, {})
        _need(len(contacts) == int(row["nbr_count"]), "pim_neighbor_count_mismatch")
        _need(row["address"] not in contacts, "pim_address_conflict")
        remote = designated.get(port)
        target = row["dr_address"]
        if target in (row["address"], "0.0.0.0"):
            _need(remote is None, "pim_dr_conflict")
        else:
            _need(remote == target, "pim_dr_conflict")
    _need(not owners, "pim_interface_missing")
    return {
        "basis": "preceding_pim_neighbors",
        "neighbor_event": prior["event"],
        "neighbor_rows_sha256": pin,
        "neighbor_rows": len(prior["rows"]),
        "interface_rows": len(rows),
        "remote_dr_matches": len(designated),
    }


def _value(lines, label):
    _need(lines)
    key, sep, value = lines.popleft().partition(":")
    _need(key == label and sep and (not value or value.startswith(" ")))
    return value.strip()


def _sources(lines, flags):
    _need(lines)
    if lines[0] == "Source list is empty":
        lines.popleft()
        _need(flags not in _SOURCED)
        return []
    _need(flags in _SOURCED)
    for heading in _SOURCE_HEAD:
        _need(lines and lines.popleft() == heading)
    seen = set()
    result = []
    while lines and not lines[0].startswith("Interface:"):
        tokens = lines.popleft().split()
        _need(len(tokens) == len(SOURCE_COLUMNS))
        address, uptime, v3, csr, forward, marker = tokens
        _address(address)
        _need(address not in seen, "ambiguous_multicast_source")
        seen.add(address)
        _uptime(uptime)
        _need(marker == _SOURCED[flags] and forward == "Yes" and csr == "stopped")
        _need(_CLOCK.fullmatch(v3) if marker == "R" else v3 == "stopped")
        result.append(dict(zip(SOURCE_COLUMNS, tokens, strict=True)))
    _need(result)
    return result


def _groups(raw):
    lines = deque(" ".join(v.split()) for v in raw)
    for heading in _FLAGS:
        _need(lines and lines.popleft() == heading)
    _need(lines, "multicast_heading_only")
    rows, notes = [], []
    observed = set()
    while lines:
        port = _value(lines, "Interface")
        _port(port)
        address = _value(lines, "Group")
        _address(address, group=True)
        _need((port, address) not in observed, "ambiguous_multicast_group")
        observed.add((port, address))
        flags = _value(lines, "Flags")
        uptime = _value(lines, "Uptime")
        _uptime(uptime)
        marker = _value(lines, "Group mode")
        if marker == "INCLUDE":
            mode, expire = marker, ""
            _need(flags in _EMPTY or flags in _SOURCED)
        else:
            found = re.fullmatch(r"(EXCLUDE) \(Expires: (\S+)\)", marker)
            _need(found and flags in _EXCLUDE)
            mode, expire = found.groups()
            _need(expire == "never" or _CLOCK.fullmatch(expire), "invalid_value")
        reporter = _value(lines, "Last reporter")
        _address(reporter, zero=flags in ("SG", "SS", "SSM SS"))
        sources = _sources(lines, flags)
        cells = (port, address, flags, uptime, mode, expire, reporter)
        rows.append(dict(zip(COLUMNS[GROUPS], cells, strict=True)))
        notes.append(
            {
                "state": "source_table" if sources else "explicit_no_sources",
                "source": sources,
            }
        )
    return rows, notes


def _read(dataset, body):
    _need(type(dataset) is str and dataset in COLUMNS, "unsupported_dataset")
    _need(type(body) is bytes and len(body) <= MAX_LINE, "response_limit")
    _need(body.strip(b" \r\n\t"), "empty_output")
    # Replace each supported terminator once. A third CR must remain visible.
    clean = re.sub(rb"\r{1,2}\n", b"\n", body)
    _need(not PAGER.search(clean), "pager")
    _need(not re.search(rb"[^\x20-\x7e\n\t]", clean), "unsupported_control")
    _need(dataset == GROUPS or b"\t" not in clean, "unsupported_control")
    text = clean.decode("ascii")
    _need(not _REJECTION.search(text), "command_rejected")
    lines = []
    for line in text.split("\n"):
        _need(len(line) <= 4096, "line_too_long")
        if line.rstrip():
            lines.append(line.rstrip())
    if dataset == INTERFACES:
        return _interfaces(lines)
    if dataset == PEERS:
        return _peers(lines)
    return _groups(lines)


def parse(dataset, body):
    """A header without rows does not establish the absence of peers or groups."""
    return _read(dataset, body)[0]


def annotations(dataset, body, rows):
    """Corroborate raw rows before attaching source details or display markers."""
    current, notes = _read(dataset, body)
    _need(rows == current, "multicast_projection_mismatch")
    return notes
