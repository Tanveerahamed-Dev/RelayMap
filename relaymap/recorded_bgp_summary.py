"""Saved Cisco all-family BGP summaries. No network or scope discovery.

A valid physical display is only a candidate. Require the preceding accepted
peer-detail receipt before exposing a summary in the archive review.
"""

import ipaddress
import re
from collections import deque

from .archive_reader import MAX_LINE, encoded, sha
from .catalog import _REJECTION, PAGER

DATASET = "bgp_all_summary"
# Literal named captures from Cisco Genie ShowBgpSummarySuperParser. The
# overloaded final cell stays unchanged, including a printed count of zero.
COLUMNS = (
    "address_family",
    "route_identifier",
    "local_as",
    "bgp_table_version",
    "routing_table_version",
    "our_entry",
    "neighbor",
    "version",
    "as",
    "msg_rcvd",
    "msg_sent",
    "tbl_ver",
    "inq",
    "outq",
    "up_down",
    "state",
)
_DETAIL_FIELDS = frozenset(
    (
        "af",
        "neighbor",
        "vrf",
        "remote_as",
        "local_as",
        "no_prepend",
        "replace_as",
        "link",
        "bgp_version",
        "router_id",
        "session_state",
        "state",
        "time",
        "last_read",
        "last_write",
        "hold_time",
        "keepalive",
        "sessions",
        "established",
        "dropped",
        "reset",
        "local_host",
    )
)
_REQUEST = "8e1800bcb9a758b8a258a3947f553863bf5ef4f79a25ec4bcd87ee45a6887e78"
_LEGACY = "f91027c4a07bd14d9d5b643c0bd0d4601c461e0598bb9f7a7a5d34a3b323f5b2"
_FAMILIES = {
    "IPv4 Unicast",
    "IPv6 Unicast",
    "VPNv4 Unicast",
    "VPNv6 Unicast",
    "L2VPN E-VPN",
}
_HEADER = "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd"
_NUM = r"(?:0|[1-9][0-9]{0,9})"
_WIDE = r"(?:0|[1-9][0-9]{0,18})"
_CLOCK = r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
_AGE = re.compile(rf"{_CLOCK}|[1-9][0-9]{{0,3}}d(?:[01]?[0-9]|2[0-3])h|never")
_STATES = {"Active": "active", "Idle": "idle", "Idle (Admin)": "administrative_idle"}


def identify(family, name):
    if (
        family not in ("cisco@ios", "cisco@ios-xe")
        or type(name) is not str
        or not 0 < len(name) <= 80
        or not name.isascii()
    ):
        return False
    signature = sha(name.encode())
    return signature == _REQUEST or (family == "cisco@ios" and signature == _LEGACY)


def _need(value, code="incomplete_bgp_summary"):
    if not value:
        raise ValueError(code)


def _uint(value):
    _need(re.fullmatch(_NUM, value) and int(value) < 2**32, "invalid_value")
    return int(value)


def _asn(value):
    _need(0 < _uint(value) < 2**32 - 1, "invalid_value")


def _ip(value):
    _need("%" not in value, "invalid_value")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("invalid_value") from None
    _need(not (ip.is_unspecified or ip.is_multicast or ip.is_loopback), "invalid_value")
    if ip.version == 4:
        _need(0 < ip.packed[0] < 224, "invalid_value")
    else:
        _need(ip.ipv4_mapped is None, "invalid_value")
    return ip


def _take(lines, expr):
    _need(lines)
    match = re.fullmatch(expr, " ".join(lines.popleft().split()))
    _need(match)
    return match.groups()


def _bytes(count, amount):
    # Only the corroborated layout with consistent zero/nonzero cell pairs
    # is supported. Other memory-accounting semantics require their own proof.
    _need(bool(_uint(count)) == bool(int(amount)), "bgp_summary_memory_mismatch")
    return int(amount)


def _overview(lines):
    """Read the optional memory panel as ordered structural evidence."""
    if lines and lines[0] == _HEADER:
        return None
    total = 0
    net, amount = _take(
        lines, rf"({_NUM}) network entries using ({_WIDE}) bytes of memory"
    )
    total += _bytes(net, amount)
    paths, amount = _take(
        lines, rf"({_NUM}) path entries using ({_WIDE}) bytes of memory"
    )
    total += _bytes(paths, amount)
    _need(_uint(net) <= _uint(paths), "bgp_summary_count_mismatch")
    a, b, amount = _take(
        lines,
        rf"({_NUM})/({_NUM}) BGP path/bestpath attribute entries using ({_WIDE}) bytes of memory",
    )
    _need(_uint(a) >= _uint(b), "bgp_summary_count_mismatch")
    total += _bytes(a, amount)
    for role in (
        "rrinfo",
        "AS-PATH",
        "community",
        "extended community",
        "route-map cache",
        "filter-list cache",
    ):
        must = role.endswith(" cache")
        if not must and (
            not lines or "BGP " + role + " entries" not in " ".join(lines[0].split())
        ):
            continue
        number, amount = _take(
            lines, rf"({_NUM}) BGP {role} entries using ({_WIDE}) bytes of memory"
        )
        total += _bytes(number, amount)
    (printed,) = _take(lines, rf"BGP using ({_WIDE}) total bytes of memory")
    _need(int(printed) == total, "bgp_summary_memory_mismatch")
    if lines and "received paths for inbound" in lines[0]:
        (soft,) = _take(
            lines, rf"({_NUM}) received paths for inbound soft reconfiguration"
        )
        _need(_uint(soft) <= int(paths), "bgp_summary_count_mismatch")
    metrics = _take(
        lines,
        rf"BGP activity ({_NUM})/({_NUM}) prefixes, ({_NUM})/({_NUM}) paths, scan interval ({_NUM}) secs",
    )
    for counter in metrics:
        _uint(counter)
    # Activity counters are not a snapshot of current per-neighbor prefixes.
    return int(net), int(paths)


def _peer(lines, base):
    """Keep the displayed right edges. A clipped prefix count must fail."""
    first = lines.popleft()
    parts = first.split()
    _need(parts)
    neighbor = parts[0]
    addr = _ip(neighbor)
    single = len(parts) == 1
    if single:
        _need(lines and addr.version == 6, "bgp_summary_wrapped_row")
        line = lines.popleft()
    else:
        line = first
    tokens = list(re.finditer(r"\S+", line))
    if not single:
        tokens = tokens[1:]
    _need(len(tokens) in (9, 10))
    anchor = tokens[0].end()
    # Some public examples redact an address with a longer token. This
    # changes the starting column but leaves the entire numeric grid intact.
    _need(
        (single and anchor == 1) or (not single and 17 <= anchor <= 40),
        "bgp_summary_width",
    )
    _need(
        tuple(m.end() - anchor for m in tokens[:7]) == (0, 13, 21, 29, 38, 43, 48)
        and tokens[7].start() - anchor == 49,
        "bgp_summary_width",
    )
    _need(tokens[0][0] == "4", "unsupported_bgp_version")
    state = line[tokens[8].start() :]
    numeric = state.isascii() and state.isdecimal()
    if numeric:
        _uint(state)
        _need(len(line) - anchor == 66, "bgp_summary_width")
    else:
        _need(
            state in _STATES and tokens[8].start() - anchor == 58, "bgp_summary_width"
        )
    age = tokens[7][0]
    _need(_AGE.fullmatch(age) and not (numeric and age == "never"), "invalid_value")
    cells = [t[0] for t in tokens[:8]]
    _asn(cells[1])
    for number in cells[2:7]:
        _uint(number)
    _need(int(cells[4]) <= int(base[3]), "bgp_summary_table_mismatch")
    row = dict(zip(COLUMNS, (*base, "", neighbor, *cells, state), strict=True))
    note = {"state": "prefix_count" if numeric else _STATES[state]}
    return row, note, addr


def _read(body):
    _need(type(body) is bytes and len(body) <= MAX_LINE, "response_limit")
    _need(body.strip(b" \t\r\n"), "empty_output")
    _need(not PAGER.search(body), "pager")
    clean = re.sub(rb"\r{1,2}\n", b"\n", body)
    _need(not re.search(rb"[^\x20-\x7e\n]", clean), "unsupported_control")
    text = clean.decode("ascii")
    _need(not _REJECTION.search(text), "command_rejected")
    lines = deque()
    for n, line in enumerate(text.split("\n")):
        _need(n < 65536 and len(line) <= 4096, "response_limit")
        if line.strip():
            lines.append(line.strip())
    seen = set()
    rows = []
    notes = []
    while lines:
        (family,) = _take(lines, r"For address family: ([A-Za-z0-9 -]+)")
        _need(family in _FAMILIES and family not in seen, "ambiguous_bgp_family")
        seen.add(family)
        router, local = _take(
            lines, rf"BGP router identifier ([0-9.]{{7,15}}), local AS number ({_NUM})"
        )
        _need(_ip(router).version == 4, "invalid_value")
        _asn(local)
        table, routing = _take(
            lines,
            rf"BGP table version is ({_NUM}), main routing table version ({_NUM})",
        )
        _need(_uint(table) == _uint(routing), "bgp_summary_table_mismatch")
        memory = _overview(lines)
        _need(lines and lines.popleft() == _HEADER, "unconfirmed_bgp_heading")
        identities = set()
        prefixes = 0
        while lines and not lines[0].startswith("For address family:"):
            row, note, key = _peer(lines, (family, router, local, table, routing))
            _need(key not in identities, "ambiguous_bgp_peer")
            identities.add(key)
            if note["state"] == "prefix_count":
                count = int(row["state"])
                _need(
                    memory is not None and count <= memory[0],
                    "bgp_prefix_count_unconfirmed",
                )
                prefixes += count
            rows.append(row)
            notes.append(note)
        _need(identities, "bgp_summary_heading_only")
        if memory is not None:
            _need(prefixes <= memory[1], "bgp_summary_count_mismatch")
    _need(rows, "empty_output")
    return rows, notes


def parse(body):
    """Physical observations only. Run confirm_detail before archive acceptance."""
    return _read(body)[0]


def annotations(body, rows):
    physical, notes = _read(body)
    _need(physical == rows, "recorded_cell_mismatch")
    return notes


def _witness(row):
    """Constrain the fields involved in the join, not the target inventory."""
    _need(
        type(row) is dict
        and row.keys() == _DETAIL_FIELDS
        and all(type(v) is str and len(v) <= 128 for v in row.values()),
        "bgp_detail_invalid",
    )
    _need(
        row["af"] in ("IPv4 Unicast", "VPNv4 Unicast")
        and row["bgp_version"] == "4"
        and row["link"] in ("internal", "external")
        and row["session_state"] in ("Established", "Active", "Idle"),
        "bgp_detail_invalid",
    )
    if row["vrf"]:
        _need(
            row["af"] == "VPNv4 Unicast"
            and row["link"] == "external"
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}", row["vrf"]),
            "bgp_detail_scope_mismatch",
        )
    elif row["af"] == "VPNv4 Unicast":
        _need(row["link"] == "internal", "bgp_detail_scope_mismatch")
    _asn(row["remote_as"])
    if row["local_as"]:
        _asn(row["local_as"])
        _need(
            row["remote_as"] != row["local_as"]
            and row["link"] == "external"
            and row["replace_as"] == "replace-as"
            and row["no_prepend"] == "no-prepend",
            "bgp_detail_invalid",
        )
    else:
        _need(not row["replace_as"] and not row["no_prepend"], "bgp_detail_invalid")
    address = _ip(row["neighbor"])
    # Match the reviewed detail reader's IPv4 endpoint boundary. An
    # unpaired IPv6 summary may be inspected only as a physical candidate.
    _need(address.version == 4, "bgp_detail_invalid")
    connected = row["session_state"] == "Established"
    _need(
        row["sessions"] == str(int(connected))
        and _uint(row["established"]) - _uint(row["dropped"]) == int(connected)
        and _AGE.fullmatch(row["reset"]),
        "bgp_detail_invalid",
    )
    if connected:
        local = _ip(row["local_host"])
        _need(
            row["state"] == "up"
            and _AGE.fullmatch(row["time"])
            and row["time"] != "never"
            and _ip(row["router_id"]).version == 4
            and local.version == address.version
            and local != address
            and re.fullmatch(_CLOCK, row["last_read"])
            and re.fullmatch(_CLOCK, row["last_write"])
            and 0 < _uint(row["keepalive"]) <= _uint(row["hold_time"]) <= 65535
            and int(row["hold_time"]) >= 3,
            "bgp_detail_invalid",
        )
    else:
        _need(
            row["router_id"] == "0.0.0.0"
            and row["state"] in ("", "down")
            and (
                (row["state"] == "down" and _AGE.fullmatch(row["time"]))
                or (not row["state"] and not row["time"])
            )
            and not any(
                row[k]
                for k in (
                    "hold_time",
                    "keepalive",
                    "local_host",
                    "last_read",
                    "last_write",
                )
            ),
            "bgp_detail_invalid",
        )
    return address


def confirm_detail(body, rows, event, prior):
    """Require same-device evidence provided by the archive caller.

    A preceding peer detail has no independent count of received prefixes.
    Match the complete peer-key set and compare observable state roles only
    where neither source names a VRF. Never transfer a label to the summary.
    """
    _need(
        type(event) is int
        and event > 1
        and type(prior) is dict
        and type(prior.get("event")) is int
        and prior["event"] == event - 1,
        "bgp_detail_unavailable",
    )
    _need(prior.keys() == {"event", "rows", "rows_sha256"}, "bgp_detail_invalid")
    earlier = prior["rows"]
    _need(type(earlier) is list and 0 < len(earlier) <= 65536, "bgp_detail_invalid")
    by_key = {}
    seen = set()
    for row in earlier:
        address = _witness(row)
        item = (row["af"], address)
        _need(item not in seen, "ambiguous_bgp_detail")
        seen.add(item)
        by_key[item + (row["remote_as"],)] = row
    pin = sha(encoded(earlier))
    _need(pin == prior["rows_sha256"], "bgp_detail_digest")
    physical, notes = _read(body)
    _need(physical == rows, "recorded_cell_mismatch")
    _need(len(by_key) == len(rows), "bgp_summary_count_mismatch")
    # This saved layout has one router and process across its family blocks.
    _need(
        len({(r["route_identifier"], r["local_as"]) for r in rows}) == 1,
        "bgp_summary_origin_mismatch",
    )
    named = aligned = numeric = admin = 0
    for row, note in zip(rows, notes, strict=True):
        paired = by_key.pop(
            (row["address_family"], _ip(row["neighbor"]), row["as"]), None
        )
        _need(paired, "bgp_summary_peer_mismatch")
        if note["state"] == "prefix_count":
            numeric += 1
        if paired["vrf"]:
            named += 1
            continue
        _need(
            not paired["local_as"]
            and ((row["as"] == row["local_as"]) == (paired["link"] == "internal")),
            "bgp_summary_as_mismatch",
        )
        state = (
            "Established"
            if note["state"] == "prefix_count"
            else "Idle"
            if note["state"] == "administrative_idle"
            else row["state"]
        )
        _need(state == paired["session_state"], "bgp_summary_state_mismatch")
        aligned += 1
        admin += int(note["state"] == "administrative_idle")
    _need(not by_key, "bgp_summary_count_mismatch")
    return {
        "basis": "preceding_bgp_detail",
        "detail_event": prior["event"],
        "detail_rows_sha256": pin,
        "detail_rows": len(earlier),
        "summary_rows": len(rows),
        "named_detail_rows": named,
        "state_agreements": aligned,
        "administrative_qualifiers": admin,
        "numeric_cells": numeric,
        "prefix_counts_verified": False,
    }
