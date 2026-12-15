"""Archive-only IOS advertised-route observations. Never construct a request.

The caller establishes a complete structured frame and earlier, accepted
receipts from one device. Only the proof and fixed hold codes are report-safe.
The selection and the optional table contain operational values.
"""

import ipaddress
import re
from dataclasses import dataclass, field

from . import recorded_bgp_summary as summary
from . import recorded_vrf
from .archive_reader import MAX_EVENTS, MAX_LINE, encoded, sha
from .catalog import _REJECTION, PAGER

DATASET = "bgp_advertised_routes"
# Cisco Genie's advertised-route schema and named captures. The first two
# are the bound peer and family. The rest are printed by this display.
COLUMNS = (
    "neighbor",
    "address_family",
    "bgp_table_version",
    "local_router_id",
    "route_distinguisher",
    "default_vrf",
    "status_codes",
    "prefix",
    "next_hop",
    "metric",
    "localprf",
    "weight",
    "path",
    "origin_codes",
)

_NAME = r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}"
_IP = r"[0-9.]{7,15}"
_NUM = r"(?:0|[1-9][0-9]{0,9})"
_REQUEST = re.compile(
    rf"show ip bgp (?:vpnv4 vrf ({_NAME}) )?neighbors ({_IP}) advertised-routes"
)
_VERSION = re.compile(rf"BGP table version is ({_NUM}), local router ID is ({_IP})")
_RD = re.compile(
    rf"Route Distinguisher: ({_NUM}):({_NUM}) \(default for vrf ({_NAME})\)"
)
# Keep the terminal space. Losing the last digit and entire rows together
# can otherwise make a clipped count agree with the smaller table.
_TOTAL = re.compile(rf"Total number of prefixes ({_NUM}) ")
_LEGEND = (
    "Status codes: s suppressed, d damped, h history, * valid, > best, i - internal,",
    "              r RIB-failure, S Stale, m multipath, b backup-path, f RT-Filter,",
    "              x best-external, a additional-path, c RIB-compressed,",
    "Origin codes: i - IGP, e - EGP, ? - incomplete",
    "RPKI validation codes: V valid, I invalid, N Not found",
)
_HEADER = "     Network          Next Hop            Metric LocPrf Weight Path"
_RECEIPT = {"event", "rows", "rows_sha256"}


@dataclass(frozen=True)
class Selection:
    dataset = DATASET
    neighbor: str = field(repr=False)
    scope: str = field(repr=False)


class _Hold(ValueError):
    """A fixed code suitable for a masked report."""


def _need(condition, code="incomplete_bgp_advertised"):
    if not condition:
        raise _Hold(code)


def _address(value, *, zero=False):
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise _Hold("invalid_value") from None
    _need(
        (zero and ip.is_unspecified) or (0 < ip.packed[0] < 224 and not ip.is_loopback),
        "invalid_value",
    )


def identify(family, name):
    """Match the entire historical spelling and the exact recorded ending."""
    if (
        family not in ("cisco@ios", "cisco@ios-xe")
        or type(name) is not str
        or not 8 < len(name) <= 128
        or not recorded_vrf.has_filter(name)
    ):
        return None
    match = _REQUEST.fullmatch(name[:-8])
    if not match:
        return None
    scope, peer = match.groups("")
    if scope and (family != "cisco@ios" or not recorded_vrf._valid_scope(scope)):
        return None
    try:
        _address(peer)
    except _Hold:
        return None
    return Selection(peer, scope)


def _counter(raw, maximum=2**32 - 1):
    _need(re.fullmatch(_NUM, raw) and int(raw) <= maximum, "invalid_value")
    return int(raw)


def _field(value, *, numeric=False):
    """Require the complete column, including its mandatory separator."""
    token = value.strip(" ")
    expected = token.rjust(len(value) - 1) if numeric else token.ljust(len(value) - 1)
    _need(value == expected + " ", "bgp_advertised_width")
    return token


def _route(line):
    _need(64 <= len(line) <= 75, "bgp_advertised_width")
    _need(line[:5] in (" *>  ", " *>i "), "bgp_advertised_status")
    status = line[:5].strip()
    prefix = _field(line[5:22])
    hop = _field(line[22:38])
    metric = _field(line[38:49], numeric=True)
    pref = _field(line[49:56], numeric=True)
    weight = _field(line[56:63], numeric=True)
    _need(re.fullmatch(rf"{_IP}/[0-9]{{1,2}}", prefix), "invalid_value")
    try:
        net = ipaddress.IPv4Network(prefix, strict=True)
    except ValueError:
        raise _Hold("invalid_value") from None
    _need(str(net) == prefix, "invalid_value")
    _address(str(net.network_address), zero=net.prefixlen == 0)
    _address(hop, zero=True)
    _counter(metric)
    _need(bool(pref) == (status == "*>i"), "bgp_advertised_width")
    if pref:
        _counter(pref)
    _counter(weight, 65535)
    path = re.fullmatch(rf"(?:({_NUM}) )?([i?])", line[63:])
    _need(path, "bgp_advertised_path")
    asn, origin = path.groups("")
    if asn:
        _need(_counter(asn, 2**32 - 2) > 0, "invalid_value")
    return status, prefix, hop, metric, pref, weight, asn, origin


def _lines(body):
    _need(type(body) is bytes and len(body) <= MAX_LINE, "response_limit")
    _need(body.strip(b" \r\n"), "empty_output")
    _need(not PAGER.search(body), "pager")
    clean = re.sub(rb"\r{1,2}\n", b"\n", body)
    _need(not re.search(rb"[^\x20-\x7e\n]", clean), "unsupported_control")
    text = clean.decode("ascii")
    _need(not _REJECTION.search(text), "command_rejected")
    _need(text.endswith("\n"))
    _need(text.count("\n") <= 65536, "response_limit")
    lines = text.removesuffix("\n").split("\n")
    _need(all(len(line) <= 4096 for line in lines), "response_limit")
    if lines[-1] == "":
        lines.pop()
    return lines


def _display(lines, peer, rd):
    total = _TOTAL.fullmatch(lines.pop())
    _need(total, "bgp_advertised_total")
    count = _counter(total[1])
    # A standalone, explicit terminal zero is the only admitted empty form.
    if count == 0:
        _need(lines == [""], "bgp_advertised_count_mismatch")
        return []
    _need(len(lines) >= 10 and lines[-1] == "" and lines[6:8] == ["", _HEADER])
    version = _VERSION.fullmatch(lines[0])
    _need(
        version
        and tuple(s.removesuffix(" ") for s in lines[1:4]) == _LEGEND[:3]
        and tuple(lines[4:6]) == _LEGEND[3:]
    )
    table, router = version.groups()
    _counter(table)
    _address(router)
    _need(
        router not in (peer["neighbor"], peer["router_id"]),
        "bgp_advertised_router_mismatch",
    )
    begin = 8
    if peer["vrf"]:
        match = _RD.fullmatch(lines[begin])
        _need(match and match[3] == peer["vrf"], "bgp_advertised_scope_mismatch")
        _need(match[1] + ":" + match[2] == rd, "bgp_advertised_rd_mismatch")
        begin += 1
    else:
        _need(
            not lines[begin].startswith("Route Distinguisher:"),
            "bgp_advertised_scope_mismatch",
        )
    _need(len(lines) - begin - 1 == count, "bgp_advertised_count_mismatch")
    head = (
        peer["neighbor"],
        peer["af"],
        table,
        router,
        rd,
        peer["vrf"],
    )
    seen = set()
    rows = []
    for line in lines[begin:-1]:
        cells = _route(line)
        _need(cells[1] not in seen, "ambiguous_bgp_advertised")
        seen.add(cells[1])
        rows.append(dict(zip(COLUMNS, head + cells, strict=True)))
    return rows


def _receipt(prior, event, reason):
    _need(
        type(prior) is dict
        and prior.keys() == _RECEIPT
        and type(prior["event"]) is int
        and 0 < prior["event"] < event
        and type(prior["rows"]) is list
        and 0 < len(prior["rows"]) <= 65536
        and type(prior["rows_sha256"]) is str,
        reason,
    )
    return prior["rows"]


def _detail(selection, event, prior):
    _need(
        type(selection) is Selection
        and type(selection.scope) is str
        and (not selection.scope or recorded_vrf._valid_scope(selection.scope))
        and type(selection.neighbor) is str
        and type(event) is int
        and 1 < event <= MAX_EVENTS,
        "bgp_advertised_unconfirmed",
    )
    _address(selection.neighbor)
    earlier = _receipt(prior, event, "bgp_detail_unavailable")
    family = "VPNv4 Unicast" if selection.scope else "IPv4 Unicast"
    found = None
    # A summary cannot distinguish two scopes for the same family and
    # endpoint. Keep its join as strict as the original summary receipt.
    peers = {}
    for pos, row in enumerate(earlier, 1):
        try:
            summary._witness(row)
        except ValueError:
            raise _Hold("bgp_detail_invalid") from None
        key = (row["af"], row["neighbor"])
        _need(key not in peers, "ambiguous_bgp_detail")
        peers[key] = row["remote_as"]
        if (row["af"], row["vrf"], row["neighbor"]) == (
            family,
            selection.scope,
            selection.neighbor,
        ):
            found = pos, row
    pin = sha(encoded(earlier))
    _need(pin == prior["rows_sha256"], "bgp_detail_digest")
    _need(found, "bgp_advertised_peer_mismatch")
    pos, row = found
    _need(row["session_state"] == "Established", "bgp_advertised_peer_inactive")
    return (
        row,
        peers,
        {
            "basis": "earlier_bgp_detail",
            "detail_event": prior["event"],
            "detail_rows_sha256": pin,
            "detail_rows": len(earlier),
            "detail_row": pos,
            "named_scope": bool(selection.scope),
        },
    )


def _inventory(selection, event, inventory, proof):
    if not selection.scope:
        return ""
    _need(type(inventory) is tuple and len(inventory) == 1, "vrf_inventory_unavailable")
    _receipt(inventory[0], event, "vrf_inventory_unavailable")
    # A VRF name can be reused with a different RD. Never carry a peer
    # from before the accepted inventory across a refresh, even for zero.
    _need(inventory[0]["event"] < proof["detail_event"], "bgp_advertised_event_order")
    try:
        rows = recorded_vrf._inventory(inventory, selection.scope, proof)
    except (ValueError, TypeError):
        raise _Hold("bgp_advertised_inventory_mismatch") from None
    rd = rows[proof["inventory_row"] - 1].get("rd")
    _need(
        type(rd) is str and re.fullmatch(rf"{_NUM}:{_NUM}", rd),
        "bgp_advertised_rd_mismatch",
    )
    admin, assigned = rd.split(":")
    _need(0 < _counter(admin, 65535), "bgp_advertised_rd_mismatch")
    _counter(assigned)
    return rd


def _summary(event, prior, peer, peers, rows, proof):
    """Check the linked summary. Its received count never verifies this total."""
    _need(prior is not None, "bgp_advertised_summary_unavailable")
    reason = "bgp_advertised_summary_mismatch"
    earlier = _receipt(prior, event, reason)
    _need(
        prior["event"] == proof["detail_event"] + 1
        and prior["event"] != proof.get("inventory_event"),
        reason,
    )
    process = set()
    entry = None
    for row in earlier:
        _need(
            type(row) is dict
            and row.keys() == set(summary.COLUMNS)
            and all(type(v) is str and len(v) <= 128 for v in row.values()),
            reason,
        )
        key = (row["address_family"], row["neighbor"])
        _need(peers.pop(key, None) == row["as"] and row["version"] == "4", reason)
        process.add((row["route_identifier"], row["local_as"]))
        if key == (peer["af"], peer["neighbor"]):
            entry = row
    pin = sha(encoded(earlier))
    _need(
        pin == prior["rows_sha256"] and not peers and entry and len(process) == 1,
        reason,
    )
    _need(_counter(entry["local_as"], 2**32 - 2) > 0, reason)
    _counter(entry["state"])
    _address(entry["route_identifier"])
    _need(
        entry["route_identifier"] not in (peer["neighbor"], peer["router_id"]), reason
    )
    _counter(entry["bgp_table_version"])
    _need(entry["bgp_table_version"] == entry["routing_table_version"], reason)
    if rows:
        _need(
            entry["route_identifier"] == rows[0]["local_router_id"]
            and entry["bgp_table_version"] == rows[0]["bgp_table_version"],
            reason,
        )
    proof.update(summary_event=prior["event"], summary_rows_sha256=pin)


def qualify(selection, body, event, prior, inventory=(), prior_summary=None):
    """Return (private rows, masked proof, hold). Only a verified zero yields []."""
    try:
        lines = _lines(body)
        peer, peers, proof = _detail(selection, event, prior)
        rd = _inventory(selection, event, inventory, proof)
        rows = _display(lines, peer, rd)
        _summary(event, prior_summary, peer, peers, rows, proof)
    except _Hold as exc:
        return None, {}, str(exc)
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        OverflowError,
    ):
        return None, {}, "bgp_advertised_unconfirmed"
    if selection.scope:
        proof["rd_confirmed"] = bool(rows)
    proof["printed_prefixes"] = len(rows)
    return rows, proof, None
