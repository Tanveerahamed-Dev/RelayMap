"""Reconcile saved Nexus default/base IPv4 forwarding bodies and markers.

This second check admits only the literal four-column, single-scope layouts
used in RelayMap's local forwarding examples. It cannot tell whether the
upstream source omitted a whole record or whether hardware forwards traffic.
"""

import base64
import re

from . import forwarding_tables as tables
from .nxos_route_audit import _ROW_LIMIT, _WITNESS_LIMIT, _Unsupported, _lines, _requested


_RULE = re.compile(r"-{3,}(?:\+-{3,}){3}")
_PORT = re.compile(r"Vlan[1-9][0-9]{0,3}|Eth(?:ernet)?[0-9]{1,4}/[0-9]{1,4}")
_FIELDS = {"ip_address", "prefix_length", "nexthop", "interface"}
_MISSING = object()


def _header(lines):
    if next(lines, (0, ""))[1] != tables.HEADER:
        raise _Unsupported("unsupported_header")
    rule = next(lines, (0, ""))[1]
    columns = next(lines, (0, ""))[1]
    # Additional columns (including Partial Install) are not in this gate.
    if not _RULE.fullmatch(rule) or next(lines, (0, ""))[1] != rule:
        raise _Unsupported("unsupported_rule")
    if " ".join(columns.split()) != tables.COLUMN:
        raise _Unsupported("unsupported_columns")


def _path(value):
    try:
        hop, port = tables._path(tables.NX, value)
    except ValueError:
        raise _Unsupported("unsupported_path") from None
    # Requiring an explicit port on every admitted path avoids ambiguous
    # alignment of the separate native next-hop and interface lists.
    if hop == "Drop":
        if port != "Null0":
            raise _Unsupported("unsupported_discard")
    elif not port or not _PORT.fullmatch(port) or (port.startswith("Vlan") and int(port[4:]) > 4094):
        raise _Unsupported("unsupported_interface")
    if tables.HOP.fullmatch(hop):
        address = tables._ip(hop)
        if address.is_multicast or address.is_unspecified or int(address) == 0xffffffff:
            raise _Unsupported("invalid_next_hop")
    return hop, port


def _paths(body):
    lines = _lines(body)
    _header(lines)
    seen = set()
    prefix_line = None
    for line, text in lines:
        if first := tables.PREFIX_LINE.fullmatch(text):
            star, address, length, rest = first.groups()
            try:
                network = tables._net(address, length)
            except ValueError:
                raise _Unsupported("invalid_prefix") from None
            if str(network.prefixlen) != length:
                raise _Unsupported("invalid_prefix")
            key = (int(network.network_address) << 6) | network.prefixlen
            if key in seen:
                raise _Unsupported("duplicate_prefix")
            seen.add(key)
            prefix_line, position = line, 1
            hop, port = _path(rest)
            if hop == "Receive" and network.prefixlen != 32:
                raise _Unsupported("unsupported_receive")
            multipath = bool(tables.HOP.fullmatch(hop))
        else:
            if text[0] not in " \t":
                raise _Unsupported("unsupported_line")
            if prefix_line is None:
                raise _Unsupported("orphan_continuation")
            hop, port = _path(text)
            if not multipath or not tables.HOP.fullmatch(hop):
                raise _Unsupported("mixed_paths")
            position += 1
        yield prefix_line, line, position, bool(star), address, length, hop, port


def _matches_prefix(row, address, length):
    return (type(row) is dict and row.keys() == _FIELDS
            and row["ip_address"] == address and row["prefix_length"] == length
            and type(row["nexthop"]) is list and type(row["interface"]) is list
            and len(row["nexthop"]) == len(row["interface"]))


def audit_nxos_fib(body: bytes, rows, proof, *, indices=()):
    """Check every path; return bounded one-based witnesses for requested rows.

    The caller verifies the run and binds these exact saved response bytes.
    A continued path shares its prefix line and native row, not its path
    position or physical next-hop line. The star is a literal, not a role.
    """
    def result(status, reason, raw=None, parsed=None, paths=None, witnesses=None):
        return {
            "status": status, "reason": reason, "raw_count": raw, "parsed_count": parsed,
            "path_count": paths, "witnesses": witnesses or [],
        }

    if isinstance(rows, (str, bytes, dict)):
        return result("unqualified", "invalid_rows")
    try:
        native = iter(rows)
    except TypeError:
        return result("unqualified", "invalid_rows")
    wanted, index_error = _requested(indices)
    raw = parsed = paths = 0
    witnesses = []
    markers = bytearray()
    problem = current = None
    different = overflow = False
    last = 0
    try:
        for heading, line, position, star, address, length, hop, port in _paths(body):
            if position == 1:
                if current is not None and len(current["nexthop"]) != last:
                    different = True
                raw += 1
                if (raw - 1) % 8 == 0:
                    markers.append(0)
                if star:
                    markers[-1] |= 1 << ((raw - 1) % 8)
                row = next(native, _MISSING)
                current = None
                if row is not _MISSING:
                    parsed += 1
                    if _matches_prefix(row, address, length):
                        current = row
                    else:
                        different = True
            paths += 1
            last = position
            if current is not None and (
                position > len(current["nexthop"]) or current["nexthop"][position - 1] != hop
                or current["interface"][position - 1] != port
            ):
                different = True
            if raw in wanted:
                if len(witnesses) == _WITNESS_LIMIT:
                    overflow = True
                else:
                    witnesses.append({
                        "row_number": raw, "prefix_line": heading, "nexthop_line": line,
                        "path_position": position, "marked": star,
                    })
        if current is not None and len(current["nexthop"]) != last:
            different = True
    except _Unsupported as exc:
        problem = str(exc)

    # A late storage integrity failure must propagate even if the raw layout
    # was unsupported or the witness budget was exceeded.
    for _ in native:
        parsed += 1
        if parsed > _ROW_LIMIT:
            return result("unqualified", "row_limit")
    if problem:
        return result("unqualified", problem, parsed=parsed)
    if raw != parsed:
        return result("mismatch", "row_count_mismatch", raw, parsed, paths)
    if different:
        return result("mismatch", "row_mismatch", raw, parsed, paths)
    if not raw:
        return result("unqualified", "no_data_rows", raw, parsed, paths)
    # Reconstruct the complete forwarding_tables.proof bitmap independently
    # while streaming; do not decode a second full copy of the raw table.
    expected = {
        "scope": "default/base", "prefix_lines": raw, "declared": None,
        "starred": base64.b64encode(markers).decode("ascii"),
    }
    if type(proof) is not dict or type(proof.get("prefix_lines")) is not int or proof != expected:
        return result("mismatch", "proof_mismatch", raw, parsed, paths)
    if overflow or index_error or (wanted and max(wanted) > raw):
        reason = "witness_limit" if overflow else index_error or "invalid_indices"
        return result("unqualified", reason, raw, parsed, paths)
    return result("qualified", None, raw, parsed, paths, witnesses)
