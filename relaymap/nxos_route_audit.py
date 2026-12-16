"""Offline second check of plain default-VRF Nexus RIB displays.

This is not a general device parser. The admitted forms come from the local
forwarding, lab, routing and directional-evidence examples. An accepted result
means all printed sections in these bytes reconcile with the verified native
rows. It does not attest to a complete device RIB, freshness, or forwarding.
"""

import re
from io import BytesIO
from ipaddress import IPv4Address, IPv4Network


_BODY_LIMIT = 16 << 20
_LINE_LIMIT = 4096
_ROW_LIMIT = 1 << 20  # More native rows than can fit in the bounded layout.
_WITNESS_LIMIT = 256
_TITLE = 'IP Route Table for VRF "default"'
_LEGEND = (
    "'*' denotes best ucast next-hop",
    "'**' denotes best mcast next-hop",
    "'[x/y]' denotes [preference/metric]",
    "'%<string>' in via output denotes VRF <string>",
)
_PRINTABLE = re.compile(rb"[\t -~]*")
_ADDRESS = r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}"
_PREFIX = re.compile(
    rf"({_ADDRESS})/(0|[1-9][0-9]?),[ \t]+ubest/mbest:[ \t]+"
    r"(0|[1-9][0-9]{0,5})/(0|[1-9][0-9]{0,5})(,[ \t]+attached)?"
)
_PATH = re.compile(
    rf"[ \t]+\*via[ \t]+({_ADDRESS}),[ \t]+"
    r"(?:(Vlan[1-9][0-9]{0,3}|Eth(?:ernet)?[0-9]{1,4}/[0-9]{1,4}),[ \t]+)?"
    r"\[(0|[1-9][0-9]{0,2})/(0|[1-9][0-9]{0,9})\],[ \t]+"
    r"([0-9]{1,5}d(?:[01][0-9]|2[0-3])h),[ \t]+"
    r"(static|direct|local|ospf-[1-9][0-9]{0,4})(?:,[ \t]+(intra))?"
)
_MISSING = object()


class _Unsupported(Exception):
    """Fixed reason only. Never put the captured line into a message."""


def _lines(body):
    if type(body) is not bytes or not body:
        raise _Unsupported("missing_response")
    if len(body) > _BODY_LIMIT:
        raise _Unsupported("response_limit")
    if not body.endswith(b"\n"):
        raise _Unsupported("unterminated_line")
    stream = BytesIO(body)
    number = 0
    while line := stream.readline(_LINE_LIMIT + 4):
        number += 1
        if number > _ROW_LIMIT:
            raise _Unsupported("line_count_limit")
        # Preserve physical line numbers for LF, CRLF and CRCRLF, like the
        # catalog reader. A stray CR, escape or non-ASCII separator is unknown.
        line = line.removesuffix(b"\n").removesuffix(b"\r").removesuffix(b"\r")
        if len(line) > _LINE_LIMIT:
            raise _Unsupported("line_limit")
        if not _PRINTABLE.fullmatch(line):
            raise _Unsupported("unsupported_bytes")
        if text := line.rstrip(b" \t"):
            yield number, text.decode("ascii")


def _sections(body):
    lines = _lines(body)
    if next(lines, (None, None))[1] != _TITLE:
        raise _Unsupported("unsupported_header")
    first = True
    for number, text in lines:
        if first and text == _LEGEND[0]:
            for expected in _LEGEND[1:]:
                if next(lines, (None, None))[1] != expected:
                    raise _Unsupported("unsupported_legend")
        else:
            yield number, text
        first = False


def _header(match):
    address, length, unicast, multicast, attached = match.groups()
    if multicast != "0" or unicast == "0":
        raise _Unsupported("unsupported_best_counts")
    try:
        network = IPv4Network((address, int(length)), strict=True)
    except ValueError:
        raise _Unsupported("invalid_prefix") from None
    return network, int(unicast), bool(attached)


def _expected(match, network, attached):
    address, port, distance, metric, uptime, protocol, kind = match.groups()
    try:
        hop = IPv4Address(address)
    except ValueError:
        raise _Unsupported("invalid_next_hop") from None
    if (hop.is_multicast or hop.is_unspecified or int(hop) == 0xffffffff
            or int(distance) > 255 or int(metric) > 0xffffffff
            or (port and port.startswith("Vlan") and int(port[4:]) > 4094)):
        raise _Unsupported("unsupported_path")
    if attached != (protocol in {"direct", "local"}):
        raise _Unsupported("attachment_marker_mismatch")
    if attached and (not port or hop not in network or distance != "0" or metric != "0"
                     or (network.prefixlen < 31 and hop in (network.network_address, network.broadcast_address))
                     or (protocol == "local" and network.prefixlen != 32)):
        raise _Unsupported("unsupported_attached_path")
    if protocol.startswith("ospf-") != bool(kind) or (kind and not port):
        raise _Unsupported("unsupported_protocol_type")
    return {
        "vrf": "default", "protocol": protocol, "type": kind or "",
        "network": str(network.network_address), "prefix_length": str(network.prefixlen),
        "distance": distance, "metric": metric, "nexthop_ip": address,
        "nexthop_if": port or "", "uptime": uptime, "nexthop_vrf": "",
        "tag": "", "segid": "", "tunnelid": "", "encap": "",
    }


def _requested(indices):
    if isinstance(indices, (str, bytes, dict)):
        return set(), "invalid_indices"
    try:
        iterator = iter(indices)
    except TypeError:
        return set(), "invalid_indices"
    selected = set()
    for ordinal, index in enumerate(iterator, 1):
        if ordinal > _WITNESS_LIMIT:
            return set(), "index_limit"
        if type(index) is not int or not 1 <= index <= _ROW_LIMIT:
            return set(), "invalid_indices"
        selected.add(index)
    return selected, None


def audit_nxos_rib(body: bytes, rows, *, indices=()):
    """Check every native row, retaining only requested one-based line pairs.

    The caller verifies and binds the exact saved response bytes. A witness
    links a prefix heading AND its specific path to a native parsed ordinal.
    No witnesses survive clipping, unsupported syntax, drift or invalid requests.
    """
    def result(status, reason, raw=None, parsed=None, prefixes=None, witnesses=None):
        return {
            "status": status, "reason": reason, "raw_count": raw, "parsed_count": parsed,
            "prefix_count": prefixes, "witnesses": witnesses or [],
        }

    if isinstance(rows, (str, bytes, dict)):
        return result("unqualified", "invalid_rows")
    try:
        native = iter(rows)
    except TypeError:
        return result("unqualified", "invalid_rows")

    requested, index_error = _requested(indices)
    witnesses = []
    seen = set()
    network = prefix_line = None
    raw = parsed = declared = printed = 0
    attached = different = False
    problem = count_error = None
    try:
        for number, line in _sections(body):
            if header := _PREFIX.fullmatch(line):
                if network is not None and printed != declared:
                    count_error = count_error or ("orphan_prefix" if not printed else "declared_count_mismatch")
                network, declared, attached = _header(header)
                # Fold a canonical IPv4 prefix and its mask into a bounded key.
                key = (int(network.network_address) << 6) | network.prefixlen
                if key in seen:
                    raise _Unsupported("duplicate_prefix")
                seen.add(key)
                prefix_line, printed = number, 0
                continue
            match = _PATH.fullmatch(line)
            if not match:
                raise _Unsupported("unsupported_line")
            if network is None:
                raise _Unsupported("orphan_path")
            expected = _expected(match, network, attached)
            printed += 1
            raw += 1
            observed = next(native, _MISSING)
            if observed is not _MISSING:
                parsed += 1
                if type(observed) is not dict or observed != expected:
                    different = True
            if raw in requested:
                witnesses.append({"row_number": raw, "prefix_line": prefix_line, "nexthop_line": number})
        if network is not None and printed != declared:
            count_error = count_error or ("orphan_prefix" if not printed else "declared_count_mismatch")
    except _Unsupported as exc:
        problem = str(exc)

    # Exhaust even a paged result after a layout refusal. A page-integrity
    # exception must reach the caller instead of masquerading as a normal hold.
    for _ in native:
        parsed += 1
        if parsed > _ROW_LIMIT:
            return result("unqualified", "row_limit")
    if problem:
        return result("unqualified", problem, parsed=parsed)
    if count_error:
        return result("mismatch", count_error, raw, parsed, len(seen))
    if raw != parsed:
        return result("mismatch", "row_count_mismatch", raw, parsed, len(seen))
    if different:
        return result("mismatch", "row_mismatch", raw, parsed, len(seen))
    if not raw:
        return result("unqualified", "no_data_rows", raw, parsed, len(seen))
    if index_error or (requested and max(requested) > raw):
        return result("unqualified", index_error or "invalid_indices", raw, parsed, len(seen))
    return result("qualified", None, raw, parsed, len(seen), witnesses)
