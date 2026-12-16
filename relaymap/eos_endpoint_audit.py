"""Independently reconcile saved EOS ARP and FDB bytes with native rows.

These are local saved-display observations, not an endpoint join or device
attestation. The caller binds both sources to one verified device and run.
No network requests, commands, refresh, alias expansion or L2 inference.
"""

import re
from io import BytesIO
from ipaddress import IPv4Address

_MAX_BODY = 16 << 20
_MAX_LINE = 4096
_MAX_ROWS = 1 << 20
_MAX_REQUESTS = 256
_UNSET = object()

_PRINTABLE = re.compile(rb"[\t -~]*")
_MAC = re.compile(r"[0-9A-Fa-f]{4}(?:\.[0-9A-Fa-f]{4}){2}")
_DECIMAL = re.compile(r"(?:0|[1-9][0-9]{0,9})")
_CLOCK = r"[0-9]{1,7}:[0-5][0-9]:[0-5][0-9]"
_AGE_CLOCK = re.compile(_CLOCK)
_LAST_MOVE = re.compile(rf"(?:[1-9][0-9]{{0,6}} days?, )?{_CLOCK} ago")
_VLAN = re.compile(r"[1-9][0-9]{0,3}")
_SVI = re.compile(r"Vlan([1-9][0-9]{0,3})")
_ARP_LINK = re.compile(r"(?:Ethernet[1-9][0-9]{0,4}(?:/[1-9][0-9]{0,4})?|Port-Channel[1-9][0-9]{0,5})")
_MANAGEMENT = re.compile(r"Management[1-9][0-9]{0,4}")
_FDB_PORT = re.compile(r"(?:Et[1-9][0-9]{0,4}(?:/[1-9][0-9]{0,4})?|Po[1-9][0-9]{0,5})")
_VRF = re.compile(r"VRF:[ \t]+([A-Za-z0-9_][A-Za-z0-9_.-]{0,62})")
_ARP_HEADER = re.compile(r"Address Age \((min|sec)\) Hardware Addr Interface")
_FDB_TITLE = "Mac Address Table"
_FDB_RULE = re.compile(r"-{20,128}")
_FDB_COLUMNS = "Vlan Mac Address Type Ports Moves Last Move"
_FDB_COLUMN_RULE = "---- ----------- ---- ----- ----- ---------"
_MULTICAST_TITLE = "Multicast Mac Address Table"
_MULTICAST_COLUMNS = "Vlan Mac Address Type Ports"
_MULTICAST_COLUMN_RULE = "---- ----------- ---- -----"
_TOTAL = re.compile(r"Total Mac Addresses for this criterion: (0|[1-9][0-9]{0,6})")


class _Held(Exception):
    def __init__(self, reason, line=None):
        self.reason = reason
        self.line = line


def _lines(body):
    if type(body) is not bytes or not body:
        raise _Held("missing_response")
    if len(body) > _MAX_BODY:
        raise _Held("response_limit")
    if not body.endswith(b"\n"):
        raise _Held("unterminated_line")

    stream = BytesIO(body)
    number = 0
    while raw_line := stream.readline(_MAX_LINE + 4):
        number += 1
        if number > _MAX_ROWS:
            raise _Held("line_count_limit", number)
        # The catalog accepts LF, CRLF and terminal CRCRLF. Never accept bare
        # CR/control framing. Count blank physical lines in witness positions.
        raw_line = raw_line.removesuffix(b"\n").removesuffix(b"\r").removesuffix(b"\r")
        if len(raw_line) > _MAX_LINE:
            raise _Held("line_limit", number)
        if not _PRINTABLE.fullmatch(raw_line):
            raise _Held("unsupported_bytes", number)
        if raw_line.strip():
            yield number, raw_line.decode("ascii")


def _label(text):
    return " ".join(text.split())


def _vlan(text):
    return bool(_VLAN.fullmatch(text) and int(text) <= 4094)


def _mac(text, line):
    if not _MAC.fullmatch(text):
        raise _Held("invalid_mac_address", line)
    digits = text.replace(".", "").lower()
    if digits == "000000000000" or int(digits[:2], 16) & 1:
        raise _Held("not_unicast_mac", line)
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def _indices(indices):
    if isinstance(indices, (str, bytes, dict)):
        raise _Held("invalid_indices")
    try:
        iterator = iter(indices)
    except TypeError:
        raise _Held("invalid_indices") from None

    requested = set()
    for index, value in enumerate(iterator, 1):
        if index > _MAX_REQUESTS:
            raise _Held("index_limit")
        if type(value) is not int or not 1 <= value <= _MAX_ROWS:
            raise _Held("invalid_indices")
        requested.add(value)
    return requested


def _arp_entries(lines, info):
    first_number, first = next(lines, (None, ""))
    if first.startswith("VRF:"):
        matched = _VRF.fullmatch(first)
        if not matched or matched[1].casefold() == "all":
            raise _Held("unsupported_vrf_header", first_number)
        info.update(vrf=matched[1], vrf_line=first_number)
        first_number, first = next(lines, (None, ""))
    header = _ARP_HEADER.fullmatch(_label(first)) if first.startswith("Address") else None
    if not header:
        raise _Held("unsupported_header", first_number)
    age_unit = info["age_unit"] = header[1]

    for number, text in lines:
        if text.lstrip().startswith(("VRF:", "Address ")):
            raise _Held("multiple_scope_or_headers", number)
        fields = text.split(None, 3)
        if len(fields) != 4 or not text[0].isdigit():
            raise _Held("unsupported_arp_row", number)
        ip, age, mac, interface = fields
        try:
            address = IPv4Address(ip)
        except ValueError:
            raise _Held("invalid_ipv4_address", number) from None
        if address.is_unspecified or address.is_loopback or address.is_multicast or address.is_reserved:
            raise _Held("not_unicast_ipv4_address", number)
        if not (age == "-" or _DECIMAL.fullmatch(age) or (age_unit == "sec" and _AGE_CLOCK.fullmatch(age))):
            raise _Held("unsupported_arp_age", number)
        canonical_mac = _mac(mac, number)
        local, separator, displayed_port = interface.partition(", ")
        svi = _SVI.fullmatch(local)
        if svi:
            if not _vlan(svi[1]) or (separator and not _ARP_LINK.fullmatch(displayed_port)):
                raise _Held("unsupported_arp_interface", number)
        elif not (_ARP_LINK.fullmatch(interface) or _MANAGEMENT.fullmatch(interface)):
            raise _Held("unsupported_arp_interface", number)
        expected = {"ip_address": ip, "age": age, "mac_address": mac, "interface": interface,
                    "vrf": info["vrf"] or ""}
        if not svi:
            endpoint_reason = "vlan_not_printed"
        elif age == "-":
            endpoint_reason = "arp_age_unconfirmed"
        elif info["vrf"] is None:
            endpoint_reason = "vrf_not_printed"
        else:
            endpoint_reason = None
        yield number, expected, {
            "address": str(address), "mac": canonical_mac, "interface": interface,
            "local_interface": local, "displayed_l2_interface": displayed_port or None,
            "vlan": svi[1] if svi else None, "vrf": info["vrf"], "age": age, "age_unit": age_unit,
            "kind": "resolved_unicast_arp", "endpoint_eligible": endpoint_reason is None,
            "reason": endpoint_reason,
        }


def _expect_label(lines, expected, reason):
    number, text = next(lines, (None, ""))
    actual = _label(text)
    known = expected == actual if isinstance(expected, str) else expected.fullmatch(actual)
    if not known:
        raise _Held(reason, number)
    return number


def _fdb_entries(lines, info):
    _expect_label(lines, _FDB_TITLE, "unsupported_header")
    _expect_label(lines, _FDB_RULE, "unsupported_header")
    _expect_label(lines, _FDB_COLUMNS, "unsupported_header")
    _expect_label(lines, _FDB_COLUMN_RULE, "unsupported_header")
    for number, text in lines:
        total = _TOTAL.fullmatch(_label(text))
        if total:
            info.update(unicast_total=int(total[1]), unicast_total_line=number)
            break
        fields = text.split(None, 5)
        if len(fields) not in (4, 6):
            raise _Held("unsupported_fdb_row", number)
        vlan, mac, kind, port = fields[:4]
        if not _vlan(vlan):
            raise _Held("invalid_vlan", number)
        canonical_mac = _mac(mac, number)
        if not _FDB_PORT.fullmatch(port):
            raise _Held("unsupported_fdb_port", number)
        if kind == "STATIC" and len(fields) == 4:
            moves = last_move = ""
        elif (kind == "DYNAMIC" and len(fields) == 6 and _DECIMAL.fullmatch(fields[4])
              and _LAST_MOVE.fullmatch(fields[5])):
            moves, last_move = fields[4], fields[5][:-4]
            info["dynamic_count"] += 1
        else:
            raise _Held("unsupported_fdb_row", number)
        expected = {"vlan_id": vlan, "mac_address": mac, "type": kind, "destination_port": [port],
                    "moves": moves, "last_move": last_move}
        yield number, expected, {
            "mac": canonical_mac, "vlan": vlan, "port": port, "type": kind,
            "moves": moves or None, "last_move": last_move or None,
            "kind": "dynamic_unicast_fdb" if kind == "DYNAMIC" else "static_unicast_context",
            "endpoint_eligible": kind == "DYNAMIC",
            "reason": None if kind == "DYNAMIC" else "non_dynamic_mac",
        }
    else:
        raise _Held("missing_unicast_total")

    # Some releases print a second table even with no multicast entries. Do
    # not drop populated multicast, extra FDB tables, banners or tail content.
    number, tail = next(lines, (None, ""))
    if number is None:
        return
    if _label(tail) != _MULTICAST_TITLE:
        raise _Held("after_unicast_total", number)
    _expect_label(lines, _FDB_RULE, "unsupported_multicast_header")
    _expect_label(lines, _MULTICAST_COLUMNS, "unsupported_multicast_header")
    _expect_label(lines, _MULTICAST_COLUMN_RULE, "unsupported_multicast_header")
    number, footer = next(lines, (None, ""))
    total = _TOTAL.fullmatch(_label(footer))
    if not total or int(total[1]) != 0:
        raise _Held("unsupported_multicast_entries" if number is not None else "missing_multicast_total", number)
    info.update(multicast_total=0, multicast_total_line=number)
    number, _ = next(lines, (None, ""))
    if number is not None:
        raise _Held("after_multicast_total", number)


def _audit(body, rows, requested_indices, *, arp):
    if arp:
        info = {"vrf": None, "vrf_line": None, "age_unit": None}
        entries = _arp_entries
    else:
        info = {"unicast_total": None, "unicast_total_line": None, "dynamic_count": 0,
                "multicast_total": None, "multicast_total_line": None}
        entries = _fdb_entries
    raw_count = parsed_count = 0

    def result(status, reason, line=None, *, raw_count=None, parsed_count=None, witnesses=()):
        qualified = status == "qualified"
        scope = dict(info)
        if not qualified and arp:
            # A recognized early label cannot be used once the table is held.
            scope.update(vrf=None, vrf_line=None, age_unit=None)
        if not qualified and not arp:
            scope["dynamic_count"] = None
        return {
            "status": status, "reason": reason, "reason_line": line,
            "raw_count": raw_count, "parsed_count": parsed_count, "witnesses": list(witnesses),
            "closure": ("whole_saved_body_no_device_count" if arp else "whole_saved_counted_unicast")
            if qualified else None,
            **scope,
        }

    if isinstance(rows, (str, bytes, dict)):
        return result("unqualified", "invalid_rows")
    try:
        native = iter(rows)
    except TypeError:
        return result("unqualified", "invalid_rows")

    problem = first_mismatch = index_problem = None
    witnesses = []
    try:
        requested = _indices(requested_indices)
    except _Held as issue:
        requested, index_problem = set(), issue.reason
    try:
        for number, expected, witness in entries(_lines(body), info):
            raw_count += 1
            row = next(native, _UNSET)
            if row is not _UNSET:
                parsed_count += 1
                if first_mismatch is None and (type(row) is not dict or row != expected):
                    first_mismatch = number
            if raw_count in requested:
                witnesses.append({"row_number": raw_count, "line_number": number, **witness})
    except _Held as issue:
        problem = issue

    # Continue through the native iterable even after malformed or mismatched
    # raw text. A later corrupt PagedRows page must propagate, never qualify.
    for _ in native:
        parsed_count += 1
        if parsed_count > _MAX_ROWS:
            return result("unqualified", "row_limit")
    if problem is not None:
        return result("unqualified", problem.reason, problem.line, parsed_count=parsed_count)
    counts = {"raw_count": raw_count, "parsed_count": parsed_count}
    if arp and not raw_count:
        return result("unqualified", "no_data_rows", **counts)
    if not arp and info["unicast_total"] != raw_count:
        return result("mismatch", "declared_count_mismatch", info["unicast_total_line"], **counts)
    if raw_count != parsed_count:
        return result("mismatch", "row_count_mismatch", **counts)
    if first_mismatch is not None:
        return result("mismatch", "row_mismatch", first_mismatch, **counts)
    if index_problem or (requested and max(requested) > raw_count):
        return result("unqualified", index_problem or "invalid_indices", **counts)
    return result("qualified", None, **counts, witnesses=witnesses)


def audit_eos_arp_mac(
    arp_body: bytes, mac_body: bytes, arp_rows, mac_rows, *, arp_indices=(), mac_indices=()
) -> dict:
    """Reconcile two full local EOS observations against exact native rows.

    Require a single ARP header, with an optional preceding printed VRF label,
    and a counted complete unicast FDB block, optionally followed by an exact
    counted empty multicast block. Requested positions are 1-based; bounded
    output includes only qualified per-table witnesses. A static FDB row and
    unresolved ARP age remain context rather than calculated observations.
    Matching saved contents do not establish table completeness on the device,
    freshness, VLAN-to-VRF binding, physical attachment, FIB or reachability.
    """
    arp = _audit(arp_body, arp_rows, arp_indices, arp=True)
    mac = _audit(mac_body, mac_rows, mac_indices, arp=False)
    statuses = {arp["status"], mac["status"]}
    status = "mismatch" if "mismatch" in statuses else (
        "unqualified" if "unqualified" in statuses else "qualified"
    )
    return {"status": status, "arp": arp, "mac": mac}
