"""Reconcile two narrowly reviewed IOS displays with their verified native rows.

This is a second, offline check, not a parser replacement. A matching projection
says nothing about lines the device never sent, freshness, or attachment.
Only counts, reason codes and requested one-based positions leave this module.
"""

import re
from io import BytesIO
from ipaddress import IPv4Address

from .switch_tables import vlan_number

_MAX_BODY = 16 << 20  # RelayMap's per-response ceiling.
_MAX_LINE = 4096
_MAX_REQUESTS = 256
_MAX_ROWS = 1 << 20  # More rows than either admitted display can fit in 16 MiB.
_ARP_HEADERS = (
    "Protocol Address Age(min) Hardware Addr Type Interface",
    "Protocol Address Age (min) Hardware Addr Type Interface",
)
_MAC_HEADER = "Vlan Mac Address Type Ports"
_MAC_RULE = "---- ----------- -------- -----"
# Cisco Catalyst 9300 XE 17.7, System Management Commands,
# "show mac address-table": optional title and reserved/static rows.
_TITLE_RULE = "-" * 43
_TOTAL = re.compile(r"Total Mac Addresses for this criterion: (0|[1-9][0-9]{0,6})")
_MAC = re.compile(r"[0-9A-Fa-f]{4}(?:\.[0-9A-Fa-f]{4}){2}")
_SVI = re.compile(r"(?:Vlan|Vl)([0-9]{1,4})", re.ASCII | re.IGNORECASE)
# Match a single displayed label, never a comma list or a label prefix.
_LINK = re.compile(
    r"(?:(?:Gi|GigabitEthernet|Fa|FastEthernet|Et|Ethernet|Te|TenGigabitEthernet"
    r"|Fi|FiveGigabitEthernet|Twe|TwentyFiveGigE|Fo|FortyGigabitEthernet"
    r"|Hu|HundredGigE)[0-9]{1,5}(?:/[0-9]{1,5}){1,3}"
    r"|(?:Po|Port-channel)[1-9][0-9]{0,4})",
    re.ASCII | re.IGNORECASE,
)
_PRINTABLE = re.compile(rb"[\t -~]*")
_MISSING = object()


class _Unqualified(Exception):
    """A reason code for an unsupported projection, never capture content."""


def _lines(body):
    if type(body) is not bytes or not body:
        raise _Unqualified("missing_response")
    if len(body) > _MAX_BODY:
        raise _Unqualified("response_limit")
    # A clipped token can still look like a shorter, perfectly valid port.
    if not body.endswith(b"\n"):
        raise _Unqualified("unterminated_line")
    stream = BytesIO(body)
    number = 0
    while line := stream.readline(_MAX_LINE + 4):
        number += 1
        if number > _MAX_ROWS:
            raise _Unqualified("line_count_limit")
        # Same three line endings as catalog.parse, without accepting a bare CR.
        line = line.removesuffix(b"\n").removesuffix(b"\r").removesuffix(b"\r")
        if len(line) > _MAX_LINE:
            raise _Unqualified("line_limit")
        if not _PRINTABLE.fullmatch(line):
            raise _Unqualified("unsupported_bytes")
        if fields := line.decode("ascii").split():
            yield number, fields


def _arp(fields):
    # Cisco support document 12778: an unresolved row can explicitly end
    # with "0 Incomplete ARPA". Preserve its missing interface verbatim.
    if len(fields) == 5 and fields[2:] == ["0", "Incomplete", "ARPA"]:
        protocol, address, age, mac, kind = fields
        interface = ""
    elif len(fields) == 6:
        protocol, address, age, mac, kind, interface = fields
        svi = _SVI.fullmatch(interface)
        if not (
            re.fullmatch(r"-|[0-9]{1,10}", age)
            and _MAC.fullmatch(mac)
            and (
                (svi and vlan_number(svi[1]))
                or _LINK.fullmatch(interface)
                or re.fullmatch(r"(?:GigabitEthernet|Ethernet)[0-9]{1,5}", interface)
            )
        ):
            raise _Unqualified("unsupported_row")
    else:
        raise _Unqualified("unsupported_row")
    if protocol != "Internet" or kind != "ARPA":
        raise _Unqualified("unsupported_row")
    try:
        IPv4Address(address)
    except ValueError:
        raise _Unqualified("unsupported_row") from None
    return {
        "protocol": protocol, "ip_address": address, "age": age,
        "mac_address": mac, "type": kind, "interface": interface,
    }


def _mac(fields):
    if len(fields) != 4:
        raise _Unqualified("unsupported_row")
    vlan, mac, kind, port = fields
    if not _MAC.fullmatch(mac):
        raise _Unqualified("unsupported_row")
    # Reserved group entries and local SVIs account for physical lines only.
    # They are not dynamic endpoint observations.
    if vlan == "All":
        known = kind == "STATIC" and port == "CPU" and int(mac[:2], 16) & 1
    elif vlan_number(vlan):
        svi = _SVI.fullmatch(port)
        known = (
            kind == "STATIC" and svi[1] == vlan
            if svi else kind.lower() in {"dynamic", "static"} and _LINK.fullmatch(port)
        )
    else:
        known = False
    if not known:
        raise _Unqualified("unsupported_row")
    return {
        "vlan_id": vlan, "destination_address": mac, "type": kind,
        "destination_port": [port],
    }


def _requested(indices):
    if isinstance(indices, (str, bytes, dict)):
        raise _Unqualified("invalid_indices")
    try:
        iterator = iter(indices)
    except TypeError:
        raise _Unqualified("invalid_indices") from None
    requested = set()
    for position, index in enumerate(iterator, 1):
        if position > _MAX_REQUESTS:
            raise _Unqualified("index_limit")
        if type(index) is not int or not 1 <= index <= _MAX_ROWS:
            raise _Unqualified("invalid_indices")
        requested.add(index)
    return requested


def _check_header(lines, arp):
    def label():
        return " ".join(next(lines, (0, []))[1])

    first = label()
    if arp:
        if first not in _ARP_HEADERS:
            raise _Unqualified("unsupported_header")
        return
    if first == "Mac Address Table":
        if label() != _TITLE_RULE:
            raise _Unqualified("unsupported_header")
        first = label()
    if first != _MAC_HEADER or label() != _MAC_RULE:
        raise _Unqualified("unsupported_header")


def _audit(body, rows, indices, *, arp):
    def result(status, reason, raw_count=None, parsed_count=None, witnesses=None):
        return {
            "status": status, "reason": reason, "raw_count": raw_count,
            "parsed_count": parsed_count, "witnesses": witnesses or [],
        }

    if isinstance(rows, (str, bytes, dict)):
        return result("unqualified", "invalid_rows")
    try:
        native = iter(rows)
    except TypeError:
        return result("unqualified", "invalid_rows")

    raw_count = parsed_count = 0
    witnesses = []
    total = problem = None
    different = False
    index_problem = None
    try:
        requested = _requested(indices)
    except _Unqualified as exc:
        # Keep reconciling even if the caller requested too many witnesses.
        # A late row disagreement must remain visible in this case too.
        requested, index_problem = set(), str(exc)
    try:
        lines = _lines(body)
        _check_header(lines, arp)

        # Do not stop at a requested witness. Any later unsupported text,
        # row drift or count disagreement invalidates the table's witnesses.
        for line_number, fields in lines:
            if total is not None:
                raise _Unqualified("after_total")
            if not arp and (match := _TOTAL.fullmatch(" ".join(fields))):
                total = int(match[1])
                continue
            expected = _arp(fields) if arp else _mac(fields)
            raw_count += 1
            row = next(native, _MISSING)
            if row is not _MISSING:
                parsed_count += 1
                if type(row) is not dict or row != expected:
                    different = True
            if raw_count in requested:
                witnesses.append({"row_number": raw_count, "line_number": line_number})
    except _Unqualified as exc:
        problem = str(exc)

    # A page integrity error must propagate to the caller, not become a
    # successful prefix or an "unsupported layout" result.
    for _ in native:
        parsed_count += 1
        if parsed_count > _MAX_ROWS:
            return result("unqualified", "row_limit")
    if problem:
        return result("unqualified", problem, parsed_count=parsed_count)
    if not raw_count:
        return result("unqualified", "no_data_rows", 0, parsed_count)
    if total is not None and total != raw_count:
        return result("mismatch", "declared_count_mismatch", raw_count, parsed_count)
    if raw_count != parsed_count:
        return result("mismatch", "row_count_mismatch", raw_count, parsed_count)
    if different:
        return result("mismatch", "row_mismatch", raw_count, parsed_count)
    if index_problem or (requested and max(requested) > raw_count):
        return result("unqualified", index_problem or "invalid_indices", raw_count, parsed_count)
    return result("qualified", None, raw_count, parsed_count, witnesses)


def audit_arp_mac(
    arp_body: bytes, mac_body: bytes, arp_rows, mac_rows, *, arp_indices=(), mac_indices=()
) -> dict:
    """Check every row in order, including duplicates, over one pass of each iterable.

    The caller must bind both verified responses and rows to the same device
    and snapshot. Each request accepts up to 256 row ordinals. Returned lines
    are physical LF/CRLF/CRCRLF numbers including blanks, in capture order.
    Only qualified tables can contribute witnesses. The pair requires both.
    """
    arp = _audit(arp_body, arp_rows, arp_indices, arp=True)
    mac = _audit(mac_body, mac_rows, mac_indices, arp=False)
    statuses = {arp["status"], mac["status"]}
    status = "mismatch" if "mismatch" in statuses else (
        "unqualified" if "unqualified" in statuses else "qualified"
    )
    return {"status": status, "arp": arp, "mac": mac}
