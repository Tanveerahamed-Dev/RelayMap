"""Second check of plain saved IOS XE IPv6 neighbor cache observations.

The caller verifies the selected saved run and binds these exact response
bytes. Cisco Catalyst 9500 IOS XE 17.9, IP Addressing Services, Table 41
defines the age, unknown MAC and state fields. Native row shape is pinned by
RelayMap's cisco_ios/ipv6_neighbors source-index entry. No VRF is printed.
"""

import re
from ipaddress import IPv6Address

from .endpoint import _mac
from .ios_endpoint_audit import _LINK, _MAC
from .ipv6_rib_parse import _Hold, _lines


_HEADER = "IPv6 Address Age Link-layer Addr State Interface"
_ADDRESS = re.compile(r"[a-fA-F0-9:]{2,39}")
_AGE = re.compile(r"-|0|[1-9][0-9]{0,9}")
_SVI = re.compile(r"(?:Vl|Vlan)([1-9][0-9]{0,3})", re.ASCII | re.IGNORECASE)
_SINGLE = re.compile(r"(?:Di|Dialer|Et|Ethernet|GigabitEthernet)(?:0|[1-9][0-9]{0,4})",
                     re.ASCII | re.IGNORECASE)
_DYNAMIC = {"INCMP", "REACH", "STALE", "DELAY", "PROBE", "????"}
_STATIC = {"INCMP", "REACH"}
_LIMIT = 256
_NATIVE_LIMIT = 1 << 20
_MISSING = object()


def _address(token):
    if not isinstance(token, str) or not _ADDRESS.fullmatch(token):
        return None
    try:
        ip = IPv6Address(token)
    except ValueError:
        return None
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.ipv4_mapped is not None:
        return None
    return str(ip)


def _interface(token):
    if not isinstance(token, str):
        return False
    svi = _SVI.fullmatch(token)
    if svi:
        return int(svi[1]) <= 4094
    return bool(_SINGLE.fullmatch(token) or _LINK.fullmatch(token))


def neighbor_selector(address, interface):
    """Canonicalize only the IPv6 address. Never expand an interface alias."""
    canonical = _address(address)
    if not canonical:
        raise ValueError("choose one native unicast IPv6 address without a zone suffix")
    if not _interface(interface):
        raise ValueError("choose one exact supported neighbor interface label")
    return canonical, interface


def _records(body):
    lines = _lines(body)
    title = next(lines, (None, ""))[1]
    if not title.startswith("IPv6 Address") or " ".join(title.split()) != _HEADER:
        raise _Hold("unsupported_header")
    for line, text in lines:
        fields = text.split()
        if len(fields) != 5 or text[0] in " \t":
            raise _Hold("unsupported_row")
        token, age, mac, state, port = fields
        address = _address(token)
        if not address or not _AGE.fullmatch(age) or not _interface(port):
            raise _Hold("unsupported_row")
        if state not in (_STATIC if age == "-" else _DYNAMIC):
            raise _Hold("unsupported_state")
        if mac != "-" and (not _MAC.fullmatch(mac) or int(mac[:2], 16) & 1
                           or mac == "0000.0000.0000"):
            raise _Hold("unsupported_mac")
        yield line, address, {
            "address": token, "age": age, "mac_address": mac, "type": state, "interface": port,
        }


def _witness(number, line, address, row):
    state = row["type"]
    mac = _mac(row["mac_address"])
    reason = None
    if state == "INCMP":
        reason = "incomplete"
    elif state == "????":
        reason = "unknown_state"
    elif not mac:
        reason = "missing_mac"
    return {
        "row_number": number, "line_number": line, "address": address, "interface": row["interface"],
        "mac_address": mac, "state": state, "age": row["age"], "static": row["age"] == "-",
        "reason": reason,
    }


def audit_ios_xe_ipv6_neighbors(body: bytes, rows, *, address, interface) -> dict:
    """Reconcile every row; report bounded witnesses for one literal local key.

    Qualified means a single recorded cache value with a known state and MAC.
    It is not a reachability finding, VRF identification, device attribution,
    cross-table join, physical attachment or evidence of a current network.
    """
    address, interface = neighbor_selector(address, interface)
    result = {
        "status": "unqualified", "reason": None, "address": address, "interface": interface,
        "vrf": None, "raw_count": None, "parsed_count": None, "match_count": None,
        "truncated": False, "witnesses": [],
    }
    if isinstance(rows, (str, bytes, dict)):
        return {**result, "reason": "invalid_rows"}
    try:
        native = iter(rows)
    except TypeError:
        return {**result, "reason": "invalid_rows"}
    witnesses = []
    raw = parsed = matches = 0
    different = False
    problem = None
    try:
        for line, canonical, expected in _records(body):
            raw += 1
            saved = next(native, _MISSING)
            if saved is not _MISSING:
                parsed += 1
                if type(saved) is not dict or saved != expected:
                    different = True
            if canonical == address and expected["interface"] == interface:
                matches += 1
                if matches <= _LIMIT:
                    witnesses.append(_witness(raw, line, canonical, expected))
    except _Hold as exc:
        problem = str(exc)
    # Do not hide a late storage integrity error behind an early unsupported
    # display, duplicate witness, missing row, or display budget.
    for _ in native:
        parsed += 1
        if parsed > _NATIVE_LIMIT:
            return {**result, "reason": "row_limit"}
    result["parsed_count"] = parsed
    if problem:
        return {**result, "reason": problem}
    result["raw_count"] = raw
    if raw != parsed:
        return {**result, "status": "mismatch", "reason": "row_count_mismatch"}
    if different:
        return {**result, "status": "mismatch", "reason": "row_mismatch"}

    result.update(match_count=matches, truncated=matches > _LIMIT, witnesses=witnesses)
    if not raw:
        result["reason"] = "no_data_rows"
    elif not matches:
        result["reason"] = "no_captured_match"
    elif matches > _LIMIT:
        result["reason"] = "witness_limit"
    elif matches > 1:
        result["reason"] = "multiple_matches"
    elif witnesses[0]["reason"]:
        result["reason"] = witnesses[0]["reason"]
    else:
        result["status"] = "qualified"
    return result
