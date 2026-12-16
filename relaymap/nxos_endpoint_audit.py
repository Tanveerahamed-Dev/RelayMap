"""Reconcile saved Nexus ARP and MAC tables for one device and VLAN.

A matching ARP context is mandatory. The FDB does not name a VRF. A learned
port label is neither a physical attachment nor a forwarding decision. The
caller verifies device, origin and the two response digests separately.
"""

import hashlib
import re
from ipaddress import IPv4Address

from .endpoint import _mac
from .ios_endpoint_audit import _MAC
from .nxos_route_audit import _ROW_LIMIT, _WITNESS_LIMIT, _Unsupported, _lines


_VRF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")
_TOTAL = re.compile(r"Total number of entries:[ \t]+(0|[1-9][0-9]{0,6})")
_CLOCK = re.compile(r"-|[0-9]{2}:[0-5][0-9]:[0-5][0-9]")
_VLAN = re.compile(r"[1-9][0-9]{0,3}")
_PART = r"[1-9][0-9]{0,3}"
_L3 = re.compile(rf"mgmt0|Ethernet{_PART}(?:/{_PART}){{1,2}}(?:\.{_PART})?")
_L2 = re.compile(rf"Po{_PART}|Eth{_PART}(?:/{_PART}){{1,2}}")
_CONTEXT = "IP ARP Table for context "
_COLUMNS = ("Address Age MAC Address Interface", "Address Age MAC Address Interface Flags")
_FDB = "VLAN MAC Address Type age Secure NTFY Ports"
_RULES = {
    "---------+-----------------+--------+---------+------+----+------------------",
    "------------+-----------------+----------+-------+------+------+------------------",
}
_MISSING = object()

# Optional printed legends. Pin complete nonblank lines after collapsing
# horizontal whitespace, joined by LF without a final LF. Do not skip an
# arbitrary warning, scope or marker before the table. Sources, respectively:
# Cisco Nexus 5K/6K Programmability Guide (show_arp_table); NTC pinned
# cisco_nxos/show_ip_arp; Cisco document 220269, p.60 (ARP + FDB); Nexus
# 6K NX-OS L2 Interfaces Reference (show mac address-table); NTC pinned
# cisco_nxos/show_mac_address-table. The headers are also accepted alone.
_ARP_LEGENDS = {
    1: {"2e29e200166c361a5975f9acef96e51b6658dfb5aeabde5f92a594fe034f43c1"},
    4: {"82a1a94de877c824e709b5e05fa64ad82d3eb849dded45c49867304323749b2a"},
    7: {"c8021b9ecbdb2c5d6a1df203596917451fac0406eb897a5fc357904a6765e7ce"},
}
_MAC_LEGENDS = {
    3: {"0ff9026d0ed335f5880426f50d59a1523d2c23ec9cdeff67b64dc0f4e7cb0cf9"},
    4: {
        "b247029711cc509b473a072cdf9427a0c86943014dc485b876f8a81869042db2",
        "80bca44f17e1fada84916ea358f26c8f96705701836a1c6e183b9b1be9386b2e",
    },
}


def _address(value):
    if not isinstance(value, str):
        return None
    try:
        ip = IPv4Address(value)
    except ValueError:
        return None
    if ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.packed[0] == 0:
        return None
    return str(ip)


def _vrf(name):
    return bool(isinstance(name, str) and _VRF.fullmatch(name) and name.casefold() != "all")


def nxos_endpoint_selector(address, vlan, vrf):
    """Validate a literal local query without supplying a default context."""
    ip = _address(address)
    if not ip:
        raise ValueError("choose one unicast endpoint IPv4 address")
    if type(vlan) is not int or not 1 <= vlan <= 4094:
        raise ValueError("choose one VLAN from 1 to 4094")
    if not _vrf(vrf):
        raise ValueError("choose one exact Nexus ARP context")
    return ip, vlan, vrf


def _title(lines, arp):
    first = next(lines, (None, ""))[1]
    if not first.lstrip().startswith("Flags:" if arp else "Legend:"):
        return first
    known = _ARP_LEGENDS if arp else _MAC_LEGENDS
    values = [" ".join(first.split())]
    for size in range(1, max(known) + 1):
        if size > 1:
            values.append(" ".join(next(lines, (None, ""))[1].split()))
        if size in known:
            stamp = hashlib.sha256("\n".join(values).encode("ascii")).hexdigest()
            if stamp in known[size]:
                return next(lines, (None, ""))[1]
    raise _Unsupported("unsupported_legend")


def _check_header(lines, arp, report):
    title = _title(lines, arp)
    if arp:
        if title.startswith(_CONTEXT) and _vrf(title[len(_CONTEXT):]):
            report["vrf"] = title[len(_CONTEXT):]
        elif title != "IP ARP Table for all contexts":
            raise _Unsupported("unsupported_header")
        total = _TOTAL.fullmatch(next(lines, (None, ""))[1])
        if not total:
            raise _Unsupported("unsupported_count")
        report["declared_count"] = int(total[1])
        columns = next(lines, (None, ""))[1]
        if not columns.startswith("Address") or " ".join(columns.split()) not in _COLUMNS:
            raise _Unsupported("unsupported_header")
    elif " ".join(title.split()) != _FDB or next(lines, (None, ""))[1] not in _RULES:
        raise _Unsupported("unsupported_header")


def _vlan(label):
    return _VLAN.fullmatch(label) and int(label) <= 4094


def _unicast(value):
    return _MAC.fullmatch(value) and not int(value[:2], 16) & 1 and value != "0000.0000.0000"


def _arp_record(text):
    fields = text.split()
    if len(fields) != 4 or text[0] in " \t":
        raise _Unsupported("unsupported_row")
    address, age, mac, interface = fields
    svi = interface.startswith("Vlan") and _vlan(interface[4:])
    if (not _address(address) or not _CLOCK.fullmatch(age)
            or not (svi or _L3.fullmatch(interface)) or (mac != "INCOMPLETE" and not _unicast(mac))):
        raise _Unsupported("unsupported_row")
    return {"ip_address": address, "age": age, "mac_address": mac, "interface": interface}


def _mac_record(text):
    fields = text.split()
    if len(fields) != 8:
        raise _Unsupported("unsupported_row")
    marker, vlan, mac, kind, age, secure, notify, port = fields
    if marker == "G":
        known = (vlan == "-" or _vlan(vlan)) and (kind, age, port) == ("static", "-", "sup-eth1(R)")
    elif marker == "*" and _vlan(vlan):
        if kind == "dynamic":
            known = re.fullmatch(r"0|[1-9][0-9]{0,9}", age) and _L2.fullmatch(port)
        else:
            known = (kind, age) == ("static", "-") and (port == "Drop" or _L2.fullmatch(port))
    else:
        known = False
    if not known or not _unicast(mac) or (secure, notify) != ("F", "F"):
        raise _Unsupported("unsupported_row")
    return marker, {
        "vlan_id": vlan, "mac_address": mac, "type": kind, "age": age, "secure": secure,
        "ntfy": notify, "ports": port,
    }


def _arp_hit(row, address, vlan):
    if row["ip_address"] != address:
        return None
    if row["mac_address"] == "INCOMPLETE":
        reason = "incomplete"
    elif row["interface"] != "Vlan" + str(vlan):
        reason = "interface_or_vlan_mismatch"
    elif row["age"] == "-":
        reason = "not_dynamic"
    else:
        reason = None
    return {"address": address, "age": row["age"], "mac": _mac(row["mac_address"]),
            "interface": row["interface"], "reason": reason}


def _mac_hit(row, marker, selected, vlan):
    if selected is None or _mac(row["mac_address"]) != selected:
        return None
    # A gateway observation is not a learned endpoint, even if the printed
    # VLAN is '-' or this local router MAC appears on another VLAN.
    if marker != "G" and row["vlan_id"] != str(vlan):
        return None
    return {
        "mac": selected, "vlan": None if row["vlan_id"] == "-" else int(row["vlan_id"]),
        "port": row["ports"], "type": row["type"], "age": row["age"], "marker": marker,
        "reason": "gateway_mac" if marker == "G" else "not_dynamic" if row["type"] != "dynamic" else None,
    }


def _audit(body, rows, query, *, arp, selected=None):
    address, vlan, vrf = query
    report = {
        "status": "unqualified", "reason": None, "vrf": None, "raw_count": None,
        "parsed_count": None, "match_count": None, "truncated": False, "witnesses": [],
    }
    if arp:
        report.update(declared_count=None, incomplete_count=None)
    if isinstance(rows, (str, bytes, dict)):
        return {**report, "reason": "invalid_rows"}
    try:
        native = iter(rows)
    except TypeError:
        return {**report, "reason": "invalid_rows"}
    witnesses = []
    raw = parsed = matches = incomplete = 0
    different = False
    problem = None
    try:
        lines = _lines(body)
        _check_header(lines, arp, report)
        for line, text in lines:
            raw += 1
            if arp:
                expected = _arp_record(text)
                incomplete += expected["mac_address"] == "INCOMPLETE"
                hit = _arp_hit(expected, address, vlan)
            else:
                marker, expected = _mac_record(text)
                hit = _mac_hit(expected, marker, selected, vlan)
            saved = next(native, _MISSING)
            if saved is not _MISSING:
                parsed += 1
                if type(saved) is not dict or saved != expected:
                    different = True
            if hit:
                matches += 1
                if matches <= _WITNESS_LIMIT:
                    witnesses.append({"row_number": raw, "line_number": line, **hit})
    except _Unsupported as exc:
        problem = str(exc)
    # A late storage integrity error overrides an early unknown display.
    for _ in native:
        parsed += 1
        if parsed > _ROW_LIMIT:
            return {**report, "reason": "row_limit"}
    report["parsed_count"] = parsed
    if problem:
        return {**report, "reason": problem}
    report["raw_count"] = raw
    if arp:
        report["incomplete_count"] = incomplete
    if raw != parsed:
        return {**report, "status": "mismatch", "reason": "row_count_mismatch"}
    if different:
        return {**report, "status": "mismatch", "reason": "row_mismatch"}
    if arp:
        if not report["vrf"]:
            return {**report, "reason": "unlabelled_scope"}
        if report["vrf"] != vrf:
            return {**report, "reason": "scope_mismatch"}
        # A pinned fixture has 22 declared, 23 printed, one incomplete.
        # Neither subtracting incompletes nor counting them is established.
        if incomplete:
            return {**report, "reason": "incomplete_count_semantics"}
        if raw != report["declared_count"]:
            return {**report, "reason": "declared_count_mismatch"}
    elif not selected:
        return {**report, "reason": "arp_match_required"}
    report.update(match_count=matches, truncated=matches > _WITNESS_LIMIT, witnesses=witnesses)
    if not raw:
        report["reason"] = "no_data_rows"
    elif not matches:
        report["reason"] = "no_captured_match"
    elif matches > _WITNESS_LIMIT:
        report["reason"] = "witness_limit"
    elif matches > 1:
        report["reason"] = "multiple_matches"
    elif witnesses[0]["reason"]:
        report["reason"] = witnesses[0]["reason"]
    else:
        report["status"] = "qualified"
    return report


def audit_nxos_endpoint(arp_body, mac_body, arp_rows, mac_rows, *, address, vlan, vrf) -> dict:
    """Bind one observed IPv4/VLAN/context to a local learned label, if unique.

    Both complete admitted displays must match all native rows in order.
    A competing ARP for the same IP in this context cannot be discarded by
    selecting just the desired interface. The FDB has no VRF authority.
    """
    query = nxos_endpoint_selector(address, vlan, vrf)
    arp = _audit(arp_body, arp_rows, query, arp=True)
    selected = arp["witnesses"][0]["mac"] if arp["status"] == "qualified" else None
    mac = _audit(mac_body, mac_rows, query, arp=False, selected=selected)
    result = {
        "address": query[0], "vlan": vlan, "vrf": vrf, "arp": arp, "mac": mac,
        "status": "qualified", "reason": None, "candidate": None,
    }
    order = (("arp", arp), ("mac", mac))
    # If no ARP matched but the FDB itself was unreadable, do not lead
    # with an apparent absence on a pair of incompletely checked tables.
    if arp["reason"] == "no_captured_match" and mac["reason"] != "arp_match_required":
        order = tuple(reversed(order))
    for status in ("mismatch", "unqualified"):
        for name, table in order:
            if table["status"] == status:
                return {**result, "status": status, "reason": name + "_" + table["reason"]}
    result["candidate"] = {"mac": selected, "port": mac["witnesses"][0]["port"]}
    return result
