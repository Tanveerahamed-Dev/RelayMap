"""Second check of saved Nexus interface/address observations.

Only the brief and detailed single-scope layouts from the local lab, routing,
and IP-interface examples are in scope. A result reconciles the supplied
bytes with parsed rows. It does not prove an address is unique or reachable.
"""

import re
from ipaddress import IPv4Address, IPv4Network

# Use the same bounded byte framing, physical lines and error discipline as
# the companion RIB audit. Neither path reads files or starts a collection.
from .nxos_route_audit import _ROW_LIMIT, _WITNESS_LIMIT, _Unsupported, _lines


_MISSING = object()
_IP = r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}"
_PORT = r"(?:Vlan[1-9][0-9]{0,3}|Eth(?:ernet)?[0-9]{1,4}/[0-9]{1,4})"
_FLAGS = r"(protocol-(?:up|down))/(link-(?:up|down))/(admin-(?:up|down))"
_TITLE = re.compile(r'IP Interface Status for VRF "([A-Za-z0-9][A-Za-z0-9_.:-]{0,63})"(\(1\))?')
_COLUMNS = re.compile(r"Interface[ \t]+IP[ \t]+Address[ \t]+Interface[ \t]+Status")
_BRIEF = re.compile(rf"({_PORT})[ \t]+({_IP}|unassigned)[ \t]+{_FLAGS}")
_DETAIL = re.compile(rf"({_PORT}), Interface status: {_FLAGS}, iod: [0-9]{{1,10}},")
_ADDRESS = re.compile(
    rf"[ \t]+IP address: ({_IP}), IP subnet: ({_IP}/(?:0|[1-9][0-9]?)) "
    r"(secondary )?route-preference: (0|[1-9][0-9]{0,2}), tag: (0|[1-9][0-9]{0,9})"
)
_MTU = re.compile(r"[ \t]+IP MTU: ([1-9][0-9]{0,4}) bytes \(using link MTU\)")
_EMPTY_TEXT = (
    "broadcast", "proxy_arp", "ip_local_proxy_arp", "multicast_routing", "icmp_redirects",
    "ip_directed_broadcast", "ip_forwarding", "icmp_unreachables", "icmp_port_unreachables",
    "ip_unicast_rpf", "ip_load_sharing", "wccp_redirect_outbound", "wccp_redirect_inbound",
    "wccp_redirect_exclude", "acl_out", "unnumbered_parent_intf",
)
_SECONDARY = ("secondary_ip_address", "secondary_ip_subnet", "secondary_route_pref", "secondary_route_tag")


def _unicast(value):
    if not isinstance(value, str) or len(value) > 15:
        return False
    try:
        ip = IPv4Address(value)
    except ValueError:
        return False
    return not (ip.is_multicast or ip.is_unspecified or int(ip) == 0xffffffff)


def _requested(addresses):
    if isinstance(addresses, (str, bytes, dict)):
        return set(), "invalid_addresses"
    try:
        iterator = iter(addresses)
    except TypeError:
        return set(), "invalid_addresses"
    selected = set()
    for n, address in enumerate(iterator, 1):
        if n > _WITNESS_LIMIT:
            return set(), "address_limit"
        if not _unicast(address):
            return set(), "invalid_addresses"
        selected.add(address)
    return selected, None


def _base(vrf, port, protocol, link, admin):
    if port.startswith("Vlan") and int(port[4:]) > 4094:
        raise _Unsupported("unsupported_interface")
    return {"vrf": vrf, "interface": port, "proto": protocol, "link": link, "status": admin}


def _brief_rows(lines, vrf, selected):
    if not _COLUMNS.fullmatch(next(lines, (0, ""))[1]):
        raise _Unsupported("unsupported_columns")
    for number, text in lines:
        match = _BRIEF.fullmatch(text)
        if not match:
            raise _Unsupported("unsupported_brief_row")
        port, ip, proto, link, admin = match.groups()
        if ip != "unassigned" and not _unicast(ip):
            raise _Unsupported("invalid_address")
        expected = {**_base(vrf, port, proto, link, admin), "ip_address": ip}
        yield expected, [(number, ip, "primary")] if ip in selected else []


def _detail_rows(lines, vrf, selected):
    for _, title in lines:
        header = _DETAIL.fullmatch(title)
        if not header:
            raise _Unsupported("unsupported_interface_header")
        expected = _base(vrf, *header.groups())
        expected.update(dict.fromkeys(_EMPTY_TEXT, ""))
        expected.update({k: [] for k in (*_SECONDARY, "multicast_groups", "unnumbered_child_intfs")})
        addresses = set()
        hits = []
        for number, text in lines:
            if mtu := _MTU.fullmatch(text):
                if not addresses:
                    raise _Unsupported("missing_primary")
                expected["mtu"] = mtu[1]
                break
            match = _ADDRESS.fullmatch(text)
            if not match:
                raise _Unsupported("unsupported_address_line")
            ip, subnet, secondary, pref, tag = match.groups()
            if not secondary and addresses:
                # A permissive scalar projection can silently keep only the last IP.
                raise _Unsupported("duplicate_primary")
            if secondary and not addresses:
                raise _Unsupported("missing_primary")
            if ip in addresses:
                raise _Unsupported("duplicate_address")
            try:
                network = IPv4Network(subnet, strict=True)
            except ValueError:
                raise _Unsupported("invalid_subnet") from None
            if not _unicast(ip) or int(pref) > 255 or int(tag) > 0xffffffff:
                raise _Unsupported("invalid_address_context")
            token = IPv4Address(ip)
            if (token not in network or (network.prefixlen < 31 and
                                        token in (network.network_address, network.broadcast_address))):
                raise _Unsupported("invalid_address_context")
            addresses.add(ip)
            if secondary:
                for key, value in zip(_SECONDARY, (ip, subnet, pref, tag), strict=True):
                    expected[key].append(value)
            else:
                expected.update(ip_address=ip, subnet=subnet, route_pref=pref, route_tag=tag)
            if ip in selected:
                hits.append((number, ip, "secondary" if secondary else "primary"))
        else:
            raise _Unsupported("incomplete_interface")
        yield expected, hits


def _observations(dataset, body, selected):
    if dataset not in ("interfaces", "ip_interfaces"):
        raise _Unsupported("unsupported_dataset")
    lines = _lines(body)
    title = _TITLE.fullmatch(next(lines, (0, ""))[1])
    brief = dataset == "interfaces"
    # Only the literal (1) suffix from the brief fixtures is supported. It is
    # not a native field and must not be interpreted as a row count.
    if not title or bool(title[2]) != brief:
        raise _Unsupported("unsupported_header")
    project = _brief_rows if brief else _detail_rows
    seen = set()
    for expected, hits in project(lines, title[1], selected):
        if expected["interface"] in seen:
            raise _Unsupported("duplicate_interface")
        seen.add(expected["interface"])
        yield expected, hits


def audit_nxos_owner_table(dataset, body: bytes, rows, *, addresses=()):
    """Check the full table and return only requested literal IPv4 witnesses.

    Each detailed native row represents one interface, possibly with many
    address lines. The caller authenticates the saved bytes and decides which
    witnesses are relevant. No raw text or truncated witness set is returned.
    """
    def result(status, reason, raw=None, parsed=None, witnesses=None):
        return {"status": status, "reason": reason, "raw_count": raw,
                "parsed_count": parsed, "witnesses": witnesses or []}

    if isinstance(rows, (str, bytes, dict)):
        return result("unqualified", "invalid_rows")
    try:
        native = iter(rows)
    except TypeError:
        return result("unqualified", "invalid_rows")
    selected, address_error = _requested(addresses)
    raw = parsed = 0
    witnesses = []
    different = overflow = False
    problem = None
    try:
        for expected, hits in _observations(dataset, body, selected):
            raw += 1
            row = next(native, _MISSING)
            if row is not _MISSING:
                parsed += 1
                if type(row) is not dict or row != expected:
                    different = True
            for line, ip, role in hits:
                if len(witnesses) >= _WITNESS_LIMIT:
                    overflow = True
                    break
                witnesses.append({
                    "row_number": raw, "line_number": line, "interface": expected["interface"],
                    "vrf": expected["vrf"], "address": ip, "role": role,
                })
    except _Unsupported as exc:
        problem = str(exc)
    # Continue through native pages even after a refusal. Storage/integrity
    # errors must propagate rather than become an ordinary unsupported shape.
    for _ in native:
        parsed += 1
        if parsed > _ROW_LIMIT:
            return result("unqualified", "row_limit")
    if problem:
        return result("unqualified", problem, parsed=parsed)
    if raw != parsed:
        return result("mismatch", "row_count_mismatch", raw, parsed)
    if different:
        return result("mismatch", "row_mismatch", raw, parsed)
    if not raw:
        return result("unqualified", "no_data_rows", raw, parsed)
    if overflow or address_error:
        return result("unqualified", address_error or "witness_limit", raw, parsed)
    return result("qualified", None, raw, parsed, witnesses)
