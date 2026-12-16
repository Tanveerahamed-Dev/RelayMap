"""Strict second check of already-saved IOS CDP detail port labels.

This is neither a discovery nor an identity decision. The caller verifies the
source body, dataset, profile, receipt and origin. The two labels are one
printed observation; they do not establish wiring, freshness or forwarding.

Cisco IOS CDP Command Reference, Table 4 (Interface versus Port ID):
https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/cdp/command/cdp-cr-book.pdf#page=39
Counted detail example (the phone fields themselves are not supported):
https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst3650/software/release/16-9/configuration_guide/nmgmt/b_169_nmgmt_3650_cg.pdf#page=42
Only the compact fictional test_ios_cdp shape and the C2960/C3560X switch
blocks in the source-index cisco_ios/cdp fixtures are covered. Neither
pinned NTC file prints a total. A missing count is never manufactured.
"""

from ipaddress import IPv4Address
import re

from .nxos_route_audit import _ROW_LIMIT, _Unsupported, _lines


_LIMIT = 16384
_MISSING = object()
_SEPARATOR = "-" * 25
_TOTAL = re.compile(r"Total cdp entries displayed : (0|[1-9][0-9]{0,4})")
_PART = r"(?:0|[1-9][0-9]{0,2})"
_GI = rf"GigabitEthernet{_PART}(?:/{_PART}){{1,2}}"
_PORT = re.compile(_GI)
_PAIR = re.compile(rf"Interface: ({_GI}),  Port ID \(outgoing port\): ({_GI})")
_NAME_PART = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_ADDRESS = re.compile(r"  IP address: ((?:[0-9]{1,3}\.){3}[0-9]{1,3})")
_SWITCH = re.compile(r"Platform: (cisco WS-C(2960|3560X)-[1-9][0-9]?[A-Z]{1,4}(?:-[A-Z])?),  Capabilities: (Switch IGMP)")
_TIMER = re.compile(r"Holdtime : ([1-9][0-9]{0,4}) sec")
_VERSION = re.compile(
    r"Cisco IOS Software, (C2960|C3560E) Software \(\1-[A-Z0-9]{1,24}-M\), "
    r"Version [0-9]{1,2}\.[0-9]{1,2}\([0-9]{1,3}\)SE[0-9]{1,2}, RELEASE SOFTWARE \(fc[0-9]\)"
)
_NOTICE = re.compile(r"Copyright \(c\) 1986-20[0-9]{2} by Cisco Systems, Inc\.")
_COMPILE = re.compile(
    r"Compiled (?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (?:0[1-9]|[12][0-9]|3[01])-"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-[0-9]{2} "
    r"(?:[01][0-9]|2[0-3]):[0-5][0-9] by [A-Za-z0-9_-]{1,32}"
)
_HELLO = re.compile(r"Protocol Hello:  OUI=0x00000C, Protocol ID=0x0112; payload len=27, value=[0-9A-Fa-f]{54}")
_VLAN = re.compile(r"Native VLAN: ([1-9][0-9]{0,3})")
_POWER = "    Power request id: 0, Power management id: 1, Power available: 0, Power management level: -1"


class _Hold(Exception):
    def __init__(self, reason, line=None):
        self.reason, self.line = reason, line


def _take(lines):
    item = next(lines, (None, ""))
    if item[1].lstrip().startswith("Port ID"):
        raise _Hold("unexpected_remote_port", item[0])
    return item


def _expect(lines, label, reason):
    number, text = _take(lines)
    if text != label:
        raise _Hold(reason, number)
    return number


def _address(lines, heading, reason):
    header = _expect(lines, heading, reason)
    number, text = _take(lines)
    match = _ADDRESS.fullmatch(text)
    if not match or number != header + 1:
        raise _Hold(reason, number)
    try:
        ip = IPv4Address(match[1])
    except ValueError:
        raise _Hold(reason, number) from None
    if ip.packed[0] == 0 or ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_reserved:
        raise _Hold(reason, number)
    return number, match[1]


def _software(lines, series):
    _expect(lines, "Version :", "unsupported_version")
    number, text = _take(lines)
    if not series:
        # Deliberately separate the short synthetic lab record from a
        # switch banner. Arbitrary text is never skipped before the advert.
        if not re.fullmatch(r"[A-Za-z][A-Za-z-]{0,31} software", text):
            raise _Hold("unsupported_version", number)
        return text
    banner = _VERSION.fullmatch(text)
    if not banner or banner[1] != {"2960": "C2960", "3560X": "C3560E"}[series]:
        raise _Hold("unsupported_version", number)
    _expect(lines, "Technical Support: http://www.cisco.com/techsupport", "unsupported_version")
    for pattern in (_NOTICE, _COMPILE):
        position, line = _take(lines)
        if not pattern.fullmatch(line):
            raise _Hold("unsupported_version", position)
    return text


def _switch_fields(lines):
    number, text = _take(lines)
    if not _HELLO.fullmatch(text):
        raise _Hold("unsupported_hello", number)
    _expect(lines, "VTP Management Domain: ''", "unsupported_vtp")
    number, text = _take(lines)
    match = _VLAN.fullmatch(text)
    if not match or int(match[1]) > 4094:
        raise _Hold("unsupported_vlan", number)
    _expect(lines, "Duplex: full", "unsupported_duplex")


def _detail(lines, item):
    name_line, text = item
    name = text.removeprefix("Device ID: ")
    if text == name or len(name) > 253 or not all(_NAME_PART.fullmatch(x) for x in name.split(".")):
        raise _Hold("unsupported_device_id", name_line)
    entry_line, entry = _address(lines, "Entry address(es):", "unsupported_entry")
    number, text = _take(lines)
    if text == "Platform: cisco,  Capabilities: Switch":
        platform, series, capabilities = "cisco", None, "Switch"
    elif match := _SWITCH.fullmatch(text):
        platform, series, capabilities = match.groups()
    else:
        raise _Hold("unsupported_platform", number)
    port_line, text = _take(lines)
    pair = _PAIR.fullmatch(text)
    if not pair:
        raise _Hold("unsupported_port_pair", port_line)
    local, remote = pair.groups()
    number, text = _take(lines)
    timer = _TIMER.fullmatch(text)
    if not timer or int(timer[1]) > 65535:
        raise _Hold("unsupported_holdtime", number)
    software = _software(lines, series)
    _expect(lines, "advertisement version: 2", "unsupported_advertisement")
    if series:
        _switch_fields(lines)
        if series == "3560X":
            _expect(lines, "Power Available TLV:", "unsupported_power")
            _expect(lines, _POWER, "unsupported_power")
    management_line, management = _address(lines, "Management address(es):", "unsupported_management")
    # The native column is the entry field, not the separate management TLV.
    native = {
        "neighbor_name": name, "mgmt_address": entry, "platform": platform, "capabilities": capabilities,
        "local_interface": local, "neighbor_interface": remote, "neighbor_description": software,
    }
    context = {
        "state": "explicit" if entry == management else "entry_differs", "entry_line": entry_line,
        "management_line": management_line, "management_ipv4": management,
    }
    witness = {
        "local_port": local, "remote_port": remote, "local_line": port_line, "remote_line": port_line,
        "name_line": name_line, "entry_line": entry_line, "management_line": management_line,
        "address_state": context["state"],
    }
    return native, context, witness


def _records(body, result):
    lines = _lines(body)
    first = True
    while (item := _take(lines))[0] is not None:
        if footer := _TOTAL.fullmatch(item[1]):
            result.update(declared_entries=int(footer[1]), total_line=item[0])
            extra = next(lines, None)
            if extra:
                raise _Hold("unexpected_trailer", extra[0])
            return
        if item[1] == _SEPARATOR:
            item = _take(lines)
        elif not first:
            raise _Hold("unsupported_entry_separator", item[0])
        yield _detail(lines, item)
        first = False


def _stream(items):
    if isinstance(items, (str, bytes, dict)):
        return None
    try:
        return iter(items)
    except TypeError:
        return None


def _count(stream, seen):
    if stream is not None:
        for _ in stream:
            seen += 1
            if seen > _ROW_LIMIT:
                break
        return seen
    return None


def _equal(actual, expected):
    # In particular, True and 1 or 3.0 and 3 are not interchangeable
    # evidence locators, despite ordinary Python dictionary equality.
    return (type(actual) is dict and actual == expected
            and all(type(actual[k]) is type(v) for k, v in expected.items()))


def audit_ios_cdp_ports(body, rows, contexts, *, row_number, local_port, remote_port) -> dict:
    """Reconcile all ordered records, then expose only one literal pair.

    No entry-only, historical, name-only, summary, alias or missing-role
    fallback. Multiple ports on one reported peer need distinct identifiers.
    The result is limited to the supplied bytes, not all possible peers.
    """
    result = {
        "status": "unqualified", "reason": None, "reason_line": None, "raw_count": None,
        "parsed_count": None, "context_count": None, "declared_entries": None, "total_line": None,
        "witness": None,
    }
    native, roles = _stream(rows), _stream(contexts)
    raw = parsed = evidence = 0
    issue = selected = changed = context_changed = duplicate = None
    locals_seen, remotes_seen = set(), set()
    names, addresses = {}, {}
    try:
        if native is None or roles is None:
            raise _Hold("invalid_rows" if native is None else "invalid_contexts")
        if (type(row_number) is not int or not 1 <= row_number <= _LIMIT
                or type(local_port) is not str or not _PORT.fullmatch(local_port)
                or type(remote_port) is not str or not _PORT.fullmatch(remote_port)):
            raise _Hold("unsupported_selection")
        for projection, context, record in _records(body, result):
            raw += 1
            if raw > _LIMIT:
                raise _Hold("entry_limit", record["name_line"])
            row, role = next(native, _MISSING), next(roles, _MISSING)
            if row is not _MISSING:
                parsed += 1
                if not changed and not _equal(row, projection):
                    changed = record["name_line"]
            if role is not _MISSING:
                evidence += 1
                if not context_changed and not _equal(role, context):
                    context_changed = record["management_line"]
            name, address = projection["neighbor_name"], context["management_ipv4"]
            identity = (name, address)
            endpoint = (address, record["remote_port"])
            if not duplicate:
                if record["local_port"] in locals_seen:
                    duplicate = _Hold("duplicate_local_port", record["local_line"])
                elif endpoint in remotes_seen:
                    duplicate = _Hold("duplicate_remote_port", record["remote_line"])
                elif (names.setdefault(name.lower(), identity) != identity
                      or addresses.setdefault(address, identity) != identity):
                    duplicate = _Hold("ambiguous_identity", record["name_line"])
            locals_seen.add(record["local_port"])
            remotes_seen.add(endpoint)
            if raw == row_number:
                selected = {"row_number": raw, **record}
    except _Unsupported as error:
        issue = _Hold(str(error))
    except _Hold as error:
        issue = error
    # An early unsupported raw line must not hide a later storage error.
    parsed, evidence = _count(native, parsed), _count(roles, evidence)
    if (parsed or 0) > _ROW_LIMIT or (evidence or 0) > _ROW_LIMIT:
        return {**result, "reason": "row_limit"}
    result.update(parsed_count=parsed, context_count=evidence)
    if issue:
        return {**result, "reason": issue.reason, "reason_line": issue.line}
    result["raw_count"] = raw
    if result["declared_entries"] is not None and result["declared_entries"] != raw:
        return {**result, "reason": "entry_count_mismatch", "reason_line": result["total_line"]}
    if parsed != raw or evidence != raw:
        reason = "row_count_mismatch" if parsed != raw else "context_count_mismatch"
        return {**result, "status": "mismatch", "reason": reason}
    if changed or context_changed:
        reason = "row_mismatch" if changed else "context_mismatch"
        return {**result, "status": "mismatch", "reason": reason, "reason_line": changed or context_changed}
    if duplicate:
        return {**result, "reason": duplicate.reason, "reason_line": duplicate.line}
    if not selected:
        return {**result, "reason": "no_captured_match" if raw else "no_data_rows"}
    if (selected["local_port"], selected["remote_port"]) != (local_port, remote_port):
        return {**result, "reason": "port_pair_mismatch", "reason_line": selected["local_line"]}
    return {**result, "status": "qualified", "witness": selected}
