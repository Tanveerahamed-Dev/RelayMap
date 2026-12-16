"""A single saved IOS/Nexus spanning-tree port row, checked against its bytes.

The native reader omits fields above the port table. In particular, a
different root-port label, a second address or an unsupported protocol can
leave the projection unchanged. Check every section, not only a selected
row. A recorded Altn/BLK is a successful field binding, not permission to
forward; neither is a recorded Root/FWD. This is not a convergence, trunk,
VLAN membership, reachability or cross-device identity check.

Reviewed subsets: examples/switching, the NTC e60dae39 IOS spanning-tree
fixture in source-index, and Cisco's text (not neighboring JSON) examples:
* https://developer.cisco.com/docs/modeling-labs/iosvl2/
* https://developer.cisco.com/docs/nexus-3500-series-nx-api-cli-reference/latest/spanning-tree-commands/
* https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/spanning-tree-commands/
  The 9000 vPC / multiple-root example is a negative control, not supported.
* Catalyst 9300 IOS XE 17.9 Layer 2, pp. 34-36: priority and cost ranges.
* Nexus 9000 NX-OS 7.x Layer 2, pp. 91-92: extended system ID.
See docs/vlan-queries.md for the selected-collection limits and guide links.
"""

import re

from .nxos_route_audit import _ROW_LIMIT, _Unsupported, _lines
from .tree_scopes import PROFILES


_IOS = "cisco_ios"
_NX = "cisco_nxos"
_PART = r"(?:0|[1-9][0-9]{0,2})"
_PORT = {
    _IOS: re.compile(rf"Gi{_PART}(?:/{_PART}){{1,2}}"),
    _NX: re.compile(r"Eth[1-9][0-9]{0,2}/[1-9][0-9]{0,2}"),
}
_VLAN = re.compile(r"VLAN([0-9]{4})")
_ROLES = {("Desg", "FWD"), ("Root", "FWD"), ("Altn", "BLK")}
_MAC = re.compile(r"Address ((?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4})")
_UINT = r"(0|[1-9][0-9]{0,8})"
_ROOT = re.compile(r"Root ID Priority " + _UINT)
_COST = re.compile(r"Cost " + _UINT)
_REFERENCE = re.compile(r"Port " + _UINT + r" \(([^() ]{1,40})\)")
_BRIDGE = re.compile(r"Bridge ID Priority " + _UINT + r" \(priority " + _UINT + " sys-id-ext " + _UINT + r"\)")
_TIMERS = "Hello Time 2 sec Max Age 20 sec Forward Delay 15 sec"
_PRIO = re.compile(r"(0|[1-9][0-9]{0,2})\.([1-9][0-9]{0,3})")
_POSITIVE = re.compile(r"[1-9][0-9]{0,8}")
_HEADINGS = {
    "Interface".ljust(n + 1) + "Role Sts Cost      Prio.Nbr Type":
        "-" * n + " ---- --- --------- -------- " + "-" * 32
    for n in (16, 19)
}
_MISSING = object()
_PORT_LIMIT = 65536


class _Hold(Exception):
    def __init__(self, reason, line=None):
        self.reason, self.line = reason, line


def stp_port_selector(profile, port, vlan):
    """Validate literal device-local selection, without resolving any alias."""
    if type(profile) is not str or profile not in _PORT:
        raise ValueError("choose a supported direct IOS or Nexus profile")
    if type(port) is not str or not _PORT[profile].fullmatch(port):
        raise ValueError("choose one exact local Gi or Eth label in the saved STP table")
    if type(vlan) is not int or not 1 <= vlan <= PROFILES[profile]:
        raise ValueError("choose one valid STP VLAN ID for this profile")
    return port, vlan


def _address(item):
    number, line = item
    match = _MAC.fullmatch(line)
    if not match or int(match[1][:2], 16) & 1 or match[1] == "0000.0000.0000":
        raise _Hold("unsupported_bridge_address", number)
    return match[1].lower()


def _metadata(profile, vlan, details, first):
    """Admit explicit layout variants, not a bag of optional headers."""
    if len(details) < 2:
        raise _Hold("unsupported_metadata", first)
    root = _ROOT.fullmatch(details[0][1])
    if not root or int(root[1]) > 65535 or int(root[1]) % 4096 != vlan:
        raise _Hold("root_priority_scope_mismatch", details[0][0])
    address = _address(details[1])
    tail = details[2:]
    # The short IOS teaching layouts have no printed local bridge or
    # labelled root port. Absence of either does not identify the root.
    if profile == _IOS and (not tail or (len(tail) == 1 and tail[0][1] == _TIMERS)):
        return None
    if (profile == _IOS and len(tail) != 7) or (profile == _NX and len(tail) not in (3, 6)):
        raise _Hold("unsupported_metadata", tail[0][0] if tail else first)
    cost = _COST.fullmatch(tail[0][1])
    if not cost or not 1 <= int(cost[1]) <= 200000000:
        raise _Hold("unsupported_root_cost", tail[0][0])
    port = _REFERENCE.fullmatch(tail[1][1])
    if not port or not 1 <= int(port[1]) <= 4095:
        raise _Hold("unsupported_root_port", tail[1][0])
    if tail[2][1] != _TIMERS:
        raise _Hold("unsupported_timers", tail[2][0])
    if len(tail) > 3:
        bridge = _BRIDGE.fullmatch(tail[3][1])
        if (not bridge or int(bridge[2]) > 61440 or int(bridge[2]) % 4096
                or int(bridge[3]) != vlan or int(bridge[1]) != int(bridge[2]) + vlan):
            raise _Hold("bridge_priority_scope_mismatch", tail[3][0])
        local = _address(tail[4])
        # Only the non-root form is supported here.
        if local == address or (int(root[1]), address) >= (int(bridge[1]), local):
            raise _Hold("unsupported_bridge_identity", tail[4][0])
        if tail[5][1] != _TIMERS:
            raise _Hold("unsupported_timers", tail[5][0])
        if profile == _IOS and tail[6][1] != "Aging Time 300 sec":
            raise _Hold("unsupported_timers", tail[6][0])
    return {"number": port[1], "name": port[2], "line": tail[1][0], "cost": int(cost[1])}


def _section_head(lines, profile, vlan, section):
    number, text = next(lines, (None, ""))
    prefix = "  Spanning tree enabled protocol "
    protocol = text.removeprefix(prefix)
    if text == protocol or protocol not in ({"ieee", "rstp"} if profile == _IOS else {"rstp"}):
        raise _Hold("unsupported_protocol", number)
    fields = []
    for heading, text in lines:
        if text in _HEADINGS:
            break
        if len(fields) >= 9 or not text.startswith("  ") or "\t" in text:
            raise _Hold("unsupported_metadata", heading)
        fields.append((heading, " ".join(text.split())))
    else:
        raise _Hold("missing_port_table", section)
    if profile == _NX and text.index("Role") != 17:
        raise _Hold("unsupported_table_header", heading)
    rule_number, rule = next(lines, (None, ""))
    if rule != _HEADINGS[text]:
        raise _Hold("unsupported_table_ruler", rule_number)
    root = _metadata(profile, vlan, fields, section)
    return {
        "vlan_line": section, "protocol_line": number, "protocol": protocol, "header_line": heading,
    }, root


def _row(text, number, profile, vlan):
    parts = text.split()
    if len(parts) != 6 or text.startswith(" ") or "\t" in text:
        raise _Hold("unsupported_port_layout", number)
    port, role, state, cost, coordinate, kind = parts
    if not _PORT[profile].fullmatch(port):
        raise _Hold("unsupported_port", number)
    if (role, state) not in _ROLES:
        raise _Hold("unsupported_role_status", number)
    if not _POSITIVE.fullmatch(cost) or int(cost) > 200000000:
        raise _Hold("unsupported_cost", number)
    pair = _PRIO.fullmatch(coordinate)
    if not pair or int(pair[1]) > 240 or int(pair[1]) % 16 or int(pair[2]) > 4095:
        raise _Hold("unsupported_port_coordinates", number)
    if kind != "P2p" and not (profile == _IOS and kind == "Shr"):
        raise _Hold("unsupported_port_type", number)
    return {
        "vlan_id": str(vlan), "interface": port, "role": role, "status": state, "cost": cost,
        "port_priority": pair[1], "port_id": pair[2], "type": kind,
    }


def _check_root(profile, reference, root, alternate):
    if root is None:
        if reference or alternate:
            raise _Hold("missing_root_role", reference["line"] if reference else alternate)
        return
    if not reference:
        return
    # These spellings belong only to the two fields of this one display.
    label = root["interface"]
    long_name = ("GigabitEthernet" + label[2:] if profile == _IOS else "Ethernet" + label[3:])
    if (reference["number"], reference["name"]) != (root["port_id"], long_name):
        raise _Hold("root_port_mismatch", reference["line"])
    # The path to the root can cost more than this one local port.
    if reference["cost"] < int(root["cost"]):
        raise _Hold("root_cost_contradiction", reference["line"])


def _records(profile, dataset, body, vlan):
    scoped = dataset != "stp"
    if type(dataset) is not str or (profile == _NX and not scoped):
        raise _Hold("unsupported_dataset")
    if scoped and dataset != f"stp.{vlan}":
        raise _Hold("dataset_scope_mismatch")
    lines = _lines(body)
    item = next(lines, None)
    if not item:
        raise _Hold("missing_vlan_section")
    seen, protocol = set(), None
    while item:
        number, text = item
        match = _VLAN.fullmatch(text)
        if not match or not 1 <= int(match[1]) <= PROFILES[profile]:
            raise _Hold("unsupported_vlan_heading", number)
        current = int(match[1])
        if scoped and current != vlan:
            raise _Hold("vlan_scope_mismatch", number)
        if current in seen:
            raise _Hold("duplicate_vlan_section", number)
        seen.add(current)
        context, reference = _section_head(lines, profile, current, number)
        if protocol and context["protocol"] != protocol:
            raise _Hold("mixed_protocol", context["protocol_line"])
        protocol = context["protocol"]
        ports, ids = set(), set()
        root = alternate = None
        item = next(lines, None)
        while item and not item[1].startswith("VLAN"):
            line_number, text = item
            row = _row(text, line_number, profile, current)
            if row["interface"] in ports:
                raise _Hold("duplicate_port", line_number)
            if row["port_id"] in ids:
                raise _Hold("duplicate_port_id", line_number)
            ports.add(row["interface"])
            ids.add(row["port_id"])
            if row["role"] == "Root":
                if root:
                    raise _Hold("multiple_root_roles", line_number)
                root = row
            if row["role"] == "Altn":
                alternate = line_number
            yield len(seen), context, line_number, row
            item = next(lines, None)
        if not ports:
            raise _Hold("empty_section", number)
        _check_root(profile, reference, root, alternate)


def audit_stp_port(profile, dataset, body, rows, *, port, vlan) -> dict:
    """Require a verified saved response, the exact dataset and all its native rows.

    The caller checks device/run and source digest before calling. Native
    ordinals count all data rows, including earlier VLANs in an IOS table.
    """
    port, vlan = stp_port_selector(profile, port, vlan)
    result = {
        "status": "unqualified", "reason": None, "reason_line": None, "witness": None,
        "raw_count": None, "parsed_count": None, "section_count": None, "match_count": None,
    }
    if isinstance(rows, (str, bytes, dict)):
        return {**result, "reason": "invalid_rows"}
    try:
        native = iter(rows)
    except TypeError:
        return {**result, "reason": "invalid_rows"}

    raw = parsed = matches = sections = 0
    issue = changed = selected = None
    observed = False
    try:
        for sections, context, number, projected in _records(profile, dataset, body, vlan):
            raw += 1
            if raw > _PORT_LIMIT:
                raise _Hold("port_limit", number)
            row = next(native, _MISSING)
            if row is not _MISSING:
                parsed += 1
                if changed is None and (type(row) is not dict or row != projected):
                    changed = number
            if projected["vlan_id"] == str(vlan):
                observed = True
                if projected["interface"] == port:
                    matches += 1
                    selected = {"row_number": raw, "line_number": number, **context, **projected}
    except _Unsupported as error:
        issue = _Hold(str(error))
    except _Hold as error:
        issue = error
    # A malformed early section must not hide a later storage failure.
    for _ in native:
        parsed += 1
        if parsed > _ROW_LIMIT:
            return {**result, "reason": "row_limit"}
    result["parsed_count"] = parsed
    if issue:
        return {**result, "reason": issue.reason, "reason_line": issue.line}
    result.update(raw_count=raw, section_count=sections)
    if parsed != raw:
        return {**result, "status": "mismatch", "reason": "row_count_mismatch"}
    if changed:
        return {**result, "status": "mismatch", "reason": "row_mismatch", "reason_line": changed}
    result["match_count"] = matches
    if not selected:
        return {**result, "reason": "no_captured_match" if observed else "no_captured_vlan"}
    return {**result, "status": "qualified", "witness": selected}
