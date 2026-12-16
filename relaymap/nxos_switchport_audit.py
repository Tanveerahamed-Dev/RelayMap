"""Offline witness for one printed NX-OS switchport field and VLAN.

The caller binds an already verified native table and its source bytes to a
device and saved run. The result describes this field, not active VLANs,
administrative mode, STP, physical connectivity or packet forwarding.

Display basis:
* examples/switching/{,per-vlan/}responses: short Nexus lab sections.
* source-index: cisco_nxos/show_interface_switchport, including the
  monitor and voice variants of NTC e60dae39.
* Cisco DevNet Nexus 7000, Interface Commands, "show interface switchport"
  (8.2(1)) and "show interface eth1/1 counters trunk" (8.3(1)).
  https://developer.cisco.com/docs/nx-api-cli-reference-for-the-cisco-nexus-7000-series-platform/interface-commands/
* Cisco Nexus 9000 NX-OS Interfaces Configuration Guide, 10.3(x),
  "Configuring Layer 2 Interfaces": Access VLANs and Allowed VLANs.
"""

import re

from .nxos_route_audit import _ROW_LIMIT, _Unsupported, _lines


_PART = r"[1-9][0-9]{0,3}"
_NAME = re.compile(rf"(?:Ethernet{_PART}(?:/{_PART}){{1,2}}|port-channel{_PART})")
_SHORT = re.compile(rf"Eth({_PART}/{_PART})")
_CELL = re.compile(rf"({_PART})[ \t]+\(([A-Za-z0-9_.-]{{1,64}}|Vlan not created)\)")
_INTERVAL = re.compile(rf"({_PART})(?:-({_PART}))?")
_MISSING = object()

# Accept complete, ordered layouts. In particular, an early end in a longer
# display must not masquerade as a complete short-format response.
_HEAD = ("Name", "Switchport", "Switchport Monitor")
_BLOCKS = ("Switchport Block Multicast", "Switchport Block Unicast")
_MODE = ("Operational Mode", "Access Mode VLAN", "Trunking Native Mode VLAN", "Trunking VLANs Allowed")
_VOICE = ("Voice VLAN",)
_PRIVATE = tuple("Administrative private-vlan " + label for label in (
    "primary host-association", "secondary host-association", "primary mapping", "secondary mapping",
    "trunk native VLAN", "trunk encapsulation", "trunk normal VLANs", "trunk private VLANs",
)) + ("Operational private-vlan",)
_LAYOUTS = {
    _HEAD + _MODE + _VOICE,
    _HEAD + _MODE + ("FabricPath Topology List Allowed",) + _PRIVATE,
    _HEAD + ("Switchport Isolated",) + _BLOCKS + _MODE + _VOICE + ("Extended Trust State",) + _PRIVATE,
    _HEAD + _BLOCKS + _MODE + _PRIVATE + ("Virtual Ethernet Bridge Forwarding",),
}
_FIXED = {
    **dict.fromkeys(_PRIVATE, "none"),
    "Administrative private-vlan trunk encapsulation": "dot1q",
    **dict.fromkeys(_BLOCKS, "Not enabled"),
    "Switchport Isolated": "Not enabled",
    "Voice VLAN": "none",
    "FabricPath Topology List Allowed": "0",
    "Extended Trust State": "not trusted [COS = 0]",
    "Virtual Ethernet Bridge Forwarding": "Disabled",
}
_MAX_FIELDS = max(map(len, _LAYOUTS))


class _Hold(Exception):
    def __init__(self, reason, number):
        self.reason, self.number = reason, number


def nxos_switchport_selector(port, vlan):
    """Validate the literal Name field; do not normalize or expand aliases."""
    if type(port) is not str or not _NAME.fullmatch(port):
        raise ValueError("choose one full, literal Nexus switchport name")
    if type(vlan) is not int or not 1 <= vlan <= 4094:
        raise ValueError("choose one VLAN from 1 to 4094")
    return port, vlan


def nxos_ethernet_pair(learned, port) -> bool:
    """Only EthN/N and EthernetN/N: identical DevNet CLI/JSON row spelling.

    Not an identity across observations. The caller must first bind the same
    device, run and VLAN. No bundle, breakout, subinterface or peer aliases.
    """
    match = _SHORT.fullmatch(learned) if type(learned) is str else None
    return bool(match and type(port) is str and port == "Ethernet" + match[1])


def _sections(body):
    fields, lines = {}, {}
    for number, text in _lines(body):
        if text.startswith("Name:"):
            if fields:
                yield fields, lines
                fields, lines = {}, {}
        elif not fields or text[0] not in " \t":
            raise _Hold("unsupported_section", number)
        key, sep, value = text.strip().partition(":")
        key = key.rstrip()
        if not (sep and value.startswith((" ", "\t")) and value.strip()):
            raise _Hold("unsupported_field", number)
        if key in fields:
            raise _Hold("duplicate_field", number)
        if len(fields) == _MAX_FIELDS:
            raise _Hold("unsupported_layout", number)
        fields[key] = value.lstrip()
        lines[key] = number
    if fields:
        yield fields, lines


def _vlan_cell(fields, lines, label):
    match = _CELL.fullmatch(fields[label])
    if not match or int(match[1]) > 4094:
        raise _Hold("unsupported_vlan_cell", lines[label])
    return match[1], match[2]


def _in_list(text, number, vlan):
    # Complete, increasing, non-overlapping decimal ranges only. Never stop
    # on an early match; a malformed later token invalidates the whole list.
    found, previous = False, 0
    for token in text.split(","):
        match = _INTERVAL.fullmatch(token)
        if not match:
            raise _Hold("unsupported_vlan_list", number)
        low, high = int(match[1]), int(match[2] or match[1])
        if low <= previous or high > 4094 or (match[2] and high <= low):
            raise _Hold("unsupported_vlan_list", number)
        found |= low <= vlan <= high
        previous = high
    return found


def _record(fields, lines, vlan):
    if tuple(fields) not in _LAYOUTS:
        raise _Hold("unsupported_layout", lines["Name"])
    if not _NAME.fullmatch(fields["Name"]):
        raise _Hold("unsupported_name", lines["Name"])
    for key, value in fields.items():
        if key in _FIXED and value != _FIXED[key]:
            raise _Hold("unsupported_context", lines[key])
    if fields["Switchport"] not in ("Enabled", "Disabled"):
        raise _Hold("unsupported_switchport", lines["Switchport"])
    if fields["Switchport Monitor"] not in ("Not enabled", "Enabled"):
        raise _Hold("unsupported_monitor", lines["Switchport Monitor"])
    if fields["Operational Mode"] not in ("access", "trunk"):
        raise _Hold("unsupported_mode", lines["Operational Mode"])
    access, access_name = _vlan_cell(fields, lines, "Access Mode VLAN")
    native, native_name = _vlan_cell(fields, lines, "Trunking Native Mode VLAN")
    listed = _in_list(fields["Trunking VLANs Allowed"], lines["Trunking VLANs Allowed"], vlan)
    expected = {
        "interface": fields["Name"], "switchport": fields["Switchport"],
        "switchport_monitor": fields["Switchport Monitor"], "mode": fields["Operational Mode"],
        "access_vlan": access, "access_vlan_name": access_name,
        "native_vlan": native, "native_vlan_name": native_name,
        "trunking_vlans": fields["Trunking VLANs Allowed"], "voice_vlan": fields.get("Voice VLAN", ""),
    }
    return expected, listed


def _selected(report, row, lines, ordinal, listed, vlan):
    for check, reason, key in (
        (row["switchport"] != "Enabled", "disabled_switchport", "Switchport"),
        (row["switchport_monitor"] != "Not enabled", "monitor_port", "Switchport Monitor"),
        (row["access_vlan_name"] == "Vlan not created", "vlan_not_created", "Access Mode VLAN"),
        (row["native_vlan_name"] == "Vlan not created", "vlan_not_created", "Trunking Native Mode VLAN"),
    ):
        if check:
            return {**report, "reason": reason, "reason_line": lines[key]}
    access_mode = row["mode"] == "access"
    if access_mode:
        listed = int(row["access_vlan"]) == vlan
    witness = {
        "row_number": ordinal, "line_number": lines["Name"], "port": row["interface"],
        "mode": row["mode"], "mode_line": lines["Operational Mode"], "vlan": vlan,
        "access_vlan": int(row["access_vlan"]), "access_line": lines["Access Mode VLAN"],
        "native_vlan": int(row["native_vlan"]), "native_line": lines["Trunking Native Mode VLAN"],
        "allowed": row["trunking_vlans"], "allowed_line": lines["Trunking VLANs Allowed"],
        "source_field": "access_vlan" if access_mode else "trunking_vlans",
        "source_line": lines["Access Mode VLAN" if access_mode else "Trunking VLANs Allowed"],
    }
    return {**report, "status": "qualified", "membership": "listed" if listed else "unlisted",
            "witness": witness}


def audit_nxos_switchport(body, rows, *, port, vlan) -> dict:
    """Reconcile every saved block, then read one operational-mode field.

    Qualified/unlisted is an explicit observation in the selected field,
    not evidence of blocking or absence elsewhere. No selected row, a mixed
    or incomplete display, or a mismatched native projection cannot qualify.
    """
    port, vlan = nxos_switchport_selector(port, vlan)
    report = {
        "status": "unqualified", "reason": None, "reason_line": None,
        "raw_count": None, "parsed_count": None, "match_count": None,
        "membership": "unknown", "witness": None,
    }
    if isinstance(rows, (str, bytes, dict)):
        return {**report, "reason": "invalid_rows"}
    try:
        native = iter(rows)
    except TypeError:
        return {**report, "reason": "invalid_rows"}

    count = parsed = matches = 0
    problem = mismatch = duplicate = selected = layout = None
    seen = set()
    try:
        for fields, lines in _sections(body):
            expected, listed = _record(fields, lines, vlan)
            if layout is None:
                layout = tuple(fields)
            elif layout != tuple(fields):
                raise _Hold("mixed_layout", lines["Name"])
            count += 1
            saved = next(native, _MISSING)
            if saved is not _MISSING:
                parsed += 1
                if mismatch is None and (type(saved) is not dict or saved != expected):
                    mismatch = lines["Name"]
            name = expected["interface"]
            if name in seen and duplicate is None:
                duplicate = lines["Name"]
            seen.add(name)
            if port == name:
                matches += 1
                selected = expected, lines, count, listed, vlan
    except _Unsupported as error:
        problem = _Hold(str(error), None)
    except _Hold as error:
        problem = error
    # Drain verified pages even after the first structural failure. A later
    # storage-integrity error must propagate instead of becoming a soft hold.
    for _ in native:
        parsed += 1
        if parsed > _ROW_LIMIT:
            return {**report, "reason": "row_limit"}
    report.update(parsed_count=parsed)
    if problem:
        return {**report, "reason": problem.reason, "reason_line": problem.number}
    report.update(raw_count=count)
    if count != parsed:
        return {**report, "status": "mismatch", "reason": "row_count_mismatch"}
    if mismatch:
        return {**report, "status": "mismatch", "reason": "row_mismatch", "reason_line": mismatch}
    report.update(match_count=matches)
    if duplicate:
        return {**report, "reason": "duplicate_section", "reason_line": duplicate}
    if not selected:
        return {**report, "reason": "no_captured_match" if count else "no_data_rows"}
    return _selected(report, *selected)
