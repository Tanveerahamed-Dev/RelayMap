"""Offline second reading of one IOS/IOS XE switchport VLAN field.

This is not an interface-role inference. A verified run and byte digest must
be established by the caller. Administrative and operational mode are
separate observations. A listed VLAN need not be active, forwarding, or
reachable, and Po is a literal label, not evidence of member links.

Display and field basis:
* Shipped examples/switching IOS sections and the pinned cisco_ios
  show_interfaces_switchport source-index fixtures (NTC e60dae39).
* Catalyst 9300 IOS XE, Interface and Hardware Commands, "show interfaces
  switchport", field descriptions: configured access vs allowed vs active.
  https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/16-5/command_reference/b_165_9300_cr/b_165_9300_cr_chapter_011.html
* Catalyst 9300 VLAN Trunks, Allowed VLANs: IDs 1 through 4094.
  https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-14/configuration_guide/vlan/b_1714_vlan_9300_cg/configuring_vlan_trunks.html
"""

import re

# Only shared physical framing, bounds and line numbers; no routing rules.
from .nxos_route_audit import _LINE_LIMIT, _ROW_LIMIT, _Unsupported, _lines


_NUMBER = r"(?:0|[1-9][0-9]{0,4})"
_NAME = re.compile(rf"(?:Gi|Fa|Te){_NUMBER}(?:/{_NUMBER}){{1,2}}|Po[1-9][0-9]{{0,4}}")
_VID = r"[1-9][0-9]{0,3}"
_CELL = re.compile(rf"({_VID})[ \t]+\(([A-Za-z0-9_.-]{{1,64}})\)")
_INTERVAL = re.compile(rf"({_VID})(?:-({_VID}))?")
_MISSING = object()
_ADMIN, _MODE = "Administrative Mode", "Operational Mode"
_ADMIN_ENCAP = "Administrative Trunking Encapsulation"
_OPER_ENCAP = "Operational Trunking Encapsulation"
_TAGGING = "Administrative Native VLAN tagging"
_NEGOTIATE = "Negotiation of Trunking"
_ACCESS, _NATIVE = "Access Mode VLAN", "Trunking Native Mode VLAN"
_VOICE, _TRUNK = "Voice VLAN", "Trunking VLANs Enabled"
_HEAD = ("Name", "Switchport", _ADMIN, _MODE, _ADMIN_ENCAP)
_COMMON = (_NEGOTIATE, _ACCESS, _NATIVE)
_SHORT = _HEAD + (_OPER_ENCAP,) + _COMMON + (_VOICE, _TRUNK)
_PRIVATE = tuple("Administrative private-vlan " + term for term in (
    "host-association", "mapping", "trunk native VLAN", "trunk Native VLAN tagging",
    "trunk encapsulation", "trunk normal VLANs", "trunk associations", "trunk mappings",
)) + ("Operational private-vlan",)
_POST = ("Pruning VLANs Enabled", "Capture Mode Disabled", "Capture VLANs Allowed", "Protected")
_FLAGS = ("Unknown unicast blocked", "Unknown multicast blocked", "Vepa Enabled", "App Interface")
_LONG = {
    _HEAD + encap + _COMMON + (_TAGGING, _VOICE) + _PRIVATE + (_TRUNK,) + _POST
    + _FLAGS[:length] + ("Appliance trust",)
    for encap in ((), (_OPER_ENCAP,)) for length in (0, 2, 3, 4)
}
_FIXED = {
    "Switchport": "Enabled",
    **dict.fromkeys(_PRIVATE, "none"),
    "Administrative private-vlan trunk Native VLAN tagging": "enabled",
    "Administrative private-vlan trunk encapsulation": "dot1q",
    "Pruning VLANs Enabled": "2-1001", "Capture Mode Disabled": "",
    "Capture VLANs Allowed": "ALL", "Protected": "false",
    "Unknown unicast blocked": "disabled", "Unknown multicast blocked": "disabled",
    "Vepa Enabled": "false", "App Interface": "false", "Appliance trust": "none",
}
_MAX_FIELDS = max(map(len, _LONG))
# (administrative, operational, administrative encapsulation,
#  operational encapsulation, negotiation). Never infer one from another.
_MODES = {
    ("trunk", "trunk", "dot1q", "dot1q", "On"),
    ("trunk", "trunk", "dot1q", "dot1q", "Off"),
    ("static access", "static access", "dot1q", "native", "Off"),
    ("dynamic auto", "static access", "dot1q", "native", "On"),
    ("dynamic auto", "static access", "negotiate", "native", "On"),
    ("static access", "down", "dot1q", None, "Off"),
    ("trunk", "down", "dot1q", None, "On"),
}


class _Hold(Exception):
    def __init__(self, reason, number):
        self.reason, self.number = reason, number


def ios_switchport_selector(port, vlan):
    """Only literal full display tokens. No case folding or alias guessing."""
    if type(port) is not str or not _NAME.fullmatch(port):
        raise ValueError("choose one literal IOS switchport name")
    if type(vlan) is not int or not 1 <= vlan <= 4094:
        raise ValueError("choose one VLAN from 1 to 4094")
    return port, vlan


def _sections(body):
    fields, lines = {}, {}
    last = 0
    for number, text in _lines(body):
        if text.startswith("Name:"):
            if fields:
                yield fields, lines, last
                fields, lines, last = {}, {}, 0
        elif not fields:
            raise _Hold("unsupported_section", number)
        if text[0] in " \t":
            # A continuation must be the next physical line of a list
            # ending with a comma. Never silently fold an indented field.
            suffix = text.lstrip()
            if (last != number - 1 or not fields.get(_TRUNK, "").endswith(",")
                    or not re.fullmatch(r"[0-9,-]+", suffix)
                    or len(fields[_TRUNK]) + len(suffix) > _LINE_LIMIT):
                raise _Hold("unsupported_continuation", number)
            fields[_TRUNK] += suffix
            last = number
            continue
        key, colon, value = text.partition(":")
        if text != "Capture Mode Disabled" and not (colon and value.startswith((" ", "\t")) and value.strip()):
            raise _Hold("unsupported_field", number)
        if key in fields:
            raise _Hold("duplicate_field", number)
        if len(fields) == _MAX_FIELDS:
            raise _Hold("unsupported_layout", number)
        fields[key] = value.lstrip()
        lines[key] = number
        if key == _TRUNK:
            last = number
    if fields:
        yield fields, lines, last


def _cell(fields, lines, key):
    match = _CELL.fullmatch(fields[key])
    if not match or int(match[1]) > 4094:
        raise _Hold("unsupported_vlan_cell", lines[key])
    if match[2].casefold() in ("inactive", "suspended"):
        raise _Hold("inactive_vlan_context", lines[key])
    return match[1]


def _in_list(value, number, vlan):
    if value == "ALL":
        return True
    previous, found = 0, False
    for token in value.split(","):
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
    short = tuple(fields) == _SHORT
    if not short and tuple(fields) not in _LONG:
        raise _Hold("unsupported_layout", lines["Name"])
    if not _NAME.fullmatch(fields["Name"]):
        raise _Hold("unsupported_name", lines["Name"])
    for key, value in fields.items():
        if key in _FIXED and value != _FIXED[key]:
            raise _Hold("unsupported_context", lines[key])
    if not short and fields[_TAGGING] not in ("enabled", "disabled"):
        raise _Hold("unsupported_context", lines[_TAGGING])
    combination = tuple(fields.get(k) for k in (_ADMIN, _MODE, _ADMIN_ENCAP, _OPER_ENCAP, _NEGOTIATE))
    if combination not in _MODES:
        raise _Hold("unsupported_mode_combination", lines[_MODE])
    expected = {
        "interface": fields["Name"], "switchport": fields["Switchport"],
        "admin_mode": fields[_ADMIN], "mode": fields[_MODE],
        "switchport_monitor": "", "switchport_negotiation": fields[_NEGOTIATE],
        "access_vlan": _cell(fields, lines, _ACCESS), "native_vlan": _cell(fields, lines, _NATIVE),
        "voice_vlan": "none" if fields[_VOICE] == "none" else _cell(fields, lines, _VOICE),
        "trunking_vlans": fields[_TRUNK].split(","),
    }
    return expected, short, _in_list(fields[_TRUNK], lines[_TRUNK], vlan)


def _selected(report, row, lines, end, ordinal, listed, vlan):
    if row["mode"] == "down":
        return {**report, "reason": "operational_down", "reason_line": lines[_MODE]}
    if row["voice_vlan"] != "none":
        return {**report, "reason": "voice_vlan_context", "reason_line": lines[_VOICE]}
    access = row["mode"] == "static access"
    if access:
        listed = int(row["access_vlan"]) == vlan
    witness = {
        "row_number": ordinal, "line_number": lines["Name"], "port": row["interface"], "vlan": vlan,
        "admin_mode": row["admin_mode"], "admin_mode_line": lines[_ADMIN],
        "mode": row["mode"], "mode_line": lines[_MODE],
        "access_vlan": int(row["access_vlan"]), "access_line": lines[_ACCESS],
        "native_vlan": int(row["native_vlan"]), "native_line": lines[_NATIVE],
        "allowed": ",".join(row["trunking_vlans"]), "allowed_line": lines[_TRUNK], "allowed_end_line": end,
        "source_field": "access_vlan" if access else "trunking_vlans",
        "source_line": lines[_ACCESS if access else _TRUNK], "source_end_line": lines[_ACCESS] if access else end,
    }
    return {**report, "status": "qualified", "membership": "listed" if listed else "unlisted",
            "witness": witness}


def audit_ios_switchport(body, rows, *, port, vlan) -> dict:
    """Reconcile every native row in order, then inspect one exact port.

    A negative only means unlisted in the chosen captured field. No active
    VLAN, link, attachment, trunk operation or service delivery is inferred.
    """
    port, vlan = ios_switchport_selector(port, vlan)
    report = {
        "status": "unqualified", "reason": None, "reason_line": None, "raw_count": None,
        "parsed_count": None, "match_count": None, "membership": "unknown", "witness": None,
    }
    if isinstance(rows, (str, bytes, dict)):
        return {**report, "reason": "invalid_rows"}
    try:
        native = iter(rows)
    except TypeError:
        return {**report, "reason": "invalid_rows"}

    count = parsed = matches = 0
    problem = mismatch = duplicate = selected = short_layout = None
    seen = set()
    try:
        for fields, lines, end in _sections(body):
            expected, short, listed = _record(fields, lines, vlan)
            if short_layout is None:
                short_layout = short
            elif short_layout != short:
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
                selected = expected, lines, end, count, listed, vlan
    except _Unsupported as error:
        problem = _Hold(str(error), None)
    except _Hold as error:
        problem = error
    # Preserve late storage integrity errors even after an early refusal.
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
