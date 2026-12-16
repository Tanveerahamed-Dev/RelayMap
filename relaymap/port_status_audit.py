"""Literal saved IOS / Nexus status rows, not a link or attachment verdict.

The Name field can contain status keywords and digits. It must reconcile
with the native projection, but must never appear in a report. No status,
speed, VLAN, or media token is expanded, including printed abbreviations.

Display basis (narrow subsets, not a command registration):
* examples/demo/responses/{core-01,floor-02} and switching samples.
* source-index NTC e60dae39, cisco_ios/show_interfaces_status and
  cisco_nxos/show_interface_status. Some captures contain other layouts.
* Cisco IOS XE 16.11.x, Checking Port Status and Connectivity, status example:
  https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/16-11/configuration_guide/int_hw/b_1611_int_and_hw_9300_cg/b_1611_int_and_hw_9300_cg_chapter_01110.html
* Cisco DevNet Nexus 7000, Interface Commands, show interface status (CLI
  example; do not substitute values in the neighboring JSON example):
  https://developer.cisco.com/docs/nx-api-cli-reference-for-the-cisco-nexus-7000-series-platform/interface-commands/
* Nexus 9000 10.5(x) Interfaces Configuration Guide, Basic Interface Parameters:
  https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/105x/configuration/interfaces/cisco-nexus-9000-series-nx-os-interfaces-configuration-guide-release-105x.pdf#page=102
"""

import re

from .nxos_route_audit import _ROW_LIMIT, _Unsupported, _lines


_IOS = "cisco_ios"
_NX = "cisco_nxos"
_PORT = {
    _IOS: re.compile(r"(?:Gi|Fa)(?:0|[1-9][0-9]?)/(?:0/)?[1-9][0-9]{0,2}|Po[1-9][0-9]{0,3}"),
    _NX: re.compile(r"Eth[1-9][0-9]{0,2}/[1-9][0-9]{0,2}|Po[1-9][0-9]{0,3}"),
}
_RULER = "-" * 80
_IOS_HEADER = "Port      Name               Status       Vlan       Duplex  Speed Type"
_NX_HEADER = "Port          Name               Status    Vlan      Duplex  Speed   Type"
_NX_WIDE = "Port             Name            Status    Vlan      Duplex  Speed   Type"
_NX_CONTEXT = re.compile(r"mgmt0|Lo(?:0|[1-9][0-9]{0,3})|Vlan[1-9][0-9]{0,3}|nve1")
_VLAN = re.compile(r"[1-9][0-9]{0,3}")
_IOS_TYPES = {"10/100/1000BaseTX", "10/100BaseTX", "1000BaseSX SFP", "Not Present"}
_NX_TYPES = {
    "--", "1000base-T", "QSFP-40G-SR-BD", "SFP-H10GB-CU2M", "SFP-H25GB-CU1M", "10Gbase-SR",
    "10Gbase-LR", "10Gbase-SR-S", "Fabric Extender Transceiver",
}
# Tokens printed under Type on a Nexus 7000; not inventory part numbers.
_NX_WIDE_TYPES = {"--", "1000base-T", "10Gbase-SR", "QSFP-H40G-A", "QSFP-40G-SR", "QSFP-40G-CR", "SFP-H10GB-C"}
_KEYS = ("port", "name", "status", "vlan_id", "duplex", "speed", "type")
_PORT_LIMIT = 65536
_MISSING = object()


class _Hold(Exception):
    def __init__(self, reason, line):
        self.reason, self.line = reason, line


def port_status_selector(profile, port):
    """Choose only a literal interface label in the supported column width."""
    if type(profile) is not str or profile not in _PORT:
        raise ValueError("choose a supported direct IOS or Nexus profile")
    if (type(port) is not str or not _PORT[profile].fullmatch(port)
            or len(port) >= (10 if profile == _IOS else 14)):
        raise ValueError("choose one exact local port label from the status table")
    return port


def _header(lines, profile, report):
    if profile == _NX:
        number, text = next(lines, (None, ""))
        if text != _RULER:
            raise _Hold("unsupported_header", number)
    number, text = next(lines, (None, ""))
    accepted = (_IOS_HEADER,) if profile == _IOS else (_NX_HEADER, _NX_WIDE)
    if text not in accepted:
        raise _Hold("unsupported_header", number)
    report["header_line"] = number
    if profile == _NX:
        number, ruler = next(lines, (None, ""))
        if ruler != _RULER:
            raise _Hold("unsupported_header", number)
    return text


def _columns(text, layout, number):
    if text in (_IOS_HEADER, _NX_HEADER, _NX_WIDE, _RULER):
        raise _Hold("unexpected_header_or_ruler", number)
    ios = layout == _IOS_HEADER
    # The 7000 example prints the Vlan rows' -- under the shorter Name
    # position. Keep that exception local to the observed section.
    width = 10 if ios else 17 if layout == _NX_WIDE and not text.startswith("Vlan") else 14
    cuts = (0, width, 29, 42, 53, 60, 67) if ios else (0, width, 33, 43, 53, 61, 69)
    cells = [text[a:b].strip(" ") for a, b in zip(cuts, cuts[1:])]
    port, name, status, vlan, duplex, speed = cells
    media = text[cuts[-1]:]
    if ("\t" in text or len(port) >= width or len(name) >= cuts[2] - width
            or (layout == _NX_WIDE and text.startswith("Vlan") and name != "--")):
        raise _Hold("unsupported_columns", number)
    # Re-render the fields, including the separator before Type.
    if ios:
        expected = f"{port:<10}{name:<19}{status:<13}{vlan:<11}{duplex:>6} {speed:>6} {media}"
    else:
        expected = f"{port:<{width}}{name:<{33 - width}}{status:<10}{vlan:<10}{duplex:<8}{speed:<8}{media}"
    if expected.rstrip(" ") != text:
        raise _Hold("unsupported_columns", number)
    return (*cells, media)


def _numeric_vlan(value):
    return bool(_VLAN.fullmatch(value)) and int(value) <= 4094


def _context(fields):
    port, _, status, vlan, duplex, speed, media = fields
    if media != "--":
        return False
    if port == "mgmt0":
        return vlan == "routed" and (status, duplex, speed) in {
            ("connected", "full", "100"), ("connected", "full", "1000"), ("connected", "full", "a-1000"),
            ("notconnec", "auto", "auto"),
        }
    if (duplex, speed) != ("auto", "auto"):
        return False
    if port.startswith("Vlan"):
        return _numeric_vlan(port[4:]) and vlan == "routed" and status in {"connected", "down"}
    if port.startswith("Lo"):
        return (status, vlan) == ("connected", "routed")
    return port == "nve1" and (status, vlan) == ("connected", "--")


def _validated(fields, profile, layout, number):
    port, _, status, vlan, duplex, speed, media = fields
    if not _PORT[profile].fullmatch(port):
        if profile == _NX and _NX_CONTEXT.fullmatch(port):
            if _context(fields):
                return
            raise _Hold("unsupported_context", number)
        raise _Hold("unsupported_port", number)
    if vlan not in {"trunk", "routed"} and not _numeric_vlan(vlan):
        raise _Hold("unsupported_vlan", number)
    if port.startswith("Po"):
        # Only the exact logical-interface forms shown in these references.
        # The IOS Po form ends at Speed. Never accept a missing physical Type.
        if profile == _IOS:
            if (status, vlan, duplex, speed, media) == ("connected", "trunk", "a-full", "a-1000", ""):
                return
        elif media == "--" and (status, duplex, speed) in {
                ("noOperMem", "auto", "auto"), ("connected", "full", "a-10G")}:
            return
        raise _Hold("unsupported_bundle_row", number)
    if profile == _IOS:
        valid_status = {"connected", "notconnect", "disabled", "err-disabled", "suspended", "monitoring"}
        valid_duplex = {"auto", "a-full", "a-half"}
        valid_speed = {"auto", "a-100", "a-1000"}
        valid_type = _IOS_TYPES
    else:
        valid_status = {"connected", "notconnec", "disabled", "xcvrAbsen", "sfpAbsent", "channelDo"}
        valid_duplex = {"auto", "full"}
        valid_speed = {"auto", "1000", "10G", "25G", "a-10G"}
        valid_type = _NX_WIDE_TYPES if layout == _NX_WIDE else _NX_TYPES
    for key, value, allowed in (("status", status, valid_status), ("duplex", duplex, valid_duplex),
                                ("speed", speed, valid_speed), ("type", media, valid_type)):
        if value not in allowed:
            raise _Hold("unsupported_" + key, number)


def audit_port_status(profile, body, rows, *, port) -> dict:
    """Compare every saved row, retain only the selected printed fields.

    The caller must bind the body, run, device and profile. A qualified
    result can describe a disabled port. It does not establish physical
    identity, an active VLAN, a port role, link state now, or reachability.
    """
    port = port_status_selector(profile, port)
    result = {
        "status": "unqualified", "reason": None, "reason_line": None, "header_line": None,
        "raw_count": None, "parsed_count": None, "match_count": None, "witness": None,
    }
    if isinstance(rows, (str, bytes, dict)):
        return {**result, "reason": "invalid_rows"}
    try:
        native = iter(rows)
    except TypeError:
        return {**result, "reason": "invalid_rows"}

    raw = parsed = matches = 0
    issue = duplicate = changed = selected = None
    seen = set()
    try:
        lines = _lines(body)
        layout = _header(lines, profile, result)
        for number, text in lines:
            raw += 1
            if raw > _PORT_LIMIT:
                raise _Hold("port_limit", number)
            cells = _columns(text, layout, number)
            _validated(cells, profile, layout, number)
            projection = dict(zip(_KEYS, cells))
            if profile == _IOS:
                projection["fc_mode"] = ""
            row = next(native, _MISSING)
            if row is not _MISSING:
                parsed += 1
                if changed is None and (type(row) is not dict or row != projection):
                    changed = number
            label = projection["port"]
            if label in seen and duplicate is None:
                duplicate = number
            seen.add(label)
            if label == port:
                matches += 1
                selected = {"row_number": raw, "line_number": number,
                            **{k: projection[k] for k in _KEYS if k != "name"}}
    except _Unsupported as error:
        issue = _Hold(str(error), None)
    except _Hold as error:
        issue = error
    # Preserve storage failures even if the first line or selection already
    # failed. An early witness must not bypass an unreadable later page.
    for _ in native:
        parsed += 1
        if parsed > _ROW_LIMIT:
            return {**result, "reason": "row_limit"}
    result["parsed_count"] = parsed
    if issue:
        return {**result, "reason": issue.reason, "reason_line": issue.line}
    result["raw_count"] = raw
    if parsed != raw:
        return {**result, "status": "mismatch", "reason": "row_count_mismatch"}
    if changed:
        return {**result, "status": "mismatch", "reason": "row_mismatch", "reason_line": changed}
    result["match_count"] = matches
    if duplicate:
        return {**result, "reason": "duplicate_port", "reason_line": duplicate}
    if not selected:
        return {**result, "reason": "no_captured_match" if raw else "no_data_rows"}
    return {**result, "status": "qualified", "witness": selected}
