"""Read a supported, verified Nexus port-channel summary without collecting.

Sources: Cisco Nexus 9000 NX-API 9.3(x), Port-Channel Commands, "show
port-channel summary" (corresponding CLI and JSON examples); the public
NTC e60dae39 cisco_nxos_show_port-channel_summary{2,3} raw displays.
https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/port-channel-commands/

The original native rows omit the printed group number and Type. Validate
those separately and preserve the order of every member flag. No totals are
printed, and the received body is not proof of a complete device inventory.
"""

import hashlib
import re

from .nxos_route_audit import _ROW_LIMIT, _Unsupported, _lines


# Nonblank legend lines joined by LF after collapsing horizontal space.
# The six-line NTC display and eight-line DevNet display differ; neither
# permits an arbitrary leading advisory or unrecognized marker definition.
_LEGENDS = {
    6: "19c18cbb8eb7f86dd3a050e5c180fc6ce074254781e92417194d8372b0a26660",
    8: "446eb09f100fe2fd0b313b676fa4942f953638f55b84161ed7502fe71e4ff048",
}
_HEADER = ("-" * 80, "Group Port-       Type     Protocol  Member Ports", "      Channel", "-" * 80)
_ID = r"[1-9][0-9]{0,3}"
_BUNDLE = re.compile(rf"Po({_ID})")
_GROUP = re.compile(rf"({_ID}) +(Po{_ID})\(([A-Za-z]+)\) +(\w+) +(\w+) +(\S.*)", re.ASCII)
_MEMBER = re.compile(rf"(Eth{_ID}/{_ID})\(([A-Za-z]+)\)")
_GROUP_LIMIT = 4096
_MEMBER_LIMIT = 16  # Reader limits, not a platform capability assertion.
_COLUMN = 37
_MISSING = object()


class _Hold(Exception):
    def __init__(self, reason, line):
        self.reason, self.line = reason, line


def nxos_bundle_selector(bundle):
    """Accept exactly one literal Po token from this supported display."""
    if type(bundle) is not str or not _BUNDLE.fullmatch(bundle):
        raise ValueError("choose one exact Nexus Po label")
    return bundle


def nxos_port_channel_pair(learned, port) -> bool:
    """Compare only PoN and port-channelN spellings in the paired example.

    This does not bind rows, devices, runs, VLANs or members. Any association
    requires those separate checks and the caller's verified local evidence.
    """
    match = _BUNDLE.fullmatch(learned) if type(learned) is str else None
    return bool(match and type(port) is str and port == "port-channel" + match[1])


def _header(lines):
    start, text = next(lines, (None, ""))
    if not text.startswith("Flags:"):
        raise _Hold("unsupported_legend", start)
    legend = [" ".join(text.split())]
    for size in range(2, max(_LEGENDS) + 1):
        number, text = next(lines, (None, ""))
        if number is None:
            break
        legend.append(" ".join(text.split()))
        if size in _LEGENDS and hashlib.sha256("\n".join(legend).encode()).hexdigest() == _LEGENDS[size]:
            for expected in _HEADER:
                number, text = next(lines, (None, ""))
                if text != expected:
                    raise _Hold("unsupported_header", number)
            return
    raise _Hold("unsupported_legend", start)


def _members(record, text, number):
    items = record["members"]
    tokens = text.split()
    if not 1 <= len(tokens) <= 4:
        raise _Hold("member_columns", number)
    if len(tokens) + len(items) > _MEMBER_LIMIT:
        raise _Hold("member_limit", number)
    if record["bundle_protocol"] == "NONE":
        if text != "--":
            raise _Hold("unsupported_placeholder", number)
        return
    status = "D" if record["bundle_status"] == "SD" else "P"
    for token in tokens:
        member = _MEMBER.fullmatch(token)
        if not member:
            raise _Hold("unsupported_member", number)
        if member[2] != status:
            raise _Hold("unsupported_member_status", number)
        items.append({"position": len(items) + 1, "interface": member[1],
                      "status": member[2], "line_number": number})


def _records(lines):
    current = None
    previous = width = last_width = 0
    for number, text in lines:
        if text[0] in " \t":
            tokens = text.split()
            if (current is None or number != previous + 1 or width < 2
                    or text[:_COLUMN] != " " * _COLUMN or text[_COLUMN:] != text.lstrip()
                    or last_width != width or len(tokens) > width):
                raise _Hold("unsupported_continuation", number)
            _members(current, text[_COLUMN:], number)
            previous, last_width = number, len(tokens)
            continue
        if current is not None:
            yield current
        group = _GROUP.fullmatch(text)
        if not group:
            raise _Hold("unsupported_group", number)
        if group[2] != "Po" + group[1]:
            raise _Hold("group_label_mismatch", number)
        if group[4] != "Eth":
            raise _Hold("unsupported_bundle_type", number)
        if (group[3], group[5]) not in {("SU", "LACP"), ("RU", "LACP"), ("SD", "LACP"), ("SD", "NONE")}:
            raise _Hold("unsupported_bundle_state", number)
        flagged = f"{group[2]}({group[3]})"
        if group.start(6) != _COLUMN or text[:_COLUMN] != f"{group[1]:<6}{flagged:<12}{group[4]:<9}{group[5]:<10}":
            raise _Hold("unsupported_columns", number)
        current = {"line_number": number, "group": int(group[1]), "bundle_name": group[2],
                   "bundle_status": group[3], "bundle_type": group[4], "bundle_protocol": group[5], "members": []}
        _members(current, group[6], number)
        previous, width, last_width = number, len(current["members"]), len(current["members"])
    if current is not None:
        yield current


def _projection(record):
    # The NONE/-- row has one literal placeholder, not a physical member or
    # a matching status. Check the two native arrays separately, without zip.
    return {
        "bundle_name": record["bundle_name"], "bundle_status": record["bundle_status"],
        "bundle_protocol": record["bundle_protocol"], "bundle_protocol_state": "",
        "member_interface": [m["interface"] for m in record["members"]] or ["--"],
        "member_interface_status": [m["status"] for m in record["members"]],
    }


def audit_nxos_bundle(body, rows, *, bundle) -> dict:
    """Require the complete supported body and all native rows in order.

    Only a single selected SU/Eth/LACP group with all P markers qualifies.
    RU and SD rows retain context, never a selected witness. One-based lines
    include blank physical lines; member positions restart at each group.
    """
    bundle = nxos_bundle_selector(bundle)
    report = {
        "status": "unqualified", "reason": None, "reason_line": None, "witness": None,
        "raw_count": None, "parsed_count": None, "match_count": None, "groups_line": None,
        "aggregators_line": None, "declared_groups": None, "declared_aggregators": None,
    }
    if isinstance(rows, (str, bytes, dict)):
        return {**report, "reason": "invalid_rows"}
    try:
        native = iter(rows)
    except TypeError:
        return {**report, "reason": "invalid_rows"}

    names, members = set(), set()
    raw = parsed = matches = 0
    selected = issue = different = duplicate = None
    try:
        lines = _lines(body)
        _header(lines)
        for record in _records(lines):
            raw += 1
            number, name = record["line_number"], record["bundle_name"]
            if raw > _GROUP_LIMIT:
                raise _Hold("group_limit", number)
            row = next(native, _MISSING)
            if row is not _MISSING:
                parsed += 1
                if different is None and (type(row) is not dict or row != _projection(record)):
                    different = number
            if name in names and duplicate is None:
                duplicate = _Hold("duplicate_group", number)
            names.add(name)
            for item in record["members"]:
                if item["interface"] in members and duplicate is None:
                    duplicate = _Hold("duplicate_member", item["line_number"])
                members.add(item["interface"])
            if name == bundle:
                matches += 1
                selected = {"row_number": raw, **record}
    except _Unsupported as error:
        issue = _Hold(str(error), None)
    except _Hold as error:
        issue = error
    # Never hide a later storage integrity failure behind an earlier hold.
    for _ in native:
        parsed += 1
        if parsed > _ROW_LIMIT:
            return {**report, "reason": "row_limit"}
    report["parsed_count"] = parsed
    if issue:
        return {**report, "reason": issue.reason, "reason_line": issue.line}
    report["raw_count"] = raw
    if parsed != raw:
        return {**report, "status": "mismatch", "reason": "row_count_mismatch"}
    if different:
        return {**report, "status": "mismatch", "reason": "row_mismatch", "reason_line": different}
    report["match_count"] = matches
    if duplicate:
        return {**report, "reason": duplicate.reason, "reason_line": duplicate.line}
    if not selected:
        return {**report, "reason": "no_captured_match" if raw else "no_data_rows"}
    if selected["bundle_status"] != "SU":
        return {**report, "reason": "selected_bundle_not_eligible", "reason_line": selected["line_number"]}
    return {**report, "status": "qualified", "witness": selected}
