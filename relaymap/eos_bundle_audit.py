"""Bounded, offline EOS saved port-channel summary evidence.

Use only the repository's existing arista_eos/bundles projection. Field
meanings come from the historical Arista EOS 4.17.2F User Manual, printed
p. 520 (PDF p. 562), and display variants from public NTC e60dae39
arista_eos_show_port-channel_summary.raw. No command availability on
another train, fallback operation, traffic, peer or wiring is established.
https://www.arista.com/assets/data/docs/Manuals/EOS-4.17.2F-Manual.pdf#page=562

The historical label rows must be indented for the pinned native reader;
the left-flush PDF rendering is not silently rewritten. The NTC sample
itself has no terminal LF and is not admissible without alteration.
"""

import hashlib
import re

from .nxos_route_audit import _ROW_LIMIT, _Unsupported, _lines


# Nonblank legend lines, horizontal whitespace collapsed, joined by LF.
# The ruler is included so that fields from different layouts cannot mix.
_CLASSIC = "0a31dde84e87af776eea3e74638abe949a6487c76679bdb29a5c182b80c7705d"
_EXTENDED = "2a26fd6e2b6da26d3e96d033d1d45acf8d9cd2769e91b1666b94a6d4c97d920c"
_HEADERS = {
    _CLASSIC: ("   Port-Channel       Protocol    Ports", "-" * 55),
    _EXTENDED: ("   Port-Channel       Protocol     Ports", "-" * 18 + " " + "-" * 15 + " " + "-" * 32),
}
_COUNTER = r"[ \t]*(0|[1-9][0-9]{0,4})"
_COUNTS = (
    ("channels_in_use", re.compile(r"Number of channels in use:" + _COUNTER)),
    ("aggregators", re.compile(r"Number of aggregators:" + _COUNTER)),
)
_NAME = r"Po[1-9][0-9]{0,5}"
_BUNDLE = re.compile(_NAME)
_GROUP = re.compile(rf"   ({_NAME})\(([A-Za-z]+)\) +LACP\(([A-Za-z*]+)\) +(\S.*)")
_MEMBER = re.compile(r"(Et[1-9][0-9]{0,4}(?:/[1-9][0-9]{0,4})?)\(([A-Za-z+-]+)\)")
_GROUP_LIMIT = 4096
_COLUMN = 35
_MISSING = object()


class _Hold(Exception):
    def __init__(self, reason, line):
        self.reason, self.line = reason, line


def eos_bundle_selector(bundle):
    """Only a literal printed Po token. The ID is not a capability claim."""
    if type(bundle) is not str or not _BUNDLE.fullmatch(bundle):
        raise ValueError("choose one exact EOS Po label")
    return bundle


def _header(lines, report):
    first, text = next(lines, (None, ""))
    if text.strip() != "Flags":
        raise _Hold("unsupported_legend", first)
    values = ["Flags"]
    for size in range(2, 9):
        number, text = next(lines, (None, ""))
        if number is None or (size > 2 and text[0] not in " \t"):
            raise _Hold("unsupported_legend", first)
        values.append(" ".join(text.split()))
        if size >= 7:
            stamp = hashlib.sha256("\n".join(values).encode("ascii")).hexdigest()
            if stamp in _HEADERS:
                break
    else:
        raise _Hold("unsupported_legend", first)

    for key, pattern in _COUNTS:
        number, text = next(lines, (None, ""))
        count = pattern.fullmatch(text)
        if not count:
            raise _Hold("unsupported_" + key + "_count", number)
        report["declared_" + key] = int(count[1])
        report[key + "_line"] = number
        if int(count[1]) > _GROUP_LIMIT:
            raise _Hold("group_limit", number)
    for expected in _HEADERS[stamp]:
        number, text = next(lines, (None, ""))
        if text != expected:
            raise _Hold("unsupported_header", number)
    return stamp


def _members(record, text, number):
    tokens = text.split()
    if not 1 <= len(tokens) <= 4:
        raise _Hold("member_columns", number)
    state = "PG+" if record["bundle_status"] == "U" else "D"
    for token in tokens:
        member = _MEMBER.fullmatch(token)
        if not member:
            raise _Hold("unsupported_member", number)
        if member[2] != state:
            raise _Hold("unsupported_member_status", number)
        record["members"].append({
            "position": len(record["members"]) + 1, "interface": member[1],
            "status": member[2], "line_number": number,
        })


def _records(lines, layout):
    record = None
    for number, text in lines:
        if text.startswith(" " * _COLUMN):
            # The pinned extended display shows one continuation after four
            # context members. Do not extrapolate this to an unreviewed U row.
            if (record is None or record["bundle_status"] != "D" or len(record["members"]) != 4
                    or number != record["line_number"] + 1 or text[_COLUMN:] != text.lstrip()):
                raise _Hold("unsupported_continuation", number)
            _members(record, text[_COLUMN:], number)
            continue
        if record is not None:
            yield record
        match = _GROUP.fullmatch(text)
        if not match:
            raise _Hold("unsupported_group", number)
        if (match[2], match[3]) != ("U", "a") and not (
                layout == _EXTENDED and (match[2], match[3]) == ("D", "aF*")):
            raise _Hold("unsupported_bundle_state", number)
        name, protocol = f"{match[1]}({match[2]})", f"LACP({match[3]})"
        if match.start(4) != _COLUMN or text[:_COLUMN] != f"   {name:<19}{protocol:<13}":
            raise _Hold("unsupported_columns", number)
        record = {
            "line_number": number, "group": None, "bundle_name": match[1], "bundle_status": match[2],
            "bundle_protocol": "LACP", "bundle_protocol_state": match[3], "members": [],
        }
        _members(record, match[4], number)
    if record is not None:
        yield record


def _projection(record):
    return {
        "bundle_name": record["bundle_name"], "bundle_status": record["bundle_status"],
        "bundle_protocol": record["bundle_protocol"], "bundle_protocol_state": record["bundle_protocol_state"],
        "member_interface": [m["interface"] for m in record["members"]],
        "member_interface_status": [m["status"] for m in record["members"]],
    }


def audit_eos_bundle(body, rows, *, bundle) -> dict:
    """Require the complete supported body and all native rows in order.

    The two counters must agree with the visible U subset in these forms;
    this is neither a total row count nor a general EOS invariant. D rows
    are nonqualifying context. No separate group number is printed.
    """
    bundle = eos_bundle_selector(bundle)
    report = {
        "declared_channels_in_use": None, "channels_in_use_line": None, "observed_channels_in_use": None,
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
    raw = parsed = matches = in_use = 0
    selected = issue = different = duplicate = None
    try:
        lines = _lines(body)
        layout = _header(lines, report)
        for record in _records(lines, layout):
            raw += 1
            in_use += record["bundle_status"] == "U"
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
    report.update(match_count=matches, observed_channels_in_use=in_use)
    for key, _ in _COUNTS:
        if report["declared_" + key] != in_use:
            return {**report, "reason": "unsupported_count_relation", "reason_line": report[key + "_line"]}
    if duplicate:
        return {**report, "reason": duplicate.reason, "reason_line": duplicate.line}
    if not selected:
        return {**report, "reason": "no_captured_match" if raw else "no_data_rows"}
    if selected["bundle_status"] != "U":
        return {**report, "reason": "selected_bundle_not_eligible", "reason_line": selected["line_number"]}
    return {**report, "status": "qualified", "witness": selected}
