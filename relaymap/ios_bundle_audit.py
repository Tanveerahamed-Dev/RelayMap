"""Verify one literal Po label against a captured IOS EtherChannel summary.

Admit a narrow L2 LACP display, not all aggregates. The dual-count equality,
eight-entry bound and column rules are limits of this reader. The capture
does not establish a peer, wiring, link health or the member used by traffic.
The caller binds a saved device, exact body digest and native table.

Display references:
* Catalyst 9300 17.13.x, Configuring EtherChannels, manual LACP after Auto LAG.
  https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-13/configuration_guide/lyr2/b_1713_lyr2_9300_cg/configuring_etherchannels.html
* Catalyst 9300 17.14.x, Layer 2/3 Commands, show etherchannel summary flags.
  https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-14/command_reference/b_1714_9300_cr/layer_2_3_commands.html
* Cisco 220367, "Validate all port members": aligned continuation.
  https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/220367-troubleshoot-etherchannels-on-catalyst-9.html
"""

import hashlib
import re

from .nxos_route_audit import _ROW_LIMIT, _Unsupported, _lines


# Nonblank legend lines only, single-spaced tokens, LF between lines.
# Command reference, configuration guide and pinned NTC e60dae39
# cisco_ios/show_etherchannel_summary/show_etherchannel_summary.raw.
# The last source does not have a terminal LF and is held as supplied.
_LEGENDS = {
    7: "93dba25d2ba4378f77ffb5ceabc5ee3914850480a4d936cd8df7334e62121850",
    10: "179902d9071e29f558ab01b837da25ba4dee238c597784812afa67c58ede119e",
    11: "120268ec3dfc4ad25fbb683e54c38f2979842d64f17cca6d4b7d90a81ca1bad3",
}
_GROUP_LIMIT = 4096
_MEMBER_LIMIT = 8
_BUNDLE = re.compile(r"Po[1-9][0-9]{0,4}")
_COUNTER = r"[ \t]+(0|[1-9][0-9]{0,4})"
_GROUPS = re.compile(r"Number of channel-groups in use:" + _COUNTER)
_AGGREGATORS = re.compile(r"Number of aggregators:" + _COUNTER)
_COLUMNS = "Group Port-channel Protocol Ports"
_RULES = {"------+-------------+-----------+" + "-" * n for n in (40, 47)}
_GROUP = re.compile(
    r"([1-9][0-9]{0,4})[ \t]+(Po[1-9][0-9]{0,4})\(([a-zA-Z]+)\)"
    r"[ \t]+(\S+)[ \t]+(\S.*)"
)
_PART = r"(?:0|[1-9][0-9]{0,4})"
_MEMBER = re.compile(rf"((Gi|Te){_PART}(?:/{_PART}){{1,2}})\(([A-Za-z]+)\)")
_MISSING = object()


class _Hold(Exception):
    def __init__(self, reason, line):
        self.reason, self.line = reason, line


def ios_bundle_selector(bundle):
    """Only the literal printed Po token, never a name expansion."""
    if type(bundle) is not str or not _BUNDLE.fullmatch(bundle):
        raise ValueError("choose one exact IOS Po label")
    return bundle


def _first(lines):
    start, text = next(lines, (None, ""))
    if not text.startswith("Flags:"):
        return start, text
    legend = [" ".join(text.split())]
    for size in range(2, max(_LEGENDS) + 1):
        line, text = next(lines, (None, ""))
        if line is None:
            break
        legend.append(" ".join(text.split()))
        if size in _LEGENDS and hashlib.sha256("\n".join(legend).encode()).hexdigest() == _LEGENDS[size]:
            return next(lines, (None, ""))
    raise _Hold("unsupported_legend", start)


def _header(lines, report):
    for key, pattern in (("groups", _GROUPS), ("aggregators", _AGGREGATORS)):
        number, text = _first(lines) if key == "groups" else next(lines, (None, ""))
        count = pattern.fullmatch(text)
        if not count:
            raise _Hold("unsupported_" + key + "_count", number)
        report["declared_" + key] = int(count[1])
        report[key + "_line"] = number
        if int(count[1]) > _GROUP_LIMIT:
            raise _Hold("group_limit", number)
    number, text = next(lines, (None, ""))
    if not text.startswith("Group") or " ".join(text.split()) != _COLUMNS:
        raise _Hold("unsupported_header", number)
    number, text = next(lines, (None, ""))
    if text not in _RULES:
        raise _Hold("unsupported_divider", number)


def _members(tokens, line, items):
    if not 1 <= len(tokens) <= 4:
        raise _Hold("member_columns", line)
    if len(tokens) + len(items) > _MEMBER_LIMIT:
        raise _Hold("member_limit", line)
    for token in tokens:
        member = _MEMBER.fullmatch(token)
        if not member:
            raise _Hold("unsupported_member", line)
        if member[3] != "P":
            raise _Hold("unsupported_member_status", line)
        if items and not items[0]["interface"].startswith(member[2]):
            raise _Hold("mixed_member_family", line)
        items.append({"position": len(items) + 1, "interface": member[1],
                      "status": member[3], "line_number": line})


def _records(lines):
    current = None
    previous = width = column = last_width = 0
    for number, text in lines:
        if text[0] in " \t":
            tokens = text.split()
            indent = text[:len(text) - len(text.lstrip())]
            if (current is None or number != previous + 1 or "\t" in indent or len(indent) != column
                    or width < 2 or last_width != width or len(tokens) > width):
                raise _Hold("unsupported_continuation", number)
            _members(tokens, number, current["members"])
            previous, last_width = number, len(tokens)
            continue
        if current is not None:
            yield current
        group = _GROUP.fullmatch(text)
        if not group:
            raise _Hold("unsupported_group", number)
        if group[2] != "Po" + group[1]:
            raise _Hold("group_label_mismatch", number)
        if group[3] != "SU" or group[4] != "LACP":
            raise _Hold("unsupported_bundle_state", number)
        tokens = group[5].split()
        current = {"line_number": number, "group": int(group[1]), "bundle_name": group[2],
                   "bundle_status": group[3], "bundle_protocol": group[4], "members": []}
        _members(tokens, number, current["members"])
        previous, width, last_width = number, len(tokens), len(tokens)
        # The physical width of a tab is not part of the saved bytes.
        # Require literal space columns only when a continuation follows.
        prefix = text[:group.start(5)]
        column = None if "\t" in prefix else len(prefix)
    if current is not None:
        yield current


def _projection(record):
    return {
        "group": str(record["group"]), "bundle_name": record["bundle_name"],
        "bundle_status": record["bundle_status"], "bundle_protocol": record["bundle_protocol"],
        "member_interface": [m["interface"] for m in record["members"]],
        "member_interface_status": [m["status"] for m in record["members"]],
    }


def audit_ios_bundle(body, rows, *, bundle) -> dict:
    """Require the complete supported body and all native rows in order.

    Only an exact single selected group can emit a witness. One-based lines
    include blank physical lines; member positions restart at each group.
    """
    bundle = ios_bundle_selector(bundle)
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
        _header(lines, report)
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
    for key in ("groups", "aggregators"):
        if report["declared_" + key] != raw:
            return {**report, "reason": "unsupported_count_relation", "reason_line": report[key + "_line"]}
    if duplicate:
        return {**report, "reason": duplicate.reason, "reason_line": duplicate.line}
    if not selected:
        return {**report, "reason": "no_captured_match" if raw else "no_data_rows"}
    return {**report, "status": "qualified", "witness": selected}
