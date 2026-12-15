"""Saved IOS IGMP snooping settings. No transport or group membership inference.

One row per displayed VLAN. Global settings have their own annotation.
Fields use Cisco Genie's actual capture names. See docs/recorded-snooping.md.
"""

import re
from collections import deque

from .archive_reader import MAX_LINE, sha
from .catalog import _REJECTION, PAGER

DATASET = "igmp_snooping"
_REQUEST = "b36878c088351a11e169730fa43fb2edca0b17501831aa3046c4e7408486de28"

# The misspelling in report_supression belongs to the pinned named group.
COLUMNS = (
    "vlan",
    "igmp_snooping",
    "igmp_snooping_admin_state",
    "igmp_snooping_oper_state",
    "igmpv2_immediate_leave",
    "explicit_host_tracking",
    "report_supression",
    "multicast_router_learning_mode",
    "cgmp_inter_mode",
    "robustness_variable",
    "last_member_query_count",
    "last_member_query_interval",
    "eht_db_limit",
    "eht_db_count",
    "check_ttl",
    "check_router_alert_option",
)

_HEADING = "Global IGMP Snooping configuration:"
_STATES = {"Enabled", "Disabled"}
_SWITCH = "IGMP snooping"
_OPER = "IGMP snooping Oper State"
_MINIMAL = "IGMPv3 snooping (minimal)"
_FULL = "IGMPv3 snooping"
_VLAN = re.compile(r"Vlan ([1-9][0-9]{0,3}):")
_AUX = "CAPWAP enabled : Disabled"


def identify(family, name):
    """The public base alone cannot activate this saved-response reader."""
    return (
        family in ("cisco@ios", "cisco@ios-xe")
        and type(name) is str
        and 0 < len(name) <= 128
        and name.isascii()
        and sha(name.encode("ascii")) == _REQUEST
    )


def _need(value, code="incomplete_igmp_snooping"):
    if not value:
        raise ValueError(code)


def _literal(lines, target):
    _need(lines and lines.popleft() == target)


def _field(lines, label, permitted=_STATES):
    _need(lines)
    key, sep, value = lines.popleft().partition(" : ")
    _need(key == label and sep and value)
    if permitted is not None:
        _need(value in permitted, "unrecognized_output")
    return value


def _uint(value, *, zero=False):
    _need(
        re.fullmatch(r"0|[1-9][0-9]{0,9}", value)
        and (zero or value != "0")
        and int(value) < 2**32,
        "invalid_value",
    )
    return value


def _tracking(lines, row):
    limit, slash, count = _field(lines, "EHT DB limit/count", None).partition("/")
    _need(slash)
    _uint(limit)
    _uint(count, zero=True)
    _need(int(count) <= int(limit), "igmp_tracking_count_mismatch")
    row["eht_db_limit"] = limit
    row["eht_db_count"] = count


def _checks(lines, row):
    row["check_ttl"] = _field(lines, "Check TTL=1", {"Yes", "No"})
    row["check_router_alert_option"] = _field(
        lines, "Check Router-Alert-Option", {"Yes", "No"}
    )


def _queries(lines, row):
    row["robustness_variable"] = _uint(_field(lines, "Robustness variable", None))
    row["last_member_query_count"] = _uint(
        _field(lines, "Last member query count", None)
    )
    _need(
        int(row["robustness_variable"]) <= 3
        and int(row["last_member_query_count"]) <= 7,
        "invalid_value",
    )
    # A clipped final decimal can still parse as an integer. Only the
    # independently corroborated terminal value qualifies in this layout.
    row["last_member_query_interval"] = _field(
        lines, "Last member query interval", {"1000"}
    )


def _global(lines):
    _literal(lines, _HEADING)
    _literal(lines, "-" * 43)
    _need(lines)
    values = {}
    dual = lines[0].startswith(_OPER + " : ")
    if dual:
        values["igmp_snooping_oper_state"] = _field(lines, _OPER)
    else:
        values["igmp_snooping"] = _field(lines, _SWITCH)
    _need(lines)
    minimal = lines[0].startswith(_MINIMAL + " : ")
    if minimal:
        _need(not dual)
        values["igmpv3_snooping"] = _field(lines, _MINIMAL, {"Enabled"})
    else:
        values["igmpv3_snooping"] = _field(
            lines, _FULL, _STATES if dual else {"Disabled", "Not supported"}
        )
    values["report_supression"] = _field(lines, "Report suppression")
    if dual:
        _tracking(lines, values)
    values["tcn_solicit_query"] = _field(lines, "TCN solicit query")
    # The public operational-state fixture includes the flood count. Both
    # reviewed archive displays with that header omit this line, so leave
    # the field absent rather than borrowing a default or reporting zero.
    if not dual or (lines and lines[0].startswith("TCN flood query count : ")):
        values["tcn_flood_query_count"] = _uint(
            _field(lines, "TCN flood query count", None)
        )
        _need(int(values["tcn_flood_query_count"]) <= 10, "invalid_value")
    _queries(lines, values)
    if dual:
        _checks(lines, values)
    return values, dual, minimal


def _vlan(lines, dual, minimal, global_data):
    match = _VLAN.fullmatch(lines.popleft())
    _need(match and int(match[1]) <= 4094, "invalid_igmp_vlan")
    _literal(lines, "-" * 8)
    row = dict.fromkeys(COLUMNS, "")
    row["vlan"] = match[1]
    auxiliary = False
    if dual:
        row["igmp_snooping_admin_state"] = _field(lines, "IGMP snooping Admin State")
        row["igmp_snooping_oper_state"] = _field(lines, _OPER)
        observed = row["igmp_snooping_oper_state"]
    else:
        observed = row["igmp_snooping"] = _field(lines, _SWITCH)
        if lines and lines[0] == _AUX:
            _need(minimal)
            lines.popleft()
            auxiliary = True
    # Global or administrative disablement cannot support an operationally
    # enabled VLAN. Never fill missing values from these independent checks.
    gate = "igmp_snooping_oper_state" if dual else "igmp_snooping"
    if observed == "Enabled":
        _need(
            global_data[gate] == "Enabled"
            and (not dual or row["igmp_snooping_admin_state"] == "Enabled"),
            "igmp_state_conflict",
        )
    row["igmpv2_immediate_leave"] = _field(lines, "IGMPv2 immediate leave")
    if dual:
        row["explicit_host_tracking"] = _field(lines, "Explicit host tracking")
        row["report_supression"] = _field(lines, "Report suppression")
    else:
        row["multicast_router_learning_mode"] = _field(
            lines, "Multicast router learning mode", {"pim-dvmrp"}
        )
        # These are correlated *layout* variants, not inherited values.
        # Do not copy the global switch to an individual VLAN.
        if minimal or global_data["igmpv3_snooping"] == "Not supported":
            row["cgmp_inter_mode"] = _field(
                lines, "CGMP interoperability mode", {"IGMP_ONLY"}
            )
    _queries(lines, row)
    if dual:
        _tracking(lines, row)
        _checks(lines, row)
    return row, {"state": observed.lower()}, auxiliary


def _read(body):
    _need(type(body) is bytes and len(body) <= MAX_LINE, "response_limit")
    _need(body.strip(b" \t\r\n"), "empty_output")
    _need(not PAGER.search(body), "pager")
    material = re.sub(rb"\r{1,2}\n", b"\n", body)
    _need(not re.search(rb"[^\x20-\x7e\t\n]", material), "unsupported_control")
    text = material.decode("ascii")
    _need(not _REJECTION.search(text), "command_rejected")
    lines = deque()
    for n, line in enumerate(text.split("\n")):
        _need(n < 65536 and len(line) <= 4096, "response_limit")
        if line.strip():
            lines.append(" ".join(line.split()))
    # The header and both roles are mandatory. A truncated display must
    # not turn into an empty table or an implied list of missing VLANs.
    global_data, dual, minimal = _global(lines)
    _need(lines, "igmp_vlans_unconfirmed")
    seen = set()
    rows = []
    notes = []
    extras = set()
    while lines:
        row, note, aux = _vlan(lines, dual, minimal, global_data)
        _need(row["vlan"] not in seen, "ambiguous_igmp_vlan")
        seen.add(row["vlan"])
        extras.add(aux)
        rows.append(row)
        notes.append(note)
    _need(len(extras) == 1, "mixed_igmp_snooping_layout")
    # These are explicitly display-level qualifiers. Repeat the same
    # context on every row so an unchanged VLAN moving to the top of a
    # table cannot look like a global configuration change.
    for note in notes:
        note["global_settings"] = dict(global_data)
        note["version3_label"] = _MINIMAL if minimal else _FULL
        if extras == {True}:
            note["auxiliary_line_present"] = True
    return rows, notes


def parse(body):
    return _read(body)[0]


def annotations(body, rows):
    expected, notes = _read(body)
    _need(expected == rows, "recorded_cell_mismatch")
    return notes
