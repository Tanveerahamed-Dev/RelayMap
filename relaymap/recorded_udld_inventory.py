"""Corroborate all printed IOS UDLD interface labels within one device log.

The archive caller owns session attribution and supplies each earlier attempt
in the correct role, including failures. Raw interface labels remain private.
"""

import re

from . import recorded_udld
from .archive_reader import MAX_EVENTS, MAX_LINE, encoded, ensure, sha

_INVALID = "udld_inventory_invalid"
_ORDER = "udld_inventory_event_order"
_ABBREVIATIONS = {"Ethernet": "Et", "GigabitEthernet": "Gi", "TenGigabitEthernet": "Te"}
_NUMBER = r"(?:0|[1-9][0-9]?)"
_PORT = re.compile(
    rf"(Ethernet|GigabitEthernet|TenGigabitEthernet)({_NUMBER}/(?:0/)?{_NUMBER})"
)
_EXTRA = re.compile(r"(?:Loopback|Tunnel|Vlan|Port-channel)(?:0|[1-9][0-9]{0,9})")
_BUNDLE = re.compile(r"Po[1-9][0-9]{0,9}")
# Only the reviewed NTC projections. Never use a short switchport label
# from a differently shaped table to repair a disagreement in IP evidence.
_IP = "ip_interfaces"
_SWITCH = "switchports"
_FIELDS = {
    _IP: {
        "interface",
        "link_status",
        "protocol_status",
        "ip_address",
        "prefix_length",
        "vrf",
        "mtu",
        "ip_helper",
        "outgoing_acl",
        "inbound_acl",
    },
    _SWITCH: {
        "interface",
        "switchport",
        "switchport_monitor",
        "switchport_negotiation",
        "mode",
        "admin_mode",
        "access_vlan",
        "native_vlan",
        "voice_vlan",
        "trunking_vlans",
    },
}
_LISTS = {"ip_address", "prefix_length", "ip_helper", "trunking_vlans"}
# A malformed receipt must not look like permission to select a fallback.
_FAILED = {
    "ambiguous_prompt",
    "command_rejected",
    "delivery_unknown",
    "echo_mismatch",
    "empty_output",
    "incomplete_output",
    "interface_layout_unconfirmed",
    "invalid_encoding",
    "invalid_frame",
    "missing_echo",
    "missing_frame",
    "pager",
    "parse_error",
    "prompt_mismatch",
    "recorded_incomplete_section",
    "reported_error",
    "response_limit",
    "unconfirmed_boundary",
    "unconfirmed_empty",
    "unrecognized_output",
    "unsupported_control",
}


def _attempt(attempts, event):
    ensure(type(attempts) is tuple, _INVALID)
    ensure(len(attempts) <= 1, "udld_inventory_ambiguous")
    if not attempts:
        return None
    item = attempts[0]
    ensure(type(item) is dict, _INVALID)
    earlier = item.get("event")
    ensure(type(earlier) is int and 0 < earlier < event, _ORDER)
    if "status" in item:
        status = item["status"]
        ensure(
            item.keys() == {"event", "status"}
            and type(status) is str
            and status in _FAILED,
            _INVALID,
        )
    else:
        ensure(item.keys() == {"event", "rows", "rows_sha256"}, _INVALID)
    return item


def _choose(event, ip_attempts, switch_attempts):
    primary = _attempt(ip_attempts, event)
    switch = _attempt(switch_attempts, event)
    if primary and switch:
        ensure(primary["event"] != switch["event"], _ORDER)
    if primary and "rows" in primary:
        return _IP, primary
    ensure(switch and "rows" in switch, "udld_inventory_unavailable")
    # A prior failed IP attempt cannot be repaired with an older switch table.
    if primary:
        ensure(primary["event"] < switch["event"], _ORDER)
    return _SWITCH, switch


def _checked_rows(role, item):
    rows = item["rows"]
    ensure(type(rows) is list and 0 < len(rows) <= 4096, _INVALID)
    budget = MAX_LINE
    for row in rows:
        ensure(type(row) is dict and row.keys() == _FIELDS[role], _INVALID)
        for column, value in row.items():
            if column in _LISTS:
                ensure(type(value) is list and len(value) <= 256, _INVALID)
                cells = value
            else:
                cells = (value,)
            for cell in cells:
                ensure(
                    type(cell) is str
                    and len(cell) <= 512
                    and cell.isascii()
                    and cell.isprintable(),
                    _INVALID,
                )
                budget -= len(cell) + 3
                ensure(budget >= 0, _INVALID)
        ensure(
            row["interface"] and row["interface"].strip() == row["interface"], _INVALID
        )
    ensure(
        type(item["rows_sha256"]) is str and sha(encoded(rows)) == item["rows_sha256"],
        "udld_inventory_digest",
    )
    return rows


def _labels(role, inventory, expected):
    seen = set()
    names = set()
    stacked = all(name.count("/") == 2 for name in expected)
    for row in inventory:
        name = row["interface"]
        ensure(name not in seen, "udld_inventory_ambiguous")
        seen.add(name)
        if role == _IP:
            if _EXTRA.fullmatch(name) or (stacked and name == "FastEthernet0"):
                continue
            match = _PORT.fullmatch(name)
            ensure(match, "udld_inventory_unsupported_label")
            name = _ABBREVIATIONS[match[1]] + match[2]
        elif _BUNDLE.fullmatch(name):
            continue
        ensure(name not in names, "udld_inventory_ambiguous")
        names.add(name)
    ensure(names == expected, "udld_inventory_mismatch")


def confirm(body, rows, event, ip_attempts=(), switch_attempts=()):
    """Return only counts and a reference to the unique matching prior."""
    ensure(type(event) is int and 1 < event <= MAX_EVENTS, _ORDER)
    role, item = _choose(event, ip_attempts, switch_attempts)
    inventory = _checked_rows(role, item)
    try:
        mentions = recorded_udld.subblock_mentions(body, rows)
    except ValueError:
        raise ValueError("udld_inventory_projection") from None
    labels = {r["interface"] for r in rows} | set(mentions)
    ensure(len(labels) == len(rows) + len(mentions), "udld_inventory_ambiguous")
    _labels(role, inventory, labels)
    return {
        "basis": role,
        "inventory_event": item["event"],
        "inventory_sha256": item["rows_sha256"],
        "inventory_rows": len(inventory),
        "linked_rows": len(rows),
        "subblock_rows": len(mentions),
        "abbreviation_rows": len(labels) if role == _IP else 0,
        "excluded_rows": len(inventory) - len(labels),
    }
