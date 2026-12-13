"""Validate a narrowly identified, already recorded IOS or IOS XE VRF reply.

Never construct a device command from a saved name. This module is offline.
Selection.scope and the returned native rows are sensitive in memory. Only
the context dictionary and fixed error codes are intended for masked output.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field

from . import route_limits, scopes
from .archive_reader import encoded, sha, text
from .catalog import parse

# Compare the complete recorded suffix by digest. It is not an instruction
# or a fallback. No command or response is sent to a transport.
_SUFFIX = "fe327b2a3e4427a37042e9a8973f43ed3f4aa87648c89f0e1c666c2238dd0d68"
_PREFIX = re.compile(
    r"show ip (arp|route) vrf ([A-Za-z0-9][A-Za-z0-9_-]{0,31})( summary)?( ?)"
)
_IP_TABLE = re.compile(
    r"Protocol[ \t]+Address[ \t]+Age[ \t]*\(min\)[ \t]+Hardware Addr[ \t]+Type[ \t]+Interface[ \t]*"
)
_PORT = re.compile(r"([A-Za-z]+)([0-9]+(?:/[0-9]+)*(?:\.[0-9]+)?)")
# Only these three abbreviation pairs are eligible. Additional documented
# abbreviations are considered for collision detection only.
_SHORT = {"Et": "Ethernet", "Gi": "GigabitEthernet", "BD": "BDI"}
_COLLISIONS = {
    **_SHORT,
    "Eth": "Ethernet",
    "Gig": "GigabitEthernet",
    "GE": "GigabitEthernet",
}
_BY_CASE = {k.casefold(): v for k, v in _COLLISIONS.items()}
_DATASETS = ("routes", "route_summary", "arp")
_PARSE_ERRORS = {
    "invalid_encoding",
    "unsupported_control",
    "line_too_long",
    "empty_output",
    "command_rejected",
    "pager",
    "unrecognized_output",
    "incomplete_output",
    "invalid_value",
    "ambiguous_output",
    "template_unavailable",
    "routing_scope_mismatch",
    "invalid_route_summary",
    "summary_count_mismatch",
    "summary_scope_unconfirmed",
}


@dataclass(frozen=True)
class Selection:
    dataset: str
    scope: str = field(repr=False)

    @property
    def scope_key(self):
        return sha(encoded(self.scope))


def _valid_scope(value):
    if type(value) is not str:
        return False
    try:
        return bool(scopes.name_of(scopes.ROUTE_PREFIX + value))
    except ValueError:
        return False


def identify(family, name):
    """Identify a recorded spelling. Do not infer the scope of its response."""
    if family not in ("cisco@ios", "cisco@ios-xe") or type(name) is not str:
        return None
    if (
        not 8 < len(name) <= 80
        or not name.isascii()
        or sha(name[-8:].encode("ascii")) != _SUFFIX
    ):
        return None
    found = _PREFIX.fullmatch(name[:-8])
    if not found:
        return None
    operation, scope, summary, separator = found.groups()
    if not _valid_scope(scope):
        return None
    if operation == "arp":
        return Selection("arp", scope) if separator and not summary else None
    if summary:
        return Selection("route_summary", scope) if separator else None
    return None if separator else Selection("routes", scope)


def _inventory(prior, scope, context):
    if not isinstance(prior, tuple):
        raise TypeError("vrf_inventory_invalid")
    if not prior:
        raise ValueError("vrf_inventory_unavailable")
    if len(prior) != 1:
        raise ValueError("vrf_inventory_ambiguous")
    item = prior[0]
    if not isinstance(item, dict):
        raise TypeError("vrf_inventory_invalid")
    event, rows = item.get("event"), item.get("rows")
    if (
        type(event) is not int
        or event <= 0
        or not isinstance(rows, list)
        or not rows
        or not all(isinstance(row, dict) and text(row.get("vrf")) for row in rows)
    ):
        raise ValueError("vrf_inventory_invalid")
    pin = sha(encoded(rows))
    if item.get("rows_sha256") != pin:
        raise ValueError("vrf_inventory_digest")
    position, reason = scopes.match_vrf("cisco_ios", scope, rows)
    if reason:
        raise ValueError(reason)
    context.update(inventory_event=event, inventory_sha256=pin, inventory_row=position)
    return rows


def _port(value):
    found = _PORT.fullmatch(value)
    if not found:
        return None
    prefix, suffix = found.groups()
    base = _BY_CASE.get(prefix.casefold(), prefix)
    return (base.casefold(), suffix)


def _arp(lines, rows, inventories, position):
    """Prove each ARP interface is a unique member of the same earlier VRF."""
    if len(lines) != 1 + len(rows) or not _IP_TABLE.fullmatch(lines[0]):
        raise ValueError("arp_layout_unconfirmed")
    owners = defaultdict(list)
    for number, record in enumerate(inventories, 1):
        values = record.get("interfaces")
        if not isinstance(values, list) or any(not text(v) for v in values):
            raise ValueError("vrf_inventory_invalid")
        for label in values:
            key = _port(label)
            if key:
                owners[key].append((number, label))
    abbreviated = 0
    for raw, row in zip(lines[1:], rows, strict=True):
        interface = row["interface"]
        if not interface:
            raise ValueError("arp_interface_unreported")
        if (
            raw.split()
            != [
                row[k]
                for k in (
                    "protocol",
                    "ip_address",
                    "age",
                    "mac_address",
                    "type",
                    "interface",
                )
            ]
            or row["protocol"] != "Internet"
            or row["type"] != "ARPA"
            or not re.fullmatch(r"-|[0-9]+", row["age"])
        ):
            raise ValueError("arp_layout_unconfirmed")
        if row["mac_address"].casefold() == "incomplete":
            raise ValueError("arp_incomplete")
        key = _port(interface)
        if not key or not owners.get(key):
            raise ValueError("arp_membership_unobserved")
        if len(owners[key]) != 1:
            raise ValueError("arp_membership_ambiguous")
        owner, label = owners[key][0]
        if owner != position:
            raise ValueError("arp_membership_conflict")
        if _PORT.fullmatch(interface)[1] not in _SHORT.values():
            raise ValueError("arp_membership_unconfirmed")
        if label != interface:
            prefix, suffix = _PORT.fullmatch(label).groups()
            if prefix not in _SHORT or _SHORT[prefix] + suffix != interface:
                raise ValueError("arp_membership_unconfirmed")
            abbreviated += 1
    return abbreviated


def validate(profile, selection, body, prior):
    """Require a single prior verified VRF table from this same device log."""
    context = {
        "scope_key": None,
        "basis": "unconfirmed",
        "inventory_event": None,
        "inventory_row": None,
        "inventory_sha256": None,
        "linked_rows": 0,
        "abbreviation_rows": 0,
    }
    if (
        profile != "cisco_ios"
        or type(selection) is not Selection
        or selection.dataset not in _DATASETS
        or not _valid_scope(selection.scope)
        or type(body) is not bytes
    ):
        return None, context, "invalid_recorded_scope"
    scope = selection.scope
    context["scope_key"] = selection.scope_key
    try:
        inventories = _inventory(prior, scope, context)
    except (
        KeyError,
        AttributeError,
        TypeError,
        ValueError,
        RecursionError,
        OverflowError,
    ) as exc:
        reason = str(exc)
        if reason not in {
            "vrf_inventory_unavailable",
            "vrf_inventory_ambiguous",
            "vrf_inventory_digest",
            "vrf_not_observed",
            "vrf_ambiguous",
            "vrf_spelling_mismatch",
        }:
            reason = "vrf_inventory_invalid"
        return None, context, reason
    try:
        rows = parse(profile, selection.dataset, body)
        source = (
            body.decode("utf8")
            .replace("\r\r\n", "\n")
            .replace("\r\n", "\n")
            .strip("\n")
        )
        lines = [line for line in source.split("\n") if line.strip()]
        if selection.dataset == "arp":
            n = _arp(lines, rows, inventories, context["inventory_row"])
            context.update(basis="interface_membership", abbreviation_rows=n)
        elif selection.dataset == "routes":
            scopes.validate_table(profile, scopes.ROUTE_PREFIX + scope, body, rows)
            if not lines[0].startswith("Routing Table:"):
                raise ValueError("routing_scope_mismatch")
            context["basis"] = "native_heading"
        else:
            labels = [
                line
                for line in lines
                if re.match(r"IP\s+routing\s+table\s+name\s+is\s+", line)
            ]
            if len(labels) != 1 or labels[0] != lines[0]:
                raise ValueError("summary_scope_unconfirmed")
            route_limits._ios(rows, scope)
            context["basis"] = "native_heading"
    except (ValueError, IndexError, KeyError, AttributeError, TypeError) as exc:
        reason = str(exc)
        if reason not in _PARSE_ERRORS and reason not in {
            "arp_layout_unconfirmed",
            "arp_interface_unreported",
            "arp_incomplete",
            "arp_membership_unobserved",
            "arp_membership_ambiguous",
            "arp_membership_conflict",
            "arp_membership_unconfirmed",
            "vrf_inventory_invalid",
        }:
            reason = "unrecognized_output"
        return None, context, reason
    context["linked_rows"] = len(rows)
    return rows, context, None
