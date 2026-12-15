"""Validate a narrowly identified, already recorded IOS or IOS XE VRF reply.

Never construct a device command from a saved name. This module is offline.
Selection.scope and the returned native rows are sensitive in memory. Only
the context dictionary and fixed error codes are intended for masked output.
"""

import ipaddress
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
_SUBNET = re.compile(
    r" +([0-9.]+)/([0-9]{1,2}) is (variably )?subnetted, ([0-9]{1,8}) subnets?(?:, ([0-9]{1,3}) masks?)?"
)
_GATEWAY = re.compile(
    r"Gateway of last resort is (?:not set|([0-9.]+) to network ([0-9.]+))"
)
_LEGEND = re.compile(r"(?:[a-zA-Z*%+]{1,3}|[NEL][12]) +- +[^:\r\n]+")
_HOUR = r"(?:[01][0-9]|2[0-3])"
_INHERITED_END = re.compile(
    rf" \(([A-Za-z0-9_-]{{1,32}})\), ({_HOUR}:[0-5][0-9]:[0-5][0-9]|[1-6]d{_HOUR}h)"
)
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
    "recorded_route_mismatch",
    "recorded_route_count_mismatch",
    "recorded_summary_mismatch",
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


def has_filter(name):
    """Recognize just the observed eight-byte ending, never a command by itself."""
    return (
        type(name) is str
        and len(name) > 8
        and name.isascii()
        and sha(name[-8:].encode("ascii")) == _SUFFIX
    )


def identify(family, name):
    """Identify a recorded spelling. Do not infer the scope of its response."""
    if family not in ("cisco@ios", "cisco@ios-xe") or type(name) is not str:
        return None
    if not 8 < len(name) <= 80 or not has_filter(name):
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
    # Fold numeric padding only for collision detection. Admission below
    # still compares the entire suffix literally, including subinterface IDs.
    blocked = re.sub(r"[0-9]+", lambda m: m[0].lstrip("0") or "0", suffix)
    return (base.casefold(), blocked)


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


def _require(condition, code="recorded_route_mismatch"):
    if not condition:
        raise ValueError(code)


def _summary(lines, rows, scope):
    names = [
        i
        for i, s in enumerate(lines)
        if re.match(r"IP\s+routing\s+table\s+name\s+is\s+", s)
    ]
    _require(names == [0], "summary_scope_unconfirmed")
    route_limits._ios(rows, scope)
    headers = [i for i, s in enumerate(lines) if s.startswith("Route Source")]
    _require(
        len(headers) == 1 and lines[-1].startswith("Total "),
        "recorded_summary_mismatch",
    )
    physical = [s for s in lines[headers[0] + 1 :] if not s[0].isspace()]
    _require(len(physical) == len(rows), "recorded_summary_mismatch")
    columns = (
        "route_source",
        "networks",
        "subnets",
        "replicates",
        "overhead",
        "memory",
    )
    for line, row in zip(physical, rows, strict=True):
        _require(
            line.split() == " ".join(row[k] for k in columns).split(),
            "recorded_summary_mismatch",
        )


def _group(marker):
    address, length, variable, size, masks = marker.groups()
    addr = ipaddress.IPv4Address(address)
    mask = int(length)
    # A single-mask heading supplies the length of each child, not
    # necessarily the length of the enclosing major network.
    first = addr.packed[0]
    major = 8 if first < 128 else 16 if first < 192 else 24
    _require(first < 224 and major <= mask <= 32 and str(mask) == length)
    _require(bool(variable) == bool(masks))
    count = int(size)
    distinct = int(masks or 1)
    _require(0 < distinct <= count, "recorded_route_count_mismatch")
    bound = ipaddress.IPv4Network((address, mask if variable else major))
    return bound, None if variable else length, count, distinct


def _tail(row):
    if row["nexthop_ip"]:
        _require(row["distance"] and row["metric"])
        value = f"[{row['distance']}/{row['metric']}] via {row['nexthop_ip']}"
        if row["nexthop_vrf"]:
            value += f" ({row['nexthop_vrf']})"
    else:
        _require(
            not row["nexthop_vrf"]
            and not row["distance"]
            and not row["metric"]
            and row["nexthop_if"]
        )
        value = "is directly connected"
    for field_name in ("uptime", "nexthop_if"):
        if row[field_name]:
            value += ", " + row[field_name]
    return value


def _inherited_path(row, tail, inventory):
    """Check only the two cells omitted by the NTC inherited-mask via rule."""
    _require(
        row["protocol"] == "B"
        and not row["flag"]
        and not row["type"]
        and row["nexthop_ip"]
        and not row["nexthop_if"]
        and not row["nexthop_vrf"]
        and not row["uptime"]
    )
    pair = _INHERITED_END.fullmatch(tail.removeprefix(_tail(row)))
    _require(pair)
    other, age = pair.groups()
    _require(_valid_scope(other) and other.casefold() != row["vrf"].casefold())
    _, issue = scopes.match_vrf("cisco_ios", other, inventory)
    _require(not issue)
    candidate = dict(row, nexthop_vrf=other, uptime=age)
    _require(_tail(candidate) == tail)
    return candidate


def _corroborate(lines, rows, repair, explicit):
    index, position, end, candidate = repair
    # A different prefix must already show this next hop and the two
    # omitted cells in the same reply. A conflicting scope is ambiguous.
    for i, row in enumerate(rows):
        if not row["nexthop_ip"]:
            continue
        distance, metric = row["distance"], row["metric"]
        _require(re.fullmatch(r"[1-9][0-9]{0,2}", distance) and int(distance) < 255)
        _require(re.fullmatch(r"0|[1-9][0-9]{0,9}", metric) and int(metric) < 2**32)
        if i != index and row["nexthop_ip"] == candidate["nexthop_ip"]:
            _require(row["nexthop_vrf"] == candidate["nexthop_vrf"])
    _require(
        any(
            all(
                r[k] == candidate[k]
                for k in candidate
                if k not in ("network", "metric")
            )
            for r in explicit
        )
    )
    # Use the already verified single-mask heading for an independent
    # projection by NTC's explicit-mask rule. The recording never changes.
    material = lines.copy()
    line = lines[position]
    material[position] = line[:end] + "/" + candidate["prefix_length"] + line[end:]
    expected = rows.copy()
    expected[index] = candidate
    _require(parse("cisco_ios", "routes", "\n".join(material).encode()) == expected)
    return expected


def _routes(lines, rows, inventory):
    """Close the complete, single-line-per-route format used by these recordings."""
    _require(lines[0].startswith("Routing Table:"), "routing_scope_mismatch")
    _require(len(lines) >= 4 and lines[1].startswith("Codes: "))
    _require(_LEGEND.fullmatch(lines[1].removeprefix("Codes: ").lstrip()))
    gateways = [i for i, s in enumerate(lines) if s.startswith("Gateway")]
    _require(len(gateways) == 1)
    gate = gateways[0]
    for description in lines[2:gate]:
        _require(description[0] == " " and _LEGEND.fullmatch(description.strip()))
    gateway = _GATEWAY.fullmatch(lines[gate])
    _require(gateway)
    for value in gateway.groups():
        if value:
            ipaddress.IPv4Address(value)

    count_code = "recorded_route_count_mismatch"
    remaining = index = 0
    seen = set()
    repair = None
    explicit = []
    for position in range(gate + 1, len(lines)):
        line = lines[position]
        marker = _SUBNET.fullmatch(line)
        if marker:
            _require(not remaining, count_code)
            bound, implicit, remaining, distinct = _group(marker)
            _require(remaining <= len(rows) - index, count_code)
            lengths = set()
            continue
        _require(index < len(rows) and not line[0].isspace(), count_code)
        row = rows[index]
        prefix = ipaddress.IPv4Network(row["network"] + "/" + row["prefix_length"])
        _require(prefix not in seen, count_code)
        seen.add(prefix)
        start = line.find(row["network"])
        _require(start > 0 and line[start - 1].isspace())
        _require(
            "".join(line[:start].split()) == row["protocol"] + row["flag"] + row["type"]
        )
        fields = line[start:].split(None, 1)
        _require(len(fields) == 2)
        if fields[0] != str(prefix):
            _require(
                remaining
                and implicit == row["prefix_length"]
                and fields[0] == row["network"]
            )
            if fields[1] != _tail(row):
                _require(repair is None)
                candidate = _inherited_path(row, fields[1], inventory)
                repair = (index, position, start + len(fields[0]), candidate)
        else:
            _require(fields[1] == _tail(row))
            if row["nexthop_ip"]:
                explicit.append(row)
        if remaining:
            _require(
                prefix.subnet_of(bound)
                and (implicit is None or row["prefix_length"] == implicit),
                count_code,
            )
            lengths.add(prefix.prefixlen)
            remaining -= 1
            _require(remaining or len(lengths) == distinct, count_code)
        index += 1
    _require(index == len(rows) and not remaining, count_code)
    if repair is not None:
        return _corroborate(lines, rows, repair, explicit), 1
    return rows, 0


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
        lines = [line.rstrip() for line in source.split("\n") if line.strip()]
        if selection.dataset == "arp":
            n = _arp(lines, rows, inventories, context["inventory_row"])
            context.update(basis="interface_membership", abbreviation_rows=n)
        elif selection.dataset == "routes":
            scopes.validate_table(profile, scopes.ROUTE_PREFIX + scope, body, rows)
            rows, repaired = _routes(lines, rows, inventories)
            if repaired:
                _require(
                    not re.search(r"[^\x20-\x7e\n]", source), "unsupported_control"
                )
                context["inherited_tail_rows"] = repaired
            context["basis"] = "native_heading"
        else:
            _summary(lines, rows, scope)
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
