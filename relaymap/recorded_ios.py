"""Additional exact IOS archive fingerprints and independent response gates.

Only the offline archive reviewer may consume these bindings. No saved string
is expanded into a live command. See docs/recorded-ios.md for limits.
"""

import hashlib
import ipaddress
import re

from . import ios_cdp, route_limits, scopes, tree_scopes
from .catalog import parse

ALIAS = "observed_alias"
SOURCE = "source_variant"
_IOS = "cisco@ios"
_XE = "cisco@ios-xe"
_PROFILE = "cisco_ios"
_BINDINGS = {
    "73e0653f87dbcf7e3a3719136efcb11e6a847fe6ac1553859c2e95b889713496": ("arp", ALIAS),
    "4e9c48054c9b46d80b35e8ac25b4eec6768cd2add9d88f2e3a4a1465e8b38b7a": ("cdp", ALIAS),
    "daa7c8ef240a7aef7a5babeff9564402e8d86074bb261a14977981ce97833897": (
        "disabled_ports",
        SOURCE,
    ),
    "cfb4d9c54be65df588192ca8536d2bd752dcaec08ad9387c287459c68b5df8da": (
        "interface_detail",
        ALIAS,
    ),
    "31e3925d861b4a2e6d6434dacec66ace389932857d950e4fc2823add5ebb9a5e": (
        "route_summary",
        ALIAS,
    ),
    "843c7e678c8a5e427dadec7880f9cccce99b00a55c247042cbceefc56b7b1a66": (
        "routes",
        ALIAS,
    ),
    "fdff974f88663ca29713b17c94534eae006e801ed0343629bd0d0cb7f561eb40": (
        "switchports",
        SOURCE,
    ),
    "f96ec3ce16644d2789528876c3e8264219ea43eeff306316674ee61e029276f4": (
        "vlans",
        ALIAS,
    ),
}


def classify(family, name):
    """The full stored text, including whitespace, must match a reviewed digest."""
    if (
        family not in (_IOS, _XE)
        or not isinstance(name, str)
        or not 0 < len(name) <= 1024
        or not name.isascii()
    ):
        return None
    found = _BINDINGS.get(hashlib.sha256(name.encode("ascii")).hexdigest())
    if found and (family == _IOS or found[1] == SOURCE):
        return found
    return None


def _need(ok, message="recorded_shape_unconfirmed"):
    if not ok:
        raise ValueError(message)


def _arp(lines, rows):
    _need(
        re.fullmatch(
            r"Protocol\s+Address\s+Age\s*\(min\)\s+Hardware Addr\s+Type\s+Interface",
            lines[0],
        )
    )
    _need(len(lines) == len(rows) + 1)
    for line, row in zip(lines[1:], rows, strict=True):
        _need(
            re.fullmatch(r"-|0|[1-9][0-9]*", row["age"])
            and row["type"] in {"ARPA", "SRP-A"},
            "recorded_cell_mismatch",
        )
        cells = [
            row[k]
            for k in (
                "protocol",
                "ip_address",
                "age",
                "mac_address",
                "type",
                "interface",
            )
            if row[k]
        ]
        _need(
            line.split() == cells and row["protocol"] == "Internet",
            "recorded_cell_mismatch",
        )


_STATES = {
    "active",
    "suspend",
    "act/lshut",
    "sus/lshut",
    "act/ishut",
    "sus/ishut",
    "act/unsup",
}


def _vlans(lines, rows):
    _need(lines[0].split() == ["VLAN", "Name", "Status", "Ports"])
    _need(len(lines) >= 3 and re.fullmatch(r"-+(?: +-+){3}", lines[1]))
    tree_scopes.validate_list("\n".join(lines).encode("utf8"), rows)
    records = []
    for line in lines[2:]:
        if line[0].isspace():
            _need(records)
            records[-1] += " " + line.strip()
        else:
            records.append(line)
    _need(len(records) == len(rows) == len({r["vlan_id"] for r in rows}))
    for text, row in zip(records, rows, strict=True):
        _need(
            not row["vlan_id"].startswith("0") and row["status"] in _STATES,
            "recorded_cell_mismatch",
        )
        fields = text.split(None, 3)
        _need(fields[:3] == [row[k] for k in ("vlan_id", "vlan_name", "status")])
        ports = re.split(r"[\s,]+", fields[3]) if len(fields) == 4 else []
        _need(ports == row["interfaces"], "recorded_cell_mismatch")
        _need(
            len(ports) == len({value.casefold() for value in ports}),
            "recorded_cell_mismatch",
        )


def _cdp(lines, rows, body):
    total = re.fullmatch(r"Total cdp entries displayed *: *([0-9]+)", lines[-1])
    _need(total and total[1] == str(len(rows)), "recorded_count_mismatch")
    for label in (
        "Device ID:",
        "Entry address(es):",
        "Interface: ",
        "Version :",
        "advertisement version:",
    ):
        _need(sum(l.startswith(label) for l in lines) == len(rows))
    # Require the identity and port pair in the correct block. Address roles
    # remain subject to the same management rule as other IOS CDP captures.
    proof = ios_cdp.context(body, rows)
    _need(
        all(
            v["state"] in {"explicit", "entry_differs", "entry_only", "unreported"}
            for v in proof
        )
    )
    _need(
        len(
            {
                (r["neighbor_name"], r["local_interface"], r["neighbor_interface"])
                for r in rows
            }
        )
        == len(rows)
    )


def _interfaces(lines, rows):
    sections = []
    for line in lines:
        if re.match(r"^\S+ is .+, line protocol is ", line):
            sections.append([])
        _need(sections)
        sections[-1].append(line)
    _need(len(sections) == len(rows) == len({r["interface"] for r in rows}))
    for section, row in zip(sections, rows, strict=True):
        _need(row["hardware_type"] and row["mtu"] and row["encapsulation"])
        _need(section[0].startswith(row["interface"] + " is "))
        _need(
            sum(l.lstrip().startswith("MTU " + row["mtu"] + " bytes") for l in section)
            == 1
        )
        final = section[-1].strip()
        if row["input_packets"] or row["output_packets"]:
            _need(row["input_packets"] and row["output_packets"])
            _need(
                re.fullmatch(
                    r"\d+ output buffer failures, \d+ output buffers swapped out", final
                ),
                "recorded_incomplete_section",
            )
        else:
            _need(
                final.startswith("Last clearing of ") and len(final.split()) >= 5,
                "recorded_incomplete_section",
            )


def _switchports(lines, rows):
    sections = []
    for line in lines:
        if line.startswith("Name:"):
            sections.append([])
        _need(sections)
        sections[-1].append(line)
    _need(len(sections) == len(rows) == len({r["interface"] for r in rows}))
    for i, (section, row) in enumerate(zip(sections, rows, strict=True)):
        _need(row["interface"] and row["switchport"] == "Enabled" and row["admin_mode"])
        if not row["mode"]:
            # A reduced section is supported only when the next independent
            # record boundary exists. At EOF this could be a clipped display.
            _need(
                i + 1 < len(rows)
                and len(section) == 3
                and section[-1].startswith("Administrative Mode:"),
                "recorded_incomplete_section",
            )
            continue
        _need(row["native_vlan"] and row["access_vlan"] and row["trunking_vlans"])
        _need(
            re.fullmatch(
                r"(?:Appliance trust|Unknown multicast blocked): +\S.*", section[-1]
            ),
            "recorded_incomplete_section",
        )


def _disabled(lines, rows):
    _need(
        lines[0].split() == ["Port", "Name", "Status", "Reason"]
        and len(lines) == len(rows) + 1
    )
    for line, row in zip(lines[1:], rows, strict=True):
        expected = " ".join(
            row[k] for k in ("interface", "name", "status", "port_error")
        )
        _need(
            line.split() == expected.split()
            and row["status"] == "err-disabled"
            and row["port_error"]
        )


def _summary(lines, rows):
    _need(
        sum(l.startswith("IP routing table name is ") for l in lines) == 1,
        "recorded_scope_unconfirmed",
    )
    _need(sum(l.startswith("Route Source") for l in lines) == 1)
    _need(lines[-1].startswith("Total ") and rows[-1]["route_source"] == "Total")
    try:
        route_limits._ios(rows, None)
    except ValueError as error:
        if str(error) == "summary_scope_unconfirmed":
            raise ValueError("recorded_scope_unconfirmed") from None
        raise ValueError("recorded_route_count_mismatch") from None
    data = lines[
        next(i for i, l in enumerate(lines) if l.startswith("Route Source")) + 1 :
    ]
    regular = [l for l in data if not l[0].isspace()]
    _need(len(regular) == len(rows))
    for line, row in zip(regular, rows, strict=True):
        expected = " ".join(
            row[k]
            for k in (
                "route_source",
                "networks",
                "subnets",
                "replicates",
                "overhead",
                "memory",
            )
        )
        _need(line.split() == expected.split(), "recorded_cell_mismatch")


_GATEWAY = re.compile(
    r"Gateway of last resort is (?:not set|([0-9.]+) to network ([0-9.]+))"
)
_GROUP = re.compile(
    r" +([0-9.]+)/(\d{1,2}) is (variably )?subnetted, (\d{1,8}) subnets?(?:, (\d{1,3}) masks?)?"
)
_COUNT = "recorded_route_count_mismatch"


def _hop(row):
    if row["nexthop_ip"]:
        _need(row["distance"] and row["metric"])
        tail = f"[{row['distance']}/{row['metric']}] via {row['nexthop_ip']}"
    else:
        _need(not row["distance"] and not row["metric"] and row["nexthop_if"])
        tail = "is directly connected"
    for key in ("uptime", "nexthop_if"):
        if row[key]:
            tail += ", " + row[key]
    return tail


def _major_network(marker):
    # These IOS headings group subnets under the major network. The suffix
    # in a uniform-mask group describes the child prefixes, not the parent.
    first = ipaddress.IPv4Address(marker[1]).packed[0]
    _need(0 < first < 224 and first != 127, _COUNT)
    length = 8 if first < 128 else 16 if first < 192 else 24
    _need(int(marker[2]) == length if marker[3] else int(marker[2]) >= length, _COUNT)
    try:
        return ipaddress.IPv4Network((marker[1], length))
    except ValueError:
        raise ValueError(_COUNT) from None


def _legend(lines):
    roles = set()
    for i, line in enumerate(lines):
        text = line.removeprefix("Codes:").strip() if i == 0 else line.strip()
        for item in text.split(","):
            match = re.fullmatch(
                r"([^\s,]{1,3}(?: [A-Za-z0-9]{1,3})?) +- +[^,]+", item.strip()
            )
            _need(match and match[1] not in roles)
            roles.add(match[1])
    return roles


def _routes(lines, rows):
    _need(
        not any(r["vrf"] or r["nexthop_vrf"] for r in rows)
        and not any(scopes._ANY_HEADING.match(l) for l in lines),
        "recorded_scope_unconfirmed",
    )
    _need(
        lines[0].startswith("Codes:")
        and sum(l.startswith("Codes:") for l in lines) == 1
    )
    gateways = [i for i, l in enumerate(lines) if l.startswith("Gateway")]
    _need(len(gateways) == 1 and all(l[0].isspace() for l in lines[1 : gateways[0]]))
    roles = _legend(lines[: gateways[0]])
    major = None
    gateway = _GATEWAY.fullmatch(lines[gateways[0]])
    _need(gateway)
    for value in gateway.groups():
        if value:
            ipaddress.IPv4Address(value)
    index = remaining = masks = 0
    implicit = None
    previous = None
    pending = False
    prefixes = set()
    lengths = set()
    for line in lines[gateways[0] + 1 :]:
        marker = _GROUP.fullmatch(line)
        if marker:
            _need(not pending and remaining == 0, _COUNT)
            major = _major_network(marker)
            _need(int(marker[2]) <= 32 and bool(marker[3]) == bool(marker[5]))
            remaining = int(marker[4])
            masks = int(marker[5] or 1)
            _need(0 < masks <= remaining <= len(rows) - index, _COUNT)
            implicit = None if marker[3] else marker[2]
            previous = None
            lengths.clear()
            continue
        _need(index < len(rows))
        row = rows[index]
        prefix = row["network"] + "/" + row["prefix_length"]
        identity = (prefix, row["protocol"], row["type"])
        if line[0].isspace():
            _need(previous == identity and line.lstrip().startswith("["))
            tail = line.strip()
        else:
            _need(not pending and row["protocol"] in roles)
            _need(prefix not in prefixes, _COUNT)
            prefixes.add(prefix)
            start = line.find(row["network"])
            _need(start > 0 and line[start - 1].isspace())
            _need(
                "".join(line[:start].split())
                == row["protocol"] + row["flag"] + row["type"]
            )
            parts = line[start:].split(None, 1)
            if parts[0] != prefix:
                _need(
                    remaining
                    and implicit == row["prefix_length"]
                    and parts[0] == row["network"]
                )
            if remaining:
                _need(
                    major is not None
                    and ipaddress.IPv4Network(prefix).subnet_of(major),
                    _COUNT,
                )
                lengths.add(row["prefix_length"])
                remaining -= 1
                if remaining == 0:
                    _need(len(lengths) == masks, _COUNT)
            previous = identity
            if len(parts) == 1:
                pending = True
                continue
            tail = parts[1]
        _need(tail == _hop(row), "recorded_cell_mismatch")
        pending = False
        index += 1
    _need(index == len(rows) and not pending and not remaining, _COUNT)


def validate(profile, dataset, form, body, rows):
    """Recheck canonical rows and independently confirm this exact response role."""
    _need(
        profile == _PROFILE and (dataset, form) in _BINDINGS.values(),
        "unconfirmed_recorded_role",
    )
    _need(
        type(body) is bytes
        and 0 < len(body) <= 4 << 20
        and isinstance(rows, list)
        and rows
    )
    # Regeneration protects callers which pass a stale row set for a new body.
    _need(rows == parse(profile, dataset, body), "recorded_cell_mismatch")
    text = body.decode("utf-8").replace("\r\r\n", "\n").replace("\r\n", "\n")
    lines = [line.rstrip() for line in text.split("\n") if line.strip()]
    _need(lines)
    if dataset == "cdp":
        _cdp(lines, rows, body)
        return
    if dataset == "routes":
        try:
            _routes(lines, rows)
        except ipaddress.AddressValueError:
            raise ValueError("recorded_cell_mismatch") from None
        return
    checks = {
        "arp": _arp,
        "vlans": _vlans,
        "route_summary": _summary,
        "interface_detail": _interfaces,
        "switchports": _switchports,
        "disabled_ports": _disabled,
    }
    checks[dataset](lines, rows)
