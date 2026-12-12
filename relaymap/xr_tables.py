"""Strict IOS XR table checks. All commands, templates and columns are cited in docs/ios-xr.md."""

import ipaddress
import json
import re
from collections import Counter

PROFILE = "cisco_xr"
COMMANDS = {
    "arp": "show arp",
    "routes": "show route",
    "ipv4_details": "show ipv4 vrf all interface",
    "ip_interfaces": "show ipv4 vrf all interface brief",
    "interface_descriptions": "show interfaces description",
    "ospf": "show ospf neighbor",
    "ospf_vrf_neighbors": "show ospf vrf all neighbor",
    "ospf_vrf_interfaces": "show ospf vrf all interface brief",
    "bgp_vrf_summary": "show bgp vrf all ipv4 unicast summary",
    "isis": "show isis neighbors",
    "ldp": "show mpls ldp neighbor brief",
    "pim": "show pim neighbor",
    "hsrp": "show hsrp",
    "lldp_summary": "show lldp neighbors",
    "redundancy": "show redundancy summary",
}
TEMPLATES = {"routes": "show_ip_route", "ipv4_details": "show_ipv4_interface"}
GATES = {
    "arp": (
        r"^Address\s+Age\s+Hardware Addr\s+State\s+Type\s+Interface\s*$",
        "ip_address age mac_address state type interface cpu",
    ),
    "routes": (
        r"^Codes:\s+C - connected,",
        "protocol network prefix_length type next_hop uptime",
    ),
    "ipv4_details": (
        r"^\S+ is [^\n,]+, ipv4 protocol is ",
        "interface link_status protocol protocol_status vrf vrf_id",
    ),
    "ip_interfaces": (
        r"^Interface\s+IP-Address\s+Status\s+Protocol\s+Vrf-Name",
        "interface ip_address status proto vrf",
    ),
    "interface_descriptions": (
        r"^Interface\s+Status\s+Protocol\s+Description\s*$",
        "interface status protocol",
    ),
    "ospf": (
        r"^Neighbors for OSPF \d+[ \t]*$",
        "neighbor_id priority state dead_time ip_address interface neighbor_uptime",
    ),
    "ospf_vrf_neighbors": (
        r"^Neighbors for OSPF \d+, VRF \S+",
        "process vrf neighbor_id priority state dead_time ip_address interface neighbor_uptime",
    ),
    "ospf_vrf_interfaces": (
        r"^Interfaces for OSPF \d+, VRF \S+",
        "process vrf interface area ip_address prefix_length cost state neighbors",
    ),
    "bgp_vrf_summary": (r"^BGP VRF \S+, state:", "vrf rd state local_as_number"),
    "isis": (
        r"^System Id\s+Interface\s+SNPA\s+State Holdtime Type IETF-NSF",
        "system_id interface snpa state hold_time type ietf_nsf",
    ),
    "ldp": (
        r"^Peer\s+GR\s+NSR\s+Up Time\s+Discovery\s+Addresses\s+Labels",
        "peer gr nsr uptime discovery_ipv4 discovery_ipv6 addresses_ipv4 addresses_ipv6 labels_ipv4 labels_ipv6",
    ),
    "pim": (
        r"^PIM neighbors in VRF default[ \t]*$",
        "neighbor interface uptime expires dr flags",
    ),
    "hsrp": (
        r"^IPv4 Groups:",
        "interface group prio state active_addr standby_addr group_addr",
    ),
    "lldp_summary": (
        r"^Device ID\s+Local Intf\s+Hold-time\s+Capability\s+Port ID",
        "local_interface neighbor_interface neighbor_name",
    ),
    "redundancy": (r"^\s*Active/Primary\s+Standby/Backup", "primary backup status nsr"),
}

BGP_COLUMNS = (
    "bgp_neighbor",
    "spk",
    "neighbor_as",
    "messages_received",
    "messages_sent",
    "table_version",
    "input_queue",
    "output_queue",
    "up_down",
    "state_or_prefixes_received",
)


def require(condition, reason="incomplete_output"):
    if not condition:
        raise ValueError(reason)


def _nonblank(text):
    return [line.strip() for line in text.splitlines() if line.strip()]


def _vrf_groups(text, start):
    matches = list(start.finditer(text))
    for i, match in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        yield match, _nonblank(text[match.end() : end])


def _arp(text, rows):
    current = None
    heading = False
    expected = []
    for line in _nonblank(text):
        if re.fullmatch(r"\d+/[^/ ]+/CPU\d+", line):
            current = line
            heading = False
        elif re.match(GATES["arp"][0], line):
            require(current and not heading)
            heading = True
        elif re.match(r"\d+\.", line):
            require(heading)
            parts = line.split()
            require(len(parts) == 6)
            expected.append([*parts, current])
    fields = ["ip_address", "age", "mac_address", "state", "type", "interface", "cpu"]
    require(expected == [[row[k] for k in fields] for row in rows])
    for row in rows:
        ipaddress.IPv4Address(row["ip_address"])
        require(
            re.fullmatch(
                r"[0-9a-f]{4}(?:\.[0-9a-f]{4}){2}", row["mac_address"], re.IGNORECASE
            ),
            "invalid_value",
        )


def dynamic_arp(row):
    """A local interface and an unresolved line are not observed remote owners."""
    hardware = row.get("mac_address", "").replace(".", "")
    return (
        row.get("state") == "Dynamic"
        and row.get("type") == "ARPA"
        and bool(re.fullmatch("[a-fA-F0-9]{12}", hardware))
        and int(hardware, 16) != 0
        and not int(hardware[:2], 16) & 1
    )


def _routing(text, rows):
    require(
        len(re.findall(r"^Codes:", text, re.MULTILINE)) == 1, "routing_scope_mismatch"
    )
    headings = re.findall(r"^VRF:\s*(\S+)[ \t]*$", text, re.MULTILINE)
    require(
        len(headings) <= 1
        and not re.search(r"^\s*Routing entry for ", text, re.MULTILINE),
        "routing_scope_mismatch",
    )
    require(
        not re.search(r"\(nexthop in ", text, re.IGNORECASE), "unsupported_cross_vrf"
    )
    scope = headings[0] if headings else ""
    require(all(row["vrf"] == scope for row in rows), "routing_scope_mismatch")
    # Verify each printed prefix and each continuation independently. The
    # native parser retains the previous network for additional next hops.
    segments = re.split(r"^Gateway of last resort[^\n]*$", text, flags=re.MULTILINE)
    require(len(segments) == 2)
    lines = _nonblank(segments[1])
    require(len(lines) == len(rows))
    previous = None
    for line, row in zip(lines, rows, strict=True):
        current = (row["protocol"], row["network"], row["prefix_length"])
        net = ipaddress.IPv4Network((row["network"], int(row["prefix_length"])))
        parts = line.split()
        if line.startswith("["):
            require(current == previous)
        else:
            label, space, rest = line.partition(str(net) + " ")
            require(space and label.strip() == row["protocol"] and label.endswith(" "))
            parts = rest.split()
        previous = current
        if row["type"] == "via":
            require(row["protocol"] not in {"C", "L"})
            ipaddress.IPv4Address(row["next_hop"])
            metric = f"[{row['distance']}/{row['metric']}]"
            require(re.fullmatch(r"\[\d+/\d+\]", metric))
            tokens = [metric, "via", row["next_hop"] + ","]
        else:
            require(
                row["protocol"] in {"C", "L"}
                and row["type"] == "directly"
                and row["next_hop"] == "connected"
                and row["interface"]
            )
            tokens = ["is", "directly", "connected,"]
        tokens.append(row["uptime"] + ("," if row["interface"] else ""))
        if row["interface"]:
            tokens.append(row["interface"])
        if parts[-1:] == ["(!)"]:
            require("(!) - FRR Backup path" in segments[0] and row["type"] == "via")
            parts.pop()
        require(tokens == parts)


def is_route(profile, key):
    return profile == PROFILE and (key == "routes" or key.startswith("routes."))


def backups(body):
    """One-based row numbers. Call only after the one-line-per-route check."""
    text = body.decode("utf8").replace("\r\r\n", "\n").replace("\r\n", "\n")
    tail = re.split(r"^Gateway of last resort[^\n]*$", text, flags=re.MULTILINE)[1]
    return [i for i, line in enumerate(_nonblank(tail), 1) if line.split()[-1] == "(!)"]


def backup_values(table):
    """Preserve multiplicity across a reordering, including a repeated RIB observation."""
    if not table or not table.get("backup_rows"):
        return Counter()
    positions = set(table["backup_rows"])
    return Counter(
        json.dumps(
            {k: v for k, v in row.items() if k != "uptime"},
            sort_keys=True,
            separators=(",", ":"),
        )
        for n, row in enumerate(table["rows"], 1)
        if n in positions
    )


def role_change(left, right):
    if backup_values(left) == backup_values(right):
        return {}
    return {
        "before_backup_rows": left.get("backup_rows", []),
        "after_backup_rows": right.get("backup_rows", []),
    }


def requested(record):
    """New evidence cannot be ascribed to a collector predating these requests."""
    keys = (
        record.get("datasets", ())
        if record.get("platform") == PROFILE
        else record.get("branches", {}).get(PROFILE, ())
    )
    return any(k in COMMANDS or k.startswith("routes.") for k in keys) or any(
        key.startswith(("bgp.", "ospf.")) for key in record.get("via", ())
    )


def _bgp(text, rows):
    # The upstream table has one row per VRF with ten parallel lists. A
    # neighbor and a state may share a position only after a raw line check.
    starts = re.compile(r"^VRF:[ \t]+(\S+)[ \t]*$", re.MULTILINE)
    groups = list(_vrf_groups(text, starts))
    require(len(groups) == len(rows))
    require(len({m[1].casefold() for m, _ in groups}) == len(groups), "ambiguous_scope")
    require(len(re.findall(r"^BGP VRF ", text, re.MULTILINE)) == len(rows))
    seen = 0
    for (head, lines), row in zip(groups, rows, strict=True):
        require(head[1] == row["vrf"], "routing_scope_mismatch")
        require(lines.count("BGP VRF " + row["vrf"] + ", state: " + row["state"]) == 1)
        require(lines.count("BGP Route Distinguisher: " + row["rd"]) == 1)
        require(
            sum(
                line.endswith(", local AS number " + row["local_as_number"])
                for line in lines
            )
            == 1
        )
        counts = [len(row[name]) for name in BGP_COLUMNS]
        require(len(set(counts)) == 1)
        expected = []
        in_table = False
        for line in lines:
            if line.startswith("Neighbor "):
                require(not in_table)
                require(
                    line.split()
                    == [
                        "Neighbor",
                        "Spk",
                        "AS",
                        "MsgRcvd",
                        "MsgSent",
                        "TblVer",
                        "InQ",
                        "OutQ",
                        "Up/Down",
                        "St/PfxRcd",
                    ]
                )
                in_table = True
            elif re.match(r"^\d+\.", line):
                require(in_table)
                parts = line.split(None, 9)
                require(len(parts) == 10)
                ipaddress.IPv4Address(parts[0])
                expected.append(parts)
            elif in_table:
                raise ValueError("incomplete_output")
        require(len({v[0] for v in expected}) == len(expected), "ambiguous_scope")
        require(
            expected == [[row[k][idx] for k in BGP_COLUMNS] for idx in range(counts[0])]
        )
        seen += len(expected)
    require(seen == len(re.findall(r"^[ \t]*\d+\.", text, re.MULTILINE)))


def _ospf(key, text, rows):
    scoped = key != "ospf"
    brief = key == "ospf_vrf_interfaces"
    caption = "Interfaces" if brief else "Neighbors"
    start = re.compile(
        r"^" + caption + r" for OSPF (\d+)(?:, VRF (\S+))?[ \t]*$", re.MULTILINE
    )
    groups = list(_vrf_groups(text, start))
    require(
        groups and all(bool(m[2]) == scoped for m, _ in groups),
        "routing_scope_mismatch",
    )
    require(
        len(groups)
        == len(re.findall(r"(?m)^[ \t]*(?:Interfaces|Neighbors) for OSPF ", text))
    )
    require(len(groups) == len({m.groups() for m, _ in groups}), "ambiguous_scope")
    require(scoped or len(groups) == 1, "ambiguous_scope")
    position = 0
    for m, lines in groups:
        count = 0
        if brief:
            for line in lines:
                if line.startswith("Interface "):
                    require(
                        line.split()
                        == [
                            "Interface",
                            "PID",
                            "Area",
                            "IP",
                            "Address/Mask",
                            "Cost",
                            "State",
                            "Nbrs",
                            "F/C",
                        ]
                    )
                    continue
                require(position < len(rows))
                row = rows[position]
                require(
                    line.split()
                    == [
                        row["interface"],
                        row["process"],
                        row["area"],
                        row["ip_address"] + "/" + row["prefix_length"],
                        row["cost"],
                        row["state"],
                        row["neighbors"],
                    ]
                )
                require(
                    (row["process"], row["vrf"]) == m.groups(), "routing_scope_mismatch"
                )
                ipaddress.IPv4Interface((row["ip_address"], int(row["prefix_length"])))
                require(re.fullmatch(r"\d+/\d+", row["neighbors"]))
                position += 1
                count += 1
            require(count > 0)
            continue
        # XR repeats its two-line legend immediately before the next group.
        if lines[-2:] == [
            "* Indicates MADJ interface",
            "# Indicates Neighbor awaiting BFD session up",
        ]:
            require(m is not groups[-1][0])
            lines = lines[:-2]
        require(
            lines
            and lines[0].split()
            == [
                "Neighbor",
                "ID",
                "Pri",
                "State",
                "Dead",
                "Time",
                "Address",
                "Interface",
            ]
        )
        require(len(lines) >= 2 and len(lines) % 2 == 0)
        for left, right in zip(lines[1:-1:2], lines[2:-1:2], strict=True):
            require(position < len(rows))
            row = rows[position]
            if scoped:
                require(
                    (row["process"], row["vrf"]) == m.groups(), "routing_scope_mismatch"
                )
            ipaddress.IPv4Address(row["ip_address"])
            ipaddress.IPv4Address(row["neighbor_id"])
            require(
                left.split()
                == [
                    row["neighbor_id"],
                    row["priority"],
                    *row["state"].split(),
                    row["dead_time"],
                    row["ip_address"],
                    row["interface"],
                ]
            )
            require(right == "Neighbor is up for " + row["neighbor_uptime"])
            position += 1
            count += 1
        require(lines[-1] == "Total neighbor count: " + str(count))
    require(len(rows) == position)


def _ipv4(text, rows):
    start = re.compile(r"^(\S+) is ([^,\n]+), ipv4 protocol is ([^\n]+)$", re.MULTILINE)
    sections = list(_vrf_groups(text, start))
    require(len(sections) == len(rows))
    for (header, lines), row in zip(sections, rows, strict=True):
        require(
            header[1] == row["interface"]
            and header[2] == row["link_status"]
            and header[3].strip() == row["protocol_status"]
        )
        vrfs = [v for v in lines if v.lower().startswith("vrf is ")]
        require(
            vrfs == [f"Vrf is {row['vrf']} (vrfid {row['vrf_id']})"],
            "routing_scope_mismatch",
        )
        primary = [v.split()[-1] for v in lines if v.startswith("Internet address is ")]
        secondary = [v.split()[-1] for v in lines if v.startswith("Secondary address ")]
        require(bool(row["ip_address"]) == bool(row["prefix_length"]))
        require(
            primary
            == (
                [row["ip_address"] + "/" + row["prefix_length"]]
                if row["ip_address"]
                else []
            )
        )
        require(len(row["sec_ip_address"]) == len(row["sec_prefix_length"]))
        require(
            secondary
            == [
                ip + "/" + mask
                for ip, mask in zip(
                    row["sec_ip_address"], row["sec_prefix_length"], strict=True
                )
            ]
        )
        for addr in (*primary, *secondary):
            ipaddress.IPv4Interface(addr)


def _flat(key, text, rows):
    lines = _nonblank(text)
    if key == "ip_interfaces":
        values = [line for line in lines if "Vrf-Name" not in line]
        if values and re.match(r"^\w{3} \w{3} +\d+ ", values[0]):
            values = values[1:]
        expected = [
            " ".join(
                row[k] for k in ("interface", "ip_address", "status", "proto", "vrf")
            ).split()
            for row in rows
        ]
        require([line.split() for line in values] == expected)
        for row in rows:
            if row["ip_address"] != "unassigned":
                ipaddress.IPv4Address(row["ip_address"])
    elif key == "interface_descriptions":
        first = next(i for i, line in enumerate(lines) if line.startswith("Interface "))
        data = [line for line in lines[first + 1 :] if line.strip("-")]
        require(
            [line.split() for line in data]
            == [
                " ".join(
                    r[k] for k in ("interface", "status", "protocol", "description")
                ).split()
                for r in rows
            ]
        )
    elif key == "isis":
        require(
            len(
                [
                    s
                    for s in lines
                    if s.startswith("IS-IS ") and s.endswith(" neighbors:")
                ]
            )
            == 1,
            "ambiguous_scope",
        )
        require(lines[-1] == "Total neighbor count: " + str(len(rows)))
        require(len(lines) >= len(rows) + 2)
        for line, row in zip(lines[-len(rows) - 1 : -1], rows, strict=True):
            require(
                line.split()
                == [
                    row[k]
                    for k in (
                        "system_id",
                        "interface",
                        "snpa",
                        "state",
                        "hold_time",
                        "type",
                        "ietf_nsf",
                    )
                ]
            )
    elif key == "ldp":
        fields = [
            "peer",
            "gr",
            "nsr",
            "uptime",
            "discovery_ipv4",
            "discovery_ipv6",
            "addresses_ipv4",
            "addresses_ipv6",
            "labels_ipv4",
            "labels_ipv6",
        ]
        table = [s.split() for s in lines if re.match(r"^\d+\.", s)]
        require(table == [[r[k] for k in fields] for r in rows])
        for row in rows:
            peer, separator, label = row["peer"].partition(":")
            require(separator and label.isdecimal())
            ipaddress.IPv4Address(peer)
    elif key == "pim":
        require(
            len([s for s in lines if s.startswith("PIM neighbors in VRF ")]) == 1,
            "ambiguous_scope",
        )
        addresses = [s.split()[:2] for s in lines if re.match(r"^\d+\.", s)]
        require(addresses == [[r["neighbor"], r["interface"]] for r in rows])
        for row in rows:
            ipaddress.IPv4Address(row["neighbor"].removesuffix("*"))
    elif key == "hsrp":
        observed = []
        version = None
        for line in lines:
            if line in {"IPv4 Groups:", "IPv6 Groups:"}:
                version = int(line[3])
            elif re.match(r"^\S+\s+\d+\s+\d+\s+", line):
                observed.append((line.split()[0], line.split()[1], version))
        require(
            observed
            == [
                (
                    r["interface"],
                    r["group"],
                    ipaddress.ip_address(r["group_addr"]).version,
                )
                for r in rows
            ]
        )
    elif key == "lldp_summary":
        require(lines[-1] == "Total entries displayed: " + str(len(rows)))
        require(any(l.startswith("Capability codes:") for l in lines))
        require(not any(l.startswith("Chassis id:") for l in lines))
    elif key == "redundancy":
        require(
            [line.split()[:2] for line in lines if re.match(r"^\d+/", line)]
            == [[r["primary"], r["backup"]] for r in rows]
        )


def validate(key, text, rows):
    try:
        if key == "arp":
            _arp(text, rows)
        elif key == "routes":
            _routing(text, rows)
        elif key == "bgp_vrf_summary":
            _bgp(text, rows)
        elif key in {"ospf", "ospf_vrf_interfaces", "ospf_vrf_neighbors"}:
            _ospf(key, text, rows)
        elif key == "ipv4_details":
            _ipv4(text, rows)
        else:
            _flat(key, text, rows)
    except (
        TypeError,
        KeyError,
        IndexError,
        StopIteration,
        ipaddress.AddressValueError,
        ipaddress.NetmaskValueError,
    ):
        raise ValueError("invalid_value") from None
    except ValueError as err:
        if str(err) in {
            "routing_scope_mismatch",
            "ambiguous_scope",
            "incomplete_output",
            "invalid_value",
            "unsupported_cross_vrf",
        }:
            raise
        raise ValueError("invalid_value") from None
