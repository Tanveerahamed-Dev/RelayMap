"""Narrow Junos text layouts. Literal sources and field mapping are in docs/junos-chassis.md.

Names in the rows below are RelayMap output columns. No REST or XML schema.
"""

import re

PROFILE = "juniper_junos"
MEMBERS = "vc_members"
PORTS = "vc_ports"
TOPOLOGY = "vc_topology"
VERSIONS = "member_versions"

# These exact requests are attested separately. The version reader is an
# alternate interpretation of the fixed version request, never an extra probe.
COMMANDS = {
    MEMBERS: "show virtual-chassis",
    PORTS: "show virtual-chassis vc-port all-members",
    TOPOLOGY: "show virtual-chassis device-topology",
    VERSIONS: "show version",
}
COLUMNS = {
    MEMBERS: (
        "chassis_id",
        "chassis_mode",
        "fabric_id",
        "fabric_mode",
        "member_id",
        "fpc",
        "status",
        "serial_no",
        "model",
        "priority",
        "role",
        "mixed_mode",
        "route_mode",
        "neighbor_id",
        "interface",
    ),
    PORTS: (
        "fpc",
        "interface",
        "type",
        "trunk_id",
        "status",
        "speed_mbps",
        "neighbor_id",
        "neighbor_interface",
    ),
    TOPOLOGY: (
        "observer",
        "member",
        "device",
        "status",
        "system_id",
        "neighbor_member",
        "neighbor_device",
        "interface",
    ),
    VERSIONS: ("section", "hostname", "model", "junos_version"),
}
MAX_SECTIONS = 256
MAX_RECORDS = 32768
MAX_NEIGHBORS = 256
ID = r"(?:0|[1-9][0-9]{0,3})"
SYSTEM = r"(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}"
PORT = rf"vcp-{ID}(?:/{ID}){{0,2}}"
MARKER = re.compile(r"\{(?:master:[0-9]+|primary:node[0-9]+)\}")
SEPARATOR = re.compile(r"-{12,160}")
SECTION = re.compile(rf"(fpc|member|node)({ID}):")
MEMBER = re.compile(
    rf"({ID}) \(FPC ({ID}(?:-{ID})?)\) (Prsnt) ([A-Za-z0-9_.-]{{1,96}}) "
    rf"([A-Za-z0-9_.-]{{1,96}}) ({ID}) ((?:Master|Backup|Linecard)\*?) "
    rf"(?:([NY]) )?(?:(VC|F) )?({ID}) ({PORT})"
)
NEXT_MEMBER = re.compile(rf"Member ID for next new member: ({ID}) \(FPC ({ID})\)")
CONTINUE = re.compile(rf"({ID}) ({PORT})")
SOCKET = re.compile(
    rf"({PORT}|{ID}/{ID}) (?:(Dedicated|Configured|Auto-Configured) )?"
    rf"(-1|—1|{ID}) (Up|Down) ([0-9]{{1,10}})(?: ({ID}) ({PORT}))?"
)
TOPO = re.compile(rf"({ID}) ({ID}) (Prsnt) ({SYSTEM}) ({ID}) ({ID}) ({PORT})")
NEXT_PORT = re.compile(rf"({ID}) ({ID}) ({PORT})")

# Pairs of printed header lines with the number of mode columns. Do not
# treat a missing token as an omitted column from a different layout.
MEMBER_HEADINGS = {
    (
        "Mastership Neighbor List",
        "Member ID Status Serial No Model Priority Role ID, Interface",
    ): 0,
    (
        "Mastership Neighbor List",
        "Member ID Status Serial No Model priority Role ID Interface",
    ): 0,
    (
        "Mastership Mixed Neighbor List",
        "Member ID Status Serial No Model priority Role Mode ID Interface",
    ): 1,
    (
        "Mstr Mixed Route Neighbor List",
        "Member ID Status Serial No Model prio Role Mode Mode ID Interface",
    ): 2,
    (
        "Mstr Mixed Route Neighbor List",
        "MemberID Status Serial No Model prio Role Mode Mode ID Interface",
    ): 2,
    (
        "Serial Mstr Mixed Route Neighbor List",
        "Member ID Status No Model prio Role Mode Mode ID Interface",
    ): 2,
}


def require(test, code="unrecognized_output"):
    if not test:
        raise ValueError(code)


def requested(item):
    return item.get("platform") == PROFILE and any(
        k in COMMANDS for k in item.get("datasets", ())
    )


def validate(platform, keys):
    native = set(COMMANDS).intersection(keys)
    if native and platform != PROFILE:
        raise ValueError("Virtual Chassis selections require an explicit Junos profile")
    if VERSIONS in native and "version" in keys:
        raise ValueError("choose version or member_versions for this Junos device")


def normalized(text):
    require(
        all(c.isprintable() or c in "\n\t\u00a0" for c in text), "unsupported_control"
    )
    lines = [" ".join(s.split()) for s in text.splitlines() if s.strip()]
    if lines and MARKER.fullmatch(lines[-1]):
        lines.pop()
    require(lines, "empty_output")
    return lines


def members(lines):
    require(len(lines) >= 4, "incomplete_output")
    i = 0
    pre = lines[0] in (
        "Preprovisioned Virtual Chassis",
        "Preprovisioned Virtual Chassis Fabric",
    )
    if pre:
        i += 1
    header = re.fullmatch(rf"(Virtual Chassis|Fabric) ID: ({SYSTEM})", lines[i])
    require(header)
    fabric = header[1] == "Fabric"
    if pre:
        require(fabric == lines[0].endswith(" Fabric"))
    i += 1
    mode = re.fullmatch(re.escape(header[1]) + r" Mode: (Enabled|Mixed)", lines[i])
    if mode:
        i += 1
    require(len(lines) >= i + 3, "incomplete_output")
    layout = MEMBER_HEADINGS.get((lines[i], lines[i + 1]))
    require(layout is not None)
    i += 2
    if last := NEXT_MEMBER.fullmatch(lines[-1]):
        require(last[1] == last[2])
        lines = lines[:-1]
    rows = []
    seen = set()
    for line in lines[i:]:
        if linked := CONTINUE.fullmatch(line):
            require(rows and len(rows[-1]["interface"]) < MAX_NEIGHBORS)
            rows[-1]["neighbor_id"].append(linked[1])
            rows[-1]["interface"].append(linked[2])
            continue
        found = MEMBER.fullmatch(line)
        require(found)
        (
            mid,
            slot,
            status,
            serial,
            model,
            priority,
            role,
            mixed,
            route,
            neighbor,
            interface,
        ) = found.groups()
        if "-" in slot:
            lower, upper = map(int, slot.split("-"))
            require(lower < upper)
        require(bool(mixed) == (layout >= 1) and bool(route) == (layout == 2))
        require(not route or (route == "F") == fabric)
        require(len(rows) < MAX_SECTIONS and mid not in seen, "ambiguous_output")
        seen.add(mid)
        value = mode[1] if mode else ""
        rows.append(
            dict(
                zip(
                    COLUMNS[MEMBERS],
                    (
                        "" if fabric else header[2],
                        "" if fabric else value,
                        header[2] if fabric else "",
                        value if fabric else "",
                        mid,
                        slot,
                        status,
                        serial,
                        model,
                        priority,
                        role,
                        mixed or "",
                        route or "",
                        [neighbor],
                        [interface],
                    ),
                    strict=True,
                )
            )
        )
    require(rows, "incomplete_output")
    return rows


def sections(lines, allowed):
    current = []
    seen = set()
    section = None
    for line in lines:
        if heading := SECTION.fullmatch(line):
            if section:
                require(current, "incomplete_output")
                yield section, current
                current = []
                require(heading[1] == section[1])
            require(heading[1] in allowed)
            require(
                len(seen) < MAX_SECTIONS and heading[2] not in seen, "ambiguous_output"
            )
            seen.add(heading[2])
            section = heading
        else:
            require(section)
            current.append(line)
    require(section and current, "incomplete_output")
    yield section, current


def ports(lines):
    rows = []
    for block, part in sections(lines, ("fpc",)):
        require(len(part) >= 5, "incomplete_output")
        require(
            SEPARATOR.fullmatch(part[0])
            and part[1:4]
            == [
                "Interface Type Trunk Status Speed Neighbor",
                "or ID (mbps) ID Interface",
                "PIC / Port",
            ]
        )
        for line in part[4:]:
            found = SOCKET.fullmatch(line)
            require(found and len(rows) < MAX_RECORDS)
            local, kind, trunk, status, speed, neighbor, remote = found.groups()
            require(
                (status == "Up") == bool(neighbor) and (kind or status == "Down"),
                "incomplete_output",
            )
            rows.append(
                dict(
                    zip(
                        COLUMNS[PORTS],
                        (
                            block[2],
                            local,
                            kind or "",
                            trunk,
                            status,
                            speed,
                            neighbor or "",
                            remote or "",
                        ),
                        strict=True,
                    )
                )
            )
    require(rows, "incomplete_output")
    return rows


def topology(lines):
    rows = []
    for block, part in sections(lines, ("fpc", "member")):
        require(len(part) >= 4, "incomplete_output")
        require(
            SEPARATOR.fullmatch(part[0])
            and part[1:3]
            == [
                "Neighbor List",
                "Member Device Status System ID Member Device Interface",
            ]
        )
        source = block[1] + block[2]
        previous = None
        seen = set()
        for line in part[3:]:
            if continuation := NEXT_PORT.fullmatch(line):
                require(
                    previous is not None and len(previous["interface"]) < MAX_NEIGHBORS
                )
                for key, v in zip(
                    ("neighbor_member", "neighbor_device", "interface"),
                    continuation.groups(),
                    strict=True,
                ):
                    previous[key].append(v)
                continue
            found = TOPO.fullmatch(line)
            require(found and len(rows) < MAX_RECORDS)
            member, device, status, system, neighbor, other, interface = found.groups()
            require((member, device) not in seen, "ambiguous_output")
            seen.add((member, device))
            previous = dict(
                zip(
                    COLUMNS[TOPOLOGY],
                    (
                        source,
                        member,
                        device,
                        status,
                        system,
                        [neighbor],
                        [other],
                        [interface],
                    ),
                    strict=True,
                )
            )
            rows.append(previous)
    require(rows, "incomplete_output")
    return rows


def versions(text):
    """One independent, checked NTC version parse per complete numbered section."""
    from .catalog import parse

    raw = text.strip("\n").split("\n")
    if raw and MARKER.fullmatch(raw[-1].strip()):
        raw.pop()
    rows = []
    for block, part in sections(raw, ("fpc", "node")):
        require(len(part) >= 4 and SEPARATOR.fullmatch(part[0]), "incomplete_output")
        require(
            part[1].startswith("Hostname: ") and part[2].startswith("Model: "),
            "incomplete_output",
        )
        require(
            sum(
                bool(re.match(r"^(Junos: |JUNOS EX  Software Suite \[)", line))
                for line in part
            )
            == 1,
            "incomplete_output",
        )
        native = parse(
            PROFILE, "version", ("\n".join([block[0], *part]) + "\n").encode("utf-8")
        )
        require(len(native) == 1, "ambiguous_output")
        row = native[0]
        rows.append(
            {
                "section": block[1] + block[2],
                **{field: row[field] for field in COLUMNS[VERSIONS][1:]},
            }
        )
    return rows


def parse(key, text):
    if key == VERSIONS:
        return versions(text)
    lines = normalized(text)
    if key == MEMBERS:
        return members(lines)
    if key == PORTS:
        return ports(lines)
    if key == TOPOLOGY:
        return topology(lines)
    raise ValueError("unsupported_dataset")
