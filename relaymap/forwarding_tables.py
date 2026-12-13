"""Independent layout checks for four fixed Cisco forwarding displays.

References are in docs/forwarding.md. Only the packaged templates emit native
rows. The optional summary is a separate RelayMap observation.
"""

import base64
import ipaddress
import re

IOS = "cisco_ios"
NX = "cisco_nxos"
FIB = "fib"
DETAIL = "cef_detail"
ADJ = "forwarding_adjacency"
COMMANDS = {
    IOS: {FIB: "show ip cef", DETAIL: "show ip cef detail"},
    NX: {FIB: "show forwarding ipv4 route", ADJ: "show forwarding adjacency"},
}
GATES = {
    IOS: {
        FIB: (
            r"^(?:Prefix[ \t]+Next[ \t]+Hop[ \t]+Interface[ \t]*|%IPv4 CEF not running)$",
            "ip_address prefix_length nexthop",
        ),
        DETAIL: (
            r"^IP(?:v4)? CEF (?:is enabled|with switching)",
            "ip_address prefix_length nexthop",
        ),
    },
    NX: {
        FIB: (r"^IPv4 routes for table ", "ip_address prefix_length nexthop"),
        ADJ: (r"^IPv4 adjacency information", "nexthop rewrite interface"),
    },
}
ALIGNED = {"receive", "attached", "drop", "no route", "multicast"}
ADDRESS = r"(?:\d{1,3}\.){3}\d{1,3}"
PREFIX = re.compile(rf"^(\*?)({ADDRESS})/([0-9]{{1,2}})(?:[ \t]+|,)")
PREFIX_LINE = re.compile(rf"^(\*?)({ADDRESS})/([0-9]{{1,2}})[ \t]+(.+)$")
HOP = re.compile(rf"{ADDRESS}")
MAC = re.compile(r"[0-9A-Fa-f]{4}(?:\.[0-9A-Fa-f]{4}){2}")
HEADER = "IPv4 routes for table default/base"
COLUMN = "Prefix | Next-hop | Interface | Labels"
COUNT = re.compile(
    r"(?m)^[ \t]*([0-9]{1,12}) prefixes \(([0-9]{1,12})/([0-9]{1,12}) fwd/non-fwd\)[ \t]*$"
)
OLD_COUNT = re.compile(r"(?m)^[ \t]*([0-9]{1,12}) routes, [0-9]+ reresolve, ")
DETAIL_ENTRY = re.compile(rf"^({ADDRESS})/([0-9]{{1,2}}), epoch [0-9]+(?:, (.+))?$")
DETAIL_EXTRA = re.compile(
    r"Special source: (?:drop|receive)|NetFlow: Origin AS [0-9]+, Peer AS [0-9]+, Mask Bits [0-9]+|"
    r"Covered dependent prefixes: [0-9]+|need deagg: [0-9]+|notify cover updated: [0-9]+|"
    r"Interest List:|- ipv4fib connected receive"
)
PLAIN = [
    "next-hop rewrite info interface",
    "next-hop rewrite info interface Origin AS Peer AS Neighbor",
]


def requested(data):
    return any(
        k in COMMANDS.get(data["platform"], {}) for k in data.get("datasets", ())
    ) or any(
        k in COMMANDS.get(p, {})
        for p, keys in data.get("branches", {}).items()
        for k in keys
    )


def check(test, reason="incomplete_output"):
    if not test:
        raise ValueError(reason)


def has(platform, key):
    return key in COMMANDS.get(platform, {})


def _ip(value):
    try:
        return ipaddress.IPv4Address(value)
    except (TypeError, ValueError):
        raise ValueError("invalid_value") from None


def _net(address, length):
    try:
        return ipaddress.IPv4Network((address, int(length)), strict=True)
    except (TypeError, ValueError):
        raise ValueError("invalid_value") from None


def _declared(text):
    recent = COUNT.findall(text)
    legacy = OLD_COUNT.findall(text)
    if len(recent) + len(legacy) != 1:
        return None
    return int(recent[0][0]) if recent else int(legacy[0])


def before(platform, key, text):
    if key == DETAIL:
        count = _declared(text)
        check(count is not None and count > 0)
        check(count == sum(bool(PREFIX.match(s)) for s in text.splitlines()))
        check(len(COUNT.findall(text)) == 1, "unsupported_forwarding_layout")
        total, forward, other = map(int, COUNT.findall(text)[0])
        check(total == forward + other)
        check(
            re.findall(r"^VRF[^\n]*", text, re.MULTILINE)
            in (["VRF Default"], ["VRF Default:"]),
            "ambiguous_scope",
        )
    elif platform == NX and key == FIB:
        check(
            re.findall(r"^IPv4 routes for table [^\n]*", text, re.MULTILINE) == [HEADER],
            "ambiguous_scope",
        )


def _path(platform, value):
    parts = value.split()
    if platform == IOS and parts[:2] == ["no", "route"]:
        parts = ["no route", *parts[2:]]
    check(len(parts) in (1, 2))
    hop = parts[0]
    if HOP.fullmatch(hop):
        _ip(hop)
    else:
        known = {"Receive", "Attached", "Drop"} if platform == NX else ALIGNED
        check(hop in known, "invalid_value")
    return hop, parts[1] if len(parts) == 2 else None


def _compare(raw, rows):
    check(len(raw) == len(rows))
    keys = set()
    for ((addr, length), paths), row in zip(raw, rows, strict=True):
        network = _net(addr, length)
        check(network not in keys, "ambiguous_output")
        keys.add(network)
        check((row["ip_address"], row["prefix_length"]) == (addr, length))
        check([hop for hop, _ in paths] == row["nexthop"])
        check([name for _, name in paths if name is not None] == row["interface"])
        # Do not pair list elements if a missing interface could shift them.
        check(
            len(paths) == 1
            or all(
                interface is not None and HOP.fullmatch(hop) for hop, interface in paths
            ),
            "ambiguous_output",
        )


def _table(platform, lines):
    def clean(line):
        return " ".join(line.split())

    if platform == IOS:
        check(clean(lines[0]) == "Prefix Next Hop Interface", "unrecognized_output")
        start = 1
    else:
        check(len(lines) >= 5 and lines[0] == HEADER)
        check(clean(lines[2]) in (COLUMN, COLUMN + " | Partial Install"))
        check(all(re.fullmatch(r"[-+]+", s) for s in (lines[1], lines[3])))
        start = 4
    output = []
    for text in lines[start:]:
        row = PREFIX_LINE.fullmatch(text.rstrip())
        if row:
            check(platform == NX or not row[1])
            output.append(((row[2], row[3]), [_path(platform, row[4])]))
        else:
            check(output and text[0] in " \t")
            hop, egress = _path(platform, text)
            check(egress and HOP.fullmatch(hop))
            output[-1][1].append((hop, egress))
    return output


def _detail(lines):
    check(
        lines[0]
        in (
            "IPv4 CEF is enabled and running",
            "IPv4 CEF is enabled for distributed and running",
        ),
        "unsupported_forwarding_layout",
    )
    check(len(lines) >= 7 and lines[1] in ("VRF Default", "VRF Default:"))
    check(COUNT.fullmatch(lines[2]))
    check(re.fullmatch(r"Table id (?:0x0|0)", lines[3].strip()))
    check(
        re.fullmatch(
            r"Database epoch: +[0-9]+ \([0-9]+ entries at this epoch\)",
            lines[4].strip(),
        )
    )
    result = []
    for text in lines[5:]:
        if m := DETAIL_ENTRY.fullmatch(text.rstrip()):
            flags = m[3]
            # No inference about recursive dependencies, MPLS labels or partial programming.
            check(
                not flags
                or flags
                in (
                    "per-destination sharing",
                    "flags [default route]",
                    "flags [default route handler, default route]",
                    "flags [receive]",
                    "flags receive",
                    "flags attached, connected, cover dependents, need deagg",
                    "flags [attached, connected, cover dependents, need deagg]",
                ),
                "unsupported_forwarding_layout",
            )
            result.append(((m[1], m[2]), []))
            continue
        check(result and text[0] in " \t")
        words = " ".join(text.split())
        if DETAIL_EXTRA.fullmatch(words):
            continue
        if words in ("drop", "receive", "no route", "multicast"):
            entry = (words, None)
        elif words.startswith("nexthop "):
            entry = _path(IOS, words[8:])
            check(entry[1] and HOP.fullmatch(entry[0]))
        elif words.startswith("attached to "):
            entry = _path(IOS, "attached " + words[12:])
        elif words.startswith("receive for "):
            entry = _path(IOS, "receive " + words[12:])
        else:
            raise ValueError("unsupported_forwarding_layout")
        result[-1][1].append(entry)
    check(all(paths for _, paths in result))
    return result


def _adjacencies(lines, rows):
    i = used = 0
    slots = set()
    while i < len(lines):
        slot = ""
        if m := re.fullmatch(r"slot +([0-9]{1,4})", lines[i]):
            slot = m[1]
            check(i + 1 < len(lines) and re.fullmatch(r"=+", lines[i + 1]))
            i += 2
        check(
            slot not in slots and (not slots or bool(slot) and "" not in slots),
            "ambiguous_scope",
        )
        slots.add(slot)
        check(i + 3 < len(lines) and lines[i] == "IPv4 adjacency information")
        head = " ".join(lines[i + 1].split())
        check(head in PLAIN and re.fullmatch(r"[- ]+", lines[i + 2]))
        i += 3
        found = 0
        while i < len(lines) and not lines[i].startswith("slot "):
            fields = lines[i].split()
            check(len(fields) == 3 or (head == PLAIN[1] and len(fields) == 6))
            check(used < len(rows))
            current = rows[used]
            check(current["slot"] == slot)
            check(MAC.fullmatch(fields[1]), "invalid_value")
            _ip(fields[0])
            # All retained keys come from the pinned declaration, including
            # empty optional fields. Reject extra or shifted source tokens.
            expected = [
                current[k]
                for k in (
                    "nexthop",
                    "rewrite",
                    "interface",
                    "origin_as",
                    "peer_as",
                    "neighbor",
                )
            ]
            check(fields + [""] * (6 - len(fields)) == expected)
            i += 1
            used += 1
            found += 1
        check(found)
    check(used == len(rows))


def validate(platform, key, text, rows):
    lines = [s.rstrip() for s in text.splitlines() if s.strip()]
    check(lines)
    if key == ADJ:
        _adjacencies(lines, rows)
        return
    _compare(_detail(lines) if key == DETAIL else _table(platform, lines), rows)


def proof(platform, key, body, accepted):
    """Preserve count evidence even on a refusal and bind Nexus stars to row numbers."""
    text = (
        body.decode("utf8", errors="replace")
        .replace("\r\r\n", "\n")
        .replace("\r\n", "\n")
    )
    lines = text.splitlines()
    if key == ADJ:
        return {
            "scope": "unlabelled",
            "slots": len(
                [s for s in lines if re.fullmatch(r"slot +[0-9]{1,4}", s.rstrip())]
            ),
        }
    coverage = "unlabelled"
    if platform == NX:
        coverage = (
            "default/base"
            if [s for s in lines if s.startswith("IPv4 routes for table ")] == [HEADER]
            else "unknown"
        )
    elif key == DETAIL:
        coverage = (
            "VRF Default"
            if [s for s in lines if s.startswith("VRF")]
            in (["VRF Default"], ["VRF Default:"])
            else "unknown"
        )
    evidence = {
        "scope": coverage,
        "prefix_lines": sum(bool(PREFIX.match(s)) for s in lines),
        "declared": _declared(text) if key == DETAIL else None,
    }
    if platform == NX and accepted:
        markers = bytearray((evidence["prefix_lines"] + 7) // 8)
        idx = 0
        for line in lines:
            if m := PREFIX.match(line):
                if m[1]:
                    markers[idx // 8] |= 1 << (idx % 8)
                idx += 1
        evidence["starred"] = base64.b64encode(markers).decode("ascii")
    return evidence
