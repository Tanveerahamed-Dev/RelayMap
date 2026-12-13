"""Read complete IOS OSPF neighbor blocks. Sources and limits in docs/ios-ospf.md."""

import ipaddress
import re

# Preserve both displayed option lines. Never treat a Hello option as the
# database description value, which can have a different mask and labels.
_PACKETS = {
    "Options is 0x2 in Hello (E-bit)": (
        {"Options is 0x2 in DBD (E-bit)", "Options is 0x42 in DBD (E-bit, O-bit)"},
        False,
    ),
    "Options is 0x12 in Hello (E-bit, L-bit)": (
        {"Options is 0x52 in DBD (E-bit, L-bit, O-bit)"},
        True,
    ),
}
_CLOCK = r"[0-9]+:[0-5][0-9]:[0-5][0-9]"
_UP = rf"(?:{_CLOCK}|[0-9]+d(?:[01]?[0-9]|2[0-3])h|[0-9]+w[0-6]d)"
_PACKET = r"0[xX][0-9A-Fa-f]+\([0-9]+\)"
_LEAD = re.compile(r"Neighbor (\S+), interface address (\S+)")


def _need(condition):
    if not condition:
        raise ValueError("incomplete_output")


def _block(lines):
    """Check source cells independently and retain unmodified template lines."""
    source, expected, separate = [], {}, {}
    index = 0

    def take(pattern, *keys, native=True):
        nonlocal index
        _need(index < len(lines))
        line = lines[index]
        match = re.fullmatch(pattern, line)
        _need(match)
        index += 1
        if native:
            source.append(line)
        for name, value in zip(keys, match.groups(), strict=True):
            expected[name] = value
            if not native:
                separate[name] = value

    take(_LEAD, "neighbor_id", "address")
    take(
        r"In the area ([0-9.]+) via interface ([a-zA-Z][a-zA-Z0-9_./:-]*)",
        "area",
        "interface",
    )
    take(
        r"Neighbor priority is ([0-9]{1,3}), State is (FULL|2WAY), +([0-9]+) state changes",
        "priority",
        "state",
        "state_changes",
    )
    # An IOSv display separates the two addresses with two spaces. The
    # template requires one. Read both original cells together in that case.
    wide = index < len(lines) and "  BDR is " in lines[index]
    take(r"DR is (\S+) {1,2}BDR is (\S+)", "dr", "bdr", native=not wide)
    area = expected["area"]
    if "." not in area:
        _need(len(area) <= 10 and int(area) <= 0xFFFFFFFF)
    _need(int(expected["priority"]) <= 255)
    try:
        for field in ("neighbor_id", "address", "dr", "bdr"):
            ipaddress.IPv4Address(expected[field])
        if "." in area:
            ipaddress.IPv4Address(area)
    except ValueError:
        raise ValueError("invalid_value") from None

    expected.update(lls_options="", last_oob_resync="")
    _need(index < len(lines))
    modern = lines[index] in _PACKETS
    if modern:
        first_option = index
        hello = lines[index]
        dbd_choices, signaling = _PACKETS[hello]
        index += 1
        if expected["state"] == "FULL":
            _need(index < len(lines) and lines[index] in dbd_choices)
            index += 1
        separate["options"] = expected["options"] = "\n".join(lines[first_option:index])
        if signaling:
            take(r"LLS Options is (0x1 \(LR\))", "lls_options", native=False)
    else:
        take(r"Options is (0[xX][0-9A-Fa-f]+)", "options")
        if index < len(lines) and lines[index].startswith("LLS Options"):
            take(
                rf"LLS Options is ([^,]+), last OOB-Resync ({_CLOCK}) ago",
                "lls_options",
                "last_oob_resync",
            )

    take(rf"Dead timer due in ({_CLOCK})", "dead_time")
    take(rf"Neighbor is up for ({_UP})", "up_time", native=not modern)
    take(
        r"Index ([0-9]+/[0-9]+(?:/[0-9]+)?), retransmission queue length ([0-9]+), number of retransmission ([0-9]+)",
        "rq_index",
        "rq_length",
        "retransmission_number",
        native=not modern,
    )
    parts = expected["rq_index"].count("/") + 1
    packet = "/".join([_PACKET] * parts)
    take(rf"First ({packet}) Next ({packet})", "first_packet", "next_packet")
    take(
        r"Last retransmission scan length is ([0-9]+), maximum is ([0-9]+)",
        "last_retransmission_scan_length",
        "max_retransmission_scan_length",
    )
    take(
        r"Last retransmission scan time is ([0-9]+) msec, maximum is ([0-9]+) msec",
        "last_retransmission_scan_time",
        "max_retransmission_scan_time",
    )
    _need(index == len(lines))
    return source, (expected, separate)


def prepare(text):
    """Check complete source blocks and select unindented template lines."""
    source, checks, block = [], [], []
    for raw in text.split("\n"):
        line = raw.strip()
        if not line:
            continue
        if _LEAD.fullmatch(line) and block:
            selected, check = _block(block)
            source.extend(selected)
            checks.append(check)
            block = []
        block.append(line)
        _need(len(block) <= 13)
    selected, check = _block(block)
    source.extend(selected)
    checks.append(check)
    return "\n".join(source), checks


def restore(rows, checks):
    """Only fill unset NTC columns. A mismatch withholds the complete table."""
    _need(len(rows) == len(checks))
    for row, (expected, separate) in zip(rows, checks, strict=True):
        _need(all(row.get(key) == "" for key in separate))
        row.update(separate)
        _need(row == expected)
