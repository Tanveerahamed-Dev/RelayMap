"""Offline Cisco IOS DHCP snooping switch state and packet counters.

The caller must first verify the structured session and response boundaries.
Neither display is a lease binding table. See docs/recorded-dhcp-stats.md.
"""

import re

from .archive_reader import ensure, sha

STATUS = "dhcp_snooping_status"
STATS = "dhcp_snooping_statistics"
COLUMNS = {
    STATUS: ("enabled",),
    STATS: (
        "packets_forwarded",
        "packets_dropped",
        "packets_dropped_from_untrusted_ports",
    ),
}
_REQUESTS = {
    "ec13644ed927d311f6886be47fbadf4e9cf102648e0ba9685a0c8765630b29ef": STATUS,
    "12f77edd07c28822892ac153716392e0cfa0ddbfe4db733503fb6eb66b762667": STATS,
}
_HOLD = "incomplete_dhcp_snooping_display"
_LABELS = (
    "Packets Forwarded",
    "Packets Dropped",
    "Packets Dropped From untrusted ports",
)
_MAC = re.compile(r"   remote-id: ([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}) \(MAC\)")


def identify(family, name):
    """Match the entire recorded selector, including its original suffix."""
    if (
        type(family) is str
        and family == "cisco@ios"
        and type(name) is str
        and 0 < len(name) <= 128
        and name.isascii()
    ):
        return _REQUESTS.get(sha(name.encode("ascii")))
    return None


def _counters(lines):
    row = {}
    ensure(len(lines) == len(_LABELS), _HOLD)
    for key, label, line in zip(COLUMNS[STATS], _LABELS, lines, strict=True):
        prefix, marker, value = line.partition("= ")
        ensure(prefix == f" {label:<54}" and marker, _HOLD)
        ensure(
            re.fullmatch(r"0|[1-9][0-9]{0,9}", value) and int(value) < 2**32,
            "invalid_value",
        )
        row[key] = value
    ensure(
        int(row["packets_dropped_from_untrusted_ports"]) <= int(row["packets_dropped"]),
        "dhcp_snooping_drop_mismatch",
    )
    return row


def _disabled(lines):
    # Both variants have independent configured and operational VLAN labels.
    # They cannot be combined by accepting each auxiliary line optionally.
    ensure(len(lines) in (18, 21), _HOLD)
    smartlog = len(lines) == 21
    pos = 0

    def take(expected):
        nonlocal pos
        ensure(lines[pos] == expected, _HOLD)
        pos += 1

    take("Switch DHCP snooping is disabled")
    if not smartlog:
        take("Switch DHCP gleaning is disabled")
    for feature in ("DHCP snooping", "Smartlog") if smartlog else ("DHCP snooping",):
        for role in ("configured", "operational"):
            take(f"{feature} is {role} on following VLANs:")
            take("none")
    take("DHCP snooping is configured on the following L3 Interfaces:")
    take("")
    take("Insertion of option 82 is enabled")
    take("   circuit-id default format: vlan-mod-port")
    match = _MAC.fullmatch(lines[pos])
    ensure(match, _HOLD)
    # Check the printed individual address format without exporting the ID.
    mac = int(match[1].replace(".", ""), 16)
    ensure(mac and not mac & (1 << 40), "invalid_value")
    pos += 1
    take("Option 82 on untrusted port is not allowed")
    take("Verification of hwaddr field is enabled")
    take("Verification of giaddr field is enabled")
    take("DHCP snooping trust/rate is configured on the following Interfaces:")
    take("")
    take("Interface                  Trusted    Allow option    Rate limit (pps)")
    take(
        "-----------------------    -------    ------------    ----------------"
        + " " * 3
    )
    ensure(pos == len(lines), _HOLD)
    return {"enabled": False}


def parse(dataset, body):
    """Keep an explicit disabled indication and all three counters independent."""
    ensure(type(dataset) is str and dataset in COLUMNS, "unsupported_dataset")
    ensure(type(body) is bytes and body, "empty_output")
    ensure(len(body) <= 1024, "response_limit")
    # Require a full blank terminal line. A cut through the last decimal
    # must not leave an apparent smaller counter at the new end of the body.
    separator = b"\r\n" if b"\r" in body else b"\n"
    parts = body.split(separator)
    ensure(parts[-2:] == [b"", b""], _HOLD)
    ensure(
        all(not re.search(rb"[^\x20-\x7e]", line) for line in parts),
        "unsupported_control",
    )
    lines = [part.decode("ascii") for part in parts[:-2]]
    return [_disabled(lines) if dataset == STATUS else _counters(lines)]


def annotations(dataset, body, rows):
    (expected,) = parse(dataset, body)
    ensure(
        type(rows) is list
        and len(rows) == 1
        and type(rows[0]) is dict
        and rows[0] == expected
        and all(type(rows[0][k]) is type(v) for k, v in expected.items()),
        "dhcp_snooping_projection_mismatch",
    )
    return [{"state": "disabled" if dataset == STATUS else "counters_displayed"}]
