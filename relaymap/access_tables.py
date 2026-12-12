"""Optional Cisco access tables. See docs/campus-access.md for public evidence.

The five command strings are independently sourced. Display labels are checked
against the same original rows as each TextFSM binding. None are discovery seeds.
"""

import ipaddress
import re

IOS = "cisco_ios"
NX = "cisco_nxos"
APS = "ap_summary"
CDP = "ap_cdp"
BINDINGS = "snooping"
DISABLED = "disabled_ports"
COMMANDS = {
    IOS: {
        APS: "show ap summary",
        CDP: "show ap cdp neighbors",
        BINDINGS: "show ip dhcp snooping binding",
        DISABLED: "show interfaces status err-disabled",
    },
    NX: {DISABLED: "show interface status err-disabled"},
}
PORT_HEADER = "Port Name Status Reason"
NEIGHBOR_HEADER = "AP Name AP IP Neighbor Name Neighbor IP Neighbor Port"
BINDING_HEADER = "MacAddress IpAddress Lease(sec) Type VLAN Interface"
AP_BASE = "AP Name Slots AP Model Ethernet MAC Radio MAC"
OLD = AP_BASE + " Location Country IP Address State"
NEW = AP_BASE + " CC RD IP Address State Location"
LEGEND = ["CC = Country Code", "RD = Regulatory Domain"]
COMPACT_HEADER = "AP Name AP Model Ethernet MAC Radio MAC State"
COMPACT = ("ap_name", "ap_model", "mac_address", "radio_mac", "state")
DISABLED_RULE = (
    r"^\s*Port\s+Name\s+Status\s+Reason\s*$",
    "interface status port_error",
)
GATES = {
    IOS: {
        APS: (
            r"^Number of APs: [0-9]+\s*$",
            "ap_name slot ap_model mac_address radio_mac country ip_address state",
        ),
        CDP: (
            r"^Number of neighbors: [0-9]+\s*$",
            "ap_name ap_ip neighbor_name neighbor_ip neighbor_port",
        ),
        BINDINGS: (
            r"^\s*MacAddress\s+IpAddress\s+Lease\(sec\)\s+Type\s+VLAN\s+Interface\s*$",
            "mac_address ip_address lease type vlan_id interface",
        ),
        DISABLED: DISABLED_RULE,
    },
    NX: {DISABLED: DISABLED_RULE},
}
DOT_MAC = re.compile(r"(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}")
COLON_MAC = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")


def requested(record):
    if any(
        k in COMMANDS.get(record.get("platform"), {})
        for k in record.get("datasets", ())
    ):
        return True
    return any(
        k in COMMANDS.get(profile, {})
        for profile, keys in record.get("branches", {}).items()
        for k in keys
    )


def _require(ok, code="unrecognized_output"):
    if not ok:
        raise ValueError(code)


def _cells(s):
    return " ".join(s.split())


def _lines(text):
    _require(len(text) <= 8 << 20, "output_limit")
    lines = [s for s in text.split("\n") if s.strip()]
    _require(2 <= len(lines) <= 65542)
    _require(
        all(
            len(s) <= 1024 and re.search(r"[\x00-\x08\x0b-\x1f\x7f]", s) is None
            for s in lines
        )
    )
    return lines


def compact_summary(text):
    """Cisco's short table prints five of the NTC fields. No address, slots or country."""
    lines = _lines(text)
    if len(lines) < 6 or _cells(lines[3]) != COMPACT_HEADER:
        return None
    for line, heading in zip(
        lines[1:3], ("Global AP User Name:", "Global AP Dot1x User Name:"), strict=True
    ):
        _require(line.startswith(heading) and line[len(heading) :].strip())
    _require(
        _cells(lines[0]) == "Number of APs: " + str(len(lines) - 5), "incomplete_output"
    )
    _require(re.fullmatch("-{5,}", lines[4].strip()))
    rows = []
    for line in lines[5:]:
        tokens = line.split()
        _require(len(tokens) == 5)
        row = dict(zip(COMPACT, tokens, strict=True))
        _require(
            DOT_MAC.fullmatch(row["mac_address"])
            and DOT_MAC.fullmatch(row["radio_mac"]),
            "invalid_value",
        )
        rows.append(row)
    return rows


def _check_address(value, ipv4=False):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("invalid_value") from None
    _require("%" not in value and (address.version == 4 or not ipv4), "invalid_value")


def layout(platform, key, text):
    """Reject extra tables, repeated headers, excessive lines and unaccounted tails."""
    lines = _lines(text)
    header = _cells(lines[0])

    def divider(s):
        return bool(re.fullmatch("-{5,}", s.strip()))

    new = False
    if key == DISABLED:
        if platform == IOS:
            _require(header == PORT_HEADER)
            body = lines[1:]
        else:
            _require(
                len(lines) >= 4
                and divider(lines[0])
                and divider(lines[2])
                and _cells(lines[1]) == PORT_HEADER
            )
            body = lines[3:]
    elif key == BINDINGS:
        _require(len(lines) >= 4 and header == BINDING_HEADER)
        _require(
            len(lines[1].split()) == 6
            and all(len(part) >= 4 and set(part) == {"-"} for part in lines[1].split())
        )
        body = lines[2:-1]
        _require(
            _cells(lines[-1]) == "Total number of bindings: " + str(len(body)),
            "incomplete_output",
        )
    else:
        new = key == APS and [_cells(s) for s in lines[1:3]] == LEGEND
        offset = 3 if new else 1
        wanted = NEIGHBOR_HEADER if key == CDP else NEW if new else OLD
        _require(
            len(lines) >= offset + 3
            and _cells(lines[offset]) == wanted
            and divider(lines[offset + 1])
        )
        body = lines[offset + 2 :]
        label = "Number of neighbors: " if key == CDP else "Number of APs: "
        _require(header == label + str(len(body)), "incomplete_output")
    _require(0 < len(body) <= 65536)
    return body, new


def validate(platform, key, shape, rows):
    """Account for every line with its original component names and column order."""
    body, new = shape
    _require(len(body) == len(rows), "incomplete_output")
    if key == APS:
        tail = (
            ("country", "regulatory_domain", "ip_address", "state", "location")
            if new
            else ("location", "country", "ip_address", "state")
        )
        order = ("ap_name", "slot", "ap_model", "mac_address", "radio_mac", *tail)
    elif key == CDP:
        order = ("ap_name", "ap_ip", "neighbor_name", "neighbor_ip", "neighbor_port")
    elif key == BINDINGS:
        order = ("mac_address", "ip_address", "lease", "type", "vlan_id", "interface")
    else:
        order = ("interface", "name", "status", "port_error")
    for line, row in zip(body, rows, strict=True):
        _require(
            _cells(line) == _cells(" ".join(row[c] for c in order)), "incomplete_output"
        )
        if key == APS:
            _require(
                bool(row["regulatory_domain"]) == new
                and re.fullmatch(r"[0-9]{1,3}", row["slot"]),
                "incomplete_output",
            )
            _require(
                DOT_MAC.fullmatch(row["mac_address"])
                and DOT_MAC.fullmatch(row["radio_mac"]),
                "invalid_value",
            )
            _check_address(row["ip_address"])
        elif key == CDP:
            _check_address(row["ap_ip"])
            _check_address(row["neighbor_ip"])
        elif key == BINDINGS:
            _require(
                COLON_MAC.fullmatch(row["mac_address"])
                and re.fullmatch("[0-9]{1,10}", row["lease"]),
                "invalid_value",
            )
            _require(
                re.fullmatch("[1-9][0-9]{0,3}", row["vlan_id"])
                and int(row["vlan_id"]) <= 4094,
                "invalid_value",
            )
            _check_address(row["ip_address"], ipv4=True)
        else:
            _require(
                row["status"]
                in (
                    ("err-disabled",)
                    if platform == IOS
                    else ("err-disabled", "linkFlapErr")
                ),
                "invalid_value",
            )
            _require(
                row["port_error"].strip()
                and not re.search(
                    r"\s(?:err-disabled|linkFlapErr)\s", row["port_error"]
                ),
                "ambiguous_output",
            )
