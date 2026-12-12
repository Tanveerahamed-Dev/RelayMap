"""Corroborated Cisco Viptela text layouts. Never translate to IOS XE commands.

See docs/vedge.md. The published vEdge control table names three extra
columns verbatim. Its LOCAL COLOR and the indexed REMOTE COLOR are distinct.
"""

import ipaddress
import re

PROFILE = "cisco_viptela"
VIA_PREFIX = "arp_vpn."


def vpn_id(value):
    return (
        isinstance(value, str)
        and bool(re.fullmatch(r"(?:0|[1-9][0-9]{0,4})", value))
        and int(value) <= 65535
    )


def via(key):
    if not isinstance(key, str) or not key.startswith(VIA_PREFIX):
        return None
    vpn = key[len(VIA_PREFIX) :]
    if not vpn_id(vpn):
        raise ValueError("choose one decimal vEdge VPN ID from 0 to 65535")
    return vpn


COMMANDS = {
    "interfaces": "show interface",
    "arp": "show arp",
    "control_connections": "show control connections",
    "omp_peers": "show omp peers",
}
GATES = {
    "interfaces": (
        r"^VPN\s+INTERFACE\s+TYPE\s+IP\s+ADDRESS",
        "vpn interface af_type ip_address admin_status oper_status",
    ),
    "arp": (
        r"^VPN\s+(?:IF\s+)?NAME\s+IP\s+MAC",
        "vpn name ip_address mac_address state",
    ),
    "control_connections": (
        r"^(?:INDEX\s+)?TYPE\s+PROT\s+SYSTEM\s+IP",
        "type protocol system_ip site_id domain_id state",
    ),
    "omp_peers": (
        r"^PEER\s+TYPE\s+ID\s+ID",
        "peer type domain_id site_id state routes_received routes_installed routes_sent",
    ),
}

# Exact heading tokens and order. The paired fields are either defined by
# the pinned template or copied verbatim from the public display headings.
EXTRA = ("LOCAL COLOR", "PROXY", "CONTROLLER GROUP ID")
_ARP = ["vpn", "name", "ip_address", "mac_address", "state", "idle_timer", "uptime"]
_INTERFACE = [
    "vpn",
    "interface",
    "af_type",
    "ip_address",
    "admin_status",
    "oper_status",
    "tracker_status",
    "encap_type",
    "port_type",
    "mtu",
    "mac_address",
    "speed",
    "duplex",
    "mss_adjust",
    "uptime",
    "rx_packets",
    "tx_packets",
]
_CONTROL = [
    "index",
    "type",
    "protocol",
    "system_ip",
    "site_id",
    "domain_id",
    "private_ip",
    "private_port",
    "public_ip",
    "public_port",
    "organization",
    "remote_color",
    "state",
    "uptime",
]
_OMP = [
    "peer",
    "type",
    "domain_id",
    "overlay_id",
    "site_id",
    "state",
    "uptime",
    "routes_received",
    "routes_installed",
    "routes_sent",
]
_LEGEND = ("R -> routes received", "I -> routes installed", "S -> routes sent")
_HEADERS = {
    "arp": {
        ("VPN IF NAME IP MAC STATE IDLE TIMER UPTIME",): (_ARP, True),
        ("IF", "VPN NAME IP MAC STATE IDLE TIMER UPTIME"): (_ARP, True),
    },
    "interfaces": {
        (
            "IF IF IF TCP",
            "AF ADMIN OPER TRACKER ENCAP SPEED MSS RX TX",
            "VPN INTERFACE TYPE IP ADDRESS STATUS STATUS STATUS TYPE PORT TYPE MTU HWADDR MBPS DUPLEX ADJUST UPTIME PACKETS PACKETS",
        ): (_INTERFACE, True),
        (
            "IF IF TCP",
            "AF ADMIN OPER ENCAP SPEED MSS RX TX",
            "VPN INTERFACE TYPE IP ADDRESS STATUS STATUS TYPE PORT TYPE MTU HWADDR MBPS DUPLEX ADJUST UPTIME PACKETS PACKETS",
        ): ([k for k in _INTERFACE if k != "tracker_status"], False),
    },
    "control_connections": {
        (
            "PEER PEER",
            "PEER PEER PEER SITE DOMAIN PEER PRIV PEER PUB",
            "INDEX TYPE PROT SYSTEM IP ID ID PRIVATE IP PORT PUBLIC IP PORT ORGANIZATION REMOTE COLOR STATE UPTIME",
        ): (_CONTROL, True),
        (
            "PEER PEER CONTROLLER",
            "PEER PEER PEER SITE DOMAIN PEER PRIV PEER PUB GROUP",
            "TYPE PROT SYSTEM IP ID ID PRIVATE IP PORT PUBLIC IP PORT LOCAL COLOR PROXY STATE UPTIME ID",
        ): ([*_CONTROL[1:10], EXTRA[0], EXTRA[1], "state", "uptime", EXTRA[2]], False),
    },
    "omp_peers": {
        (*_LEGEND, "DOMAIN OVERLAY SITE", "PEER TYPE ID ID ID STATE UPTIME R/I/S"): (
            _OMP,
            True,
        ),
        (*_LEGEND, "DOMAIN SITE", "PEER TYPE ID ID STATE UPTIME R/I/S"): (
            [k for k in _OMP if k != "overlay_id"],
            False,
        ),
    },
}
_MAC = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
_TIMER = re.compile(r"(?:-|[0-9]{1,12}:[0-9]{2}:[0-9]{2}:[0-9]{2})")
_DIGITS = re.compile("[0-9]{1,20}")


def _check(item):
    if not item:
        raise ValueError("invalid_value")


def _validate(key, row):
    if "vpn" in row:
        _check(vpn_id(row["vpn"]))
    for field in (
        "vpn",
        "index",
        "domain_id",
        "overlay_id",
        "site_id",
        "routes_received",
        "routes_installed",
        "routes_sent",
        "CONTROLLER GROUP ID",
    ):
        if field in row:
            _check(_DIGITS.fullmatch(row[field]))
    for field in ("uptime", "idle_timer"):
        if field in row:
            _check(_TIMER.fullmatch(row[field]))
    if key == "arp":
        ipaddress.IPv4Address(row["ip_address"])
        _check(_MAC.fullmatch(row["mac_address"]))
    elif key == "interfaces":
        _check(row["af_type"] == "ipv4")
        if row["ip_address"] != "-":
            ipaddress.IPv4Interface(row["ip_address"])
        _check(row["mac_address"] == "-" or _MAC.fullmatch(row["mac_address"]))
        for field in ("mtu", "speed", "mss_adjust", "rx_packets", "tx_packets"):
            _check(row[field] == "-" or _DIGITS.fullmatch(row[field]))
    elif key == "omp_peers":
        ipaddress.IPv4Address(row["peer"])
    elif key == "control_connections":
        if row["system_ip"] != "-":
            ipaddress.IPv4Address(row["system_ip"])
        for address, port in (
            ("private_ip", "private_port"),
            ("public_ip", "public_port"),
        ):
            _check("%" not in row[address])
            ipaddress.ip_address(row[address])
            value = row[port]
            _check(_DIGITS.fullmatch(value) and 0 <= int(value) <= 65535)
        if "PROXY" in row:
            _check(row["PROXY"] in ("Yes", "No"))


def display(key, text):
    """Account for every line between the exact headings and the end of the table."""
    lines = [" ".join(s.split()) for s in text.splitlines() if s.strip()]
    divider = [i for i, s in enumerate(lines) if re.fullmatch("-{4,}", s)]
    if len(divider) != 1:
        raise ValueError("unrecognized_output")
    i = divider[0]
    binding = _HEADERS[key].get(tuple(lines[:i]))
    if not binding or len(lines) <= i + 1:
        raise ValueError("unrecognized_output")
    fields, upstream = binding
    rows = []
    for line in lines[i + 1 :]:
        values = line.split()
        if key == "omp_peers":
            counts = values.pop().split("/")
            if len(counts) != 3:
                raise ValueError("incomplete_output")
            values.extend(counts)
        if len(values) != len(fields):
            raise ValueError("incomplete_output")
        row = dict(zip(fields, values, strict=True))
        try:
            _validate(key, row)
        except ValueError:
            raise ValueError("invalid_value") from None
        rows.append(row)
    return rows, upstream
