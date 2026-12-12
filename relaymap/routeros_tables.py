"""Read-only RouterOS display contracts. See docs/routeros.md for command evidence."""

import ipaddress
import re

PROFILE = "mikrotik_routeros"
VIA = "routeros_neighbor"

# Exact literals checked offline. The collector never constructs a command
# from a template filename, user text, device response or another command.
COMMANDS = {
    "system": "/system resource print",
    "inventory": "/system routerboard print",
    "hostname": "/system identity print",
    "clock": "/system clock print",
    "interfaces": "/interface print detail",
    "ethernet": "/interface ethernet print",
    "vlans": "/interface vlan print detail",
    "bundles": "/interface bonding print detail",
    "ip_interfaces": "/ip address print",
    "arp": "/ip arp print without-paging",
    "ipv6_neighbors": "/ipv6 neighbor print without-paging",
    "mac": "/interface bridge host print terse without-paging",
    "ip_neighbors": "/ip neighbor print detail",
    "route_entries": "/ip route print terse without-paging",
    "ospf": "/routing ospf neighbor print",
}
DEFAULTS = (
    "system",
    "hostname",
    "inventory",
    "interfaces",
    "ip_interfaces",
    "ip_neighbors",
    "arp",
)
TEMPLATES = {
    "system": "system_resource_print",
    "inventory": "system_routerboard_print",
    "hostname": "system_identity_print",
    "clock": "system_clock_print",
    "interfaces": "interface_print_detail",
    "ethernet": "interface_ethernet_print",
    "vlans": "interface_vlan_print_detail",
    "bundles": "interface_bonding_print_detail",
    "ip_interfaces": "ip_address_print",
    "arp": "ip_arp_print_without-paging",
    "ipv6_neighbors": "ipv6_neighbor_print_without-paging",
    "mac": "interface_bridge_host_print_terse_without-paging",
    "ip_neighbors": "ip_neighbor_print_detail",
    "route_entries": "ip_route_print_terse_without-paging",
    "ospf": "routing_ospf_neighbor_print",
}

GATES = {
    "system": (
        r"^[ \t]*uptime:",
        "uptime version build_time cpu architecture_name board_name platform",
    ),
    "inventory": (
        r"^[ \t]*routerboard:",
        "routerboard hardware_model serial_number current_firmware",
    ),
    "hostname": (r"^[ \t]*name:", "name"),
    "clock": (r"^[ \t]*time-zone-name:", "time date time_zone_name gmt_offset"),
    "interfaces": (
        r"^[ \t]*Flags:\s*D\s*-\s*dynamic[,;]\s*X\s*-\s*disabled",
        "id name type mtu actual_mtu link_downs",
    ),
    "ethernet": (
        r"^[ \t]*#\s+NAME\s+MTU\s+MAC-ADDRESS\s+ARP\s+SWITCH",
        "id name mtu mac_address arp",
    ),
    "vlans": (r"^.*\bvlan-id=\d+", "id name parent_interface vlan_id service_tag"),
    "bundles": (r"^.*\bslaves=\S+", "id name slaves mode"),
    "ip_interfaces": (
        r"^[ \t]*#\s+ADDRESS\s+NETWORK\s+INTERFACE",
        "num ip subnet network interface",
    ),
    "arp": (
        r"^[ \t]*#\s*ADDRESS\s+MAC-ADDRESS\s+INTERFACE",
        "index ip_address interface",
    ),
    "ipv6_neighbors": (
        r"^[ \t]*Flags:\s*R\s*-\s*router",
        "index ipv6_address interface status",
    ),
    "mac": (
        r"^.*\bmac-address=\S+\s+(?:vid=\d+\s+)?interface=\S+\s+bridge=",
        "id mac_address interface bridge",
    ),
    "ip_neighbors": (
        r"^[ \t]*\d+\s+interface=\S+.*\bidentity=",
        "number interface mac_address identity platform",
    ),
    "route_entries": (
        r"^[ \t]*\d+\s+.*\bdst-address=\S+/\d+",
        "index flags destination_address destination_address_subnet distance",
    ),
    "ospf": (
        r"^[ \t]*\d+\s+instance=\S+\s+router-id=",
        "neighbor_id priority address interface state",
    ),
}
_INDEX = {
    "interfaces": "id",
    "ethernet": "id",
    "vlans": "id",
    "bundles": "id",
    "ip_interfaces": "num",
    "arp": "index",
    "ipv6_neighbors": "index",
    "mac": "id",
    "ip_neighbors": "number",
    "route_entries": "index",
    "ospf": None,
}
_SINGLE = {
    "system": (
        "uptime",
        "version",
        "build-time",
        "architecture-name",
        "board-name",
        "platform",
    ),
    "inventory": ("routerboard", "model", "serial-number", "current-firmware"),
    "hostname": ("name",),
    "clock": ("time", "date", "time-zone-name", "gmt-offset"),
}
_ROW = re.compile(r"^[ \t]*(\d+)[ \t]+", re.MULTILINE)
# One public detailed PPPoE display has no L2 MTU or MAC. The upstream
# template silently drops the entire numbered line. Admit only that shape.
_DATE = r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}"
_PPP = re.compile(
    r'^[ \t]*(?P<id>\d{1,7})[ \t]+(?P<status>R)[ \t]+name="(?P<name>[^"\s]+)"'
    r' +type="(?P<type>pppoe-out)" +mtu=(?P<mtu>\d+) +actual-mtu=(?P<actual_mtu>\d+)'
    r' +ifname="[^"\s]+" +ifindex=\d+ +id=\d+'
    rf" +last-link-down-time=(?P<last_link_down_time>{_DATE})"
    rf" +last-link-up-time=(?P<last_link_up_time>{_DATE}) +link-downs=(?P<link_downs>\d+)[ \t]*$"
)


def start(key, text):
    if key in _SINGLE:
        for label in _SINGLE[key]:
            if (
                len(re.findall(r"^[ \t]*" + label + r":", text, flags=re.MULTILINE))
                != 1
            ):
                raise ValueError("incomplete_output")
        return None
    numbered = _ROW.findall(text)
    if not numbered or any(len(item) > 7 for item in numbered):
        raise ValueError("unrecognized_output")
    if len({int(n) for n in numbered}) != len(numbered):
        raise ValueError("ambiguous_output")
    if (
        key == "interfaces"
        and len(re.findall(r"^[ \t]*Flags:", text, re.MULTILINE)) != 1
    ):
        raise ValueError("ambiguous_output")
    return numbered


def _restore(text, numbered, rows, header):
    known = {r["id"]: r for r in rows}
    if len(known) != len(rows) or not known.keys() <= set(numbered):
        raise ValueError("ambiguous_output")
    for line in text.splitlines():
        found = _PPP.fullmatch(line)
        if not found or found["id"] in known:
            continue
        values = found.groupdict()
        if not values.keys() <= set(header):
            raise ValueError("template_unavailable")
        known[found["id"]] = {
            key: values.get(key, [] if key == "description" else "") for key in header
        }
    if any(n not in known for n in numbered):
        raise ValueError("incomplete_output")
    rows[:] = [known[n] for n in numbered]


def check(key, text, numbered, rows, header):
    if key in _SINGLE:
        if len(rows) != 1:
            raise ValueError("ambiguous_output")
        return
    if key == "interfaces" and len(rows) < len(numbered):
        _restore(text, numbered, rows, header)
    field = _INDEX[key]
    if len(rows) != len(numbered) or field and [r[field] for r in rows] != numbered:
        raise ValueError("incomplete_output")
    try:
        for row in rows:
            for col in ("ip_address", "ipv4_address", "ipv6_address", "network", "ip"):
                if row.get(col):
                    parsed = ipaddress.ip_address(row[col])
                    if col in (
                        "ipv4_address",
                        "ipv6_address",
                    ) and parsed.version != int(col[3]):
                        raise ValueError
            if key == "ip_interfaces":
                ipaddress.IPv4Interface((row["ip"], int(row["subnet"])))
            if key == "route_entries":
                route_prefix(row)
            if key == "vlans" and not 1 <= int(row["vlan_id"]) <= 4094:
                raise ValueError
            if row.get("mac_address") and not re.fullmatch(
                r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", row["mac_address"]
            ):
                raise ValueError
    except (KeyError, TypeError, ValueError):
        raise ValueError("invalid_value") from None


def route_prefix(row):
    return ipaddress.IPv4Network(
        (row["destination_address"], int(row["destination_address_subnet"]))
    )


def neighbor_address(row):
    """One distinct routable candidate only. A generic neighbor is not LLDP proof."""
    seen = {}
    for field in ("ipv4_address", "ip_address", "ipv6_address"):
        if not row.get(field):
            continue
        address = ipaddress.ip_address(row[field])
        if (
            address.is_unspecified
            or address.is_multicast
            or address.is_link_local
            or address.is_loopback
            or str(address) == "255.255.255.255"
            or getattr(address, "ipv4_mapped", None)
        ):
            continue
        seen.setdefault(str(address), field)
    if len(seen) != 1:
        return None, None
    return next(iter(seen.items()))


def usable_arp(row):
    flags = row.get("flags") or ""
    if not individual_mac(row) or any(x in flags for x in "XIPH"):
        return False
    return "C" in flags or row.get("status") in ("reachable", "stale")


def remote_mac(row):
    return individual_mac(row) and not any(
        row.get(key) for key in ("invalid", "disabled", "local")
    )


def individual_mac(row):
    mac = row.get("mac_address")
    return bool(mac and mac != "00:00:00:00:00:00" and not int(mac[:2], 16) & 1)
