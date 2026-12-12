"""Explicit operational profiles and native parsing gates. See docs/expanded.md.

Only literals jointly reviewed in the public matrix and pinned NTC index
are selectable here. No template name is turned into an outgoing command.
"""

import ipaddress
import re

COMMANDS = {
    "cisco_wlc_ssh": {
        "system": "show sysinfo",
        "inventory": "show inventory",
        "redundancy": "show redundancy summary",
        "interfaces": "show interface summary",
        "port_summary": "show port summary",
        "port_counters": "show stats port summary",
        "cdp": "show cdp neighbors detail",
        "time": "show time",
        "access_points": "show ap summary",
        "ap_images": "show ap image all",
        "wlans": "show wlan summary",
    },
    "hp_comware": {
        "inventory": "display device manuinfo",
        "ip_interfaces": "display ip interface",
        "interfaces": "display interface",
        "lldp": "display lldp neighbor-information verbose",
        "vlans": "display vlan all",
        "mac": "display mac-address",
        "arp": "display arp",
        "bundles": "display link-aggregation verbose",
        "bgp": "display bgp peer ipv4",
        "clock": "display clock",
    },
    "hp_procurve": {
        "system": "show system",
        "ip_interfaces": "show ip",
        "ports": "show interfaces brief",
        "lldp": "show lldp info remote-device detail",
        "lldp_summary": "show lldp info remote-device",
        "vlans": "show vlans",
        "bundles": "show trunks",
        "mac": "show mac-address",
        "arp": "show arp",
        "routes": "show ip route",
    },
    "aruba_os": {
        "hostname": "show hostname",
        "inventory": "show inventory",
        "interfaces": "show ip interface brief",
    },
    "checkpoint_gaia": {
        "version": "show version all",
        "inventory": "show asset all",
        "interfaces": "show interfaces all",
        "arp": "show arp dynamic all",
        "domain": "show domainname",
        "dns": "show dns",
        "virtual_systems": "show virtual-system all",
        "ntp": "show ntp servers",
    },
    "extreme_exos": {
        "port_descriptions": "show ports description",
        "interfaces": "show ports information detail",
        "bundles": "show sharing",
    },
    "cisco_s300": {
        "version": "show version",
        "system": "show system",
        "ip_interfaces": "show ip interface",
        "interfaces": "show interface status",
        "port_descriptions": "show interface description",
        "lldp": "show lldp neighbors",
        "vlans": "show vlan",
        "mac": "show mac address-table",
    },
    "alcatel_sros": {
        "interfaces": "show port",
        "port_descriptions": "show port description",
        "services": "show service service-using",
    },
    "alcatel_aos": {
        "system": "show system",
        "inventory": "show chassis",
        "interfaces": "show interfaces",
        "port_states": "show interfaces port",
        "mac": "show mac-address-table",
        "lldp": "show lldp remote-system",
        "vlans": "show vlan",
        "vlan_members": "show vlan port",
    },
    "brocade_fastiron": {
        "version": "show version",
        "interfaces": "show interfaces",
        "lldp": "show lldp neighbors detail",
        "arp": "show arp",
        "stp": "show span",
    },
}

DEFAULTS = {
    "cisco_wlc_ssh": (
        "system",
        "inventory",
        "interfaces",
        "port_summary",
        "access_points",
        "wlans",
    ),
    "hp_comware": ("inventory", "ip_interfaces", "lldp", "vlans", "arp", "mac"),
    "hp_procurve": (
        "system",
        "ip_interfaces",
        "ports",
        "lldp",
        "vlans",
        "arp",
        "mac",
        "routes",
    ),
    "aruba_os": ("hostname", "inventory", "interfaces"),
    "checkpoint_gaia": ("version", "inventory", "interfaces", "arp"),
    "extreme_exos": ("port_descriptions", "interfaces", "bundles"),
    "cisco_s300": (
        "system",
        "version",
        "interfaces",
        "ip_interfaces",
        "lldp",
        "vlans",
        "mac",
    ),
    "alcatel_sros": ("interfaces", "port_descriptions"),
    "alcatel_aos": ("system", "inventory", "port_states", "lldp", "vlans", "mac"),
    "brocade_fastiron": ("version", "interfaces", "lldp", "arp"),
}

SPECIAL = {
    ("cisco_wlc_ssh", "wlans"): ("show_wlan_sum",),
    ("cisco_s300", "interfaces"): ("show_interfaces_status",),
    ("cisco_s300", "port_descriptions"): ("show_interfaces_description",),
    ("alcatel_aos", "interfaces"): ("show_interfaces_ethernet",),
}

GATES = {
    "cisco_wlc_ssh": {
        "system": (
            r"^Product Name\.{2,}\s+Cisco Controller",
            "product_version system_name ip_address mac_address",
        ),
        "inventory": (
            r'^NAME:[ \t]*"Chassis"[ \t]*,[ \t]*DESCR:',
            "bia max_ap_num name pid sn",
        ),
        "redundancy": (
            r"^[ \t]*Redundancy Mode\s*=",
            "redundancy_mode local_state peer_state unit",
        ),
        "interfaces": (
            r"^Interface Name\s+Port\s+Vlan Id\s+IP Address",
            "int_count name port vlan_id ip_address type",
        ),
        "port_summary": (
            r"^Pr\s+Type\s+Stat\s+Mode\s+Mode\s+Status\s+Status",
            "port type admin_mode link_status",
        ),
        "port_counters": (
            r"^Pr\s+Status\s+Pkts In\s+Pkts Out\s+Bcast",
            "port link_status packets_in packets_out errors_in errors_out",
        ),
        "cdp": (
            r"^Device ID:\s+\S+",
            "chassis_id local_interface neighbor_interface mgmt_address",
        ),
        "time": (r"^Timezone delta\.{2,}", "time index ntp_server status"),
        "access_points": (
            r"^AP Name\s+Slots\s+AP Model\s+Ethernet MAC",
            "ap_name slot ap_model mac_address",
        ),
        "ap_images": (
            r"^AP Name\s+Primary Image\s+Backup Image",
            "ap_name primary_image backup_image predownload_status",
        ),
        "wlans": (
            r"^WLAN ID\s+WLAN Profile Name / SSID\s+Status",
            "wlanid profile ssid status interface",
        ),
    },
    "hp_comware": {
        "inventory": (r"^\s*DEVICE_(?:SERIAL_NUMBER|NAME)\s*:", ""),
        "ip_interfaces": (
            r"^[ \t]*\S+[ \t]+current state[ \t]*:",
            "interface line_status protocol_status",
        ),
        "interfaces": (r"^\s*Description\s*:", "interface line_status"),
        "lldp": (
            r"^LLDP neighbor-information of port\s+",
            "local_interface chassis_id neighbor_interface",
        ),
        "vlans": (r"^\s*VLAN ID\s*:\s*\d+", "vlan_id vlan_name type"),
        "mac": (
            r"^MAC ADDR\s+VLAN ID\s+STATE\s+PORT INDEX",
            "mac_address vlan_id state interface",
        ),
        "arp": (
            r"^IP address\s+MAC address\s+VLAN\s+Interface",
            "ip_address mac_address interface type",
        ),
        "bundles": (
            r"^Loadsharing Type:\s+Shar",
            "interface aggregation_mode local_interfaces",
        ),
        "bgp": (
            r"^[ \t]*BGP local router ID\s*:",
            "local_router_id peer remote_asn state",
        ),
        "clock": (
            r"^\d{2}:\d{2}:\d{2}\s+\S+\s+\w+\s+\d+/\d+/\d+",
            "time timezone dayweek month day year",
        ),
    },
    "hp_procurve": {
        "system": (
            r"Status and Counters - General System Information",
            "name software_version serial mac_address",
        ),
        "ip_interfaces": (r"^\s*Internet \(IP\) Service", "vlan_name config"),
        "ports": (r"Status and Counters - Port Status", "port enabled status"),
        "lldp": (
            r"LLDP Remote Device Information Detail",
            "local_interface chassis_id neighbor_interface",
        ),
        "lldp_summary": (
            r"LLDP Remote Devices Information",
            "local_interface chassis_id neighbor_interface",
        ),
        "vlans": (
            r"Status and Counters - VLAN Information",
            "vlan_id vlan_name status",
        ),
        "bundles": (
            r"Port\s+\|\s+Name\s+Type\s+\|\s+Group\s+Type",
            "local_port trunk trunk_type",
        ),
        "mac": (r"Status and Counters - Port Address Table", "mac_address port"),
        "arp": (r"IP ARP table", "ip_address mac_address type"),
        "routes": (r"IP Route Entries", "destination type metric distance"),
    },
    "aruba_os": {
        "hostname": (r"^Hostname is\s+\S+", "hostname"),
        "inventory": (r"^Supervisor Card slot\s*:", "sup_slot system_serial sc_model"),
        "interfaces": (
            r"^Interface\s+IP Address\s*/\s*IP Netmask\s+Admin\s+Protocol",
            "interface ip_address netmask admin protocol",
        ),
    },
    "checkpoint_gaia": {
        "version": (
            r"^Product version\s+Check Point Gaia",
            "version build kernel architecture",
        ),
        "inventory": (r"^Platform:\s+\S+", ""),
        "interfaces": (
            r"^Interface[ \t]+\S+[ \t]*\n[ \t]*state[ \t]+",
            "interface state mac_address type link_state",
        ),
        "arp": (r"^Dynamic Arp Parameters", "ip_address mac_address"),
        "domain": (r"^Domain name\s+\S+", "domainname"),
        "dns": (r"^DNS setup", "domain dns_servers"),
        "virtual_systems": (r"^Virtual systems list", "instance_id instance_name"),
        "ntp": (r"^IP Address\s+Type\s+Version", "ip_address type version"),
    },
    "extreme_exos": {
        "port_descriptions": (
            r"^Port\s+Display String\s+Description String",
            "interface",
        ),
        "interfaces": (
            r"^Port:\s*\d+",
            "interface virtual_router admin_state link_state",
        ),
        "bundles": (
            r"^Load Sharing Monitor",
            "config_master agg_control ld_share_algorithm ld_share_group",
        ),
    },
    "cisco_s300": {
        "version": (r"^(?:SW version\s+\d|Active-image:\s+flash:)", "sw_version"),
        "system": (r"^System Description:", "hostname description mac_address"),
        "ip_interfaces": (
            r"^\s*IP Address\s+I/F\s+(?:I/F Status\s+)?Type\s+Status",
            "ip interface type status",
        ),
        "interfaces": (r"^Port\s+Type\s+Duplex\s+Speed\s+Neg", "port type linkstate"),
        "port_descriptions": (r"^Port\s+Description", "interface"),
        "lldp": (
            r"Port\s+Device ID\s+Port ID\s+System Name",
            "local_interface neighbor_interface chassis_id",
        ),
        "vlans": (r"^Vlan\s+Name\s+Ports\s+", "vlan_id vlan_name"),
        "mac": (
            r"^Flags: I - Internal usage VLAN",
            "destination_address vlan_id destination_port type",
        ),
    },
    "alcatel_sros": {
        "interfaces": (r"^Ports on Slot\s+\d+", "port_id admin_state port_state"),
        "port_descriptions": (
            r"^Port Descriptions on Slot\s+\d+",
            "port_id description",
        ),
        "services": (
            r"^ServiceId\s+Type\s+Adm\s+Opr\s+CustomerId\s+Service Name",
            "service_id type admin_status operational_status customer_id",
        ),
    },
    "alcatel_aos": {
        "system": (r"^System:\s*\n\s*Description:", "name description object_id"),
        "inventory": (
            r"^(?:Local Chassis ID|Chassis)\s+\d+",
            "chassis_id model_name serial_number part_number",
        ),
        "interfaces": (
            r"^(?:Chassis/)?Slot/Port(?:\s+\d+/\d+)?[ \t]*:",
            "port status mac_address",
        ),
        "port_states": (
            r"^[ \t]*Slot/\s+Admin\s+Link\s+",
            "port admin_status link_status",
        ),
        "mac": (
            r"^Legend:\s+Mac Address:\s+\* = address not valid",
            "mac vlan_id type interface",
        ),
        "lldp": (
            r"^Remote LLDP(?: nearest-bridge)? Agents on Local\s+",
            "local_interface chassis_id neighbor_name",
        ),
        "vlans": (
            r"^[ \t]*vlan\s+type\s+admin\s+oper\s+",
            "vlan_id type admin_state operational_state",
        ),
        "vlan_members": (
            r"^[ \t]*vlan\s+port\s+type\s+status",
            "vlan_id port type status",
        ),
    },
    "brocade_fastiron": {
        "version": (r"^\s*SW:\s+Version\s+\S+", "sw_version model serial"),
        "interfaces": (
            r"^\S+ is .+, line protocol is ",
            "interface intstate protostate hardwaretype mac",
        ),
        "lldp": (
            r"^Local port:\s+\S+",
            "local_interface neighbor_name neighbor_port_id",
        ),
        "arp": (
            r"^Protocol\s+Address\s+Age \(min\)\s+Hardware Addr\s+Type",
            "ip_address mac_address type port",
        ),
        "stp": (
            r"^STP instance owned by VLAN\s+\d+",
            "mastervlan vlan_id rootbridgeid",
        ),
    },
}

TOTALS = {
    (
        "cisco_wlc_ssh",
        "interfaces",
    ): r"^[ \t]*Number of Interfaces\.{2,}[ \t]+(\d+)[ \t]*$",
    ("cisco_wlc_ssh", "access_points"): r"^Number of APs\.{2,}\s+(\d+)\s*$",
    ("cisco_wlc_ssh", "ap_images"): r"^Total number of APs\.{2,}\s+(\d+)\s*$",
    ("cisco_wlc_ssh", "wlans"): r"^Number of WLANs\.{2,}\s+(\d+)\s*$",
    ("hp_comware", "bgp"): r"Total number of peers:\s+(\d+)",
    ("alcatel_sros", "services"): r"Matching Services\s*:\s*(\d+)",
    ("alcatel_aos", "mac"): r"Total number of Valid MAC addresses above\s*=\s*(\d+)",
}


def _reject(condition, reason="incomplete_output"):
    if condition:
        raise ValueError(reason)


def accept_shape(platform, key, text):
    """Detect conflicting table families before a permissive template can claim them."""

    def matches(expression):
        return re.search(expression, text, re.MULTILINE | re.IGNORECASE)

    if platform == "hp_comware":
        if key == "ip_interfaces":
            _reject(
                matches(r"^[ \t]*Description\s*:")
                or not matches(r"^[ \t]*Line protocol current state\s*:"),
                "unrecognized_output",
            )
        if key == "interfaces":
            _reject(
                not matches(r"current state\s*:") or matches(r"^[ \t]*VLAN ID\s*:"),
                "unrecognized_output",
            )
    if (platform, key) == ("cisco_wlc_ssh", "access_points"):
        _reject(
            matches(r"^Number of APs:") or matches(r"^AP Name.*Radio MAC"),
            "unsupported_controller_format",
        )


def _check_counters(rows):
    for field in (
        "packets_in",
        "packets_out",
        "broadcast_in",
        "errors_in",
        "errors_out",
        "collisions",
    ):
        totals = {r["total_" + field] for r in rows}
        _reject(
            len(totals) != 1 or any(not re.fullmatch("[0-9]{1,24}", v) for v in totals)
        )
        _reject(any(not re.fullmatch("[0-9]{1,24}", r[field]) for r in rows))
        _reject(sum(int(r[field]) for r in rows) != int(next(iter(totals))))


def validate(platform, key, text, rows):
    from .endpoint import _mac

    expr = TOTALS.get((platform, key))
    if expr:
        values = re.findall(expr, text, flags=re.IGNORECASE | re.MULTILINE)
        expected = len(rows)
        if (platform, key) == ("alcatel_aos", "mac"):
            expected = sum(not row["address_not_valid"] for row in rows)
        _reject(values != [str(expected)])
    if platform == "cisco_wlc_ssh":
        if key in {"system", "inventory", "redundancy"}:
            _reject(len(rows) != 1)
        if key in {"system", "inventory"}:
            column = "mac_address" if key == "system" else "bia"
            _reject(not _mac(rows[0][column]), "invalid_value")
        if key == "system":
            for field in ("number_active_clients", "number_wlans", "maximum_aps"):
                _reject(
                    rows[0][field] and not re.fullmatch("[0-9]{1,12}", rows[0][field]),
                    "invalid_value",
                )
        if key == "access_points":
            for row in rows:
                # Some older columns can shift a multi-word AP location into
                # the port cell. An upstream field match alone cannot resolve it.
                _reject(re.search(r"\s", row["port"]), "ambiguous_ap_columns")
                _reject(not _mac(row["mac_address"]), "invalid_value")
                _reject(
                    not row["slot"].isdecimal()
                    or (row["clients"] and not row["clients"].isdecimal()),
                    "invalid_value",
                )
                if row["ip_address"]:
                    try:
                        ipaddress.ip_address(row["ip_address"])
                    except ValueError:
                        raise ValueError("invalid_value") from None
        if key == "interfaces":
            _reject(any(r["int_count"] != str(len(rows)) for r in rows))
        if key == "port_counters":
            _check_counters(rows)
    if platform == "hp_comware" and key == "inventory":
        _reject(
            any(
                not any(
                    r[k]
                    for k in (
                        "device_serial_number",
                        "device_name",
                        "slot_id",
                        "chassis_id",
                        "mac_address",
                    )
                )
                for r in rows
            )
        )
    if platform == "checkpoint_gaia" and key == "inventory":
        _reject(
            sum(bool(r["platform"] and r["model"] and r["serial"]) for r in rows) != 1
        )
    if key in {"mac", "arp"}:
        _reject(
            any(
                not _mac(
                    r.get("mac_address") or r.get("destination_address") or r.get("mac")
                )
                for r in rows
            ),
            "invalid_value",
        )
