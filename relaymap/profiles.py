"""Additional operational tables. See docs/profiles.md and the pinned NTC index."""

import ipaddress
import re
from collections import Counter
from importlib.resources import files

import textfsm
from textfsm import clitable

from . import (
    access_tables,
    expanded,
    forwarding_tables,
    ios_ip,
    asa_routes,
    ios_ospf,
    panos_routes,
    routeros_tables,
    s300,
    switch_tables,
    vedge_tables,
    xr_tables,
)
from .routing import prefix

EXTENDED = {
    "cisco_ios": {
        "bgp": "show ip bgp summary",
        "ospf": "show ip ospf neighbor detail",
        "bundles": "show etherchannel summary",
        "standby": "show standby brief",
        "vrrp": "show vrrp brief",
        "stp": "show spanning-tree",
        "vrfs": "show vrf detail",
        "stack": "show switch detail",
        "ipv6_neighbors": "show ipv6 neighbors",
        "modules": "show module",
        "poe": "show power inline",
        "route_summary": "show ip route summary",
        "interface_detail": "show interfaces",
        "dhcp_bindings": "show ip dhcp binding",
        "lldp_summary": "show lldp neighbors",
    },
    "cisco_nxos": {
        "bgp": "show ip bgp summary",
        "ospf": "show ip ospf neighbor",
        "features": "show feature",
        "vrfs": "show vrf",
        "hostname": "show hostname",
        "bundles": "show port-channel summary",
        "vpc": "show vpc",
        "vrf_interfaces": "show vrf interface",
        "ip_interfaces": "show ip interface vrf all",
        "interface_detail": "show interface",
        "switchports": "show interface switchport",
        "environment": "show environment",
        "nve_peers": "show nve peers",
        "nve_vni": "show nve vni",
        "lldp_summary": "show lldp neighbors",
    },
    "arista_eos": {
        "bgp": "show ip bgp summary",
        "ospf": "show ip ospf neighbor",
        "bundles": "show port-channel summary",
        "vrfs": "show vrf",
        "interface_detail": "show interfaces",
        "optics": "show interfaces transceiver detail",
    },
    "juniper_junos": {
        "bgp": "show bgp summary",
        "ospf": "show ospf neighbor",
        "bundles": "show lacp interfaces",
        "uptime": "show system uptime",
        "switchports": "show ethernet-switching interfaces",
        "cluster": "show chassis cluster status",
    },
    "cisco_xr": {
        "version": "show version",
        "inventory": "show inventory",
        "interfaces": "show interfaces",
        "lldp": "show lldp neighbors detail",
        "cdp": "show cdp neighbors detail",
        "ipv6_neighbors": "show ipv6 neighbors",
        "vrfs": "show vrf all detail",
        "bgp_neighbors": "show bgp neighbors",
        "eigrp": "show eigrp neighbors",
    },
    "cisco_asa": {
        "version": "show version",
        "inventory": "show inventory",
        "interfaces": "show interface",
        "arp": "show arp",
        "bgp": "show bgp summary",
        "failover": "show failover",
        "routes": "show route",
    },
    "huawei_vrp": {
        "version": "display version",
        "inventory": "display device",
        "interfaces": "display interface",
        "arp": "display arp all",
        "mac": "display mac-address",
        "lldp": "display lldp neighbor",
        "vlans": "display vlan",
        "switchports": "display port vlan",
        "bundles": "display eth-trunk",
        "vrfs": "display ip vpn-instance",
        "route_detail": "display ip routing-table verbose",
    },
    "fortinet": {
        "version": "get system status",
        "interfaces": "get system interface",
        "physical": "get system interface physical",
        "bgp": "get router info bgp summary",
        "arp": "get system arp",
        "routes": "get router info routing-table all",
    },
    "paloalto_panos": {
        "version": "show system info",
        "management": "show interface management",
        "arp": "show arp all",
        "mac": "show mac all",
        "bgp": "show routing protocol bgp summary",
        "routes": "show routing route",
    },
    "aruba_aoscx": {
        "version": "show system",
        "interfaces": "show interface",
        "stack": "show vsf detail",
        "vlans": "show vlan",
        "arp": "show arp all-vrfs",
        "mac": "show mac-address-table",
        "routes": "show ip route all-vrfs",
        "ntp": "show ntp associations",
    },
}

# Explicit extra templates follow the pinned index's order and Key declarations.
# The XR index accepts the non-admin spelling with its admin-named parser.
SPECIAL = {
    ("cisco_ios", "stack"): ("show_switch_detail", "show_switch_detail_stack_ports"),
    ("cisco_ios", "modules"): ("show_module", "show_module_status", "show_module_submodule",
                              "show_module_online_diag"),
    ("cisco_xr", "inventory"): ("admin_show_inventory",),
    ("huawei_vrp", "vlans"): ("display_vlan", "display_vlan_brief"),
}

# Default selection for the new device families. Expensive detail is opt-in.
DEFAULTS = {
    "cisco_xr": ("version", "inventory", "interfaces", "lldp", "cdp", "vrfs"),
    "cisco_asa": ("version", "inventory", "interfaces", "arp", "routes"),
    "huawei_vrp": ("version", "inventory", "interfaces", "lldp", "arp", "mac", "vlans"),
    "fortinet": ("version", "interfaces", "arp", "routes"),
    "paloalto_panos": ("version", "management", "arp", "mac", "routes"),
    "aruba_aoscx": ("version", "interfaces", "arp", "mac", "vlans", "routes"),
}

# Keys are the actual Value names from each selected NTC resource, lowercased.
# Header checks complement row-level checks, since TextFSM may ignore lines.
SIGNATURES = {
    "cisco_ios": {
        "bgp": (r"^Neighbor\s+V\s+AS\s+MsgRcvd", "router_id local_as bgp_neighbor neighbor_as state_or_prefixes_received"),
        "ospf": (r"^\s*Neighbor\s+\S+,\s+interface address", "neighbor_id address area interface state"),
        "bundles": (r"Group\s+Port-channel\s+Protocol", "group bundle_name bundle_status"),
        "standby": (r"^Interface\s+Grp\s+Pri\s+P\s+State", "interface group state virtual_ip_address"),
        "vrrp": (r"^\s*Interface\s+Grp\s+(?:A-F\s+)?Pri\s+Time", "interface group state virtual_ip_address"),
        "stp": (r"^VLAN\d+", "vlan_id interface role status"),
        "vrfs": (r"VRF\s+.+default RD", "vrf rd"),
        "stack": (r"Switch/Stack|Switch#\s+Role", "switch role mac_address state"),
        "ipv6_neighbors": (r"^IPv6 Address\s+Age", "address interface type"),
        "modules": (r"(?:Mod\s+Ports\s+Card Type|Switch\s+Ports\s+Model\s+Serial)", "module"),
        "poe": (r"Interface\s+Admin\s+Oper\s+Power", "interface admin_status operational_status power"),
        "route_summary": (r"Route Source\s+Networks", "route_source networks"),
        "interface_detail": (r"^\S+\s+is .+, line protocol", "interface link_status protocol_status"),
        "dhcp_bindings": (r"IP address\s+Client-ID/", "ip_address hardware_address type"),
        "lldp_summary": (r"Device ID\s+Local (?:Intf|Intrfce)", "local_interface neighbor_interface"),
    },
    "cisco_nxos": {
        "bgp": (r"Neighbor\s+V\s+AS\s+MsgRcvd", "router_id local_as bgp_neigh neigh_as state_pfxrcd"),
        "ospf": (r"Neighbor ID\s+Pri\s+State", "ospf_pid vrf neighbor_id ip_address interface state"),
        "features": (r"^Feature Name\s+Instance\s+State", "name instance state"),
        "vrfs": (r"^VRF-Name\s+VRF-ID\s+State\s+Reason\s*$", "name id state reason"),
        "hostname": (r"\A[A-Z0-9][A-Z0-9_.-]{0,252}[ \t]*\Z", "hostname"),
        "bundles": (r"(?:Group\s+Port-|^Port-Channel\s+Protocol\s+Ports)", "bundle_name bundle_status"),
        "vpc": (r"vPC\s+status|vPC\s+domain", "id port status"),
        "vrf_interfaces": (r"Interface\s+VRF-Name\s+VRF-ID", "interface name id"),
        "ip_interfaces": (r"^IP Interface Status for VRF", "vrf interface status proto"),
        "interface_detail": (r"^\S+ is .+", "interface link_status"),
        "switchports": (r"^Name:\s+\S+", "interface switchport mode"),
        "environment": (r"^(?:Power Supply|Temperature|Fan):", ""),
        "nve_peers": (r"Interface\s+Peer-IP\s+State", "interface peer state type"),
        "nve_vni": (r"Interface\s+VNI\s+", "interface vni state mode"),
        "lldp_summary": (r"Device ID\s+Local Intf", "local_interface neighbor_interface"),
    },
    "arista_eos": {
        "bgp": (r"Neighbor\s+V\s+AS\s+MsgRcvd", "router_id local_as bgp_neigh neigh_as"),
        "ospf": (r"^Neighbor ID\s+", "neighbor_id vrf state ip_address interface"),
        "bundles": (r"Port-Channel|PortChannel", "bundle_name bundle_status member_interface"),
        "vrfs": (r"\bVRF\s+(?:RD|Protocols)\s+", "vrf"),
        "interface_detail": (r"^\S+ is .+, line protocol", "interface link_status protocol_status"),
        "optics": (r"mA:\s+milliamperes", "port type current_value"),
    },
    "juniper_junos": {
        "bgp": (r"^Groups:", "peer_ip peer_as state"),
        "ospf": (r"^Address\s+Interface\s+State", "ip_address interface neighbor_id state"),
        "bundles": (r"Aggregated interface", "bundle_name member_interface receive_state"),
        "uptime": (r"^Current time:", "time day year"),
        "switchports": (r"Interface\s+State\s+VLAN members", "interface status"),
        "cluster": (r"Redundancy group", "cluster_id redundancy_group_id node status"),
    },
    "cisco_xr": {
        "version": (r"Cisco IOS XR Software", "version hardware uptime"),
        "inventory": (r"^\s*NAME:\s+", "name descr"),
        "interfaces": (r"^\S+ is .+, line protocol", "interface link_status admin_state"),
        "lldp": (r"^Chassis id:", "local_interface chassis_id neighbor_port_id"),
        "cdp": (r"^Device ID:", "local_interface chassis_id neighbor_interface"),
        "ipv6_neighbors": (r"IPv6 Address\s+Age", "ipv6_address interface state"),
        "vrfs": (r"VRF\s+\S+;\s+RD", "vrf rd mode"),
        "bgp_neighbors": (r"^BGP neighbor is", "neighbor remote_as local_as state"),
        "eigrp": (r"Address\s+Interface\s+Hold\s+Uptime", "ip_address interface hold"),
    },
    "cisco_asa": {
        "version": (r"Cisco Adaptive Security Appliance Software Version", "hostname version hardware"),
        "inventory": (r"^NAME:", "name pid"),
        "interfaces": (r"^Interface\s+\S+", "interface link_status protocol_status"),
        "arp": (r"^\s*\S+\s+[0-9.]+\s+[0-9a-f.]+\s+\d+", "ip_address mac_address interface"),
        "bgp": (r"Neighbor\s+V\s+AS\s+MsgRcvd", "bgp_neigh neigh_as state_pfxrcd"),
        "failover": (r"^Failover ", "state role"),
        "routes": (r"Codes:|Gateway of last resort", "protocol network netmask"),
    },
    "huawei_vrp": {
        "version": (r"VRP.*software", "vrp_version product_version model"),
        "inventory": (r"Device status|Slot/Card\s+Card-Type\s+Online", "slot pid online_status"),
        "interfaces": (r"current state\s*:", "interface link_status protocol_status"),
        "arp": (r"IP ADDRESS\s+MAC ADDRESS", "ip_address mac_address interface"),
        "mac": (r"MAC Address\s+VLAN", "destination_address destination_port type"),
        "lldp": (r"has \d+ neighbor", "local_interface chassis_id neighbor_port_id"),
        "vlans": (r"total number of VLANs|VID\s+Type\s+Status\s+Property", "vlan_id vlan_status"),
        "switchports": (r"^Port\s+Link Type", "interface"),
        "bundles": (r"Eth-Trunk.+state information", "eth_trunk working_mode operate_status"),
        "vrfs": (r"VPN-Instance Name", "name rd address_family"),
        "route_detail": (r"Routing Table|Route Flags", "destination protocol next_hop"),
    },
    "fortinet": {
        "version": (r"^Version:\s+Forti", "version hostname serial_number"),
        "interfaces": (r"^name:\s+\S+", "name type"),
        "physical": (r"^\s*==\[\S+\]", "name status mode"),
        "bgp": (r"Neighbor\s+V\s+AS", "bgp_neigh neigh_as state_pfxrcd"),
        "arp": (r"Address\s+Age\(min\)\s+Hardware", "ip_address mac_address interface"),
        "routes": (r"Codes:\s+K\s+-\s+kernel", "type destination gateway interface"),
    },
    "paloalto_panos": {
        "version": (r"^hostname:", "hostname model serial os"),
        "management": (r"Link status", "name mac_address"),
        "arp": (r"interface\s+ip address\s+hw address", "ip_address mac_address interface"),
        "mac": (r"maximum of entries supported", "vlan_id mac_address interface"),
        "bgp": (r"virtual router:", "virtual_router local_as neighbor_as bgp_neighbor"),
        "routes": (r"flags:\s+A:active", "network prefix_length flags"),
    },
    "aruba_aoscx": {
        "version": (r"System Description\s+:", "hostname product version serial"),
        "interfaces": (r"^(?:Interface|Aggregate)\s+\S+\s+is", "interface link_status link_admin"),
        "stack": (r"^VSF\s+", "member_id mac_address status"),
        "vlans": (r"^VLAN\s+Name\s+Status", "vlan_id vlan_name status"),
        "arp": (r"IPv4 Address\s+MAC\s+Port", "ip_address mac_address state vrf"),
        "mac": (r"MAC Address\s+VLAN\s+Type\s+Port", "vlan_id mac_address port"),
        "routes": (r"Displaying ipv4 routes", "vrf ip_address prefix_length interface"),
        "ntp": (r"ID\s+NAME\s+REMOTE\s+REF-ID", "id name remote reach"),
    },
}


EXTENDED.update(expanded.COMMANDS)
DEFAULTS.update(expanded.DEFAULTS)
SPECIAL.update(expanded.SPECIAL)
SIGNATURES.update(expanded.GATES)
EXTENDED[vedge_tables.PROFILE] = vedge_tables.COMMANDS
SIGNATURES[vedge_tables.PROFILE] = vedge_tables.GATES
DEFAULTS[vedge_tables.PROFILE] = tuple(vedge_tables.COMMANDS)
EXTENDED[routeros_tables.PROFILE] = routeros_tables.COMMANDS
SIGNATURES[routeros_tables.PROFILE] = routeros_tables.GATES
DEFAULTS[routeros_tables.PROFILE] = routeros_tables.DEFAULTS
SPECIAL.update({(routeros_tables.PROFILE,k):(v,) for k,v in routeros_tables.TEMPLATES.items()})
EXTENDED[xr_tables.PROFILE].update(xr_tables.COMMANDS)
SIGNATURES[xr_tables.PROFILE].update(xr_tables.GATES)
SPECIAL.update({(xr_tables.PROFILE, k): (v,) for k, v in xr_tables.TEMPLATES.items()})

for _profile, _additions in switch_tables.COMMANDS.items():
    EXTENDED[_profile]={**EXTENDED[_profile],**_additions}
    SIGNATURES[_profile]={**SIGNATURES[_profile],**switch_tables.SHAPES[_profile]}

for _profile,_additions in access_tables.COMMANDS.items():
    EXTENDED[_profile].update(_additions)
    SIGNATURES[_profile].update(access_tables.GATES[_profile])


for _profile,_additions in forwarding_tables.COMMANDS.items():
    EXTENDED[_profile].update(_additions)
    SIGNATURES[_profile].update(forwarding_tables.GATES[_profile])


EXTENDED[ios_ip.PROFILE].update(ios_ip.COMMANDS)
SIGNATURES[ios_ip.PROFILE].update(ios_ip.GATES)


def resources(platform, key):
    stems = SPECIAL.get((platform, key), (EXTENDED[platform][key].replace(" ", "_"),))
    return tuple(f"{platform}_{stem}.textfsm" for stem in stems)


def _validate_values(platform, key, rows):
    for row in rows:
        if not any(row.values()):
            raise ValueError("empty_record")
        if key == "arp":
            ipaddress.IPv4Address(row["ip_address"])
        if key in {"routes", "route_detail"}:
            prefix(platform, row)
        if key == "ipv6_neighbors":
            address = row.get("ipv6_address") or row["address"]
            # XR reports multicast adjacencies without an individual IPv6 peer.
            if (platform, address) != ("cisco_xr", "Mcast adjacency"):
                ipaddress.IPv6Address(address)
        if key == "ospf":
            ipaddress.IPv4Address(row["neighbor_id"])
            ipaddress.IPv4Address(row.get("ip_address") or row["address"])
        if key == "bgp":
            peer = row.get("bgp_neighbor") or row.get("bgp_neigh") or row.get("peer_ip") or row.get("peer")
            ipaddress.ip_address(peer)
        if key == "mac" and platform not in expanded.COMMANDS:
            mac = row.get("mac_address") or row["destination_address"]
            if not re.fullmatch(r"(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|(?:[0-9a-f]{4}[.-]){2}[0-9a-f]{4}",
                                mac, re.IGNORECASE):
                raise ValueError("invalid_mac")


_TOTALS = {
    ("cisco_ios", "bundles"): r"Number of channel-groups in use:\s*(\d+)",
    ("cisco_nxos", "bundles"): r"Number of channels in use:\s*(\d+)",
    ("arista_eos", "bundles"): r"Number of channels in use:\s*(\d+)",
    ("cisco_ios", "lldp_summary"): r"Total entries displayed:\s*(\d+)",
    ("cisco_nxos", "lldp_summary"): r"Total entries displayed:\s*(\d+)",
    ("cisco_xr", "lldp"): r"Total entries displayed:\s*(\d+)",
    ("juniper_junos", "bgp"): r"^Groups:\s*\d+\s+Peers:\s*(\d+)",
    ("huawei_vrp", "arp"): r"^Total:\s*(\d+)",
    ("huawei_vrp", "mac"): r"Total items displayed\s*=\s*(\d+)",
    ("huawei_vrp", "vlans"): r"total number of VLANs is\s*:\s*(\d+)",
    ("huawei_vrp", "route_detail"): r"Destinations\s*:\s*\d+\s+Routes\s*:\s*(\d+)",
    ("fortinet", "bgp"): r"Total number of neighbors\s+(\d+)",
    ("paloalto_panos", "arp"): r"total ARP entries shown\s*:\s*(\d+)",
    ("paloalto_panos", "mac"): r"total MAC entries shown\s*:\s*(\d+)",
    ("paloalto_panos", "routes"): r"total routes shown:\s*(\d+)",
    ("aruba_aoscx", "arp"): r"Total Number Of ARP Entries Listed-\s*(\d+)",
    ("aruba_aoscx", "mac"): r"Number of MAC addresses\s*:\s*(\d+)",
}


def parse_table(platform, key, text):
    pattern, required = SIGNATURES[platform][key]
    text = text.strip("\n")
    if not re.search(pattern, text, re.IGNORECASE | re.MULTILINE):
        raise ValueError("unrecognized_output")
    cells=None
    access=None
    if forwarding_tables.has(platform,key):
        forwarding_tables.before(platform,key,text)
    if key in access_tables.COMMANDS.get(platform,{}):
        if key==access_tables.APS:
            compact=access_tables.compact_summary(text)
            if compact is not None:
                return compact
        access=access_tables.layout(platform,key,text)
    if platform==routeros_tables.PROFILE:
        numbered=routeros_tables.start(key,text)
    if platform==vedge_tables.PROFILE:
        cells,upstream=vedge_tables.display(key,text)
        if not upstream:
            # The independently evidenced Cisco column order differs from
            # the pinned template. Never insert placeholder columns.
            return cells
    if platform in expanded.COMMANDS:
        expanded.accept_shape(platform,key,text)
    vlan_cells = None
    if (platform,key)==("cisco_s300","vlans"):
        text, vlan_cells = s300.primary_rows(text)
    ospf_checks = None
    if (platform, key) == ("cisco_ios", "ospf"):
        text, ospf_checks = ios_ospf.prepare(text)
    try:
        # The table class joins multi-template datasets through their declared keys.
        # Always specify exact resources, never an external index or a user path.
        rows=[]
        source = ios_ip.template_input(text) if (platform,key)==(ios_ip.PROFILE,ios_ip.IP) else text
        if (platform, key) == (panos_routes.PROFILE, "routes"):
            source = panos_routes.template_input(text)
        for block in switch_tables.blocks(platform,key,source):
            parser = clitable.CliTable(template_dir=str(files("ntc_templates") / "templates"))
            parser.ParseCmd(block, templates=":".join(resources(platform, key)))
            rows.extend({col.lower(): value for col, value in zip(parser.header, row, strict=True)}
                        for row in parser)
    except (OSError, ImportError, textfsm.TextFSMTemplateError):
        raise ValueError("template_unavailable") from None
    except (textfsm.TextFSMError, clitable.CliTableError):
        raise ValueError("unrecognized_output") from None
    if platform==routeros_tables.PROFILE:
        routeros_tables.check(key,text,numbered,rows,tuple(c.lower() for c in parser.header))
    if not rows:
        raise ValueError("unrecognized_output")
    if cells is not None and rows!=cells:
        raise ValueError("incomplete_output")
    if vlan_cells is not None:
        s300.restore(rows,vlan_cells)
    if (platform, key) == (asa_routes.PROFILE, "routes"):
        asa_routes.check_interfaces(text, rows)
    if ospf_checks is not None:
        ios_ospf.restore(rows, ospf_checks)
    if any(not row.get(field) for row in rows for field in required.split()):
        raise ValueError("incomplete_output")
    if key in {"version", "hostname", "uptime"} and len(rows) != 1:
        raise ValueError("ambiguous_output")
    if platform in expanded.COMMANDS:
        expanded.validate(platform,key,text,rows)
    if key in switch_tables.COMMANDS.get(platform,{}):
        switch_tables.validate(platform,key,text,rows)
    if platform == xr_tables.PROFILE and key in xr_tables.COMMANDS:
        xr_tables.validate(key, text, rows)
    if forwarding_tables.has(platform,key):
        forwarding_tables.validate(platform,key,text,rows)
    if platform==ios_ip.PROFILE and (key==ios_ip.GENERAL or key in ios_ip.COMMANDS):
        ios_ip.validate(key,text,rows)
    if (platform, key) == (panos_routes.PROFILE, "routes"):
        panos_routes.validate(text, rows)
    if access is not None:
        access_tables.validate(platform,key,access,rows)
    if (platform, key) == ("cisco_nxos", "ospf"):
        totals = re.findall(r"Total number of neighbors:\s*(\d+)", text, re.IGNORECASE)
        counts = Counter((r["vrf"], r["ospf_pid"]) for r in rows)
        if totals and list(map(int, totals)) != list(counts.values()):
            raise ValueError("incomplete_output")
    if key == "routes" and platform in {"fortinet", "paloalto_panos"}:
        # Neither template preserves routing contexts in the emitted row.
        pattern = r"^Routing table for VRF=" if platform == "fortinet" else r"^VIRTUAL ROUTER:"
        if len(re.findall(pattern, text, re.IGNORECASE | re.MULTILINE)) > 1:
            raise ValueError("ambiguous_scope")
    count_expression = _TOTALS.get((platform, key))
    if count_expression:
        declared = re.findall(count_expression, text, re.MULTILINE | re.IGNORECASE)
        expected = len(rows)
        if (platform, key) == ("arista_eos", "bundles"):
            # EOS explicitly defines U as in use and D as down.
            expected = sum("U" in row["bundle_status"] for row in rows)
        if declared and declared != [str(expected)]:
            raise ValueError("incomplete_output")
    try:
        _validate_values(platform, key, rows)
    except (TypeError, KeyError, ValueError):
        raise ValueError("invalid_value") from None
    return rows
