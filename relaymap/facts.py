"""RelayMap-local projections. Every factual row links to a parsed, hashed response."""

import ipaddress
from collections import defaultdict

from .eos_inventory import port_summary
from .meraki_contract import PROFILE

# Each tuple lists the actual NTC columns for observed host name, software,
# model and device serial, in that order. None means no binding was established.
VERSION_FIELDS = {
    "cisco_ios": ("hostname", "version", "hardware", "serial"),
    "cisco_nxos": ("hostname", "os", "platform", "serial"),
    "arista_eos": (None, "image", "model", "serial_number"),
    "juniper_junos": ("hostname", "junos_version", "model", "serial_number"),
    "cisco_xr": (None, "version", "hardware", None),
    "cisco_asa": ("hostname", "version", "model", "serial"),
    "huawei_vrp": (None, "vrp_version", "model", None),
    "fortinet": ("hostname", "version", None, "serial_number"),
    "paloalto_panos": ("hostname", "os", "model", "serial"),
    "aruba_aoscx": ("hostname", "version", "product", "serial"),
    "cisco_s300": (None,"sw_version",None,None),
    "checkpoint_gaia":(None,"version",None,None),
    "brocade_fastiron":(None,"sw_version","model","serial"),
}

IDENTITY_INPUTS = {
    ("mikrotik_routeros","system"): (None,"version",None,None),
    ("mikrotik_routeros","hostname"): ("name",None,None,None),
    ("mikrotik_routeros","inventory"): (None,None,"hardware_model","serial_number"),
    ("cisco_wlc_ssh","system"): ("system_name","product_version",None,None),
    ("cisco_wlc_ssh","inventory"): (None,None,"pid","sn"),
    ("hp_procurve","system"): ("name","software_version",None,"serial"),
    ("aruba_os","inventory"): (None,None,None,"system_serial"),
    ("checkpoint_gaia","inventory"): (None,None,"model","serial"),
    ("cisco_s300","system"): ("hostname",None,None,None),
    ("alcatel_aos","system"): ("name",None,None,None),
    ("alcatel_aos","inventory"): (None,None,"model_name","serial_number"),
}

# Label, administrative indication, link, protocol, addresses. Preserve the
# reported words. In XR the NTC admin_state is captured from "line protocol is".
INTERFACE_FIELDS = {
    ("mikrotik_routeros","interfaces"):("name",None,"status",None,()),
    ("mikrotik_routeros","ethernet"):("name",None,"status",None,()),
    ("mikrotik_routeros","ip_interfaces"):("interface",None,None,None,("ip",)),
    ("cisco_sdwan_manager","interfaces"):("ifname","if-admin-status","if-oper-status",None,("ip-address","ipv6-address")),
    ("cisco_catalyst_center", "interfaces"): ("portName", "adminStatus", "status", None, ("ipv4Address",)),
    ("cisco_viptela","interfaces"):("interface","admin_status","oper_status",None,("ip_address",)),
    ("cisco_ios", "interfaces"): ("interface", None, "status", "proto", ("ip_address",)),
    ("cisco_nxos", "interfaces"): ("interface", "status", "link", "proto", ("ip_address",)),
    ("arista_eos", "interfaces"): ("interface", None, "status", "protocol", ("ip_address",)),
    ("juniper_junos", "interfaces"): ("interface", "admin_state", "link_status", None, ("local",)),
    ("cisco_xr", "interfaces"): ("interface", None, "link_status", "admin_state", ("ip_address",)),
    ("cisco_xr", "ip_interfaces"): ("interface", None, "status", "proto", ("ip_address",)),
    ("cisco_xr", "ipv4_details"): ("interface", None, "link_status", "protocol_status", ("ip_address",)),
    ("cisco_xr", "interface_descriptions"): ("interface", None, "status", "protocol", ()),
    ("cisco_asa", "interfaces"): ("interface", None, "link_status", "protocol_status", ("ip_address",)),
    ("huawei_vrp", "interfaces"): ("interface", None, "link_status", "protocol_status", ("ip_address",)),
    ("fortinet", "interfaces"): ("name", None, "status", None, ("ip_address", "management_ip")),
    ("fortinet", "physical"): ("name", None, "status", None, ("ip_address", "ipv6_address")),
    ("paloalto_panos", "management"): ("name", None, None, None, ("ipv4_address", "ipv6_address")),
    ("aruba_aoscx", "interfaces"): ("interface", "link_admin", "link_status", None,
                                      ("ip_address", "secondary_ip_address")),
    ("cisco_ios", "ip_interfaces"): ("interface", None, "link_status", "protocol_status", ()),
    ("cisco_ios", "vrf_interfaces"): ("interface", None, None, "proto_state", ("ip_address",)),
    ("cisco_ios", "interface_detail"): ("interface", None, "link_status", "protocol_status", ("ip_address",)),
    ("arista_eos", "interface_detail"): ("interface", None, "link_status", "protocol_status", ("ip_address",)),
    ("cisco_nxos", "interface_detail"): ("interface", "admin_state", "link_status", None, ("ip_address",)),
    ("cisco_nxos", "ip_interfaces"): ("interface", "status", "link", "proto", ("ip_address",)),
    ("cisco_wlc_ssh","interfaces"):("name",None,None,None,("ip_address",)),
    ("cisco_wlc_ssh","port_summary"):("port","admin_mode","link_status",None,()),
    ("hp_comware","ip_interfaces"):("interface",None,"line_status","protocol_status",("ip_address",)),
    ("hp_comware","interfaces"):("interface",None,"line_status","protocol_status",("ip_address",)),
    ("hp_procurve","ip_interfaces"):("vlan_name",None,None,None,("ip_address",)),
    ("hp_procurve","ports"):("port","enabled","status",None,()),
    ("aruba_os","interfaces"):("interface","admin",None,"protocol",("ip_address",)),
    ("checkpoint_gaia","interfaces"):("interface","state","link_state",None,("ipv4_address","ipv6_address")),
    ("extreme_exos","interfaces"):("interface","admin_state","link_state",None,()),
    ("cisco_s300","interfaces"):("port",None,"linkstate",None,()),
    ("cisco_s300","ip_interfaces"):("interface",None,None,None,("ip",)),
    ("alcatel_sros","interfaces"):("port_id","admin_state","link",None,()),
    ("alcatel_aos","interfaces"):("port","admin_status","status",None,()),
    ("alcatel_aos","port_states"):("port","admin_status","link_status",None,()),
    ("brocade_fastiron","interfaces"):("interface",None,"intstate","protostate",()),
    **{(name, "ports"): ("port", None, "status", None, ())
       for name in ("cisco_ios", "cisco_nxos", "arista_eos")},
}

# Peer address, remote AS and the state or prefix-count field. The latter
# has different semantics across vendors. Never turn a count into a session state.
BGP_FIELDS = {
    "cisco_ios": ("bgp_neighbor", "neighbor_as", "state_or_prefixes_received"),
    "cisco_nxos": ("bgp_neigh", "neigh_as", "state_pfxrcd"),
    "arista_eos": ("bgp_neigh", "neigh_as", "state"),
    "juniper_junos": ("peer_ip", "peer_as", "state"),
    "cisco_xr": ("neighbor", "remote_as", "state"),
    "cisco_asa": ("bgp_neigh", "neigh_as", "state_pfxrcd"),
    "fortinet": ("bgp_neigh", "neigh_as", "state_pfxrcd"),
    "paloalto_panos": ("bgp_neighbor", "neighbor_as", None),
    "hp_comware":("peer","remote_asn","state"),
}


def observed(device, *datasets):
    """Yield native rows with stable, one-based evidence coordinates."""
    for result in device["results"]:
        key = result["dataset"]
        if result["status"] != "ok" or (datasets and key not in datasets):
            continue
        for position, row in enumerate(result["rows"], 1):
            yield row, {"device": device["name"], "dataset": key, "row": position,
                        "sha256": result["sha256"]}


def _strings(value):
    values = value if isinstance(value, list) else [value]
    return [x.strip() for x in values if isinstance(x, str) and x.strip()]


def _distinct(items):
    return list(dict.fromkeys(items))


def _label(value):
    values = _strings(value)
    return values[0] if len(values) == 1 else None


def _serials(value):
    # Do not match two empty fields or placeholder values as one device.
    return [x for x in _strings(value) if x.casefold() not in
            {"n/a", "na", "none", "null", "unknown", "unspecified", "builtin", "-", "--"}
            and x.strip("0-.")]


def _junos_chassis_serials(row):
    """Exclude proved description fragments without rewriting the native row.

    The pinned template can consume the serial column before matching the
    first word of a multiword description. See docs/junos-inventory.md.
    """
    value = row.get("chassis_serial_number")
    if not isinstance(value, str):
        return []
    serial = value.strip().casefold()
    description = _label(row.get("chassis_description")) or ""
    if serial == "virtual" or (serial == "jnp204" and description.casefold() == "[mx204]"):
        return []
    return _serials(value)


def identity(device):
    names, versions, models, serials, evidence = [], [], [], [], []
    profile = device["platform"]
    for row, ref in observed(device, "version", "hostname", "inventory", "assigned","system","devices","systems","member_versions"):
        if profile=="juniper_junos" and ref["dataset"]=="member_versions":
            names.extend(_strings(row["hostname"]))
            models.extend(_strings(row["model"]))
            versions.extend(_strings(row["junos_version"]))
        elif profile == "cisco_apic":
            names.extend(_strings(row.get("name")))
            if ref["dataset"] == "devices":
                models.extend(_strings(row.get("model")))
                serials.extend(_serials(row.get("serial")))
            if ref["dataset"] == "systems":
                versions.extend(_strings(row.get("version")))
        elif profile == "cisco_catalyst_center" and ref["dataset"] == "devices":
            names.extend(_strings(row.get("hostname")))
            versions.extend(_strings(row.get("softwareVersion")))
            models.extend(_strings(row.get("platformId")))
            # A combined or delimited value cannot identify a single chassis.
            for serial in _serials(row.get("serialNumber")):
                if serial.isascii() and all(c.isalnum() or c in "-_." for c in serial):
                    serials.append(serial)
        elif profile=="cisco_sdwan_manager" and ref["dataset"]=="devices":
            names.extend(_strings(row["host-name"]))
            versions.extend(_strings(row.get("version")))
            models.extend(_strings(row.get("device-model")))
        elif profile == PROFILE and ref["dataset"] == "assigned":
            names.extend(_strings(row.get("name")))
            versions.extend(_strings(row.get("firmware")))
            models.extend(_strings(row.get("model")))
            serials.extend(_serials(row["serial"]))
        elif (ref["dataset"] == "version" and profile in VERSION_FIELDS) or (profile,ref["dataset"]) in IDENTITY_INPUTS:
            if (profile,ref["dataset"])==("checkpoint_gaia","inventory") and not row.get("platform"):
                continue
            name, version, model, serial = (VERSION_FIELDS[profile] if ref["dataset"]=="version"
                                             else IDENTITY_INPUTS[profile,ref["dataset"]])
            names.extend(_strings(row.get(name)))
            versions.extend(_strings(row.get(version)))
            models.extend(_strings(row.get(model)))
            serials.extend(_serials(row.get(serial)))
        elif ref["dataset"] == "hostname":
            names.extend(_strings(row.get("hostname")))
            names.extend(_strings(row.get("fqdn")))
        elif profile == "juniper_junos" and ref["dataset"] == "inventory":
            serials.extend(_junos_chassis_serials(row))
        else:
            continue
        evidence.append(ref)
    controller = profile in (PROFILE, "cisco_sdwan_manager", "cisco_catalyst_center", "cisco_apic")
    return {"device": device["name"], "login_ip": None if controller else device["host"], "platform": profile,
            "reported_names": _distinct(names), "software": _distinct(versions),
            "models": _distinct(models), "serials": _distinct(serials), "evidence": evidence}


def components(device):
    """Do not promote a module or transceiver serial to a unique chassis identifier."""
    if device["platform"] == "juniper_junos":
        from .junos_tables import MEMBERS
        for row,ref in observed(device,MEMBERS):
            serial=row["serial_no"]
            yield {**ref, "label":"Member "+row["member_id"],"part":row["model"],
                   "serials":[] if "..." in serial else _serials(serial)}
    for row, ref in observed(device, "inventory", "modules", "stack", "assigned"):
        if device["platform"]=="arista_eos" and ref["dataset"]=="inventory" and port_summary(row):
            # Counts by type remain in the native table. They are not hardware slots.
            continue
        if device["platform"]=="hp_comware":
            label=" ".join(_strings(row.get("slot_type"))+_strings(row.get("slot_id"))) or None
            yield {**ref,"label":label,"part":_label(row.get("device_name")),"serials":_serials(row.get("device_serial_number"))}
            continue
        if device["platform"]=="aruba_os":
            for label,part,key in (("System",None,"system_serial"),("CPU card","cpu_card_assembly","cpu_card_serial"),
                                  ("Interface card","interface_card_assembly","interface_card_serial")):
                if _serials(row.get(key)):
                    yield {**ref,"label":label,"part":_label(row.get(part)),"serials":_serials(row.get(key))}
            continue
        if device["platform"]=="alcatel_aos":
            yield {**ref,"label":_label(row.get("chassis_id")),"part":_label(row.get("model_name")),
                   "serials":_serials(row.get("serial_number"))}
            continue
        if ref["dataset"] == "assigned" and device["platform"] == PROFILE:
            yield {**ref,"label":row.get("name"),"part":row.get("model"),"serials":_serials(row["serial"])}
            continue
        if ref["dataset"] == "inventory" and device["platform"] == "juniper_junos":
            # Do not zip sparse part and serial lists. Their alignment is unknown.
            for key, value in row.items():
                if not key.endswith("_serial_number"):
                    continue
                serials = _junos_chassis_serials(row) if key == "chassis_serial_number" else _serials(value)
                if serials:
                    yield {**ref, "label": key.removesuffix("_serial_number"),
                           "part": None, "serials": serials}
            continue
        label = next((_label(row[k]) for k in ("name", "slot", "module", "port", "switch", "member_id")
                      if k in row and _label(row[k])), None)
        yield {**ref, "label": label, "part": _label(row.get("pid") or row.get("model")),
               "serials": _serials(row.get("sn") or row.get("serial") or row.get("serial_number"))}


def _address(text, row):
    if "%" in text:
        return None
    try:
        if "/" in text:
            cidr = ipaddress.ip_interface(text)
            ip, length = cidr.ip, cidr.network.prefixlen
        else:
            ip, length = ipaddress.ip_address(text), None
            mask = row.get("prefix_length") or row.get("netmask")
            if mask and ip.version == 4:
                length = ipaddress.IPv4Interface(f"{text}/{mask}").network.prefixlen
    except ValueError:
        return None
    if ip.is_unspecified or ip.is_multicast or str(ip) == "255.255.255.255":
        return None
    return {"address": str(ip), "prefix_length": length, "family": ip.version}


def interfaces(device):
    for result in device["results"]:
        binding = INTERFACE_FIELDS.get((device["platform"], result["dataset"]))
        if not binding or result["status"] != "ok":
            continue
        label, admin, link, proto, keys = binding
        for index, row in enumerate(result["rows"], 1):
            addresses = []
            for key in keys:
                for text in _strings(row.get(key)):
                    if device["platform"]=="mikrotik_routeros" and result["dataset"]=="ip_interfaces":
                        if set(row["flags"]) & {"X","I"}:
                            continue
                        text=text+"/"+row["subnet"]
                    if device["platform"] == "cisco_catalyst_center":
                        item = _address(text, {"netmask": row.get("ipv4Mask")})
                        if item and item["family"] != 4:
                            continue
                    else:
                        item = _address(text, row) if key == "ip_address" else _address(text, {})
                    if item:
                        addresses.append({**item, "field": key})
            vrf = _label(row.get("vrf"))
            if (device["platform"],result["dataset"])==("cisco_ios","ip_interfaces"):
                labels=result.get("ipv4_context",())
                if index>len(labels) or labels[index-1]["scope_label"]!="interface":
                    vrf=None
                for ip,mask in zip(row["ip_address"],row["prefix_length"],strict=True):
                    item=_address(ip+"/"+mask,{})
                    if item:
                        addresses.append({**item,"field":"ip_address"})
            if (device["platform"], result["dataset"]) == ("cisco_xr", "ipv4_details"):
                for ip, mask in zip(row["sec_ip_address"], row["sec_prefix_length"], strict=True):
                    item = _address(ip + "/" + mask, {})
                    if item:
                        addresses.append({**item, "field": "sec_ip_address"})
            yield {"device": device["name"], "dataset": result["dataset"], "row": index,
                   **({"vpn":row["vpn"]} if device["platform"]=="cisco_viptela" else {}),
                   **({"vpn":row["vpn-id"]} if device["platform"]=="cisco_sdwan_manager" else {}),
                   "sha256": result["sha256"], "name": _label(row.get(label)),
                   "admin": _label(row.get(admin)), "link": _label(row.get(link)),
                   "protocol": _label(row.get(proto)), "vrf": vrf,
                   **({"flags":row["flags"]} if device["platform"]=="mikrotik_routeros" and result["dataset"]=="ip_interfaces" else {}),
                   "mtu": _label(row.get("mtu")), "addresses": addresses}


def addresses(ports):
    for interface in ports:
        for item in interface["addresses"]:
            yield {**item, "device": interface["device"], "interface": interface["name"], "vrf": interface["vrf"],
                   **({"vpn":interface["vpn"]} if "vpn" in interface else {}),
                   "dataset": interface["dataset"], "row": interface["row"], "sha256": interface["sha256"]}


def peers(device):
    for row, ref in observed(device, "bgp", "bgp_neighbors", "ospf", "eigrp", "bgp_vrf_summary", "ospf_vrf_neighbors"):
        kind = ref["dataset"]
        router_id = remote_as = state = prefixes = None
        if kind == "bgp_vrf_summary":
            # The XR input validator corroborates every parallel list against
            # the same source line before this projection can be used.
            for position,(ip,remote_as,cell) in enumerate(zip(
                    row["bgp_neighbor"],row["neighbor_as"],row["state_or_prefixes_received"],strict=True),1):
                yield {**ref, "protocol":"BGP", "peer":ip, "neighbor_id":None, "remote_as":remote_as,
                       "state":None if cell.isdecimal() else cell,
                       "prefixes":cell if cell.isdecimal() else None, "interface":None,
                       "vrf":row["vrf"], "peer_position":position}
            continue
        if kind in {"bgp", "bgp_neighbors"}:
            peer, as_key, state_key = BGP_FIELDS[device["platform"]]
            protocol = "BGP"
            ip = _label(row.get(peer))
            remote_as = _label(row.get(as_key))
            state = _label(row.get(state_key))
            if state_key in {"state_pfxrcd", "state_or_prefixes_received"} and state and state.isdecimal():
                prefixes, state = state, None
            elif device["platform"]=="hp_comware":
                received=_label(row["prefixes_received"])
                if received and received.isdecimal():
                    prefixes=received
            elif device["platform"] == "arista_eos":
                count = _label(row.get("state_pfxrcd"))
                if count and count.isdecimal():
                    prefixes = count
                elif not state:
                    state = count
        elif kind in ("ospf","ospf_vrf_neighbors"):
            protocol = "OSPF"
            ip = _label(row.get("ip_address") or row.get("address"))
            router_id = _label(row.get("neighbor_id"))
            state = _label(row.get("state"))
        else:
            protocol = "EIGRP"
            ip = _label(row.get("ip_address"))
        yield {**ref, "protocol": protocol, "peer": ip, "neighbor_id": router_id, "remote_as": remote_as,
               **({"process":row["process"]} if kind == "ospf_vrf_neighbors" else {}),
               "state": state, "prefixes": prefixes, "interface": _label(row.get("interface")),
               "vrf": _label(row.get("vrf") or row.get("virtual_router"))}


def _identity_flags(assets, ips):
    """Review candidates only. No session suppression or identity merging."""
    identifiers = defaultdict(set)
    login = {a["login_ip"]: a["device"] for a in assets}
    aliases = set()
    for asset in assets:
        for serial in asset["serials"]:
            identifiers["shared_serial", serial, None].add(asset["device"])
        for name in asset["reported_names"]:
            identifiers["shared_name", name.casefold(), None].add(asset["device"])
    for item in ips:
        address = item["address"]
        if ipaddress.ip_address(address).is_link_local:
            continue
        identifiers["shared_address", address, item["vrf"]].add(item["device"])
        if address in login and login[address] != item["device"]:
            aliases.add((address, login[address], item["device"], item["vrf"]))
    for (kind, value, scope), members in identifiers.items():
        if len(members) > 1:
            yield {"kind": kind, "value": value, "scope": scope, "devices": sorted(members)}
    for address, target, owner, scope in sorted(aliases, key=lambda item: tuple(str(x) for x in item)):
        yield {"kind": "login_address_elsewhere", "value": address, "scope": scope,
               "devices": [target, owner]}


def inventory_facts(snapshot):
    devices = snapshot["devices"]
    assets = [identity(d) for d in devices]
    ports = [row for d in devices for row in interfaces(d)]
    for port in snapshot.get("controller",{}).get("ports",[]):
        record = port["telemetry"] or port["config"]
        if record:
            enabled = port["configured_enabled"]
            ports.append({**record,"name":port["portId"],"admin":None if enabled is None else
                          ("enabled" if enabled else "disabled"), "link":port["status"], "protocol":None,
                          "vrf":None, "mtu":None, "addresses":[]})
    ips = list(addresses(ports))
    for d in devices:
        if d["platform"] == "cisco_apic":
            from .apic_model import observed_ip
            for row, ref in observed(d, "systems"):
                for field in ("oobMgmtAddr", "address"):
                    value = observed_ip(row.get(field))
                    if value:
                        address = _address(value, {})
                        ips.append({**ref, **address, "interface": None, "vrf": None, "field": field})
            continue
        if d["platform"] == "cisco_catalyst_center":
            for row, ref in observed(d, "devices"):
                for value in _strings(row.get("managementIpAddress")):
                    address = _address(value, {})
                    if address and address["prefix_length"] is None:
                        ips.append({**ref, **address, "interface": None, "vrf": None, "field": "managementIpAddress"})
            continue
        if d["platform"] != PROFILE:
            continue
        for row, ref in observed(d, "assigned", "uplinks"):
            if ref["dataset"]=="assigned" and d.get("host"):
                ips.append({**ref, "interface":None, "vrf":None,"address":d["host"],"prefix_length":None,
                            "family":ipaddress.ip_address(d["host"]).version,"field":"lanIp"})
            for uplink in row.get("uplinks") or []:
                for address in uplink.get("addresses") or []:
                    for text in _strings(address.get("address")):
                        value = _address(text, {})
                        if value:
                            ips.append({**ref, **value, "interface":uplink.get("interface"),
                                        "vrf":None, "field":"uplinks.addresses.address"})
    return {
        "snapshot": snapshot["id"], "devices": assets,
        "components": [record for d in devices for record in components(d)],
        "interfaces": ports, "addresses": ips, "peers": [record for d in devices for record in peers(d)],
        "identity_review": list(_identity_flags(assets, ips)),
    }
