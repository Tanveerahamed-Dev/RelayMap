"""Offline IPv4 and MAC observations. See docs/endpoint.md for scope and evidence."""

import ipaddress
import re

from . import routeros_tables, xr_tables
from .refresh import carried, previous, prior_origin

_MAC = re.compile(
    r"[0-9a-f]{12}|[0-9a-f]{6}-[0-9a-f]{6}|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|(?:[0-9a-f]{4}-){2}[0-9a-f]{4}|"
    r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}|(?:[0-9a-f]{2}-){5}[0-9a-f]{2}",
    re.ASCII | re.IGNORECASE,
)


def _mac(value):
    if isinstance(value, str) and _MAC.fullmatch(value):
        return bytes.fromhex(re.sub("[:.-]", "", value)).hex(":")
    return None


def _query(value):
    if isinstance(value, str):
        value = value.strip()
        mac = _mac(value)
        if mac:
            return "mac", mac
        try:
            return "ipv4", str(ipaddress.IPv4Address(value))
        except ValueError:
            pass
    raise ValueError("enter one IPv4 or 48-bit MAC address")


def _observations(snapshot, dataset, gaps=None):
    for device in snapshot["devices"]:
        source = {"device": device["name"], "platform": device["platform"], "dataset": dataset}
        result = next((r for r in device["results"] if r["dataset"] == dataset), None)
        if result is None:
            if gaps is not None:
                gaps.append({**source, "reason": "not_requested", "sha256": None})
            continue
        source.update(sha256=result["sha256"], captured=result["captured"])
        if result["status"] != "ok" or not result["rows"]:
            if gaps is not None:
                gaps.append({**source, "reason": result["error"] or "empty_output"})
            continue
        for index, row in enumerate(result["rows"], start=1):
            yield {**source, "row_number": index}, row


def _ports(row):
    # NTC returns lists for IOS / EOS, a single string for NX-OS and Junos.
    value = (row.get("destination_port") or row.get("ports") or row.get("logical_interface")
             or row.get("interface") or row.get("port"))
    if not value:
        return []
    return list(value) if isinstance(value, list) else [value]


def _copied_origins(snapshot):
    # This review fixes continuation only. A plain selective refresh keeps
    # its existing contract; mixed continuation retains both earlier origins.
    if not snapshot.get("continuation", {}).get("retained"):
        return {}
    retained = previous(snapshot)
    origins = {}
    for key, record_sha256 in carried(snapshot).items():
        index = int(key)
        prior = prior_origin(snapshot, index)
        origins[snapshot["devices"][index]["name"]] = {
            "basis": "retained" if key in retained else "continued",
            "origin": {"snapshot": prior["id"], "snapshot_sha256": prior["sha256"],
                       "device_record_sha256": record_sha256},
        }
    return origins


def locate(snapshot, query: str) -> dict:
    """Search a verified snapshot without merging rows across VRFs, VLANs or devices."""
    kind, target = _query(query)
    arp, mac, port_context, gaps = [], [], [], []
    origins = _copied_origins(snapshot)
    noted = set()

    def bind(source, *, needed=True):
        age = origins.get(source["device"])
        if age is None:
            return source
        selected = {**source, **age}
        key = source["device"], source["dataset"]
        if needed and key not in noted:
            noted.add(key)
            gaps.append({**selected, "reason": "earlier_or_recovered"})
        return selected

    # Membership indexes do not merge native rows. Keep separate evidence
    # for the IP-to-MAC role and the independently observed learned label.
    candidates = {target} if kind == "mac" else set()
    older_arp, current_arp = set(), set()
    for source, row in _observations(snapshot, "arp", gaps):
        address = _mac(row["mac_address"])
        if (row["ip_address"] if kind == "ipv4" else address) != target:
            continue
        if source["platform"] == xr_tables.PROFILE and not xr_tables.dynamic_arp(row):
            gaps.append({**source, "reason": "unconfirmed_arp", "state": row["state"]})
            continue
        if source["platform"]==routeros_tables.PROFILE and not routeros_tables.usable_arp(row):
            gaps.append({**source,"reason":"unconfirmed_arp"})
            continue
        source = bind(source)
        arp.append({**source, "ip": row["ip_address"], "mac": address,
                    **({"vpn":row["vpn"]} if source["platform"]=="cisco_viptela" else {}),
                    "vrf": row.get("vrf") or row.get("vpn_instance") or None,
                    "interface": row["name"] if source["platform"]=="cisco_viptela" else (
                        row.get("interface") or row.get("port_id") or row.get("port") or None)})
        if address:
            candidates.add(address)
            if kind == "ipv4" and origins:
                (older_arp if "origin" in source else current_arp).add(address)
        else:
            gaps.append({**source, "reason": "unresolved_arp"})

    port_keys = set()
    for source, row in _observations(snapshot, "mac", gaps):
        address = _mac(row.get("destination_address") or row.get("mac_address") or row.get("mac"))
        if address not in candidates:
            continue
        if row.get("address_not_valid"):
            gaps.append({**source, "reason":"invalid_mac_observation"})
            continue
        if source["platform"]==routeros_tables.PROFILE and not routeros_tables.remote_mac(row):
            gaps.append({**source,"reason":"local_or_invalid_bridge_host"})
            continue
        ports = _ports(row)
        source = bind(source)
        port_keys.update((source["device"], port) for port in ports)
        mac.append({**source, "mac": address, "ports": ports,
                    "relation": "arp_mac_candidate" if kind == "ipv4" else "exact_mac",
                    **({"association_basis": "earlier_arp_only"}
                       if address in older_arp and address not in current_arp else {}),
                    "vlan": row.get("vlan_id") or None,
                    "bridge_domain": (row.get("bridge") if source["platform"]==routeros_tables.PROFILE
                                      else row.get("bridge_domain_id")) or None,
                    **({"on_interface": row["on_interface"] or None} if source["platform"]==routeros_tables.PROFILE else {}),
                    "type": row.get("type") or None, "flags": row.get("mac_flag") or None})
        if not ports:
            gaps.append({**source, "reason": "unreported_port"})

    # Same device and literal port label only. A status VLAN is a separate
    # observation. Trunks and routed ports need not report a numeric VLAN.
    if port_keys:
        for source, row in _observations(snapshot, "ports"):
            if (source["device"], row["port"]) in port_keys:
                port_context.append({**bind(source, needed=False), "port": row["port"], "status": row["status"],
                                     "vlan": row.get("vlan_id") or None})

    if arp or mac:
        status = "partial" if gaps else "matched"
    else:
        status = "unknown" if gaps else "no_captured_match"
    return {
        "snapshot": snapshot["id"], "query": target, "kind": kind, "status": status,
        "arp": arp, "mac": mac, "port_context": port_context, "coverage_gaps": gaps,
        "scope": "Independent table observations. Equal MACs do not establish a common VLAN, "
                 "routing instance, physical attachment or forwarding path.",
    }
