"""Correlate one-sided neighbor observations without assuming reciprocal links."""

import ipaddress
from collections import defaultdict


def _ip(value):
    try:
        return str(ipaddress.ip_address(value)) if isinstance(value, str) and "%" not in value else None
    except ValueError:
        return None


def neighbors(device):
    for result in device["results"]:
        if result["status"] != "ok" or result["dataset"] not in {"lldp", "cdp"}:
            continue
        for row in result["rows"]:
            remote = row.get("neighbor_port_id") or row.get("neighbor_interface")
            address = _ip(row.get("mgmt_address")) or _ip(row.get("management_ip")) or _ip(row.get("management_ipv6"))
            reported = row.get("neighbor_name") or row.get("neighbor") or ""
            yield {
                "source": device["name"], "local_port": row.get("local_interface") or "",
                "protocol": result["dataset"].upper(), "remote_port": remote or "",
                "neighbor": reported or row.get("chassis_id") or address or "",
                "address": address, "reported_name": reported, "sha256": result["sha256"],
            }


def links(devices):
    """Only unique, consistent exact matches. Names never authorize connections."""
    by_ip = {d["host"]: d["name"] for d in devices}
    by_name = defaultdict(set)
    for d in devices:
        by_name[d["name"].casefold()].add(d["name"])
        for result in d["results"]:
            if result["status"] == "ok" and result["dataset"] in {"version", "hostname"}:
                for row in result["rows"]:
                    for field in ("hostname", "fqdn"):
                        if row.get(field):
                            by_name[row[field].casefold()].add(d["name"])
    observations = []
    for device in devices:
        for obs in neighbors(device):
            names = by_name[obs["reported_name"].casefold()]
            ip_match = by_ip.get(obs["address"])
            if ip_match and names and ip_match not in names:
                target, reason = None, "conflict"
            elif ip_match:
                target, reason = ip_match, "management_ip"
            elif obs["address"] and names:
                target, reason = None, "address_conflict"
            elif len(names) == 1:
                target, reason = next(iter(names)), "exact_name"
            else:
                target, reason = None, "ambiguous" if names else "unresolved"
            if target == obs["source"]:
                target, reason = None, "self_reference"
            observations.append(dict(obs, target=target, match=reason))
    return observations
