"""Normalize only fields in the selected NTC rule, keeping the original row available."""

import ipaddress


def prefix(platform, row):
    """A missing mask never implies /32. The XR profile has no per-prefix route table."""
    if platform == "cisco_asa":
        return ipaddress.IPv4Network((row["network"], row["netmask"]))
    if platform in {"fortinet", "huawei_vrp"}:
        address = row["destination"]
        if "/" in address:
            return ipaddress.ip_network(address)
        return ipaddress.ip_network((address, int(row["prefix_length"])))
    base = row["ip_address"] if platform == "aruba_aoscx" else row["network"]
    return ipaddress.IPv4Network((base, int(row["prefix_length"])))


def route_table(device):
    key = "route_detail" if device["platform"] == "huawei_vrp" else "routes"
    return next((r for r in device["results"] if r["dataset"] == key), None)


def terminal_route(platform, row):
    """Reported directly connected or local RIB entry, not a forwarding verdict."""
    if platform in {"cisco_ios", "cisco_asa", "arista_eos"}:
        return {"C": "connected_route", "L": "local_route"}.get(row["protocol"])
    if platform == "cisco_nxos":
        return {"direct": "connected_route", "local": "local_route"}.get(row["protocol"])
    if platform == "huawei_vrp" and row["protocol"] == "Direct":
        return "connected_route"
    if platform == "fortinet" and row["type"] == "C":
        return "connected_route"
    return None


def selectors(platform, row):
    """Expose next-hop and interface observations independently, never infer list alignment."""
    if platform == "cisco_asa":
        return row["nexthopip"], row["nexthopif"]
    if platform == "fortinet":
        return row["gateway"], row["interface"]
    if platform == "huawei_vrp":
        return row["next_hop"], row["interface"]
    if platform == "aruba_aoscx":
        return None, row["interface"]
    if platform == "arista_eos":
        return row["next_hop"], row["interface"]
    return row["nexthop_ip"], row["nexthop_if"]
