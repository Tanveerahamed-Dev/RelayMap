"""Normalize only fields in the selected NTC rule, keeping the original row available."""

import ipaddress

from . import panos_routes
from .scopes import name_of


def prefix(platform, row):
    """A missing mask never implies a host route."""
    if platform == "cisco_asa":
        return ipaddress.IPv4Network((row["network"], row["netmask"]))
    if platform == "hp_procurve":
        if "/" not in row["destination"]:
            raise ValueError("missing_prefix_length")
        return ipaddress.IPv4Network(row["destination"])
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


def select_route_table(device, requested):
    """Choose one evidence source before the longest-prefix lookup. Never union scopes."""
    base = route_table(device)
    named = {name_of(r["dataset"]):r for r in device["results"] if name_of(r["dataset"])}
    if not named:
        return base, requested, None
    native = set()
    if base is not None:
        if base["status"]=="ok":
            native.update(row.get("vrf") for row in base["rows"])
        else:
            native.add("")
    choices = native|set(named)
    if requested is None and len(choices) > 1:
        return None, None, {"reason":"select_vrf","choices":sorted(value or "@unnamed" for value in choices)}
    scope = next(iter(choices)) if requested is None else "" if requested=="@unnamed" else requested
    if scope in named and scope in native:
        return None, None, {"reason":"overlapping_route_tables","choices":[scope]}
    if scope in named:
        return named[scope], scope, None
    if scope in native:
        return base, scope, None
    return None, None, {"reason":"vrf_not_captured","choices":sorted(value or "@unnamed" for value in choices)}


def terminal_route(platform, row):
    """Reported directly connected or local RIB entry, not a forwarding verdict."""
    if platform in {"cisco_ios", "cisco_asa", "arista_eos", "cisco_xr"}:
        return {"C": "connected_route", "L": "local_route"}.get(row["protocol"])
    if platform == "cisco_nxos":
        return {"direct": "connected_route", "local": "local_route"}.get(row["protocol"])
    if platform == panos_routes.PROFILE:
        return panos_routes.terminal(row)
    if platform == "huawei_vrp" and row["protocol"] == "Direct":
        return "connected_route"
    if platform == "hp_procurve" and row["type"].casefold()=="connected":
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
    if platform == "hp_procurve":
        return row.get("gateway"),None
    if platform == "aruba_aoscx":
        return None, row["interface"]
    if platform in {"arista_eos", "cisco_xr"}:
        return row["next_hop"], row["interface"]
    return row["nexthop_ip"], row["nexthop_if"]
