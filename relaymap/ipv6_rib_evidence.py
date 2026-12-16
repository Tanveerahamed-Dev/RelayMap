"""Bounded local longest-prefix evidence from an explicitly supplied IPv6 RIB."""

from hashlib import sha256
from ipaddress import IPv6Address, IPv6Network
import re

from .ipv6_rib_parse import read_ios_xe_ipv6_rib


_LIMIT = 256
_SCOPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")
_EXPLANATION = (
    "One local IPv6 longest-prefix observation from a saved display. A link-local next hop is scoped "
    "to its literal interface label, not globally identified. The bytes do not establish the device's "
    "complete RIB, address ownership, recursive resolution, an active FIB, cross-device scope, return, "
    "policy, translation, service or packet delivery."
)


def _destination(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("choose a literal unicast IPv6 destination without a zone suffix")
    try:
        address = IPv6Address(value)
    except ValueError:
        raise ValueError("choose a literal IPv6 destination") from None
    if address.is_multicast or address.is_unspecified or address.is_loopback or address.ipv4_mapped is not None:
        raise ValueError("choose a native unicast IPv6 destination other than loopback or the unspecified address")
    return address


def _path(row, native):
    # These are printed action labels, not conclusions about a packet.
    value = native["via"]
    interface = native["interface"]
    via = IPv6Address(value) if value is not None else None
    link_local = via.is_link_local if via is not None else False
    issues = set()
    if native["null_interface"]:
        issues.add("reported_null_interface")
    if native["form"] == "address":
        if via is None or via.is_unspecified:
            if row["code"] not in {"C", "L", "LC"}:
                issues.add("printed_next_hop_unconfirmed")
        elif via.is_multicast or via.ipv4_mapped is not None:
            issues.add("unsupported_next_hop_context")
        if not interface:
            issues.add("link_local_interface_missing" if link_local else "egress_interface_not_printed")
    elif not interface:
        issues.add("egress_interface_not_printed")
    return {
        "row_number": row["row_number"], "prefix": row["prefix"], "prefix_line": row["prefix_line"],
        "code": row["code"], "distance": row["distance"], "metric": row["metric"],
        **native, "link_local_next_hop": link_local, "evidence_gaps": sorted(issues),
    }


def lookup_ios_xe_ipv6_rib(body, destination, *, scope):
    """Keep every best-prefix path up to the bound, without resolving another device."""
    target = _destination(destination)
    if not isinstance(scope, str) or not (scope == "@unnamed" or _SCOPE.fullmatch(scope)):
        raise ValueError("choose an exact IPv6 routing-table scope")
    if type(body) is not bytes:
        raise ValueError("a saved IPv6 reply must be bytes")
    layout = read_ios_xe_ipv6_rib(body)
    result = {
        "schema": 1, "kind": "saved_ios_xe_ipv6_rib", "destination": str(target),
        "scope_requested": scope, "scope_observed": layout["vrf"],
        "sha256": sha256(body).hexdigest(),
        "layout": {k: v for k, v in layout.items() if k != "rows"},
        "status": "inconclusive", "prefix": None, "matching_paths": 0, "paths": [],
        "truncated": False, "evidence_gaps": [], "statement_scope": _EXPLANATION,
    }
    gaps = set()
    if target.is_link_local:
        gaps.add("link_local_destination_zone_unknown")
    if layout["status"] != "qualified":
        gaps.add(layout["reason"] or "unqualified_input_layout")
    elif layout["vrf"] != scope:
        gaps.add("requested_scope_not_observed")
    if gaps:
        result["evidence_gaps"] = sorted(gaps)
        return result

    best = -1
    for row in layout["rows"]:
        network = IPv6Network(row["prefix"])
        if network.prefixlen < best or target not in network:
            continue
        if network.prefixlen > best:
            best = network.prefixlen
            result.update(prefix=str(network), paths=[], matching_paths=0, truncated=False)
            gaps.clear()
        result["matching_paths"] += len(row["paths"])
        for native in row["paths"]:
            if len(result["paths"]) == _LIMIT:
                result["truncated"] = True
                break
            value = _path(row, native)
            result["paths"].append(value)
            gaps.update(value["evidence_gaps"])
    if best < 0:
        result["status"] = "no_captured_match"
        result["evidence_gaps"] = ["no_matching_saved_prefix"]
        return result
    if not result["paths"]:
        gaps.add("matching_paths_not_observed")
    if result["matching_paths"] > 1:
        gaps.add("multiple_recorded_paths")
    if result["truncated"]:
        gaps.add("matching_path_limit")
    if not gaps:
        result["status"] = "recorded_ipv6_route"
    result["evidence_gaps"] = sorted(gaps)
    return result
