"""Correlate one-sided neighbor observations without assuming reciprocal links."""

import ipaddress
from collections import defaultdict


def _ip(value):
    try:
        return str(ipaddress.ip_address(value)) if isinstance(value, str) and "%" not in value else None
    except ValueError:
        return None


def neighbors(device):
    # Summary joins require exact reported system and remote port labels. A
    # truncated name, repeated row or different port is not sufficient evidence.
    summary = defaultdict(list)
    for result in device["results"]:
        if result["status"] != "ok" or result["dataset"] != "lldp_summary":
            continue
        for index, row in enumerate(result["rows"], 1):
            name, remote = row.get("neighbor_name"), row.get("neighbor_interface")
            if name and remote and row.get("local_interface"):
                summary[name.casefold(), remote].append((row["local_interface"], index, result["sha256"]))
    for result in device["results"]:
        if result["status"] != "ok" or result["dataset"] not in {"lldp", "cdp"}:
            continue
        for index, row in enumerate(result["rows"], 1):
            remote = row.get("neighbor_port_id") or row.get("neighbor_interface")
            address = _ip(row.get("mgmt_address")) or _ip(row.get("management_ip")) or _ip(row.get("management_ipv6"))
            reported = row.get("neighbor_name") or row.get("neighbor") or ""
            local = row.get("local_interface") or ""
            provenance = {}
            if "session" in device:
                candidates = summary.get((reported.casefold(), remote), []) if result["dataset"] == "lldp" else []
                reason = "detail" if local else "unreported"
                support = None
                if len(candidates) == 1:
                    port, number, sha = candidates[0]
                    support = {"dataset": "lldp_summary", "row": number, "sha256": sha}
                    if not local:
                        local, reason = port, "summary"
                    elif local != port:
                        reason = "disagreement"
                    else:
                        reason = "corroborated"
                elif candidates and not local:
                    reason = "ambiguous"
                provenance = {"row": index, "local_port_source": reason, "support": support}
            yield {
                **provenance, "source": device["name"], "local_port": local,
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


def circuits(observations):
    """Group only literal endpoint pairs. Unresolved observations stay separate."""
    pairs = {}
    for index, link in enumerate(observations):
        origin = (link["source"], link["local_port"])
        destination = (link["target"], link["remote_port"])
        if (not all(origin + destination) or link.get("local_port_source") == "disagreement"
                or link["target"] == link["source"]):
            key = index
        else:
            key = tuple(sorted((origin, destination)))
        if key not in pairs:
            pairs[key] = {"source": origin[0], "local_port": origin[1], "target": destination[0],
                          "remote_port": destination[1], "both_ends": False,
                          "observations": [], "protocols": []}
        pair = pairs[key]
        if pair["source"] != origin[0]:
            pair["both_ends"] = True
        pair["observations"].append(index + 1)
        if link["protocol"] not in pair["protocols"]:
            pair["protocols"].append(link["protocol"])
    return list(pairs.values())
