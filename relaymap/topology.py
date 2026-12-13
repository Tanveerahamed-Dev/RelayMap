"""Correlate one-sided neighbor observations without assuming reciprocal links."""

import ipaddress
from collections import defaultdict

from . import ios_cdp, routeros_tables


def _ip(value):
    try:
        return str(ipaddress.ip_address(value)) if isinstance(value, str) and "%" not in value else None
    except ValueError:
        return None


def _s300_cell(parts, width):
    """Only join wrapped cells at the observed fixed-width boundary.

    The pinned template returns lists for a single Port ID or System Name.
    Its optional unmatched group can also become the literal string 'None'.
    Retain the original list on the result row even when the join is unsafe.
    """
    if not isinstance(parts, list) or not parts:
        return ""
    if any(not isinstance(p, str) or p == "None" or not p.isascii() or
           not p.isprintable() or not 0 < len(p) <= width or " " in p for p in parts):
        return ""
    if any(len(p) != width for p in parts[:-1]):
        return ""
    return "".join(parts)


def neighbors(device):
    # Summary joins require exact reported system and remote port labels. A
    # truncated name, repeated row or different port is not sufficient evidence.
    summary = defaultdict(list)
    for result in device["results"]:
        if (device.get("platform")==routeros_tables.PROFILE and result["dataset"]=="ip_neighbors"
                and result["status"]=="ok"):
            for index,row in enumerate(result["rows"],1):
                address,_=routeros_tables.neighbor_address(row)
                # Several protocols can contribute. Preserve the native table
                # and do not infer a protocol from capabilities or software.
                yield {"row":index,"source":device["name"],"local_port":row["interface"],
                       "local_port_source":"detail","support":None,"protocol":"IP_NEIGHBORS",
                       "remote_port":row.get("interface_name") or "",
                       "neighbor":row["identity"],"address":address,
                       "reported_name":row["identity"],"sha256":result["sha256"]}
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
            if ios_cdp.covered(device.get("platform"), result["dataset"]):
                address = _ip(ios_cdp.management(result, index, platform=device["platform"])[0])
            else:
                address = _ip(row.get("mgmt_address")) or _ip(row.get("management_ip")) or _ip(row.get("management_ipv6"))
            reported = row.get("neighbor_name") or row.get("neighbor") or ""
            if device.get("platform") == "cisco_s300" and result["dataset"] == "lldp":
                remote = _s300_cell(remote, 13)
                reported = _s300_cell(reported, 17)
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


def links(devices, *, reserved=None):
    """Only unique, consistent exact matches. Names never authorize connections."""
    by_ip = {d["host"]: d["name"] for d in devices}
    blocked=set((reserved or {}).values())
    by_name = defaultdict(set)
    for d in devices:
        by_name[d["name"].casefold()].add(d["name"])
        for result in d["results"]:
            if result["status"] == "ok" and result["dataset"] in {"version", "hostname"}:
                for row in result["rows"]:
                    if d.get("platform")==routeros_tables.PROFILE and result["dataset"]=="hostname":
                        by_name[row["name"].casefold()].add(d["name"])
                    for field in ("hostname", "fqdn"):
                        if row.get(field):
                            by_name[row[field].casefold()].add(d["name"])
    observations = []
    for device in devices:
        for obs in neighbors(device):
            names = by_name[obs["reported_name"].casefold()]
            ip_match = by_ip.get(obs["address"])
            masked=(reserved or {}).get(obs["reported_name"].casefold())
            if masked or obs["address"] in blocked:
                conflict=bool(masked and obs["address"] and obs["address"]!=masked or names)
                target, reason = None, "conflict" if conflict else "excluded"
            elif ip_match and names and ip_match not in names:
                target, reason = None, "conflict"
            elif ip_match:
                target, reason = ip_match, "management_ip"
            elif obs["address"] and names:
                target, reason = None, "address_conflict"
            elif obs["protocol"]=="IP_NEIGHBORS" and not obs["address"]:
                target,reason=None,"unresolved"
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
        if pair["source"] != origin[0] and link["protocol"] != "CATALYST_LINKS":
            pair["both_ends"] = True
        pair["observations"].append(index + 1)
        if link["protocol"] not in pair["protocols"]:
            pair["protocols"].append(link["protocol"])
    return list(pairs.values())
