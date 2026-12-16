"""Offline observation paths and route candidates. No device or packet I/O."""

import ipaddress
from collections import defaultdict, deque

from .analysis import _lookup_indexed, lookup as lookup
from .facts import addresses, interfaces
from .routing import prefix, selectors, terminal_route
from .scopes import name_of
from .topology import circuits

LIMIT = 256


def adjacency(snapshot, source, target, *, one_sided=False):
    """One shortest observed adjacency chain, with evidence for every edge."""
    names = {device["name"] for device in snapshot["devices"]}
    if source not in names or target not in names:
        raise ValueError("unknown inventory device")
    graph = defaultdict(list)
    for link in circuits(snapshot["links"]):
        if not link["target"] or not link["local_port"] or not link["remote_port"]:
            continue
        if any(snapshot["links"][n - 1].get("local_port_source") == "disagreement"
               for n in link["observations"]):
            continue
        if one_sided or link["both_ends"]:
            graph[link["source"]].append((link["target"], link))
            graph[link["target"]].append((link["source"], link))
    predecessors = {source: None}
    queue = deque([source])
    while queue and target not in predecessors:
        node = queue.popleft()
        for neighbor, link in sorted(graph[node], key=lambda pair: (not pair[1]["both_ends"], pair[0])):
            if neighbor not in predecessors:
                predecessors[neighbor] = node, link
                queue.append(neighbor)
    result = {"snapshot": snapshot["id"], "source": source, "target": target,
              "include_one_sided": one_sided,
              "scope": "LLDP and CDP observations only. VLAN continuity, forwarding and delivery are unknown."}
    if snapshot.get("provider")=="meraki":
        result["scope"]="Historical controller observations. Current adjacency, forwarding and delivery are unknown."
    if snapshot.get("provider") == "catalyst_center":
        result["scope"] = ("Reported Catalyst Center associations only. Direct neighbor reports, "
                           "current forwarding and packet delivery are unknown.")
    if snapshot.get("provider") == "apic":
        return {**result, "scope": "APIC reports include descriptions only. A direct port pair is unknown.",
                "status": "no_observed_chain", "devices": [], "hops": []}
    if target not in predecessors:
        return {**result, "status": "no_observed_chain", "devices": [], "hops": []}
    chain, hops = [target], []
    while chain[-1] != source:
        previous, link = predecessors[chain[-1]]
        forward = link["source"] == previous
        hops.append({"from": previous, "to": chain[-1],
                     "from_port": link["local_port" if forward else "remote_port"],
                     "to_port": link["remote_port" if forward else "local_port"],
                     "both_ends": link["both_ends"], "protocols": link["protocols"],
                     "observations": [snapshot["links"][n - 1] for n in link["observations"]]})
        chain.append(previous)
    status = "reciprocal_chain" if all(h["both_ends"] for h in hops) else "one_sided_chain"
    if snapshot.get("provider")=="meraki":
        status="historical_controller_chain"
    if snapshot.get("provider") == "catalyst_center":
        status = "reported_controller_chain"
    return {**result, "status": status, "devices": chain[::-1], "hops": hops[::-1]}


def _items(value):
    return value if isinstance(value, list) else [value] if value else []


def _choices(device, address, result, winners=None):
    """Return equivalent longest prefixes. Neither RIB preference nor ECMP is inferred."""
    table = next(r for r in device["results"] if r["dataset"]==result["dataset"])
    backups = set(table.get("backup_rows", ()))
    # The normal verified case shares the exact device and result used for
    # lookup. Keep the legacy path for a nonidentical input representation.
    refs = (winners.refs if winners is not None
            and winners.device is device and winners.table is table
            else enumerate(table["rows"], 1))
    for number, row in refs:
        if number in backups or row.get("vrf") != result["vrf"]:
            continue
        network = prefix(device["platform"], row)
        if address not in network or network.prefixlen != result["prefix_length"]:
            continue
        hops, ports = selectors(device["platform"], row)
        # On a directly connected row, NX-OS can put the router's own IP
        # in the via column. It is not a next device or a recursion loop.
        terminal = terminal_route(device["platform"], row)
        for via in ([None] if terminal else _items(hops) or [None]):
            yield {
                "device": device["name"], "dataset": table["dataset"], "row": number,
                "sha256": table["sha256"], "prefix": str(network), "vrf": result["vrf"],
                "via": via, "interfaces": _items(ports), "next_vrf": row.get("nexthop_vrf") or None,
                "terminal": terminal,
            }


def route_candidates(snapshot, source, destination, vrf=None, *, max_hops=16):
    """Trace bounded RIB hypotheses using observed interface owners, never guesses from login IP."""
    if type(max_hops) is not int or not 1 <= max_hops <= 64:
        raise ValueError("hop limit must be 1 to 64")
    try:
        address = ipaddress.IPv4Address(destination)
    except ValueError:
        raise ValueError("an IPv4 destination is required") from None
    devices = {device["name"]: device for device in snapshot["devices"]}
    if source not in devices:
        raise ValueError("unknown inventory device")
    owners = defaultdict(list)
    for device in devices.values():
        for item in addresses(interfaces(device)):
            if item["family"] == 4 and "vpn" not in item:
                owners[item["address"]].append(item)
    work = deque([(source, vrf, [], ())])
    branches = []
    cutoff = False
    while work:
        name, scope, history, visited = work.popleft()
        device = devices[name]
        if len(history) >= max_hops:
            branches.append({"stop": "hop_limit", "device": name, "steps": history})
            continue
        if name in visited:
            branches.append({"stop": "repeated_device", "device": name, "steps": history})
            continue
        found, winners = _lookup_indexed(snapshot, name, str(address), scope)
        if found["status"] != "matched":
            branches.append({"stop": found.get("reason", found["status"]), "device": name, "steps": history,
                             "vrf_choices": found.get("choices", [])})
            continue
        for choice in _choices(device, address, found, winners):
            if len(branches) + len(work) >= LIMIT:
                cutoff = True
                break
            stop = choice["terminal"]
            ip = choice["via"]
            if choice["next_vrf"] and choice["next_vrf"] != found["vrf"]:
                stop = "cross_vrf_unresolved"
            elif not stop:
                try:
                    via = ipaddress.IPv4Address(ip)
                    if via.is_multicast or via.is_unspecified:
                        stop = "no_unicast_next_hop"
                except ValueError:
                    stop = "no_ip_next_hop"
            matches = owners.get(ip, []) if not stop else []
            other_scopes = []
            if name_of(choice["dataset"]) and matches and all(m["vrf"] for m in matches):
                # A reused address may belong to a different routing instance.
                # Do not discard unscoped evidence or silently collapse duplicates.
                local = [owner for owner in matches if owner["vrf"] == found["vrf"]]
                if local:
                    other_scopes = [owner for owner in matches if owner["vrf"] != found["vrf"]]
                    matches = local
            if not stop:
                if not matches:
                    stop = "next_hop_unobserved"
                elif len({(m["device"], m["interface"], m["vrf"]) for m in matches}) != 1:
                    stop = "ambiguous_owner"
                elif not matches[0]["interface"]:
                    stop = "unknown_interface"
                elif (found["vrf"] or None) != matches[0]["vrf"]:
                    stop = "scope_unconfirmed"
            step = {**choice, "owners": matches}
            if other_scopes:
                step["owners_in_other_scopes"] = other_scopes
            steps = [*history, step]
            if stop:
                branches.append({"stop": stop, "device": name, "steps": steps})
            else:
                next_name = matches[0]["device"]
                work.append((next_name, matches[0]["vrf"], steps, (*visited, name)))
    return {"snapshot": snapshot["id"], "source": source, "destination": str(address),
            "branches": branches, "truncated": cutoff, "limit": LIMIT,
            "scope": "Longest captured IPv4 prefixes and interface-owner candidates. Unnamed scopes can differ. "
                     "No packet delivery, active path, policy, NAT or masking of missing evidence is inferred."}
