"""Local RouterOS correlations. Only native rows and their receipt hashes are used."""

import ipaddress
from collections import Counter, defaultdict

from . import routeros_tables as tables
from .endpoint import _mac
from .facts import observed
from .refresh import freshness

MAX_VIEW_ROWS = 10000
MAX_REFS = 8


def _port_observations(device):
    hosts = defaultdict(list)
    for row, ref in observed(device, "mac"):
        mac = _mac(row["mac_address"])
        if mac and tables.remote_mac(row):
            hosts[mac].append(
                {
                    **ref,
                    "bridge": row["bridge"],
                    "interface": row["interface"],
                    "on_interface": row["on_interface"],
                    "vlan_id": row["vlan_id"],
                }
            )
    present = next(
        (r["status"] == "ok" for r in device["results"] if r["dataset"] == "mac"), False
    )
    for row, ref in observed(device, "arp"):
        mac = _mac(row["mac_address"])
        choices = hosts.get(mac, []) if mac and tables.usable_arp(row) else []
        if not mac or not tables.usable_arp(row):
            status = "unconfirmed_arp"
        elif not present:
            status = "missing_bridge_table"
        elif not choices:
            status = "no_remote_host"
        elif len(choices) > 1:
            status = "several_hosts"
        else:
            status = "one_candidate"
        yield {
            **ref,
            "ip": row["ip_address"],
            "mac": mac,
            "l3_interface": row["interface"],
            "status": status,
            "total": len(choices),
            "hosts": choices[:MAX_REFS],
        }


def _route(row, ref):
    prefix = tables.route_prefix(row)
    flags = row["flags"]
    active = "A" in flags and not set(flags).intersection("XIFU")
    return {
        **ref,
        "prefix": str(prefix),
        "network": int(prefix.network_address),
        "length": prefix.prefixlen,
        "active": active,
        "blackhole": row["type"] == "blackhole" or "B" in flags,
        "routing_table": row["routing_table"],
        "routing_mark": row["routing_mark"],
        "gateway": row["gateway"],
        "immediate_gw": row["immediate_gw"],
        "vrf_interface": row["vrf_interface"],
        "distance": row["distance"],
        "flags": flags,
    }


def _scope(record):
    # A mark and an explicitly reported routing table remain different labels.
    return record["routing_table"], record["routing_mark"]


def _routes(device):
    first = {}
    for row, ref in observed(device, "route_entries"):
        record = _route(row, ref)
        first.setdefault(_scope(record), record["row"])
        yield {**record, "context_row": first[_scope(record)]}


def lookup(snapshot, device, address, context_row=None):
    try:
        target = ipaddress.IPv4Address(address)
    except ValueError:
        raise ValueError("choose one IPv4 destination") from None
    records = [
        d
        for d in snapshot["devices"]
        if d["name"] == device and d["platform"] == tables.PROFILE
    ]
    if len(records) != 1:
        raise ValueError("choose an exact RouterOS device")
    if context_row is not None and (type(context_row) is not int or context_row < 1):
        raise ValueError("choose a one-based context row")
    source = records[0]
    age = next(a for a in freshness(snapshot) if a["device"] == device)
    result = {
        "snapshot": snapshot["id"],
        "device": device,
        "address": str(target),
        "transaction": age["basis"],
        "contexts": [],
        "matches": [],
        "status": "unknown",
    }
    capture = next(
        (r for r in source["results"] if r["dataset"] == "route_entries"), None
    )
    if capture is None or capture["status"] != "ok":
        return {**result, "reason": "route_entries_unavailable"}
    result["sha256"] = capture["sha256"]
    choices = {}
    selected = None
    for record in _routes(source):
        scope = _scope(record)
        choices.setdefault(scope, record["row"])
        if record["row"] == context_row:
            selected = scope
    result["contexts"] = [
        {"routing_table": pair[0], "routing_mark": pair[1], "row": index}
        for pair, index in choices.items()
    ]
    if context_row is None:
        if len(choices) != 1:
            return {**result, "reason": "select_route_context"}
        selected = next(iter(choices))
    if selected is None:
        return {**result, "reason": "context_row_not_found"}
    result["context_row"] = choices[selected]
    longest = -1
    matches = []
    for record in _routes(source):
        if _scope(record) != selected or not record["active"]:
            continue
        if (
            record["network"]
            <= int(target)
            < record["network"] + (1 << (32 - record["length"]))
        ):
            if record["length"] > longest:
                longest = record["length"]
                matches = []
            if record["length"] == longest:
                matches.append(record)
    if not matches:
        return {**result, "reason": "no_active_prefix_match"}
    # The transaction describes the original reviewed plan, not whether
    # a recovered reply was acquired for a new saved run. Bind the actual
    # native router context above before adding this source-level hold.
    if (snapshot.get("schema") == 3 and snapshot["source"] == "recovery"
            and snapshot.get("original_source") == "files"
            and not snapshot.get("refresh") and not snapshot.get("continuation")):
        result["saved_authority"] = {
            "status": "historical_only", "basis": "recovered_only",
            "source_mode": "recovery", "original_source": "files",
            "recovered_from": snapshot["recovered_from"],
        }
    return {**result, "matches": matches, "status": "matched", "prefix_length": longest}


def observations(snapshot, *, compact=False):
    entries = []
    counts = Counter()
    routes = []
    ports = []
    limited = []
    for d, age in zip(snapshot["devices"], freshness(snapshot), strict=True):
        if d["platform"] != tables.PROFILE:
            continue
        selected = {r["dataset"]: r for r in d["results"]}
        sizes = {
            key: len(r["rows"]) for key, r in selected.items() if r["status"] == "ok"
        }
        counts.update(sizes)
        entries.append(
            {
                "device": d["name"],
                "host": d["host"],
                "transaction": age["basis"],
                "outcome": d["status"],
                "rows": sizes,
                "requested": len(selected),
                "gaps": [
                    {"dataset": k, "error": r["error"]}
                    for k, r in selected.items()
                    if r["status"] != "ok"
                ],
            }
        )
        if compact and (counts["mac"] + counts["arp"] > MAX_VIEW_ROWS):
            if sizes.get("arp"):
                limited.append(
                    {"device": d["name"], "table": "arp", "rows": sizes["arp"]}
                )
        else:
            ports.extend(
                {**item, "transaction": age["basis"]} for item in _port_observations(d)
            )
        if compact and counts["route_entries"] > MAX_VIEW_ROWS:
            if sizes.get("route_entries"):
                limited.append(
                    {
                        "device": d["name"],
                        "table": "route_entries",
                        "rows": sizes["route_entries"],
                    }
                )
        else:
            routes.extend({**item, "transaction": age["basis"]} for item in _routes(d))
    return {
        "snapshot": snapshot["id"],
        "devices": entries,
        "counts": dict(counts),
        "bridge_candidates": ports,
        "routes": routes,
        "limited": limited,
    }
