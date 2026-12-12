"""Local, read-only reconciliation of IOS XR observations and discovery evidence."""

from collections import Counter, defaultdict

from . import xr_tables
from .facts import observed, peers
from .refresh import carried, previous
from .scopes import VIA_PREFIX, name_of

MAX_PREVIEW = 12000
TABLES = ("routes", "neighbors", "groups", "encounters", "coverage")


def available(snapshot):
    return any(
        d["platform"] == xr_tables.PROFILE
        and any(
            item["dataset"] in xr_tables.COMMANDS or name_of(item["dataset"])
            for item in d["results"]
        )
        for d in snapshot["devices"]
    )


def _vrf_index(device):
    table = next(
        (
            t
            for t in device["results"]
            if t["dataset"] == "vrfs" and t["status"] == "ok"
        ),
        None,
    )
    groups = defaultdict(list)
    if table:
        for i, r in enumerate(table["rows"], 1):
            groups[r["vrf"].casefold()].append((i, r["vrf"]))

    def find(value):
        if not value:
            return {"vrf_status": "unlabeled"}
        hits = groups[value.casefold()]
        if not table:
            return {"vrf_status": "vrf_inventory_unavailable"}
        if not hits:
            return {"vrf_status": "vrf_not_observed"}
        if len(hits) != 1:
            return {"vrf_status": "vrf_ambiguous"}
        index, spelling = hits[0]
        return {
            "vrf_status": "observed" if spelling == value else "vrf_spelling_mismatch",
            "vrf_row": index,
            "vrf_sha256": table["sha256"],
        }

    return find


def _neighbors(device, scope):
    interface_rows = defaultdict(list)
    for row, ref in observed(device, "ospf_vrf_interfaces"):
        interface_rows[row["process"], row["vrf"], row["interface"]].append(ref)
    for item in peers(device):
        key = item["dataset"]
        if key not in ("bgp_vrf_summary", "ospf_vrf_neighbors", "ospf"):
            continue
        record = {**item, **scope(item["vrf"])}
        if key == "ospf_vrf_neighbors":
            matches = interface_rows[item["process"], item["vrf"], item["interface"]]
            if len(matches) == 1:
                record["association"] = "same_interface"
                record["interface_evidence"] = matches[0]
            elif matches:
                record["association"] = "ambiguous_interface"
            else:
                record["association"] = "no_exact_interface"
        yield record


def _reason(row, rule):
    if row.get("role") == "backup":
        return "backup_path"
    if not rule:
        return "unscoped_record"
    if row.get("vrf_status") != "observed":
        return row["vrf_status"]
    if row["dataset"] == "bgp_vrf_summary" and row["prefixes"] is None:
        return "no_prefix_count"
    if row["dataset"] == "ospf_vrf_neighbors" and not (row["state"] or "").startswith(
        "FULL/"
    ):
        return "neighbor_not_full"
    return None


def observations(snapshot, *, compact=False):
    if not available(snapshot):
        raise ValueError("select a snapshot containing additional IOS XR tables")
    by_address = {
        d["host"]: d for d in snapshot.get("discovery", []) if d["eligible_via"]
    }
    inherited = carried(snapshot)
    refreshed = previous(snapshot)
    results = {key: [] for key in TABLES}
    totals = Counter()
    flags = Counter()
    clipped = set()

    def keep(key, item):
        totals[key] += 1
        if compact and len(results[key]) >= MAX_PREVIEW:
            clipped.add(key)
            return
        results[key].append(item)

    def encounter(item, ip, rule):
        target = by_address.get(ip)
        if not target:
            return

        # Relate an exact position to the collector's stored decision.
        # An otherwise usable row cannot establish which session caused a discovery.
        def matches(x):
            return x["via"] == rule and all(
                x.get(k) == item.get(k)
                for k in ("device", "dataset", "row", "sha256", "peer_position")
            )

        linked = any(matches(x) for x in target["evidence"])
        if linked:
            reason = "recorded_trigger"
        elif rule not in target["eligible_via"]:
            reason = "different_selection"
        else:
            reason = _reason(item, rule) or "not_recorded_trigger"
        flags[reason] += 1
        keep(
            "encounters",
            {
                **{
                    k: item[k]
                    for k in (
                        "device",
                        "dataset",
                        "row",
                        "sha256",
                        "transaction",
                        "vrf",
                        "vrf_row",
                        "vrf_sha256",
                        "peer_position",
                    )
                    if k in item
                },
                "address": ip,
                "target": target["device"],
                "selector": rule,
                "approved": target["eligible_via"],
                "round": target["round"],
                "reason": reason,
            },
        )

    missing = 0
    for index, device in enumerate(snapshot["devices"]):
        if device["platform"] != xr_tables.PROFILE:
            continue
        scope = _vrf_index(device)
        basis = (
            "recovery"
            if snapshot["source"] == "recovery"
            else "retained"
            if str(index) in refreshed
            else "continued"
            if str(index) in inherited
            else "selected"
        )
        for result in device["results"]:
            key = result["dataset"]
            if key not in xr_tables.COMMANDS and not name_of(key) and key != "vrfs":
                continue
            if result["status"] != "ok":
                missing += 1
            info = {
                "device": device["name"],
                "dataset": key,
                "sha256": result["sha256"],
                "transaction": basis,
            }
            keep(
                "coverage",
                {
                    **info,
                    "status": result["status"],
                    "reason": result["error"],
                    "command": result["command"],
                    "delivery": result.get("delivery"),
                    "count": len(result["rows"]) if result["status"] == "ok" else None,
                },
            )
            if result["status"] != "ok":
                continue
            if key == "bgp_vrf_summary":
                for n, r in enumerate(result["rows"], 1):
                    group = {
                        **info,
                        "row": n,
                        "vrf": r["vrf"],
                        "rd": r["rd"],
                        "state": r["state"],
                        "local_as": r["local_as_number"],
                        "observed_peers": len(r["bgp_neighbor"]),
                        **scope(r["vrf"]),
                    }
                    keep("groups", group)
            if not xr_tables.is_route(device["platform"], key):
                continue
            positions = set(result["backup_rows"])
            for n, r in enumerate(result["rows"], 1):
                role = (
                    "backup"
                    if n in positions
                    else "connected"
                    if r["protocol"] == "C"
                    else "local"
                    if r["protocol"] == "L"
                    else "ordinary"
                )
                row = {
                    **info,
                    "row": n,
                    "vrf": r["vrf"] or None,
                    **scope(r["vrf"]),
                    "prefix": r["network"] + "/" + r["prefix_length"],
                    "protocol": r["protocol"],
                    "role": role,
                    "next_hop": r["next_hop"] if r["type"] == "via" else None,
                    "interface": r["interface"] or None,
                }
                flags[role] += 1
                keep("routes", row)
                if row["next_hop"]:
                    encounter(
                        row,
                        row["next_hop"],
                        VIA_PREFIX + r["vrf"] if r["vrf"] else "route_next_hop",
                    )
        for record in _neighbors(device, scope):
            row = {**record, "transaction": basis}
            keep("neighbors", row)
            if "association" in row:
                flags[row["association"]] += 1
            if row["vrf"]:
                encounter(row, row["peer"], row["protocol"].lower() + "." + row["vrf"])
    return {
        "snapshot": snapshot["id"],
        "counts": {key: totals[key] for key in TABLES},
        "outcomes": dict(flags),
        "limited": sorted(clipped),
        "gaps": missing,
        "incomplete": bool(
            missing or clipped or inherited or snapshot["source"] == "recovery"
        ),
        **results,
    }
