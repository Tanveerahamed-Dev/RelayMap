"""Evidence-aware comparison of two verified snapshots. Retain exact diffs separately."""

import json
from collections import Counter

from . import (
    collection_scope,
    forwarding,
    ios_cdp,
    ios_health,
    ios_ip,
    route_limit_view,
    xr_tables,
)
from .accounts import assignment
from .analysis import _continued_origins, _continued_pair, _state, comparison_boundary
from .facts import identity
from .meraki_shared import shared_pairs
from .refresh import context, retained_names

_CONTINUED_AFTER = "continued_after_evidence"
_CONTINUED_BASELINE = "continued_baseline_evidence"
CONTINUED_COMPARISON_CAVEATS = frozenset({_CONTINUED_AFTER, _CONTINUED_BASELINE})

# Only the time fields listed here can be classified as timer-only drift.
# The standard compare command still shows the exact, unmodified record deltas.
TIMERS = {
    "arp": {"age"},
    "mac": {"age"},
    "version": {"uptime"},
    "bgp": {"up_down"},
    "ospf": {"uptime", "dead_time", "up_time"},
    "lldp": {"age"},
    "routes": {"uptime", "last_time_update"},
    "ipv6_neighbors": {"age"},
}


def _multiset(result, without):
    def encode(row):
        return json.dumps({k: v for k, v in row.items() if k not in without},
                          sort_keys=True, separators=(",", ":"))
    return Counter(encode(row) for row in result["rows"])


def _binding(device):
    if device.get("transport") == "apic":
        return ("apic", device["apic_origin"], device["name"], device["platform"])
    if device.get("transport") == "catalyst":
        return ("catalyst", device["catalyst_origin"], device["name"], device["platform"])
    if device.get("transport")=="manager":
        return ("manager",device.get("manager_origin"),device["name"],device["manager_identity"])
    if device.get("transport")=="meraki":
        return device["organizationId"],device["networkId"],device["name"]
    return device["host"], device["port"], device["platform"], device.get("transport", "ssh")


def _index(snapshot):
    if snapshot.get("provider") == "apic":
        return {("apic", d["name"]): d for d in snapshot["devices"]}
    if snapshot.get("provider") == "catalyst_center":
        return {("catalyst", d["name"]): d for d in snapshot["devices"]}
    if snapshot.get("provider")=="sdwan_manager":
        return {("manager",d["name"]):d for d in snapshot["devices"]}
    return {(("meraki",*_binding(d)) if d.get("transport")=="meraki" else ("device",d["host"])): d
            for d in snapshot["devices"]}


def _version_evidence(record):
    if record["platform"]=="mikrotik_routeros":
        return [(r["dataset"],r["sha256"]) for r in record["results"]
                if r["dataset"] in {"system","inventory","hostname"} and r["status"]=="ok"]
    return [(r["dataset"], r["sha256"]) for r in record["results"]
            if r["dataset"] in {"version", "inventory","devices"} and r["status"] == "ok"]


def _summary(device):
    location = {key: device[key] for key in ("organizationId", "networkId","account","auth_method") if key in device}
    return {**location, "name": device["name"], "host": device["host"], "port": device["port"],
            "platform": device["platform"], "transport": device.get("transport", "ssh"),
            "status": device["status"]}


def _examples(delta, count=4):
    # Do not expand repeated records to compute the sample.
    from itertools import islice
    return [json.loads(row) for row in islice(delta.elements(), count)]


def changes(before, after):
    """Correlate the same declared endpoint. Never infer removals from lost coverage."""
    if boundary := comparison_boundary(before, after):
        return {"before":before["id"],"after":after["id"],**context(after),
                "before_time":before["finished"],"after_time":after["finished"],
                "caveats":[boundary],"inventory":[],"summary":{},"datasets":[]}
    old, new = _index(before), _index(after)
    selection=collection_scope.Difference(before,after)
    summary = Counter()
    inventory, comparisons = [], []
    retained=retained_names(after)
    continued_before, continued_after = _continued_origins(before), _continued_origins(after)
    limited=any(s.get("controller",{}).get("incomplete") for s in (before,after))
    if any(s.get(key, {}).get("incomplete") for s in (before, after) for key in ("manager", "catalyst", "apic")):
        limited=True
    for address in sorted(old.keys() | new.keys()):
        first, second = old.get(address), new.get(address)
        if first is None or second is None:
            inventory.append({"kind": selection.device(first,second) or ("scope_unverified" if limited else
                                       "added_to_inventory" if second else "removed_from_inventory"),
                              "before": _summary(first) if first else None,
                              "after": _summary(second) if second else None})
            continue
        pair = {"before": _summary(first), "after": _summary(second)}
        if _binding(first) != _binding(second):
            inventory.append({"kind": "binding_changed", **pair})
            continue
        if assignment(first)!=assignment(second):
            for item,dev in ((pair["before"],first),(pair["after"],second)):
                item["account"],item["auth_method"]=assignment(dev)
            inventory.append({"kind":"account_assignment_changed",**pair})
            continue
        a, b = identity(first), identity(second)
        if a["serials"] and b["serials"] and set(a["serials"]) != set(b["serials"]):
            inventory.append({"kind": "serial_set_changed", **pair,
                              "before_serials": a["serials"], "after_serials": b["serials"],
                              "before_evidence": _version_evidence(first), "after_evidence": _version_evidence(second)})
            continue
        if first["name"] != second["name"]:
            inventory.append({"kind": "inventory_label_changed", **pair})
        tables_a, tables_b = ({row["dataset"]: row for row in d["results"]} for d in (first, second))
        carried = _continued_pair(continued_before, continued_after, first, second)
        for key in sorted(tables_a.keys() | tables_b.keys()):
            left, right = tables_a.get(key), tables_b.get(key)
            prior, current = _state(left), _state(right)
            result = {"device": second["name"], "previous_name": first["name"], "host": second["host"],
                      "dataset": key, "before": prior, "after": current,
                      "before_sha256": left["sha256"] if left else None,
                      "after_sha256": right["sha256"] if right else None}
            filtered=selection.dataset(first,second,key,left,right)
            if second["name"] in retained:
                result["kind"]="not_refreshed"
            elif carried:
                result.update(kind="continued_evidence", continuation=carried)
            elif filtered:
                result["kind"]=filtered
            elif prior != "ok" or current != "ok":
                if prior == "ok":
                    result["kind"] = "coverage_lost"
                elif current == "ok":
                    result["kind"] = "coverage_gained"
                else:
                    result["kind"] = "unknown"
            else:
                earlier, later = _multiset(left, ()), _multiset(right, ())
                roles = {**xr_tables.role_change(left,right), **forwarding.marker_change(left,right), **ios_ip.role_change(left,right)}
                roles.update(ios_cdp.role_change(left, right))
                roles.update(ios_health.role_change(left, right))
                result.update(roles)
                kind = "unchanged" if earlier == later and not roles else "rows_changed"
                ignore = TIMERS.get(key)
                if "backup_rows" in left:
                    ignore = {"uptime"}
                if second.get("transport")=="manager":
                    ignore={"lastupdated"}
                if ignore and kind == "rows_changed":
                    stable_x, stable_y = _multiset(left, ignore), _multiset(right, ignore)
                    if stable_x == stable_y and not roles:
                        kind = "timers_only"
                    result["non_timer_removed"] = (stable_x - stable_y).total()
                    result["non_timer_added"] = (stable_y - stable_x).total()
                removed, added = earlier - later, later - earlier
                result.update(kind=kind, removed=removed.total(), added=added.total(),
                              old_sample=_examples(removed), new_sample=_examples(added))
            comparisons.append(result)
            summary[result["kind"]] += 1
    for item,left,right,membership_changed in shared_pairs(before,after):
        prior,current=_state(left),_state(right)
        item.update(before=prior,after=current)
        if membership_changed:
            item["kind"]="stack_membership_changed"
        elif prior=="ok" and current=="ok":
            old_rows,new_rows=_multiset(left,()),_multiset(right,())
            removed,added=old_rows-new_rows,new_rows-old_rows
            item.update(kind="rows_changed" if removed or added else "unchanged",
                        removed=removed.total(),added=added.total(),
                        old_sample=_examples(removed),new_sample=_examples(added))
        elif prior=="ok":
            item["kind"]="coverage_lost"
        elif current=="ok":
            item["kind"]="coverage_gained"
        else:
            item["kind"]="unknown"
        comparisons.append(item)
        summary[item["kind"]]+=1
    caveats = []
    if route_limit_view.changed(before,after):
        caveats.append("route_limits_changed")
    if before.get("collection_scope") != after.get("collection_scope"):
        caveats.append("collection_filters_changed")
    if summary["stack_membership_changed"]:
        caveats.append("stack_membership_changed")
    if retained:
        caveats.append("retained_evidence")
    if retained_names(before):
        caveats.append("mixed_baseline")
    if continued_before:
        caveats.append(_CONTINUED_BASELINE)
    if continued_after:
        caveats.append(_CONTINUED_AFTER)
    if any(item["kind"]=="account_assignment_changed" for item in inventory):
        caveats.append("account_assignment_changed")
    if limited:
        caveats.append("incomplete_controller_scope")
    if "recovery" in (before["source"], after["source"]):
        caveats.append("recovered_input")
    if inventory and any(i["kind"] != "inventory_label_changed" for i in inventory):
        caveats.append("inventory_scope_changed")
    if any(summary[k] for k in ("coverage_lost", "coverage_gained", "unknown")):
        caveats.append("partial_comparison")
    return {"before": before["id"], "after": after["id"],**context(after),
            "before_time": before["finished"], "after_time": after["finished"],
            "caveats": caveats, "inventory": inventory, "summary": dict(summary), "datasets": comparisons}
