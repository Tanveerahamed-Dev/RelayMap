"""Read-only analysis of replayed records. A collection gap never means zero rows."""

import ipaddress
import json
from collections import Counter

from .routing import prefix, route_table


def _rows(result):
    return Counter(json.dumps(row, sort_keys=True, separators=(",", ":")) for row in result["rows"])


def _state(result):
    if result is None:
        return "not_requested"
    if result["status"] == "ok":
        return "ok"
    return result["error"] if result["error"] not in (None, "ok") else "failed"


def compare(before, after):
    """Compare multisets, retaining duplicates. A changed device binding breaks identity."""
    old = {d["name"]: d for d in before["devices"]}
    new = {d["name"]: d for d in after["devices"]}
    changes, gaps, same = [], [], 0
    for name in sorted(old.keys() | new.keys()):
        left, right = old.get(name), new.get(name)
        if not left or not right:
            gaps.append({"device": name, "reason": "inventory_added" if right else "inventory_removed"})
            continue
        if any(left[k] != right[k] for k in ("host", "port", "platform")):
            gaps.append({"device": name, "reason": "binding_changed"})
            continue
        first, second = [{r["dataset"]: r for r in d["results"]} for d in (left, right)]
        for key in sorted(first.keys() | second.keys()):
            a, b = first.get(key), second.get(key)
            item = {"device": name, "dataset": key}
            if _state(a) != "ok" or _state(b) != "ok":
                gaps.append({**item, "before": _state(a), "after": _state(b)})
                continue
            x, y = _rows(a), _rows(b)
            if x == y:
                same += 1
            else:
                changes.append({**item, "before_sha256": a["sha256"], "after_sha256": b["sha256"],
                                "removed": [json.loads(r) for r in (x - y).elements()],
                                "added": [json.loads(r) for r in (y - x).elements()]})
    return {"before": before["id"], "after": after["id"], "unchanged_datasets": same,
            "changed": changes, "not_comparable": gaps}


def lookup(snapshot, device_name, address, vrf=None):
    """Return every longest matching captured IPv4 route. Do not infer forwarding."""
    try:
        target = ipaddress.IPv4Address(address)
    except ValueError:
        raise ValueError("an IPv4 destination is required") from None
    device = next((d for d in snapshot["devices"] if d["name"] == device_name), None)
    if device is None:
        raise ValueError("unknown device")
    routes = route_table(device)
    result = {"device": device_name, "address": str(target), "snapshot": snapshot["id"]}
    if _state(routes) != "ok":
        return {**result, "status": "unknown", "reason": _state(routes)}
    scopes = {row.get("vrf") for row in routes["rows"]}
    if vrf is None and len(scopes) != 1:
        return {**result, "status": "unknown", "reason": "select_vrf", "choices": sorted(scopes)}
    scope = vrf if vrf is not None else next(iter(scopes))
    result.update(vrf=scope, sha256=routes["sha256"])
    if scope not in scopes:
        return {**result, "status": "unknown", "reason": "vrf_not_captured"}
    best, matches = -1, []
    for row in routes["rows"]:
        if row.get("vrf") != scope:
            continue
        network = prefix(device["platform"], row)
        if target in network and network.prefixlen >= best:
            if network.prefixlen > best:
                best, matches = network.prefixlen, []
            matches.append(row)
    return {**result, "status": "matched" if matches else "no_captured_match",
            "prefix_length": best if matches else None, "rows": matches}


def find(snapshot, term):
    """Search parsed values across the fleet, with provenance for every row."""
    if not term.strip():
        raise ValueError("enter a search term")
    hits, gaps = [], []
    for device in snapshot["devices"]:
        for result in device["results"]:
            key = {"device": device["name"], "dataset": result["dataset"]}
            if result["status"] != "ok":
                gaps.append({**key, "reason": _state(result)})
                continue
            for row in result["rows"]:
                values = [item for value in row.values()
                          for item in (value if isinstance(value, list) else [value])]
                if any(term.casefold() in str(v).casefold() for v in values):
                    hits.append({**key, "sha256": result["sha256"], "row": row})
    return {"snapshot": snapshot["id"], "hits": hits, "coverage_gaps": gaps}
