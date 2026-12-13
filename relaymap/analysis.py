"""Read-only analysis of replayed records. A collection gap never means zero rows."""

import ipaddress
import json
import re
from collections import Counter

from . import collection_scope, forwarding, ios_cdp, ios_health, ios_ip, xr_tables
from .accounts import assignment
from .endpoint import _mac
from .meraki_shared import shared_pairs, shared_tables
from .refresh import context, retained_names
from .routing import prefix, select_route_table


def _rows(result):
    return Counter(json.dumps(row, sort_keys=True, separators=(",", ":")) for row in result["rows"])


def _state(result):
    if result is None:
        return "not_requested"
    if result["status"] == "ok":
        return "ok"
    return result["error"] if result["error"] not in (None, "ok") else "failed"


def comparison_boundary(before, after):
    """Keep unrelated site jobs, controller instances and input families apart."""
    if before.get("site_job") != after.get("site_job"):
        return "site_assignment_changed"
    if "apic" in before or "apic" in after:
        from .apic_model import origin as apic_origin
        if apic_origin(before) != apic_origin(after):
            return "controller_source_changed"
        if before["plan_sha256"] != after["plan_sha256"]:
            return "controller_selection_changed"
    if "catalyst" in before or "catalyst" in after:
        def origin(snapshot):
            if "catalyst" not in snapshot:
                return None
            scope = snapshot["scope"]
            return (snapshot.get("original_source", snapshot["source"]),
                    scope["controller"], scope["port"])

        if origin(before) != origin(after):
            return "controller_source_changed"
    return None


def compare(before, after):
    """Compare multisets, retaining duplicates. A changed device binding breaks identity."""
    if boundary := comparison_boundary(before, after):
        return {"before":before["id"],"after":after["id"],"unchanged_datasets":0,**context(after),
                "changed":[],"not_comparable":[{"device":None,"reason":boundary}]}
    old = {d["name"]: d for d in before["devices"]}
    new = {d["name"]: d for d in after["devices"]}
    changes, gaps, same = [], [], 0
    selection=collection_scope.Difference(before,after)
    retained=retained_names(after)
    limited = any(s.get("controller", {}).get("incomplete") for s in (before, after))
    if any(s.get(key, {}).get("incomplete") for s in (before, after) for key in ("manager", "catalyst", "apic")):
        limited=True
    if limited:
        gaps.append({"device": None, "reason": "incomplete_controller_scope"})
    for name in sorted(old.keys() | new.keys()):
        left, right = old.get(name), new.get(name)
        if name in retained:
            gaps.append({"device":name,"reason":"not_refreshed"})
            continue
        if not left or not right:
            cause=selection.device(left,right)
            gaps.append({"device": name, "reason": cause or ("scope_unverified" if limited else
                         "inventory_added" if right else "inventory_removed")})
            continue
        bindings = ("organizationId", "networkId", "platform") if left.get("transport") == "meraki" else (
            "host", "port", "platform")
        if left.get("transport")=="manager":
            bindings=("host","platform","manager_origin","manager_identity")
        if left.get("transport") in ("catalyst", "apic"):
            from .facts import identity
            bindings = (left["transport"] + "_origin", "name", "platform")
            serials = [set(identity(item)["serials"]) for item in (left, right)]
            if all(serials) and serials[0] != serials[1]:
                gaps.append({"device": name, "reason": "serial_set_changed"})
                continue
        if any(left.get(k) != right.get(k) for k in bindings) or left.get("transport","ssh")!=right.get("transport","ssh"):
            gaps.append({"device": name, "reason": "binding_changed"})
            continue
        if assignment(left)!=assignment(right):
            gaps.append({"device":name,"reason":"account_assignment_changed"})
            continue
        first, second = [{r["dataset"]: r for r in d["results"]} for d in (left, right)]
        for key in sorted(first.keys() | second.keys()):
            a, b = first.get(key), second.get(key)
            item = {"device": name, "dataset": key}
            if _state(a) != "ok" or _state(b) != "ok":
                cause=selection.dataset(left,right,key,a,b)
                if cause:
                    item["reason"]=cause
                gaps.append({**item, "before": _state(a), "after": _state(b)})
                continue
            x, y = _rows(a), _rows(b)
            roles = {**xr_tables.role_change(a, b), **forwarding.marker_change(a,b), **ios_ip.role_change(a,b)}
            roles.update(ios_cdp.role_change(a, b))
            roles.update(ios_health.role_change(a, b))
            if x == y and not roles:
                same += 1
            else:
                changes.append({**item, **roles, "before_sha256": a["sha256"], "after_sha256": b["sha256"],
                                "removed": [json.loads(r) for r in (x - y).elements()],
                                "added": [json.loads(r) for r in (y - x).elements()]})
    for item,a,b,membership_changed in shared_pairs(before,after):
        if membership_changed:
            gaps.append({**item,"reason":"stack_membership_changed"})
        elif _state(a)!="ok" or _state(b)!="ok":
            gaps.append({**item,"before":_state(a),"after":_state(b)})
        else:
            x,y=_rows(a),_rows(b)
            if x==y:
                same+=1
            else:
                changes.append({**item,"removed":[json.loads(r) for r in (x-y).elements()],
                                 "added":[json.loads(r) for r in (y-x).elements()]})
    return {"before": before["id"], "after": after["id"], "unchanged_datasets": same,**context(after),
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
    routes, vrf, failure = select_route_table(device,vrf)
    result = {"device": device_name, "address": str(target), "snapshot": snapshot["id"],**context(snapshot)}
    if device_name in retained_names(snapshot):
        result["basis"]="retained"
    if failure:
        return {**result, "status":"unknown", **failure}
    if routes:
        result["dataset"]=routes["dataset"]
    if _state(routes) != "ok":
        return {**result, "status": "unknown", "reason": _state(routes)}
    scopes = {row.get("vrf") for row in routes["rows"]}
    if vrf is None and len(scopes) != 1:
        return {**result, "status": "unknown", "reason": "select_vrf", "choices": sorted(scopes)}
    scope = vrf if vrf is not None else next(iter(scopes))
    result.update(vrf=scope, sha256=routes["sha256"])
    if scope not in scopes:
        return {**result, "status": "unknown", "reason": "vrf_not_captured"}
    best, matches, held = -1, [], []
    backups = set(routes.get("backup_rows", ()))
    for index, row in enumerate(routes["rows"], 1):
        if row.get("vrf") != scope:
            continue
        network = prefix(device["platform"], row)
        if target in network and network.prefixlen >= best:
            if network.prefixlen > best:
                best, matches, held = network.prefixlen, [], []
            if index in backups:
                held.append(index)
            else:
                matches.append(row)
    if held:
        result["backup_rows"] = held
        if not matches:
            return {**result, "status": "unknown", "reason": "backup_only",
                    "prefix_length": best, "rows": []}
    return {**result, "status": "matched" if matches else "no_captured_match",
            "prefix_length": best if matches else None, "rows": matches}


def _matches(term):
    hardware = _mac(term)
    if hardware:
        return lambda v: any(_mac(part) == hardware for part in re.split(r"[^a-fA-F0-9:.-]+", v))
    try:
        ip = ipaddress.ip_address(term)
    except ValueError:
        text = term.casefold()
        return lambda v: text in v.casefold()
    if ip.version == 4:
        return lambda v: term in re.split(r"[^0-9.]+", v)

    def ipv6(value):
        for part in re.split(r"[^a-fA-F0-9:.]+", value):
            if ":" not in part:
                continue
            try:
                if ipaddress.IPv6Address(part) == ip:
                    return True
            except ValueError:
                continue
        return False

    return ipv6


def find(snapshot, term, *, offset=0, limit=None):
    """Report exact address matches and count all hits even when paging the result."""
    if not term.strip():
        raise ValueError("enter a search term")
    if offset < 0 or limit is not None and not 1 <= limit <= 10000:
        raise ValueError("use a nonnegative offset and 1 to 10000 rows")
    matches = _matches(term.strip())
    hits, gaps = [], []
    if snapshot.get("controller", {}).get("incomplete"):
        gaps.append({"device": None, "dataset": None, "reason": "incomplete_controller_scope"})
    total = 0
    def sources():
        for device in snapshot["devices"]:
            for result in device["results"]:
                yield {"device":device["name"],"dataset":result["dataset"]},result
        for scope,result in shared_tables(snapshot):
            yield {"device":None,"dataset":result["dataset"],"shared":scope,"request":result["request"]},result
    def match(value):
        if isinstance(value,dict):
            return any(match(child) for child in value.values())
        if isinstance(value,list):
            return any(match(child) for child in value)
        return value is not None and matches(str(value))
    for key,result in sources():
        if result["status"]!="ok":
            gaps.append({**key,"reason":_state(result)})
            continue
        for n,row in enumerate(result["rows"],1):
            if match(row):
                if total>=offset and (limit is None or len(hits)<limit):
                    hits.append({**key,"sha256":result["sha256"],"row_number":n,"row":row})
                total+=1
    return {"snapshot": snapshot["id"], "hits": hits, "coverage_gaps": gaps, "total": total,**context(snapshot),
            "offset": offset, "next_offset": offset+len(hits) if offset+len(hits) < total else None}
