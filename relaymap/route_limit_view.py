"""Inspection of conditional routing-table reads from verified device records."""

from collections import Counter

from . import route_limits
from .refresh import carried, previous
from .scopes import decision as vrf_decision


def available(snapshot):
    return any(d.get("route_limits") for d in snapshot["devices"])


def _records(snapshot):
    older = carried(snapshot)
    prior = previous(snapshot)
    for i, device in enumerate(snapshot["devices"]):
        if not device.get("route_limits"):
            continue
        profile = device["platform"]
        _, limits = route_limits.prepare(
            profile, device["datasets"], device["route_limits"]
        )
        items = {r["dataset"]: r for r in device["results"]}
        basis = (
            "recovery"
            if snapshot["source"] == "recovery"
            else "retained"
            if str(i) in prior
            else "continued"
            if str(i) in older
            else "selected"
        )
        for rule in limits:
            route = items[rule.target]
            summary = items[rule.summary]
            info = route_limits.assess(profile, rule, summary)
            checked = vrf_decision(profile, rule.target, device["results"])
            if route["phase"] == "dependency":
                state = "withheld"
            elif route["status"] == "ok":
                state = "accepted"
            elif route["delivery"] == "not_sent":
                state = "not_reached"
            else:
                state = "unavailable"
            yield {
                **info,
                "decision": state,
                "reason": route["error"] or info["reason"],
                "count_reason": info["reason"],
                "summary_error": summary["error"],
                "transaction": basis,
                "device": device["name"],
                "platform": profile,
                "summary_delivery": summary["delivery"],
                "delivery": route["delivery"],
                "summary_command": summary["command"],
                "command": route["command"],
                "summary_captured": summary.get("captured"),
                "captured": route.get("captured"),
                "summary_status": summary["status"],
                "route_status": route["status"],
                "sha256": route["sha256"],
                "rows": len(route["rows"]) if route["status"] == "ok" else None,
                "vrf_proof": checked,
            }


def evidence(snapshot, *, include_rows=True):
    if not available(snapshot):
        raise ValueError("select a direct snapshot with route limits")
    rows = list(_records(snapshot))
    decision = Counter(r["decision"] for r in rows)
    reasons = Counter(r["reason"] for r in rows if r["reason"])
    old = sum(r["transaction"] != "selected" for r in rows)
    return {
        "snapshot": snapshot["id"],
        "selected": len(rows),
        "accepted": decision["accepted"],
        "withheld": decision["withheld"],
        "unavailable": decision["unavailable"],
        "not_reached": decision["not_reached"],
        "earlier": old,
        "reasons": dict(reasons),
        "incomplete": bool(old or decision["accepted"] != len(rows)),
        **({"tables": rows} if include_rows else {}),
    }


def for_result(snapshot, device, key):
    if not device.get("route_limits"):
        return None
    return next(
        (
            row
            for row in _records(snapshot)
            if row["device"] == device["name"]
            and key in (row["target"], row["summary"])
        ),
        None,
    )


def changed(before, after):
    def scope(snapshot):
        return {
            d["name"]: d["route_limits"]
            for d in snapshot["devices"]
            if d.get("route_limits")
        }

    first, second = scope(before), scope(after)
    return first != second
