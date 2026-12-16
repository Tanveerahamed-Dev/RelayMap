"""Compare two declared IPv4 directions in one saved routing snapshot."""

import ipaddress
import re

from .route_evidence import explain_route_evidence


_SCOPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")
_TERMINAL = {"connected_route", "local_route"}
_UNKNOWN = (
    "address_ownership", "attachment", "scope_equivalence", "fib", "policy",
    "nat", "service", "reachability", "delivery",
)


def _endpoint(devices, device, address, scope):
    if not isinstance(device, str) or device not in devices:
        raise ValueError("each endpoint needs an exact device name in this snapshot")
    if not isinstance(address, str):
        raise ValueError("each endpoint needs a literal unicast IPv4 address")
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        raise ValueError("each endpoint needs a literal unicast IPv4 address") from None
    if ip.is_unspecified or ip.is_multicast or ip == ipaddress.IPv4Address("255.255.255.255"):
        raise ValueError("each endpoint needs a literal unicast IPv4 address")
    if not isinstance(scope, str) or not (scope == "@unnamed" or _SCOPE.fullmatch(scope)):
        raise ValueError("each endpoint needs an explicit routing scope or @unnamed")
    return {"device": device, "ip": str(ip), "vrf": scope}


def _native(scope):
    # Passing None triggers legacy implicit lone-table selection. Passing an
    # empty label selects the native unnamed table even without named datasets.
    return "" if scope == "@unnamed" else scope


def _direction(snapshot, origin, other, max_hops):
    snapshot_id = snapshot["id"]
    requested = _native(origin["vrf"])
    trace = explain_route_evidence(snapshot, origin["device"], other["ip"], requested,
                                   max_hops=max_hops)
    gaps = set(trace["evidence_gaps"])
    branches = trace["branches"]
    ends = []
    if trace["status"] != "candidate" and not gaps:
        gaps.add("rib_direction_withheld")
    if trace["snapshot"] != snapshot_id:
        gaps.add("direction_snapshot_mismatch")
    if (trace["source"], trace["destination"], trace["vrf_requested"]) != (
        origin["device"], other["ip"], requested,
    ):
        gaps.add("direction_query_mismatch")
    if snapshot.get("provider"):
        gaps.add("not_direct_device_receipts")
    if trace["truncated"]:
        gaps.add("branch_limit")
    if len(branches) != 1:
        gaps.add("single_rib_branch_required")
    for branch in branches:
        if branch["evidence_status"] != "recorded_candidate":
            gaps.update(branch["evidence_gaps"] or ("rib_branch_withheld",))
        steps = branch["steps"]
        if not steps or branch["stop"] not in _TERMINAL:
            gaps.add("terminal_route_not_established")
            continue
        terminal = steps[-1]
        scope = terminal["vrf"]
        ends.append({
            "device": branch["device"], "vrf": "@unnamed" if scope == "" else scope,
            "stop": branch["stop"],
        })
        if branch["device"] != other["device"] or terminal["device"] != other["device"]:
            gaps.add("declared_terminal_device_not_reached")
        if scope != _native(other["vrf"]):
            gaps.add("declared_terminal_scope_not_reached")
        for step in steps:
            if step["vrf"] != requested:
                gaps.add("route_scope_changed_or_unconfirmed")
            receipts = [
                step["route_receipt"],
                *(owner["receipt"] for owner in step["owners"]),
            ]
            if any(r["basis"] != "current" or r["origin_snapshot"] != snapshot_id for r in receipts):
                gaps.add("same_run_receipts_not_established")
            if any(r["binding"] != "bound" for r in receipts):
                gaps.add("row_receipts_not_bound")
    return {
        **trace,
        "declared_start": origin,
        "declared_terminal": other,
        "observed_terminals": ends,
        "pair_status": "inconclusive" if gaps else "recorded_rib_direction",
        "pair_gaps": sorted(gaps),
    }


def explain_route_pair(snapshot, source_device, source_ip, destination_device, destination_ip,
                       *, source_vrf, destination_vrf, max_hops=16):
    """Inspect two independent RIB candidates from one previously verified snapshot.

    Declared endpoints supply routing anchors, not address ownership. Forward
    and return paths need not be reverses, and literal scope agreement is not
    proof of equal routing domains.
    """
    if type(max_hops) is not int or not 1 <= max_hops <= 64:
        raise ValueError("hop limit must be 1 to 64")
    devices = {d["name"] for d in snapshot["devices"]}
    source = _endpoint(devices, source_device, source_ip, source_vrf)
    destination = _endpoint(devices, destination_device, destination_ip, destination_vrf)
    if source == destination:
        raise ValueError("declare two distinct routing endpoints")
    forward = _direction(snapshot, source, destination, max_hops)
    return_path = _direction(snapshot, destination, source, max_hops)
    gaps = [f"{name}_{gap}" for name, view in (("forward", forward), ("return", return_path))
            for gap in view["pair_gaps"]]
    return {
        "snapshot": snapshot["id"],
        "snapshot_source": snapshot.get("source"),
        "status": "inconclusive" if gaps else "recorded_rib_pair",
        "source": source,
        "destination": destination,
        "forward": forward,
        "return": return_path,
        "evidence_gaps": sorted(gaps),
        "unestablished": list(_UNKNOWN),
        "receipt_scope": (
            "Two independent recorded IPv4 RIB directions in one verified saved run. "
            "An explicitly declared terminal device and matching route scope label are not "
            "evidence of endpoint address ownership or equivalent routing domains. Connected "
            "prefixes, current receipt processing or both directions do not prove forwarding, "
            "synchronized state, policy, service reachability or packet delivery."
        ),
    }
