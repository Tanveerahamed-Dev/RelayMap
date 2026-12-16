"""Rebind the route and its exact next-hop owner before a diagnostic link."""

from .forwarding_owner_review import audit_saved_next_hop_owners
from .forwarding_path_evidence import _owner_details
from .forwarding_path_review import _raw_route
from .route_evidence import _origin


_SCOPE = (
    "A literal cross-layer link also needs current raw Nexus base-RIB and scoped next-hop owner "
    "receipts, even when a FIB view was not selected. This cross-check is only for the supplied "
    "saved scope. It is not network-wide address uniqueness, physical wiring or packet behavior."
)


def guard_literal_route_links(root, snapshot, routing, correlations):
    """Withhold candidate label links when their routing premise cannot reconcile."""
    candidates = {"forward_path_lldp", "forward_egress_port"}
    gate = {"status": "not_needed", "reasons": [], "route_inputs": [], "owner_bodies_checked": 0,
            "statement_scope": _SCOPE}
    if not any(item["kind"] in candidates and item["status"] == "matched_recorded_observations"
               for item in correlations):
        return correlations, gate

    def hold(reasons):
        output = []
        for item in correlations:
            if item["kind"] in candidates and item["status"] == "matched_recorded_observations":
                item = {**item, "status": "inconclusive", "reason": "source_route_or_owner_not_qualified", "receipts": []}
            output.append(item)
        return output, {**gate, "status": "inconclusive", "reasons": sorted(set(reasons))}

    forward = routing["forward"]
    branch, = forward["branches"]
    steps = branch["steps"]
    for step in steps:
        if not step["terminal"] and (not step["via"] or len(step["owners"]) != 1):
            return hold(["one_exact_next_hop_owner_required"])

    indexed = {record["name"]: (i, record) for i, record in enumerate(snapshot["devices"])}
    reasons = []
    for position, step in enumerate(steps, 1):
        i, record = indexed[step["device"]]
        proof = step["route_receipt"]
        audit = _raw_route(root, snapshot, i, record, {"route_receipt": proof})
        gate["route_inputs"].append({"hop": position, "device": step["device"],
                                     "dataset": proof["dataset"], "row": proof["row"], "sha256": proof["sha256"],
                                     "status": audit["status"], "reason": audit.get("reason")})
        if audit["status"] != "qualified":
            reasons.append(audit.get("reason") or "saved_raw_route_not_qualified")
    if reasons:
        return hold(reasons)

    raw = audit_saved_next_hop_owners(root, snapshot, steps)
    gate["owner_bodies_checked"] = raw["bodies_checked"]
    if raw["status"] != "qualified":
        return hold(raw["evidence_gaps"] or ["saved_raw_owner_not_qualified"])

    # A detailed interface in the same selected scope can contradict a
    # brief primary address even when it names a different address, so
    # matching raw tokens for the target IP alone are not enough.
    devices = {name: record for name, (_, record) in indexed.items()}
    origins = {name: _origin(snapshot, i) for name, (i, _) in indexed.items()}
    tables = {(name, table["dataset"]): table for name, record in devices.items() for table in record["results"]}
    for local, _ in _owner_details(steps, devices, origins, tables):
        reasons.extend(local)
    if reasons:
        return hold(reasons)
    return correlations, {**gate, "status": "qualified"}
