"""Reconcile exact two-sided detailed LLDP labels on one selected saved edge."""

from .lldp_port_audit import audit_lldp_ports
from .neighbor_evidence import explain_neighbor_evidence
from .saved_display import display_device, display_payload


_SCOPE = (
    "Two literal detailed LLDP port IDs from one selected edge of a saved direct run. "
    "The graph's selected edge is not changed. This view does not use a summary or CDP "
    "in place of a detailed observation. It does not prove device identity, physical "
    "wiring, complete topology, current link health, forwarding, or packet delivery."
)


def explain_saved_lldp_pair(root, snapshot, source, target):
    """Use only an exact one-edge projection and its separately bound detail receipts."""
    result = {"schema": 1, "kind": "saved_lldp_port_pair", "snapshot": snapshot["id"],
              "snapshot_source": snapshot.get("source"), "source": source, "target": target,
              "status": "inconclusive", "reason": None, "edge": None, "selected_hop_count": None,
              "projection_status": None, "inputs": [], "evidence_gaps": [], "statement_scope": _SCOPE}

    def held(reason, *, gaps=()):
        return {**result, "reason": reason, "evidence_gaps": list(gaps)}

    if snapshot.get("schema") != 3 or snapshot.get("provider") or snapshot.get("controller"):
        return held("requires_direct_schema3")
    # Do not substitute even when a different graph route might have two
    # available detailed witnesses.
    projection = explain_neighbor_evidence(snapshot, source, target)
    result["projection_status"] = projection["status"]
    result["selected_hop_count"] = len(projection["hops"])
    if len(projection["hops"]) != 1:
        return held("requires_one_exact_selected_edge", gaps=projection["evidence_gaps"])
    edge = projection["hops"][0]
    result["edge"] = {key: edge[key] for key in ("from", "from_port", "to", "to_port")}
    if edge["from"] != source or edge["to"] != target:
        return held("selected_edge_direction_mismatch")
    if projection["status"] != "recorded_adjacency":
        return held("selected_edge_not_current_and_reciprocal", gaps=projection["evidence_gaps"])
    exact = {d: [] for d in ("forward", "reverse")}
    for witness in edge["witnesses"]:
        if witness["protocol"] == "LLDP" and witness["direction"] in exact:
            exact[witness["direction"]].append(witness)
    if any(len(values) != 1 for values in exact.values()):
        return held("requires_one_detailed_lldp_observation_per_direction")
    unresolved = []
    for direction in ("forward", "reverse"):
        witness = exact[direction][0]
        device = edge["from"] if direction == "forward" else edge["to"]
        local = edge["from_port"] if direction == "forward" else edge["to_port"]
        remote = edge["to_port"] if direction == "forward" else edge["from_port"]
        index, record, origin = display_device(snapshot, device)
        capture = {"direction": direction, **origin, "local_port": local, "remote_port": remote,
                   "observation": witness["observation"], "receipt": witness["receipt"],
                   "table_receipt": None, "status": "inconclusive", "reason": None, "raw_audit": None}
        result["inputs"].append(capture)
        reason = None
        if (witness["source"] != device or not witness["qualifies"]
                or witness["local_port_source"] not in {None, "detail", "corroborated"}):
            reason = "detailed_lldp_witness_not_eligible"
        elif origin["platform"] not in {"cisco_ios", "cisco_nxos"}:
            reason = "unsupported_detail_profile"
        else:
            reference = witness["receipt"]
            receipt, reason, body, rows = display_payload(root, snapshot, index, record, origin["basis"], "lldp")
            capture["table_receipt"] = receipt
            if not reason and any(receipt[k] != reference.get(k) for k in ("dataset", "sha256", "captured")):
                reason = "detail_receipt_echo_mismatch"
            if not reason:
                try:
                    audit = audit_lldp_ports(origin["platform"], body, rows, row_number=reference["row"],
                                             local_port=local, remote_port=remote)
                except ValueError:
                    # The graph can expose a broader inferred label than the
                    # opt-in detail grammar. Keep that case a hold.
                    reason = "unsupported_detail_labels"
                else:
                    capture["raw_audit"] = audit
                    if audit["status"] != "qualified":
                        reason = audit["reason"] or "raw_detail_not_qualified"
        if reason:
            capture["reason"] = reason
            unresolved.append({"direction": direction, "reason": reason})
        else:
            capture["status"] = "recorded_lldp_detail_ports"
    if unresolved:
        return held("not_all_detailed_port_sources_qualified", gaps=unresolved)
    return {**result, "status": "recorded_reciprocal_lldp_detail"}
