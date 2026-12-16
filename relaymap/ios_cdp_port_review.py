"""Show two raw detailed IOS CDP port pairs, only with saved management matches."""

from .ios_cdp_port_audit import audit_ios_cdp_ports
from .neighbor_evidence import explain_neighbor_evidence
from .saved_display import display_device, display_payload


_SCOPE = (
    "Two exact original CDP port ID observations on one selected IOS edge. "
    "The explicit management-address match is a mapping to this saved inventory, not a proven "
    "device identity or address owner. Entry addresses and display names cannot substitute. "
    "No actual cable, topology completeness, current state, forwarding, or delivery is proved."
)


def explain_saved_ios_cdp_pair(root, snapshot, source, target):
    result = {"schema": 1, "kind": "saved_ios_cdp_port_pair", "snapshot": snapshot["id"],
              "snapshot_source": snapshot.get("source"), "source": source, "target": target,
              "status": "inconclusive", "reason": None, "edge": None, "selected_hop_count": None,
              "projection_status": None, "inputs": [], "evidence_gaps": [], "statement_scope": _SCOPE}

    def hold(reason, gaps=()):
        return {**result, "reason": reason, "evidence_gaps": list(gaps)}

    if snapshot.get("schema") != 3 or snapshot.get("provider") or snapshot.get("controller"):
        return hold("requires_direct_schema3")
    projection = explain_neighbor_evidence(snapshot, source, target)
    result["projection_status"] = projection["status"]
    result["selected_hop_count"] = len(projection["hops"])
    if len(projection["hops"]) != 1:
        return hold("requires_one_exact_selected_edge", projection["evidence_gaps"])
    edge = projection["hops"][0]
    result["edge"] = {key: edge[key] for key in ("from", "from_port", "to", "to_port")}
    if (edge["from"], edge["to"]) != (source, target):
        return hold("selected_edge_direction_mismatch")
    if projection["status"] != "recorded_adjacency":
        return hold("selected_edge_not_current_and_reciprocal", projection["evidence_gaps"])
    seen = {key: [] for key in ("forward", "reverse")}
    for witness in edge["witnesses"]:
        if witness["protocol"] == "CDP" and witness["direction"] in seen:
            seen[witness["direction"]].append(witness)
    if any(len(items) != 1 for items in seen.values()):
        return hold("requires_one_detailed_cdp_observation_per_direction")

    gaps = []
    for direction in ("forward", "reverse"):
        w = seen[direction][0]
        src, dst = ("from", "to") if direction == "forward" else ("to", "from")
        device, peer = edge[src], edge[dst]
        local, remote = edge[src+"_port"], edge[dst+"_port"]
        i, record, origin = display_device(snapshot, device)
        entry = {"direction": direction, **origin, "local_port": local, "remote_port": remote,
                 "observation": w["observation"], "receipt": w["receipt"], "table_receipt": None,
                 "status": "inconclusive", "reason": None, "raw_audit": None}
        result["inputs"].append(entry)
        problem = None
        pos = w["observation"]
        observed = snapshot["links"][pos - 1] if type(pos) is int and 1 <= pos <= len(snapshot["links"]) else {}
        if (w["source"] != device or not w["qualifies"] or observed.get("match") != "management_ip"
                or any(observed.get(key) != value for key,value in {
                    "source": device, "target": peer, "local_port": local, "remote_port": remote,
                    "protocol": "CDP", "row": w["receipt"]["row"], "sha256": w["receipt"]["sha256"],
                }.items())):
            problem = "exact_explicit_cdp_management_match_required"
        elif origin["platform"] != "cisco_ios":
            problem = "requires_saved_ios_cdp_detail"
        else:
            receipt, problem, body, rows = display_payload(root, snapshot, i, record, origin["basis"], "cdp")
            entry["table_receipt"] = receipt
            if not problem and any(receipt[key] != w["receipt"][key] for key in ("dataset","captured","sha256")):
                problem = "cdp_detail_receipt_echo_mismatch"
            if not problem:
                table = record["results"][receipt["result_number"]-1]
                contexts = table.get("cdp_context")
                if contexts is None:
                    problem = "saved_cdp_address_context_missing"
                else:
                    try:
                        audit = audit_ios_cdp_ports(body, rows, contexts, row_number=w["receipt"]["row"],
                                                   local_port=local, remote_port=remote)
                    except ValueError:
                        problem = "unsupported_cdp_detail_labels"
                    else:
                        entry["raw_audit"] = audit
                        if audit["status"] != "qualified":
                            problem = audit["reason"] or "saved_cdp_detail_unqualified"
        if problem:
            entry["reason"] = problem
            gaps.append({"direction": direction, "reason": problem})
        else:
            entry["status"] = "recorded_ios_cdp_detail_ports"

    if gaps:
        return hold("not_all_cdp_detail_sources_qualified", gaps)
    return {**result, "status": "recorded_reciprocal_ios_cdp_detail"}
