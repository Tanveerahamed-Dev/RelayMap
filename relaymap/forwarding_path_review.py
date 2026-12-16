"""Read and rebind selected saved Nexus RIB bodies for FIB-path qualification."""

from .engine import digest
from .forwarding_path_evidence import corroborate_forwarding_path
from .forwarding_owner_review import audit_saved_next_hop_owners
from .inventory import checked_subdir, read_file
from .nxos_fib_audit import audit_nxos_fib
from .nxos_route_audit import audit_nxos_rib


def _raw_route(root, snapshot, index, record, hop):
    proof = hop["route_receipt"]
    if (record["platform"] != "cisco_nxos" or proof["basis"] != "current"
            or proof["binding"] != "bound" or proof["dataset"] != "routes"
            or proof["origin_snapshot"] != snapshot["id"]):
        return {"status": "not_attempted", "reason": "not_current_bound_nxos_route"}
    table = next(item for item in record["results"] if item["dataset"] == "routes")
    raw = checked_subdir(root, "raw")
    body = read_file(raw / f"{index}-routes.bin", snapshot["max_bytes"])
    if digest(body) != table["sha256"] or table["sha256"] != proof["sha256"]:
        raise ValueError("route response changed after verification")
    return audit_nxos_rib(body, table["rows"], indices=(proof["row"],))


def _raw_fib(root, snapshot, index, record, hop):
    proof = hop.get("forwarding_receipt")
    if (not proof or record["platform"] != "cisco_nxos" or proof["basis"] != "current"
            or proof["binding"] != "bound" or proof["dataset"] != "fib"
            or proof["origin_snapshot"] != snapshot["id"]):
        return {"status": "not_attempted", "reason": "not_current_bound_nxos_fib"}
    table = next(item for item in record["results"] if item["dataset"] == "fib")
    raw = checked_subdir(root, "raw")
    body = read_file(raw / f"{index}-fib.bin", snapshot["max_bytes"])
    if digest(body) != table["sha256"] or table["sha256"] != proof["sha256"]:
        raise ValueError("forwarding response changed after verification")
    return audit_nxos_fib(body, table["rows"], table["forwarding_proof"], indices=(proof["row"],))


def _coverage(states):
    if not states:
        return "not_attempted"
    if all(status == "qualified" for status in states):
        return "qualified"
    if "mismatch" in states:
        return "mismatch"
    return "unqualified"


def explain_forwarding_path(root, snapshot, source, destination, *, vrf, selections, max_hops=16):
    """Do not promote a parsed-only RIB/FIB agreement to qualified saved evidence."""
    output = corroborate_forwarding_path(
        snapshot, source, destination, vrf=vrf, selections=selections, max_hops=max_hops,
    )
    output["parsed_status"] = output["status"]
    output["scope"] += (
        " A qualified result additionally reconciles each participating saved Nexus RIB"
        " body and printed path count, the ASCII FIB display and path framing, and required owner witnesses"
        " among the selected current Nexus interface bodies. This is not whole-device or fleet coverage."
    )
    gaps = set(output["evidence_gaps"])
    devices = {record["name"]: (i, record) for i, record in enumerate(snapshot["devices"])}
    states = {name: [] for name in ("rib", "fib")}
    for hop in output["hops"]:
        index, record = devices[hop["device"]]
        hop["parsed_status"] = hop["status"]
        for name, audit in (("rib", _raw_route), ("fib", _raw_fib)):
            detail = audit(root, snapshot, index, record, hop)
            hop[f"raw_{name}_audit"] = detail
            states[name].append(detail["status"])
            if detail["status"] != "qualified":
                gap = f"raw_{name}_" + detail["status"]
                gaps.add(gap)
                hop["status"] = "inconclusive"
                hop["evidence_gaps"] = sorted({*hop["evidence_gaps"], gap})
    for name, captured in states.items():
        output[f"raw_{name}_status"] = _coverage(captured)
    if (not gaps and output["raw_rib_status"] == output["raw_fib_status"] == "qualified"
            and output["parsed_status"] == "parsed_rib_fib_path"):
        branch, = output["route"]["branches"]
        owners = audit_saved_next_hop_owners(root, snapshot, branch["steps"])
    else:
        owners = {"status": "not_attempted", "reason": "saved_rib_or_parsed_path_withheld", "per_hop": [],
                  "evidence_gaps": []}
    output["raw_owner_audit"] = owners
    gaps.update(owners["evidence_gaps"])
    per_hop = {item["hop"]: item for item in owners["per_hop"]}
    qualified = not gaps and owners["status"] == "qualified"
    branches = (output.get("route") or {}).get("branches", ())
    terminals = {i for i, step in enumerate(branches[0]["steps"], 1)
                 if step["terminal"] in {"connected_route", "local_route"}} if len(branches) == 1 else set()
    for hop in output["hops"]:
        position = hop["position"]
        if position in per_hop:
            hop["raw_owner_evidence"] = per_hop[position]
        local_rib = (hop["raw_rib_audit"]["status"] == hop["raw_fib_audit"]["status"] == "qualified"
                     and hop["parsed_status"] == "parsed_rib_fib_hop")
        local_owner = position in terminals or (
            owners["status"] == "qualified" and per_hop.get(position, {}).get("status") == "qualified"
        )
        if local_rib and local_owner:
            hop["status"] = "recorded_rib_fib_hop"
        elif hop["status"] != "inconclusive":
            hop["status"] = "inconclusive"
            hop["evidence_gaps"] = sorted(set(hop["evidence_gaps"])
                                          | set(per_hop.get(hop["position"], {}).get(
                                              "evidence_gaps", owners["evidence_gaps"]))
                                          | {"direction_not_raw_qualified"})
    output["status"] = "recorded_rib_fib_path" if qualified else "inconclusive"
    output["evidence_gaps"] = sorted(gaps)
    return output
