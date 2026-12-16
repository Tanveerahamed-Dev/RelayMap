"""Qualify a local endpoint lookup against verified saved CLI response bytes."""

from .endpoint_scope import scoped_candidate
from .engine import digest
from .inventory import checked_subdir, read_file
from .ios_endpoint_audit import audit_arp_mac


def _qualify(scope, detail):
    # Keep the parsed finding available for review, but never publish its
    # candidate or a negative finding as raw-qualified without both witnesses.
    scope["parsed_status"] = scope["status"]
    scope["raw_audit"] = detail
    if detail["status"] == "qualified":
        return scope
    scope["candidate"] = None
    if scope["status"] in {"scoped_candidate", "no_captured_match", "ambiguous"}:
        scope["status"] = "partial" if scope["arp"] else "unknown"
    for key in ("arp", "mac"):
        table = detail.get(key)
        if table and table["status"] != "qualified":
            scope["coverage_gaps"].append({
                "dataset": key,
                "reason": "raw_" + table["status"],
                "audit_reason": table["reason"],
            })
    return scope


def explain_scoped_endpoint(root, snapshot, device, address, vlan):
    """Audit only the two saved results selected by a previously verified run."""
    view = scoped_candidate(snapshot, device, address, vlan)
    view["scope"] += " Raw audit covers only the supported literal IOS table layouts."
    if snapshot.get("provider") or view["basis"] != "current" or view["status"] == "unsupported":
        return _qualify(view, {"status": "not_attempted", "reason": "not_current_ios_cli"})
    if view.get("truncated"):
        return _qualify(view, {"status": "not_attempted", "reason": "witness_limit"})
    covered = {item["dataset"]: item for item in view["coverage"]}
    keys = ("arp", "mac")
    if not all(
        covered[key]["status"] == "ok" and covered[key]["sha256"] and covered[key]["captured"]
        for key in keys
    ):
        return _qualify(view, {"status": "not_attempted", "reason": "missing_verified_reply"})

    index, record = next((i, d) for i, d in enumerate(snapshot["devices"]) if d["name"] == device)
    tables = {result["dataset"]: result for result in record["results"]}
    raw = checked_subdir(root, "raw")
    bodies = []
    for key in keys:
        reply = read_file(raw / f"{index}-{key}.bin", snapshot["max_bytes"])
        if digest(reply) != tables[key]["sha256"]:
            raise ValueError("response changed after verification")
        bodies.append(reply)
    return _qualify(view, audit_arp_mac(
        *bodies, tables["arp"]["rows"], tables["mac"]["rows"],
        arp_indices=tuple(item["row_number"] for item in view["arp"]),
        mac_indices=tuple(item["row_number"] for item in view["mac"]),
    ))
