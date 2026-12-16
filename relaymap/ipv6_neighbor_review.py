"""Bind an existing saved IOS IPv6 neighbor table to one exact cache observation."""

from datetime import datetime
import re

from .catalog import command_for
from .engine import digest
from .inventory import checked_subdir, read_file
from .ios_xe_ipv6_neighbor_audit import audit_ios_xe_ipv6_neighbors, neighbor_selector
from .refresh import previous, prior_origin


_DATASET = "ipv6_neighbors"
_SHA = re.compile(r"[0-9a-f]{64}")
_SCOPE = (
    "One literal IPv6 address and interface label from a single supported IOS-profile saved cache. "
    "Current means captured in this saved run, not current network state. "
    "The display does not identify a VRF; the VRF stays unknown. "
    "No owning device, route join, attachment, FIB, policy, reachability or packet delivery is established."
)


def _capture_bound(value):
    try:
        return type(value) is str and datetime.fromisoformat(value).utcoffset() is not None
    except ValueError:
        return False


def explain_saved_ipv6_neighbor(root, snapshot, device, address, *, interface):
    """The caller verifies the run first. Do not choose a VRF or another interface."""
    address, interface = neighbor_selector(address, interface)
    matches = [(i, d) for i, d in enumerate(snapshot["devices"]) if d["name"] == device]
    if len(matches) != 1:
        raise ValueError("choose one exact inventory device name")
    index, record = matches[0]
    prior = prior_origin(snapshot, index)
    provider = bool(snapshot.get("provider") or snapshot.get("controller"))
    basis = ("controller" if provider else
             "recovery" if snapshot.get("source") == "recovery" else
             "retained" if str(index) in previous(snapshot) else
             "continued" if prior else "current")
    result = {
        "schema": 1, "kind": "ipv6_neighbor_evidence",
        "snapshot": snapshot["id"], "snapshot_source": snapshot.get("source"),
        "device": device, "platform": record.get("platform"), "basis": basis,
        "origin_snapshot": prior["id"] if prior else snapshot["id"],
        "origin_snapshot_sha256": prior["sha256"] if prior else None,
        "address": address, "interface": interface, "vrf": None,
        "status": "inconclusive", "reason": None, "receipt": None, "raw_audit": None,
        "statement_scope": _SCOPE,
    }
    if provider or snapshot.get("schema") != 3:
        return {**result, "reason": "requires_direct_schema3"}
    if record.get("platform") != "cisco_ios":
        return {**result, "reason": "unsupported_profile"}
    tables = [(i, row) for i, row in enumerate(record["results"], 1) if row["dataset"] == _DATASET]
    if len(tables) != 1:
        return {**result, "reason": "not_recorded" if not tables else "duplicate_dataset"}
    number, table = tables[0]
    native_status, sha, captured = table.get("status"), table.get("sha256"), table.get("captured")
    delivery = table.get("delivery")
    result["receipt"] = {
        "dataset": _DATASET, "device_number": index + 1, "result_number": number,
        "status": native_status, "reason": table.get("error"), "sha256": sha,
        "captured": captured, "delivery": delivery,
        "rows": len(table["rows"]) if native_status == "ok" else None,
    }
    if native_status != "ok":
        return {**result, "reason": "native_result_not_accepted"}
    if table.get("command") != command_for("cisco_ios", _DATASET) or not _capture_bound(captured) or (
            not isinstance(sha, str) or not _SHA.fullmatch(sha)):
        return {**result, "reason": "native_receipt_unbound"}
    raw = checked_subdir(root, "raw")
    body = read_file(raw / f"{index}-{_DATASET}.bin", snapshot["max_bytes"])
    if digest(body) != sha:
        raise ValueError("IPv6 neighbor response changed after verification")
    audit = audit_ios_xe_ipv6_neighbors(body, table["rows"], address=address, interface=interface)
    result["raw_audit"] = audit
    if basis != "current":
        return {**result, "reason": "earlier_or_recovered"}
    if audit["status"] != "qualified":
        return {**result, "reason": audit["reason"] or "raw_audit_unqualified"}
    return {**result, "status": "recorded_neighbor_observation"}
