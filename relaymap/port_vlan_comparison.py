"""Compare the same exact saved port/VLAN evidence in two verified runs."""

import re

from .coverage_comparison import _boundary, _continuity, _device_index
from .port_vlan_review import explain_saved_port_vlan
from .stp_port_review import stp_query


_DIRECT_METHODS = {"files", "toolkit", "ssh", "network"}
_DEVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", re.ASCII)
_FIELDS = ("port_status", "port_status_vlan_field", "mode", "vlan_membership", "stp_role", "stp_state")
_SOURCES = (
    ("port_status_evidence", "ports", "recorded_port_status"),
    ("switchport_evidence", "switchports", "recorded_switchport_membership"),
    ("stp_evidence", None, "recorded_stp_port_fields"),
)
_SCOPE = (
    "This compares only supported saved fields for one exact local port and one explicit VLAN. "
    "Listed/unlisted is an audited membership projection, separate from printed status and spanning-tree "
    "role/state. Before/after are caller-selected sides, not established collection order or simultaneity. "
    "Matching reported serial sets and declared bindings do not attest physical identity. The comparison "
    "does not establish a cause, recovery, active spanning tree, topology, forwarding, drop, reachability, "
    "or service delivery."
)


def _absent(snapshot, selection):
    return {
        "schema": 1, "kind": "saved_port_vlan_evidence", **selection,
        "snapshot": snapshot["id"], "snapshot_source": snapshot.get("source"),
        "platform": None, "basis": "unavailable", "origin_snapshot": None,
        "origin_snapshot_sha256": None, "status": "inconclusive",
        "reason": "exact_device_not_in_saved_snapshot", "label_basis": None,
        "port_status_evidence": None, "switchport_evidence": None, "stp_evidence": None,
        "printed_fields": None, "evidence_gaps": [],
    }


def _side(root, snapshot, located, selection):
    if located is None:
        return _absent(snapshot, selection)
    return explain_saved_port_vlan(
        root, snapshot, selection["device"], selection["port"], selection["switchport"],
        selection["vlan"], dataset=selection["stp_dataset"],
    )


def _side_gap(side, snapshot, located, selection):
    if side["status"] != "recorded_local_port_vlan_fields":
        return side["reason"] or "selected_saved_fields_unqualified"
    if (located is None or side["snapshot"] != snapshot["id"]
            or side["snapshot_source"] != snapshot.get("source")
            or side["platform"] != located[1].get("platform")
            or any(side[field] != value for field, value in selection.items())):
        return "selected_saved_field_echo_mismatch"
    if side["basis"] != "current" or side["origin_snapshot"] != snapshot["id"]:
        return "selected_saved_fields_not_current"
    if not isinstance(side["printed_fields"], dict) or set(side["printed_fields"]) != set(_FIELDS):
        return "selected_saved_field_shape_mismatch"
    for name, dataset, required_status in _SOURCES:
        source = side[name]
        receipt = source.get("receipt") if source is not None else None
        if (not receipt or source["status"] != required_status
                or source["snapshot"] != snapshot["id"] or source["basis"] != "current"
                or source["origin_snapshot"] != snapshot["id"] or source["device"] != selection["device"]
                or source["platform"] != side["platform"]
                or receipt["dataset"] != (dataset or selection["stp_dataset"])
                or receipt["device_number"] != located[0] + 1):
            return "selected_saved_source_binding_mismatch"
    return None


def _availability(source):
    if source is None:
        return {"status": "not_evaluated", "basis": None, "reason": None}
    return {field: source[field] for field in ("status", "basis", "reason")}


def compare_saved_port_vlan(before_root, before_snapshot, after_root, after_snapshot, *,
                            device, port, switchport, vlan, dataset):
    """Read two previously verified local roots, never comparable by name alone."""
    if not isinstance(device, str) or not _DEVICE.fullmatch(device) or device.endswith("."):
        raise ValueError("choose one literal inventory device name")
    port, vlan, dataset = stp_query(port, vlan, dataset)
    stp_query(switchport, vlan, dataset)
    selection = {"device": device, "port": port, "switchport": switchport, "vlan": vlan, "stp_dataset": dataset}
    left = _device_index(before_snapshot).get(device)
    right = _device_index(after_snapshot).get(device)
    before = _side(before_root, before_snapshot, left, selection)
    after = _side(after_root, after_snapshot, right, selection)

    boundary = _boundary(before_snapshot, after_snapshot)
    if boundary is None and any(snapshot.get("controller") for snapshot in (before_snapshot, after_snapshot)):
        boundary = "requires_direct_schema3_both_runs"
    continuity = _continuity(before_snapshot, after_snapshot, left, right, boundary)
    qualification = continuity["reason"]
    if continuity["status"] == "reported_identity_matches":
        method = before_snapshot.get("source")
        if method not in _DIRECT_METHODS or method != after_snapshot.get("source"):
            qualification = "acquisition_method_changed_or_unpaired"
    if qualification is None and before["label_basis"] != after["label_basis"]:
        qualification = "exact_local_label_basis_changed"

    gaps = []
    if qualification:
        gaps.append({"side": "comparison", "reason": qualification})
    for label, side, snapshot, located in (("before", before, before_snapshot, left),
                                            ("after", after, after_snapshot, right)):
        reason = _side_gap(side, snapshot, located, selection)
        if reason:
            gaps.append({"side": label, "reason": reason})
    availability = [{"source": name, "before": _availability(before[name]), "after": _availability(after[name])}
                    for name, _, _ in _SOURCES]
    fields = []
    if not gaps:
        for field in _FIELDS:
            a = before["printed_fields"][field]
            b = after["printed_fields"][field]
            fields.append({
                "field": field, "before": a, "after": b,
                "basis": "selected_vlan_membership_projection" if field == "vlan_membership" else "printed_token",
                "relation": "same_recorded_value" if a == b else "different_recorded_value",
            })
    return {
        "schema": 1, "kind": "saved_port_vlan_comparison",
        "status": "inconclusive" if gaps else "recorded_field_comparison",
        "reason": gaps[0]["reason"] if gaps else None,
        "selection": selection, "continuity": continuity, "before": before, "after": after,
        "availability": availability, "fields": fields, "changed_fields": [
            row["field"] for row in fields if row["relation"] == "different_recorded_value"
        ],
        "evidence_gaps": gaps, "statement_scope": _SCOPE,
    }
