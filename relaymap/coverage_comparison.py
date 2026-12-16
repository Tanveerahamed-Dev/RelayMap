"""Compare availability for one closed set of reviewed saved evidence inputs."""

from collections import Counter
import re

from .accounts import assignment
from .coverage_census import _review, explain_coverage_census
from .facts import identity
from .refresh import prior_origin

_ROLES = {
    "endpoint": ("address_resolution", "learned_forwarding"),
    "ipv4-rib": ("interface_context", "ipv4_rib"),
}
_CURRENT = {"current_nonempty", "current_empty"}
_SERIAL_INPUTS = {"version", "inventory", "system"}
_SHA256 = re.compile(r"[0-9a-f]{64}")
_READ_STATES = {"sent", "offline"}
_STATEMENT = (
    "The same closed reviewed device/feature/scope requirements are counted in both saved runs. "
    "An availability transition describes saved evidence only. Attribution requires matching "
    "current reported serial sets and exact comparable collection bindings. Matching serials "
    "are not physical identity attestation. No device, interface, endpoint, routing, service, "
    "time ordering, causality, or delivery change is inferred."
)


def _key(row):
    return row["device"], row["goal"], row["scope"]


def _validate_census(census, snapshot, requirements, digest):
    expected = [_key(req) for req in requirements]
    requirements_seen = census["requirements"]
    counts = census["counts"]
    if (census["snapshot"] != snapshot["id"] or census["requirements_sha256"] != digest
            or [_key(row) for row in requirements_seen] != expected
            or counts["requirements"] != len(expected) or counts["required_inputs"] != 2 * len(expected)):
        raise ValueError("saved census did not preserve the reviewed requirement denominator")
    states = Counter(slot["state"] for row in requirements_seen for slot in row["inputs"])
    covered = sum(states[state] for state in _CURRENT)
    if (states != counts["by_state"] or covered != counts["covered_inputs"]
            or counts["unresolved_inputs"] != counts["required_inputs"] - covered):
        raise ValueError("saved census evidence counts do not match the reviewed positions")
    for row in requirements_seen:
        if tuple(slot["role"] for slot in row["inputs"]) != _ROLES[row["goal"]]:
            raise ValueError("saved census did not preserve unique native input roles")


def _site(snapshot):
    job = snapshot.get("site_job")
    # Job hashes and batch IDs intentionally differ across collections. The
    # stable part of the replayed assignment is the exact site and method.
    return (job["format"], job["site"], job["method"]) if job is not None else None


def _boundary(before, after):
    if before["id"] == after["id"]:
        return "same_snapshot_id"
    if any(run.get("schema") != 3 or run.get("provider") for run in (before, after)):
        return "requires_direct_schema3_both_runs"
    if _site(before) != _site(after):
        return "site_assignment_changed_or_unpaired"
    return None


def _sha(value):
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def _serials(snapshot, located):
    index, record = located
    if snapshot.get("source") == "recovery" or prior_origin(snapshot, index) is not None:
        return set(), [], "earlier_or_recovered_identity"
    serials = set()
    receipts = []
    for number, table in enumerate(record["results"], 1):
        if (table["dataset"] not in _SERIAL_INPUTS or table["status"] != "ok"
                or not _sha(table.get("sha256")) or not table.get("captured")
                or table.get("delivery") not in _READ_STATES or table.get("phase") != "parsed"):
            continue
        # Reuse the existing normalized identity rules, but only with the one
        # verified result giving these values. Do not disclose serial values
        # or cite a different identity result that did not supply a serial.
        observed = identity({**record, "results": [table]})["serials"]
        if observed:
            serials.update(observed)
            receipts.append({
                "dataset": table["dataset"], "result_number": number, "sha256": table["sha256"],
                "captured": table["captured"], "origin_snapshot": snapshot["id"], "basis": "current",
                "delivery": table["delivery"],
            })
    return serials, receipts, None if serials else "current_serial_identity_missing"


def _binding(record):
    return (record.get("host"), record.get("port"), record.get("platform"), record.get("transport", "ssh"))


def _continuity(before, after, left, right, boundary):
    view = {"status": "unconfirmed", "reason": None, "before_serial_count": None, "after_serial_count": None,
            "before_receipts": [], "after_receipts": []}
    if boundary:
        return {**view, "reason": boundary}
    if left is None or right is None:
        return {**view, "reason": "device_not_present_in_both_runs"}
    first, second = left[1], right[1]
    if _binding(first) != _binding(second):
        return {**view, "status": "conflict", "reason": "device_binding_changed"}
    if assignment(first) != assignment(second):
        return {**view, "status": "conflict", "reason": "account_assignment_changed"}
    a, a_receipts, a_gap = _serials(before, left)
    b, b_receipts, b_gap = _serials(after, right)
    view.update(before_serial_count=len(a) if a_gap is None else None,
                after_serial_count=len(b) if b_gap is None else None,
                before_receipts=a_receipts, after_receipts=b_receipts)
    if a_gap or b_gap:
        early = "earlier_or_recovered_identity" in (a_gap, b_gap)
        return {**view, "reason": "earlier_or_recovered_identity" if early else "current_serial_identity_missing"}
    if a != b:
        return {**view, "status": "conflict", "reason": "serial_set_changed"}
    return {**view, "status": "reported_identity_matches", "reason": None}


def _receipt_value(slot, field):
    return (slot.get("receipt") or {}).get(field)


def _combine_slot(a, b, continuity):
    a_current, b_current = a["state"] in _CURRENT, b["state"] in _CURRENT
    direction = (
        "current_in_both" if a_current and b_current else
        "current_only_before" if a_current else
        "current_only_after" if b_current else "current_in_neither"
    )
    left_sha, right_sha = _receipt_value(a, "sha256"), _receipt_value(b, "sha256")
    if not (_sha(left_sha) and _sha(right_sha)):
        digest_relation = "not_available_on_both_sides"
    else:
        digest_relation = "same_recorded_bytes" if left_sha == right_sha else "different_recorded_bytes"
    left_cmd, right_cmd = _receipt_value(a, "command"), _receipt_value(b, "command")
    if continuity["status"] != "reported_identity_matches":
        attribution = {"status": "unattributed", "reason": continuity["reason"]}
    elif a["dataset"] != b["dataset"] or (left_cmd and right_cmd and left_cmd != right_cmd):
        attribution = {"status": "unattributed", "reason": "native_input_binding_changed"}
    else:
        attribution = {
            "status": {
                "current_in_both": "covered_input_recorded_on_both",
                "current_only_before": "covered_input_no_longer_recorded",
                "current_only_after": "covered_input_now_recorded",
                "current_in_neither": "covered_input_recorded_on_neither",
            }[direction],
            "reason": None,
        }
    return {
        "role": a["role"], "before": a, "after": b,
        "state_transition": f'{a["state"]}->{b["state"]}',
        "availability_transition": direction,
        "recorded_disposition_changed": any(a[field] != b[field]
                                            for field in ("dataset", "state", "reason", "coverage", "plan")),
        "response_digest_relation": digest_relation, "attribution": attribution,
    }


def _gate_index(gates):
    indexed = {}
    for gate in gates:
        key = gate["kind"], gate["dataset"], tuple(sorted(gate["targets"]))
        if key in indexed:
            raise ValueError("duplicate saved census prerequisite position")
        indexed[key] = gate
    return indexed


def _combine_gates(left, right):
    a, b = _gate_index(left), _gate_index(right)
    deltas = []
    for key in sorted(a.keys() | b.keys()):
        kind, dataset, targets = key
        before, after = a.get(key), b.get(key)
        old_state = before["state"] if before else "not_declared"
        new_state = after["state"] if after else "not_declared"
        deltas.append({
            "kind": kind, "dataset": dataset, "targets": list(targets),
            "before": before, "after": after, "before_state": old_state, "after_state": new_state,
            "state_transition": f"{old_state}->{new_state}",
            "recorded_disposition_changed": (old_state, (before or {}).get("reason")) != (
                new_state, (after or {}).get("reason")),
        })
    return deltas


def _run_summary(census):
    return {key: census[key] for key in ("snapshot", "snapshot_source", "collection_scope_sha256", "status", "counts")}


def _device_index(snapshot):
    devices = snapshot["devices"]
    out = {d["name"]: (i, d) for i, d in enumerate(devices)}
    if len(out) != len(devices):
        raise ValueError("duplicate device name in verified coverage input")
    return out


def compare_reviewed_coverage(before, after, requirements):
    """Compare equal reviewed denominators in two independently verified runs."""
    reviewed, digest = _review(requirements)
    left, right = (explain_coverage_census(run, reviewed) for run in (before, after))
    _validate_census(left, before, reviewed, digest)
    _validate_census(right, after, reviewed, digest)
    boundary = _boundary(before, after)
    left_devices, right_devices = _device_index(before), _device_index(after)
    evidence_rows, identity_by_name = [], {}
    statistics = {
        "requirements": len(reviewed), "required_inputs": 2 * len(reviewed),
        "covered_inputs_delta": right["counts"]["covered_inputs"] - left["counts"]["covered_inputs"],
        "prerequisite_positions": 0,
    }
    transitions, availability, attribution, gates = Counter(), Counter(), Counter(), Counter()
    for required, a, b in zip(reviewed, left["requirements"], right["requirements"], strict=True):
        name = required["device"]
        if name not in identity_by_name:
            identity_by_name[name] = _continuity(before, after, left_devices.get(name), right_devices.get(name), boundary)
        continuity = identity_by_name[name]
        slots = [_combine_slot(first, second, continuity)
                 for first, second in zip(a["inputs"], b["inputs"], strict=True)]
        dependencies = _combine_gates(a["dependencies"], b["dependencies"])
        statistics["prerequisite_positions"] += len(dependencies)
        transitions.update(item["state_transition"] for item in slots)
        availability.update(item["availability_transition"] for item in slots)
        attribution.update(item["attribution"]["status"] for item in slots)
        gates.update(item["state_transition"] for item in dependencies)
        evidence_rows.append({
            **required, "continuity": dict(continuity),
            "before": {key: a[key] for key in ("status", "basis", "evidence_gaps")},
            "after": {key: b[key] for key in ("status", "basis", "evidence_gaps")},
            "inputs": slots, "dependencies": dependencies,
        })
    statistics.update(
        by_input_state_transition=dict(sorted(transitions.items())),
        by_input_availability_transition=dict(sorted(availability.items())),
        by_input_attribution=dict(sorted(attribution.items())),
        by_prerequisite_state_transition=dict(sorted(gates.items())),
    )
    return {
        "schema_version": 1, "kind": "coverage_comparison",
        "status": "inconclusive" if boundary else "recorded_availability_comparison",
        "reason": boundary, "requirements_sha256": digest,
        "before": _run_summary(left), "after": _run_summary(right),
        "counts": statistics, "requirements": evidence_rows, "statement_scope": _STATEMENT,
    }
