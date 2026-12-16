"""Bind offline RIB candidates to the rows they use. No packet or session I/O."""

import re

from .paths import route_candidates
from .refresh import previous, prior_origin


_SHA256 = re.compile(r"[0-9a-f]{64}")
_TERMINAL = {"connected_route", "local_route"}


def _origin(snapshot, index):
    key = str(index)
    origin = prior_origin(snapshot, index)
    if key in previous(snapshot):
        basis = "retained"
    elif origin is not None:
        basis = "continued"
    elif snapshot.get("source") == "recovery":
        basis = "recovery"
    else:
        basis = "current"
    return {
        "basis": basis,
        "origin_snapshot": origin["id"] if origin else snapshot["id"],
        "origin_snapshot_sha256": origin["sha256"] if origin else None,
    }


def _receipt(origin_by_device, results, ref):
    device, dataset, row, sha = (ref[k] for k in ("device", "dataset", "row", "sha256"))
    table = results.get((device, dataset))
    origin = origin_by_device.get(
        device, {"basis": "unknown", "origin_snapshot": None, "origin_snapshot_sha256": None}
    )
    receipt = {
        "device": device,
        "dataset": dataset,
        "row": row,
        "sha256": sha,
        "captured": None,
        **origin,
    }
    if table is None or table.get("status") != "ok":
        return {**receipt, "binding": "dataset_unavailable"}
    if (
        type(row) is not int
        or not 1 <= row <= len(table.get("rows", ()))
        or not isinstance(sha, str)
        or not _SHA256.fullmatch(sha)
        or table.get("sha256") != sha
    ):
        return {**receipt, "binding": "reference_mismatch"}
    captured = table.get("captured")
    return {
        **receipt,
        "captured": captured,
        "binding": "bound" if captured is not None else "capture_time_missing",
    }


def _participating_gap(reasons, role, witness):
    if witness["binding"] != "bound":
        reasons.add(role + "_" + witness["binding"])
    if witness["basis"] != "current":
        reasons.add(role + "_origin_" + witness["basis"])


def explain_route_evidence(snapshot, source, destination, vrf=None, *, max_hops=16):
    """Inspect the original RIB result without changing its hypotheses or order.

    The caller must verify the saved snapshot. Current means this recorded run,
    not current network state or a synchronized set of observations.
    """
    traced = route_candidates(snapshot, source, destination, vrf, max_hops=max_hops)
    origin_by_device = {
        device["name"]: _origin(snapshot, i)
        for i, device in enumerate(snapshot["devices"])
    }
    results = {
        (device["name"], result["dataset"]): result
        for device in snapshot["devices"]
        for result in device["results"]
    }
    output = []
    top_gaps = set()
    if traced["truncated"]:
        top_gaps.add("branch_limit")
    if not traced["branches"]:
        top_gaps.add("no_recorded_branch")
    for branch in traced["branches"]:
        reasons = set()
        if branch["stop"] not in _TERMINAL:
            reasons.add(branch["stop"])
        if not branch["steps"]:
            reasons.add("no_route_row")
        steps = []
        for step in branch["steps"]:
            route = _receipt(origin_by_device, results, step)
            _participating_gap(reasons, "route", route)
            owners = []
            for owner in step["owners"]:
                witness = _receipt(origin_by_device, results, owner)
                _participating_gap(reasons, "owner", witness)
                owners.append({**owner, "receipt": witness})
            view = {**step, "route_receipt": route, "owners": owners}
            if "owners_in_other_scopes" in step:
                # These witnesses explain why a candidate was not used. Their
                # age does not certify or disqualify the selected branch.
                view["owners_in_other_scopes"] = [
                    {**owner, "receipt": _receipt(origin_by_device, results, owner)}
                    for owner in step["owners_in_other_scopes"]
                ]
            steps.append(view)
        top_gaps.update(reasons)
        output.append({
            **branch,
            "steps": steps,
            "evidence_status": "withheld" if reasons else "recorded_candidate",
            "evidence_gaps": sorted(reasons),
        })
    if len(output) > 1:
        top_gaps.add("multiple_rib_candidates")
    return {
        **traced,
        "branches": output,
        "snapshot_source": snapshot.get("source"),
        "vrf_requested": vrf,
        "status": "inconclusive" if top_gaps else "candidate",
        "evidence_gaps": sorted(top_gaps),
        "receipt_scope": (
            "One-based rows in verified saved results. Current means assigned to this run; "
            "an import time is not an observation time on the device. Origin fields identify "
            "recorded lineage, not an independently rechecked parent. Exact routing-instance "
            "labels do not establish a shared scope between devices. No FIB, policy, path "
            "selection or packet delivery is proved."
        ),
    }
