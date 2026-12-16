"""Qualify one reported adjacency chain against its saved reply receipts."""

import re
from collections import defaultdict, deque

from .paths import adjacency
from .refresh import previous, prior_origin


_SHA256 = re.compile(r"[0-9a-f]{64}")
_DIRECT = {"LLDP": "lldp", "CDP": "cdp"}
_UNKNOWN_ORIGIN = {
    "basis": "unknown", "origin_snapshot": None, "origin_snapshot_sha256": None,
}


def _origin(snapshot, index):
    origin = prior_origin(snapshot, index)
    if snapshot.get("provider"):
        basis = "controller"
    elif str(index) in previous(snapshot):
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


def _result_ref(tables, source, dataset, row, sha):
    ref = {"dataset": dataset, "row": row, "sha256": sha, "captured": None}
    if dataset is None:
        return {**ref, "binding": "unsupported_protocol"}
    table = tables.get((source, dataset))
    if table is None or table.get("status") != "ok":
        return {**ref, "binding": "dataset_unavailable"}
    if (type(row) is not int
            or not 1 <= row <= len(table.get("rows", ()))
            or not isinstance(sha, str)
            or not _SHA256.fullmatch(sha)
            or sha != table.get("sha256")):
        return {**ref, "binding": "reference_mismatch"}
    captured = table.get("captured")
    return {
        **ref, "captured": captured,
        "binding": "bound" if captured is not None else "capture_time_missing",
    }


def _direction(hop, observation):
    source = (observation["source"], observation["local_port"])
    target = (observation["target"], observation["remote_port"])
    left = (hop["from"], hop["from_port"])
    right = (hop["to"], hop["to_port"])
    if (source, target) == (left, right):
        return "forward"
    if (source, target) == (right, left):
        return "reverse"
    return None


def _witness(hop, observation, position, origins, tables):
    source = observation["source"]
    origin = origins.get(source, _UNKNOWN_ORIGIN)
    direction = _direction(hop, observation)
    primary = _result_ref(tables, source, _DIRECT.get(observation["protocol"]),
                          observation.get("row"), observation.get("sha256"))
    support = None
    gaps = set()
    if direction is None:
        gaps.add("endpoint_pair_mismatch")
    if primary["binding"] != "bound":
        gaps.add("link_" + primary["binding"])
    if origin["basis"] != "current":
        gaps.add("link_origin_" + origin["basis"])
    if observation.get("match") not in {"management_ip", "exact_name"}:
        gaps.add("unqualified_neighbor_identity")
    port_source = observation.get("local_port_source")
    if port_source in {"summary", "corroborated"}:
        context = observation.get("support") or {}
        # Only the same device's LLDP summary is an eligible local-port witness.
        dataset = (
            "lldp_summary"
            if observation["protocol"] == "LLDP" and context.get("dataset") == "lldp_summary"
            else None
        )
        support = _result_ref(tables, source, dataset, context.get("row"), context.get("sha256"))
        if support["binding"] != "bound":
            gaps.add("local_port_" + support["binding"])
    elif port_source not in {None, "detail"}:
        gaps.add("unqualified_local_port")
    return {
        "observation": position,
        "source": source,
        "direction": direction,
        "protocol": observation["protocol"],
        "local_port_source": port_source,
        **origin,
        "receipt": primary,
        "local_port_receipt": support,
        "qualifies": not gaps,
        "evidence_gaps": sorted(gaps),
    }


def explain_neighbor_evidence(snapshot, source, target, *, one_sided=False):
    """Qualify the legacy-selected chain, without selecting a different path.

    The caller verifies the original snapshot and, if supplied, its external
    digest. This view does not independently access or verify earlier runs.
    """
    traced = adjacency(snapshot, source, target, one_sided=one_sided)
    chosen = [link for hop in traced["hops"] for link in hop["observations"]]
    chosen_ids = {id(link) for link in chosen}
    indexes = defaultdict(deque)
    if chosen_ids:
        for pos, link in enumerate(snapshot["links"], 1):
            # The legacy projection passes through each link dictionary.
            # Sealed positions distinguish identical rows in the answer.
            if id(link) in chosen_ids:
                indexes[id(link)].append(pos)
    sources = {link["source"] for link in chosen}
    origins, tables = {}, {}
    for i, device in enumerate(snapshot["devices"]):
        name = device["name"]
        if name not in sources:
            continue
        origins[name] = _origin(snapshot, i)
        for result in device["results"]:
            if result["dataset"] in {"lldp", "cdp", "lldp_summary"}:
                tables[name, result["dataset"]] = result

    hops, gaps, all_origins = [], set(), set()
    if not traced["hops"]:
        gaps.add("no_link_observations" if source == target else "no_observed_chain")
    for hop in traced["hops"]:
        witnesses = [
            _witness(hop, link, indexes[id(link)].popleft(), origins, tables)
            for link in hop["observations"]
        ]
        eligible = [w for w in witnesses if w["qualifies"]]
        directions = {w["direction"] for w in eligible}
        observed_directions = {w["direction"] for w in witnesses}
        observed_origins = {
            (w["origin_snapshot"], w["origin_snapshot_sha256"])
            for w in witnesses if w["origin_snapshot"] is not None
        }
        all_origins.update(observed_origins)
        hop_gaps = set()
        if directions != {"forward", "reverse"}:
            hop_gaps.add("reciprocal_current_receipts_missing")
            if not {"forward", "reverse"} <= observed_directions:
                hop_gaps.add("one_sided_observations")
            for witness in witnesses:
                hop_gaps.update(witness["evidence_gaps"])
            if len(observed_origins) > 1:
                hop_gaps.add("mixed_origins")
        gaps.update(hop_gaps)
        hops.append({
            **hop, "witnesses": witnesses,
            "evidence_status": "withheld" if hop_gaps else "recorded_adjacency",
            "evidence_gaps": sorted(hop_gaps),
        })
    if gaps and len(all_origins) > 1:
        gaps.add("mixed_origins")
    return {
        **traced, "chain_status": traced["status"], "hops": hops,
        "snapshot_source": snapshot.get("source"),
        "status": "inconclusive" if gaps else "recorded_adjacency",
        "evidence_gaps": sorted(gaps),
        "receipt_scope": (
            "Qualifies one selected chain of exact port pairs. Current means assigned to this "
            "saved run; import time is not observation time on the device. Controller, earlier "
            "and recovered evidence does not qualify as a current device report. No physical "
            "link, synchronized network state, VLAN continuity, forwarding or delivery is proved."
        ),
    }
