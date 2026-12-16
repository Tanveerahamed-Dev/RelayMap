"""Summarize only capabilities witnessed in explicitly supplied saved runs."""

from collections import Counter
import hashlib
import re

from .catalog import COMMANDS, command_for, profile_commands
from .engine import encode
from .inventory import version_command
from .pages import PagedRows
from .refresh import previous, prior_origin


MAX_INPUTS = 24
MAX_CELLS = 1024
SAMPLE_FIELDS = 32
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,63}")
_ID = re.compile(r"[0-9a-f]{32}")
_SHA = re.compile(r"[0-9a-f]{64}")
_DIRECT = {"files", "toolkit", "ssh", "network", "recovery"}
_RANK = {
    "current_nonempty": 0, "projection_nonempty": 0, "current_empty": 1, "projection_empty": 1,
    "retained": 2, "continued": 3, "recovery": 4, "failed": 5, "missing": 6, "skipped": 7,
    "receipt_unbound": 8, "unsupported": 9,
}
_SCOPE = (
    "Counts describe stored result positions in the supplied snapshots, not a device census "
    "or independent live measurements. Catalog declaration is not evidence that any release "
    "or parser was exercised. Current means recorded in that saved run; import time is local. "
    "An accepted empty display is not network-wide absence. Controller projections, historical "
    "and recovery inputs do not certify a current direct capture, parser parity or forwarding."
)


def _fingerprint(snapshot):
    # encode serializes already-verified manifests and inline rows. It does
    # not read the page payloads or the raw files.
    return hashlib.sha256(encode(snapshot)).hexdigest()


def _inputs(snapshots):
    if type(snapshots) is not dict or not 1 <= len(snapshots) <= MAX_INPUTS:
        raise ValueError("supply 1 to 24 explicitly named verified snapshots")
    names = set()
    by_id = {}
    for label, snapshot in snapshots.items():
        if not isinstance(label, str) or not _LABEL.fullmatch(label) or label.strip() != label:
            raise ValueError("invalid capability input label")
        folded = label.casefold()
        if folded in names:
            raise ValueError("duplicate capability input label")
        names.add(folded)
        ident = snapshot.get("id") if isinstance(snapshot, dict) else None
        if not isinstance(ident, str) or not _ID.fullmatch(ident):
            raise ValueError("a verified snapshot identity is required")
        if ident not in by_id:
            by_id[ident] = {"snapshot": snapshot, "labels": [label], "fingerprint": None}
            continue
        prior = by_id[ident]
        if snapshot is not prior["snapshot"]:
            if prior["fingerprint"] is None:
                prior["fingerprint"] = _fingerprint(prior["snapshot"])
            if _fingerprint(snapshot) != prior["fingerprint"]:
                raise ValueError("same snapshot identity has different verified manifests")
        prior["labels"].append(label)
    return [by_id[ident] for ident in sorted(by_id)]


def _source_kind(snapshot):
    if snapshot.get("provider"):
        return "controller"
    if snapshot.get("schema") == 3 and snapshot.get("source") in _DIRECT:
        return "direct"
    return "unsupported"


def _cell(profile, dataset, mode, catalog):
    return {
        "profile": profile, "dataset": dataset, "catalog_state": catalog, "mode": mode,
        "selection_count": 0, "counts": Counter(), "shapes": Counter(),
        "evidence": None, "_rank": None,
    }


def _availability(profile, dataset, controller):
    if controller:
        return "controller_projection", None
    if profile == "auto":
        return "unresolved_profile", version_command() if dataset == "version" else None
    if profile not in COMMANDS:
        return "not_declared", None
    if dataset in profile_commands(profile):
        return "declared", command_for(profile, dataset)
    try:
        # The command value is used only to bind an existing saved receipt.
        # A review selector such as routes.BLUE is not a catalog default.
        return "explicit_scope_selection", command_for(profile, dataset)
    except (KeyError, ValueError):
        return "not_declared", None


def _basis(snapshot, index):
    origin = prior_origin(snapshot, index)
    if snapshot.get("source") == "recovery":
        kind = "recovery"
    elif str(index) in previous(snapshot):
        kind = "retained"
    elif origin:
        kind = "continued"
    else:
        kind = "current"
    return kind, origin


def _row_shape(rows):
    if isinstance(rows, PagedRows):
        return "verified_paged", len(rows)
    if isinstance(rows, list):
        return "inline", len(rows)
    return "unsupported_shape", None


def _state(result, selected, basis, shape, size, controller):
    if basis != "current":
        return basis
    status = result.get("status")
    if status == "skipped":
        return "skipped"
    if status != "ok":
        return "missing" if result.get("error") == "missing_capture" else "failed"
    sha = result.get("sha256")
    if shape == "unsupported_shape":
        return "unsupported"
    if controller:
        return "projection_nonempty" if size else "projection_empty"
    if not selected:
        return "unsupported"
    if not isinstance(sha, str) or not _SHA.fullmatch(sha) or not result.get("captured"):
        return "receipt_unbound"
    return "current_nonempty" if size else "current_empty"


def _receipt(snapshot, result, device_index, table_index, state, basis, origin, shape, size, controller, transport):
    sha = result.get("sha256")
    if not isinstance(sha, str) or not _SHA.fullmatch(sha):
        return None
    accepted = result.get("status") == "ok"
    fields = None
    field_count = None
    if shape == "inline" and size and accepted and isinstance(result["rows"][0], dict):
        names = sorted(result["rows"][0])
        fields, field_count = names[:SAMPLE_FIELDS], len(names)
    return {
        "snapshot": snapshot["id"], "origin_snapshot": origin["id"] if origin else snapshot["id"],
        "origin_snapshot_sha256": origin["sha256"] if origin else None,
        "device_number": device_index + 1, "result_number": table_index,
        "row_number": 1 if accepted and size else None,
        "row_count": size if accepted else None, "state": state,
        "sha256": sha, "sha256_kind": (
            result.get("digest_kind") or "controller_response_or_projection"
        ) if controller else "raw_reply",
        "captured": result.get("captured"), "delivery": result.get("delivery"),
        "basis": basis, "declared_transport": transport,
        "shape": shape, "sample_fields": fields, "sample_field_count": field_count,
        "sample_fields_truncated": bool(field_count and field_count > SAMPLE_FIELDS),
    }


def _finish(cell, positive):
    cell.pop("_rank")
    counts = cell["counts"]
    if not counts:
        state = "not_exercised"
    elif any(counts[key] for key in positive):
        state = "recorded"
    elif set(counts) <= {"retained", "continued", "recovery"}:
        state = "earlier_only"
    else:
        state = "no_qualified_current_input"
    cell["counts"] = dict(sorted(counts.items()))
    cell["shapes"] = dict(sorted(cell["shapes"].items()))
    return {**cell, "state": state}


def summarize_observed_capabilities(snapshots):
    """Use the supplied verified snapshots only; no filesystem or network I/O."""
    inputs = _inputs(snapshots)
    catalog_keys = sorted((p, k) for p in COMMANDS for k in profile_commands(p))
    direct = {key: _cell(*key, "direct", "declared") for key in catalog_keys[:MAX_CELLS]}
    controllers = {}
    totals = {"direct": Counter(), "controller": Counter(), "unsupported": Counter()}
    known = {}
    observed = skipped_cells = selected_total = 0
    sources = []

    for source in inputs:
        snapshot = source["snapshot"]
        kind = _source_kind(snapshot)
        label, *aliases = sorted(source["labels"])
        provider = snapshot.get("provider")
        sources.append({
            "label": label, "aliases": aliases, "snapshot": snapshot["id"],
            "snapshot_source": snapshot.get("source"), "schema": snapshot.get("schema"),
            "kind": kind, "provider": provider,
        })
        controller = kind == "controller"
        for device_index, device in enumerate(snapshot["devices"]):
            profile = device.get("platform") or "unresolved"
            transport = device.get("transport", "ssh")
            basis, origin = _basis(snapshot, device_index)
            planned = set(device.get("datasets", ()))
            for number, result in enumerate(device["results"], 1):
                observed += 1
                if kind == "unsupported":
                    totals[kind]["unsupported"] += 1
                    continue
                dataset = result["dataset"]
                availability_key = profile, dataset, controller
                if availability_key not in known:
                    # Static catalog reuse is bounded; no raw results are cached.
                    availability = _availability(profile, dataset, controller)
                    if len(known) < MAX_CELLS:
                        known[availability_key] = availability
                else:
                    availability = known[availability_key]
                catalog, command = availability
                selected = bool(
                    not controller and command is not None and dataset in planned
                    and result.get("command") == command
                )
                selected_total += int(selected)
                shape, size = _row_shape(result.get("rows"))
                state = _state(result, selected, basis, shape, size, controller)
                totals[kind][state] += 1
                key = (provider, profile, dataset) if controller else (profile, dataset)
                matrix = controllers if controller else direct
                if key not in matrix:
                    if len(direct) + len(controllers) == MAX_CELLS:
                        skipped_cells += 1
                        continue
                    matrix[key] = _cell(profile, dataset, kind, catalog)
                    if controller:
                        matrix[key]["provider"] = provider
                cell = matrix[key]
                cell["selection_count"] += int(selected)
                cell["counts"][state] += 1
                cell["shapes"][shape] += 1
                rank = (_RANK[state], snapshot["id"], device_index, number)
                if cell["_rank"] is None or rank < cell["_rank"]:
                    witness = _receipt(snapshot, result, device_index, number, state, basis, origin,
                                       shape, size, controller, transport)
                    if witness is not None:
                        cell["evidence"], cell["_rank"] = witness, rank

    unsupported_inputs = sum(source["kind"] == "unsupported" for source in sources)
    cut_catalog = max(0, len(catalog_keys) - MAX_CELLS)
    direct_rows = [_finish(direct[key], ("current_nonempty", "current_empty")) for key in sorted(direct)]
    controller_rows = [
        _finish(controllers[key], ("projection_nonempty", "projection_empty")) for key in sorted(controllers)
    ]
    return {
        "status": "partial" if skipped_cells or cut_catalog or unsupported_inputs else "recorded_matrix",
        "inputs": sorted(sources, key=lambda source: source["label"]),
        "counts": {
            "input_labels": len(snapshots), "unique_snapshots": len(inputs),
            "aliases": len(snapshots) - len(inputs), "unsupported_inputs": unsupported_inputs,
            "result_positions": observed, "direct_selected_positions": selected_total,
            "catalog_declared_cells": len(catalog_keys),
            "direct_recorded_cells": sum(row["state"] == "recorded" for row in direct_rows),
            "controller_recorded_cells": sum(row["state"] == "recorded" for row in controller_rows),
            "direct": dict(sorted(totals["direct"].items())),
            "controller": dict(sorted(totals["controller"].items())),
            "unsupported": dict(sorted(totals["unsupported"].items())),
            "result_positions_outside_matrix": skipped_cells, "catalog_cells_outside_matrix": cut_catalog,
        },
        "direct": direct_rows, "controllers": controller_rows,
        "limits": {"input_labels": MAX_INPUTS, "matrix_cells": MAX_CELLS, "receipt_per_cell": 1,
                   "sample_fields_per_inline_receipt": SAMPLE_FIELDS},
        "statement_scope": _SCOPE,
    }
