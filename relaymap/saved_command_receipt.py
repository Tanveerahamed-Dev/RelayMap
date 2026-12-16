"""Inspect one current, verified Files capture without reading a raw reply."""

import re

from . import __version__, collection_scope, operation_sources, seed_history, source_plan
from .catalog import COMMANDS
from .pages import PagedRows
from .refresh import previous, prior_origin

MAX_NATIVE_ROW = 1_000_000
_DEVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")
_DATASET = re.compile(r"[a-z][A-Za-z0-9_.-]{0,95}")
_PIN = re.compile(r"[0-9a-f]{64}")
_SCOPE = (
    "Only an exact, independently verified schema-3 Files capture can establish a "
    "current saved native receipt. Its literal is a recorded catalog label, not an "
    "instruction or evidence it was sent. A raw digest identifies submitted bytes, "
    "not their device, author, acquisition time, completeness or authenticity. "
    "The installed source index and ordered configured templates are checked "
    "independently: those resources can be used by a reader with guards, "
    "special cases and finish steps, and are not a per-row execution trace, "
    "historical binary attestation, or raw-line mapping. Only native field "
    "names are shown, not raw bodies or field values. No cross-vendor normalized entities, "
    "relationships, forwarding or reachability are established."
)


def _pin(value):
    return isinstance(value, str) and _PIN.fullmatch(value) is not None


def _selection(device, dataset, native_row):
    if (not isinstance(device, str) or not _DEVICE.fullmatch(device)
            or device.endswith(".") or not isinstance(dataset, str)
            or not _DATASET.fullmatch(dataset) or ".." in dataset or dataset.endswith(".")):
        raise ValueError("select exact saved device and dataset keys, not command text")
    if native_row is not None and (
        type(native_row) is not int or not 1 <= native_row <= MAX_NATIVE_ROW
    ):
        raise ValueError(f"native row must be an integer from 1 to {MAX_NATIVE_ROW}")


def _offline_body(result):
    return (result.get("delivery") == "offline" and result.get("api") is None
            and result.get("http_status") is None and _pin(result.get("sha256"))
            and isinstance(result.get("captured"), str) and bool(result["captured"]))


def _accepted(result):
    return (_offline_body(result) and result.get("status") == "ok"
            and result.get("phase") == "parsed" and result.get("error") is None)


def _profile(snapshot, plan, effective, results):
    needs_match = plan.platform == "auto" or plan.confirm_platform
    seed_check = plan.name in seed_history.entries(snapshot)
    detail = {
        "declared": plan.platform,
        "recorded_platform": effective,
        "effective": None,
        "selection": ("auto_unresolved" if plan.platform == "auto" else
                      "confirmation_withheld" if needs_match else
                      "seed_guard_withheld" if seed_check else "declared_only"),
        "version_required": needs_match or seed_check, "historical_seed_guard": seed_check,
        "version_result_number": None, "version_raw_sha256": None,
        "version_status": None, "version_reason": None,
    }
    if not detail["version_required"]:
        if effective == plan.platform:
            detail["effective"] = effective
        return detail, effective == plan.platform
    if not results or results[0].get("dataset") != "version":
        return detail, False
    version = results[0]
    if version["command"] != plan.commands.get("version"):
        return detail, False
    detail.update(
        version_result_number=1, version_status=version["status"], version_reason=version["error"],
        version_raw_sha256=version["sha256"] if _offline_body(version) else None,
    )
    if not _accepted(version):
        return detail, False
    if needs_match:
        identification = version.get("identification")
        if (not identification or identification.get("error") is not None
                or identification.get("matched_profile") != effective
                or effective not in plan.candidates
                or (plan.platform != "auto" and effective != plan.platform)):
            return detail, False
        detail["selection"] = "auto_selected" if plan.platform == "auto" else "confirmed"
    elif effective == plan.platform:
        detail["selection"] = "declared_with_saved_seed_guard"
    else:
        return detail, False
    detail["effective"] = effective
    return detail, effective in COMMANDS


def _reader(data, profile, dataset):
    key = source_plan.entry_id("fixed", profile, dataset)
    row = operation_sources.entries(data).get(key)
    if (row is None or row["profile"] != profile or row["dataset"] != dataset
            or row["command"] != COMMANDS[profile][dataset]):
        raise ValueError("fixed command differs from the installed catalog")
    return {
        "source_index_sha256": operation_sources.INDEX_SHA256,
        "entry_id": key, "ntc_revision": data["ntc"],
        "upstream_ntc_index_sha256": data["index_sha256"],
        "ntc_index_line": row["index_line"],
        "ntc_index_match": "full" if row["index_full_match"] else "prefix",
        "installed_relaymap_version": __version__,
        "field_names": list(row["fields"]),
        "configured_templates": [{"name": t["name"], "sha256": t["sha256"]} for t in row["templates"]],
        "resource_scope": "installed_configuration_not_execution_trace",
        "command_binding": "catalog_only", "catalog_command": None,
    }


def _saved(result, index, number):
    # Values here are replay-verified journal metadata, not data from a row.
    return {
        "device_index": index, "result_number": number, "status": result["status"],
        "reason": result["error"], "phase": result["phase"], "delivery": result["delivery"],
        "raw_sha256": result["sha256"], "captured": result["captured"],
        "clock": "local_processing" if result["captured"] is not None else None,
    }


def inspect_saved_command(snapshot, device, dataset, *, native_row=None):
    """Inspect an exact already verified run; no raw reply or command execution.

    Installed package resources are rechecked on each eligible lookup. Optional
    PagedRows indexing checks only the selected verified storage page. The
    caller independently pins and replays the snapshot before calling.
    """
    _selection(device, dataset, native_row)
    out = {
        "schema": 1, "kind": "saved_command_receipt", "status": "inconclusive",
        "reason": None, "snapshot": snapshot["id"], "snapshot_source": snapshot.get("source"),
        "selection": {"device": device, "dataset": dataset, "native_row": native_row},
        "profile": None, "origin": None, "installed_reader": None, "saved_result": None,
        "native_table": None, "statement_scope": _SCOPE,
    }

    def finish(reason, qualified=False):
        out.update(reason=reason, status="recorded_native_receipt" if qualified else "inconclusive")
        return out

    if snapshot.get("schema") != 3 or snapshot.get("provider") is not None:
        return finish("requires_direct_schema3")
    devices = [(i, d) for i, d in enumerate(snapshot["devices"]) if d["name"] == device]
    if len(devices) != 1:
        raise ValueError("select one exact device in the verified snapshot")
    index, record = devices[0]
    source = snapshot["source"]
    original = prior_origin(snapshot, index)
    if source == "recovery":
        basis = "recovery"
    elif str(index) in previous(snapshot):
        basis = "retained"
    elif original:
        basis = "continued"
    elif source == "files":
        basis = "current"
    else:
        basis = "unsupported"
    out["origin"] = {
        "basis": basis,
        "snapshot": (original["id"] if original else snapshot["recovered_from"]
                     if basis == "recovery" else snapshot["id"]),
        "snapshot_sha256": original["sha256"] if original else None,
    }
    if basis in {"recovery", "retained", "continued"}:
        return finish("earlier_or_recovered")
    session = record["session"]
    if (basis != "current" or session["mode"] != "files"
            or session["attempted"] is not False or session["authenticated"] is not False
            or session["setup"] is not None):
        return finish("requires_current_files")

    plan = collection_scope.bind(snapshot)[index]
    effective, results = record["platform"], record["results"]
    profile, accepted = _profile(snapshot, plan, effective, results)
    out["profile"] = profile
    if plan.name != device or record["declared_platform"] != plan.platform:
        return finish("saved_plan_result_mismatch")
    try:
        active = plan.active_datasets(effective)
    except ValueError:
        return finish("saved_plan_result_mismatch")
    if tuple(record["datasets"]) != active or tuple(r["dataset"] for r in results) != active:
        return finish("saved_plan_result_mismatch")
    number = active.index(dataset) + 1 if dataset in active else None
    chosen = results[number - 1] if number is not None else None
    if effective not in COMMANDS:
        if (chosen is not None and dataset == "version"
                and chosen["command"] == plan.commands.get("version")):
            out["saved_result"] = _saved(chosen, index, number)
        return finish("profile_unresolved")
    if dataset not in COMMANDS[effective]:
        # Do not turn a dynamic selector, local reader, unknown key or alias
        # into a fixed catalog entry by stripping a suffix or trying another key.
        return finish("dataset_not_indexed_fixed")
    literal = COMMANDS[effective][dataset]
    if chosen is not None:
        planned = plan.commands.get(dataset) if plan.platform != "auto" or dataset == "version" else literal
        if chosen["command"] != literal or planned != literal:
            return finish("saved_plan_result_mismatch")
        out["saved_result"] = _saved(chosen, index, number)
    try:
        reader = _reader(operation_sources.catalog(), effective, dataset)
    except (ImportError, OSError, ValueError):
        return finish("installed_catalog_unavailable")
    out["installed_reader"] = reader
    if chosen is not None:
        reader["command_binding"] = "planned_only"
    if not accepted:
        return finish("required_version_decision_not_accepted")
    if chosen is None:
        return finish("dataset_not_selected")
    if chosen["status"] == "skipped":
        return finish("dataset_skipped")
    if not _offline_body(chosen):
        return finish("body_not_recorded")
    reader.update(command_binding="observed_files_literal", catalog_command=literal)
    if not _accepted(chosen):
        return finish("body_not_accepted")

    rows = chosen["rows"]
    if not isinstance(rows, (list, PagedRows)):
        return finish("saved_plan_result_mismatch")
    count = len(rows)
    table = {
        "storage": "paged" if isinstance(rows, PagedRows) else "inline",
        "row_count": count, "row_number": None, "recorded_nonempty_fields": None,
    }
    out["native_table"] = table
    if native_row is not None:
        if native_row > count:
            return finish("native_row_out_of_range")
        row = rows[native_row - 1]
        fields = [
            name for name in reader["field_names"]
            if row.get(name) not in (None, "", [], {})
        ]
        if not fields:
            return finish("native_row_has_no_recorded_indexed_fields")
        table.update(row_number=native_row, recorded_nonempty_fields=fields)
    return finish("parsed_saved_body" if count else "accepted_empty_saved_body", qualified=True)
