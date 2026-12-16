"""Inspect independently verified, offline APIC capture evidence without paths."""

import json
import re
from collections import Counter

from . import apic_contract as api
from .acquire import digest
from .apic_capture import PROJECTION_LIMIT, _verify_event, validate
from .engine import MAX_MANIFEST, encode
from .inventory import _unique

MAX_RECEIPT_NUMBER = len(api.PATHS)
RECEIPT_LIMIT = 64 << 10
_ID = re.compile(r"[0-9a-f]{32}")
_SHA = re.compile(r"[0-9a-f]{64}")
_PLAN_KEYS = (
    "id", "schema", "contract", "collector", "source", "provider", "started",
    "scope", "plan_sha256", "settings",
)
_SOURCES = (api.EXPORT, api.FILES, api.LIVE, "recovery")
_SCOPE = (
    "One sealed APIC import and one explicitly selected slot. A bound original "
    "matches exact submitted bytes and their canonical projection, not a signed "
    "controller, device, author, acquisition time, or complete fabric. The "
    "request chain, envelope file, projection and input have different digests. "
    "Object positions are one-based JSON array coordinates, not file lines or "
    "controller pages. A saved class file with zero rows is not an unobserved "
    "class in an export. This inspection does not contact APIC, run a CLI "
    "command, or show source values, relationships or forwarding."
)


def _require(good, reason):
    if not good:
        raise ValueError(reason)


def _integer(value, cap):
    return type(value) is int and 1 <= value <= cap


def _body(value, cap, description):
    _require(value is None or type(value) is bytes and 0 < len(value) <= cap,
             f"invalid APIC {description} bytes")


def _anchor(snapshot, expected):
    _require(type(expected) is str and _SHA.fullmatch(expected),
             "supply the exact APIC snapshot SHA-256")
    _require(type(snapshot) is dict, "provide an independently verified snapshot")
    try:
        raw = encode(snapshot)
    except (TypeError, ValueError, OverflowError, RecursionError):
        raise ValueError("invalid APIC snapshot encoding") from None
    _require(len(raw) <= MAX_MANIFEST and digest(raw) == expected,
             "APIC snapshot digest mismatch")


def _journal(snapshot):
    """Reconstruct all short journal links from the pinned snapshot's known keys."""
    try:
        plan = {key: snapshot[key] for key in _PLAN_KEYS}
        steps = validate(plan)
        meta = snapshot["apic"]
        events = meta["receipts"]
        _require(type(events) is list and 1 <= len(events) <= len(steps),
                 "invalid APIC saved receipt sequence")
        _require(type(meta["incomplete"]) is bool,
                 "invalid APIC saved completion state")
        capture_pin = tail = digest(encode(plan))
        links = []
        count = size = 0
        for n, (step, event) in enumerate(zip(steps, events), 1):
            _verify_event(event, n, step, False)
            _require(event["error"] is None or n == len(events),
                     "invalid APIC saved receipt sequence")
            core = {"event": event, "previous": tail, "plan_sha256": capture_pin}
            tail = digest(encode(core))
            links.append(({**core, "sha256": tail}, count))
            count += event["objects"]
            size += event["stored_bytes"]
        rows = meta["objects"]
        last_error = events[-1]["error"]
        _require(
            type(rows) is list and len(rows) == count <= api.MAX_ROWS
            and type(meta["stored_bytes"]) is int
            and meta["stored_bytes"] == size <= api.TOTAL_LIMIT
            and meta["receipt_sha256"] == tail
            and meta["halt"] == last_error
            and (len(events) == len(steps) or last_error is not None)
            and (last_error is None or meta["incomplete"]),
            "invalid APIC saved chain boundary",
        )
        return plan, steps, meta, capture_pin, tail, links
    except (KeyError, IndexError, TypeError, AttributeError, RecursionError, OverflowError):
        raise ValueError("invalid APIC saved journal structure") from None


def _projection(event, body):
    _require(body is not None, "selected APIC projection bytes are required")
    _require(len(body) == event["stored_bytes"]
             and digest(body) == event["projection_sha256"],
             "APIC projection digest or size mismatch")
    key = event["class"]
    try:
        data = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
        api.validate_projection(data, key)
        _require(encode(data) == body and len(data["items"]) == event["objects"]
                 and data["sample"] == (key is None and event["input_sha256"] == api.DEMO)
                 and (not data["sample"] or event["projection_sha256"] == api.DEMO_PROJECTION),
                 "invalid APIC canonical projection")
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise ValueError("invalid APIC canonical projection") from None
    return data


def _compare_original(event, projection_body, original_body):
    _require(digest(original_body) == event["input_sha256"], "APIC original input digest mismatch")
    try:
        reprojection = encode(api.project(original_body, event["class"]))
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise ValueError("APIC original input cannot reproduce the projection") from None
    _require(reprojection == projection_body, "APIC original input projection mismatch")


def _coverage(data, key):
    counts = Counter(row["kind"] for row in data["items"])
    return [
        {
            "class": kind,
            "state": (
                "observed" if kind in counts else
                "not_observed_in_export" if key is None else "verified_empty"
            ),
            "objects": counts.get(kind) if key is None else counts[kind],
        }
        for kind in (api.FIELDS if key is None else (key,))
    ]


def _object(meta, items, receipt_number, object_number, before):
    local_n = object_number - before
    native = items[local_n - 1]
    row = meta["objects"][object_number - 1]
    _require(
        type(row) is dict and set(row) == {"request", "number", "position", "kind", "fields"}
        and type(row["request"]) is int and row["request"] == receipt_number
        and type(row["number"]) is int and row["number"] == object_number
        and encode({key: row[key] for key in ("position", "kind", "fields")}) == encode(native),
        "APIC object differs from its selected projection row",
    )
    kind = native["kind"]
    return {
        "number": object_number,
        "projection_number": local_n,
        "class": kind,
        "schema_parent": api.PARENT.get(kind),
        "source_position": list(native["position"]),
        "present_fields": [name for name in api.FIELDS[kind] if name in native["fields"]],
    }


def inspect_apic_projection(snapshot, receipt_number, *, expected, object_number=None,
                            receipt_body=None, projection_body=None, original_body=None,
                            original_requested=False):
    """Return names-only proof; the caller must have independently replayed the run.

    A caller opens only the explicit receipt, its successful projection, and any
    specifically supplied original. No path resolution, transport, or I/O occurs
    here. Out-of-plan, unreached and rejected slots are not accepted empty.
    """
    _require(_integer(receipt_number, MAX_RECEIPT_NUMBER),
             f"select an APIC receipt number from 1 to {MAX_RECEIPT_NUMBER}")
    _require(object_number is None or _integer(object_number, api.MAX_ROWS),
             f"select an APIC object number from 1 to {api.MAX_ROWS}")
    _require(type(original_requested) is bool, "invalid APIC original selection")
    _body(receipt_body, RECEIPT_LIMIT, "receipt")
    _body(projection_body, PROJECTION_LIMIT, "projection")
    _body(original_body, api.CAPTURE_LIMIT, "original")
    _anchor(snapshot, expected)
    wants_original = original_requested or original_body is not None
    source = snapshot.get("source")
    ident = snapshot.get("id")
    contract = snapshot.get("contract")
    out = {
        "schema": 1,
        "kind": "apic_projection_receipt",
        "status": "held",
        "reason": "requires_direct_offline_apic",
        "selection": {"receipt_number": receipt_number, "object_number": object_number,
                      "planned_class": None},
        "run": {"snapshot": ident if type(ident) is str and _ID.fullmatch(ident) else None,
                "snapshot_sha256": expected,
                "source": source if source in _SOURCES else None,
                "contract": contract if type(contract) is int and contract == api.CONTRACT else None,
                "scope_plan_sha256": None, "capture_plan_sha256": None,
                "chain_tail_sha256": None, "incomplete": None, "halt": None},
        "receipt": None,
        "object": None,
        "original": {"status": "not_compared" if wants_original else "not_supplied",
                     "bytes": None},
        "statement_scope": _SCOPE,
    }
    if (snapshot.get("provider") != api.PROVIDER or type(snapshot.get("schema")) is not int
            or snapshot["schema"] != api.SCHEMA or type(contract) is not int
            or contract != api.CONTRACT or source not in (api.EXPORT, api.FILES)):
        return out

    plan, steps, meta, capture_pin, tail, links = _journal(snapshot)
    out["run"].update(scope_plan_sha256=plan["plan_sha256"], capture_plan_sha256=capture_pin,
                      chain_tail_sha256=tail, incomplete=meta["incomplete"], halt=meta["halt"])
    n = receipt_number
    if n <= len(steps):
        out["selection"]["planned_class"] = steps[n - 1]
    if n > len(links):
        _require(receipt_body is None and projection_body is None,
                 "APIC receipt files are not expected for this plan slot")
        out["reason"] = "receipt_outside_plan" if n > len(steps) else "receipt_not_reached"
        return out

    link, before = links[n - 1]
    _require(receipt_body is not None, "selected APIC receipt bytes are required")
    _require(receipt_body == encode(link), "APIC receipt envelope or chain mismatch")
    event = link["event"]
    receipt = {
        "number": n, "receipt_sha256": link["sha256"],
        "previous_receipt_sha256": link["previous"],
        "previous_anchor": "capture_plan" if n == 1 else "receipt",
        "envelope_file_sha256": digest(receipt_body),
        "class": event["class"], "error": event["error"], "outcome": "rejected",
        "input_sha256": event["input_sha256"], "projection_sha256": event["projection_sha256"],
        "projection_bytes": None, "stored_objects": None, "input_objects": None,
        "omitted_objects": None, "sample": None, "class_coverage": None,
    }
    out["receipt"] = receipt
    if event["error"] is not None:
        _require(projection_body is None, "a rejected APIC receipt has no projection")
        out["reason"] = "receipt_rejected"
        return out

    data = _projection(event, projection_body)
    items = data["items"]
    receipt.update(
        outcome=(
            "accepted_projection" if items else
            "accepted_export_without_objects" if event["class"] is None else "verified_empty"
        ),
        projection_bytes=event["stored_bytes"], stored_objects=len(items),
        input_objects=data["input_count"], omitted_objects=data["omitted"],
        sample=data["sample"], class_coverage=_coverage(data, event["class"]),
    )
    if wants_original:
        _require(original_body is not None, "selected APIC original bytes are required")
        _compare_original(event, projection_body, original_body)
        out["original"].update(status="matched_original", bytes=len(original_body))

    if object_number is not None:
        if object_number > len(meta["objects"]):
            out["reason"] = "object_outside_capture"
            return out
        if not before < object_number <= before + len(items):
            out["reason"] = "object_outside_selected_receipt"
            return out
        out["object"] = _object(meta, items, n, object_number, before)

    if original_body is not None:
        out.update(status="bound_original_projection", reason="original_and_projection_match")
    else:
        out.update(status="projected_receipt_only", reason="original_not_supplied")
    return out
