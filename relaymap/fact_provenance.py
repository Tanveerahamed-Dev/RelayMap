"""Bounded, device-scoped provenance for direct saved inventory projections.

The caller verifies the snapshot first. This module neither reads raw files nor
collects or re-parses responses. It does not independently verify parent runs.
"""

import re
from copy import deepcopy
from datetime import datetime

from . import facts
from .catalog import COMMANDS, profile_commands
from .junos_tables import MEMBERS
from .refresh import previous, prior_origin


TABLES = ("interfaces", "addresses", "components", "peers")
MAX_LIMIT = 256
_SHA256 = re.compile(r"[0-9a-f]{64}")
_INPUTS = {
    "components": {"inventory", "modules", "stack", "assigned", MEMBERS},
    "peers": {"bgp", "bgp_neighbors", "ospf", "eigrp", "bgp_vrf_summary", "ospf_vrf_neighbors"},
}
_VALUE_FIELDS = {
    "interfaces": ("name",),
    "addresses": ("address",),
    "components": ("label", "part", "serials"),
    "peers": ("peer", "neighbor_id"),
}
_SCOPE = (
    "One-based normalized positions and one-based native parsed rows, not raw lines. "
    "Qualification covers receipt binding for the requested relevant datasets only, "
    "not device coverage or truth of every field. Missing values and scope stay unknown. "
    "Current means this saved run, not live state. Capture time may be import time. "
    "Earlier origins are recorded lineage, not independently rechecked parents."
)


def _inputs(platform, table):
    """Catalog eligibility, not a requirement to request every optional input."""
    keys = profile_commands(platform)
    if table in _INPUTS:
        return [key for key in keys if key in _INPUTS[table]]
    eligible = []
    for key in keys:
        binding = facts.INTERFACE_FIELDS.get((platform, key))
        # IOS detailed IPv4 addresses use separate IP and prefix arrays,
        # not the ordinary address-field list in INTERFACE_FIELDS.
        if binding and (table == "interfaces" or binding[-1] or
                        (platform, key) == ("cisco_ios", "ip_interfaces")):
            eligible.append(key)
    return eligible


def _origin(snapshot, index):
    prior = prior_origin(snapshot, index)
    if snapshot.get("provider") or snapshot.get("controller"):
        basis = "controller"
    elif str(index) in previous(snapshot):
        basis = "retained"
    elif prior is not None:
        basis = "continued"
    elif snapshot.get("source") == "recovery":
        basis = "recovery"
    else:
        basis = "current"
    return {
        "basis": basis,
        "origin_snapshot": prior["id"] if prior else snapshot["id"],
        "origin_snapshot_sha256": prior["sha256"] if prior else None,
    }


def _binding(result):
    if result["status"] != "ok":
        return "dataset_unavailable"
    sha = result.get("sha256")
    if not isinstance(sha, str) or not _SHA256.fullmatch(sha):
        return "reference_mismatch"
    captured = result.get("captured")
    try:
        if isinstance(captured, str) and datetime.fromisoformat(captured).utcoffset() is not None:
            return "bound"
    except ValueError:
        pass
    return "capture_time_missing"


def _coverage(record, eligible, requested, gaps):
    selected = {}
    coverage = []
    for key in dict.fromkeys([*requested, *eligible]):
        matches = [r for r in record["results"] if r["dataset"] == key]
        if key not in requested and not matches:
            continue
        if requested.count(key) != 1 or len(matches) != 1:
            gaps.add("dataset_mismatch")
            status = "unrequested" if key not in requested else "ambiguous" if matches else "missing"
            coverage.append({
                "dataset": key, "status": status, "parsed_rows": None, "sha256": None,
                "captured": None, "error": None, "binding": "dataset_mismatch",
            })
            continue
        result = matches[0]
        binding = _binding(result)
        if binding != "bound":
            gaps.add(binding)
        coverage.append({
            "dataset": key, "status": result["status"], "parsed_rows": len(result["rows"]),
            "sha256": result.get("sha256"), "captured": result.get("captured"),
            "error": result.get("error"), "binding": binding,
        })
        if result["status"] == "ok":
            selected[key] = binding
    return coverage, selected


def _project(record, table):
    if table == "addresses":
        return facts.addresses(facts.interfaces(record))
    if table == "interfaces":
        return facts.interfaces(record)
    if table == "components":
        return facts.components(record)
    return facts.peers(record)


def _observations(record, table, selected, origin):
    # The four direct projectors consume native rows synchronously. Track the
    # active row so even an in-range but wrong ordinal with the same digest
    # fails closed. One native row can yield zero, one or many observations.
    active = None

    def tracked(result):
        nonlocal active
        for row, native in enumerate(result["rows"], 1):
            active = (result, row)
            yield native
            active = None

    results = [
        {**r, "rows": tracked(r), "sha256": r.get("sha256")}
        for r in record["results"] if r["dataset"] in selected
    ]
    for value in _project({**record, "results": results}, table):
        result, row = active if active is not None else ({}, None)
        key = result.get("dataset")
        binding = selected.get(key, "reference_mismatch")
        if (value.get("device") != record["name"] or value.get("dataset") != key
                or type(value.get("row")) is not int or value["row"] != row
                or value.get("sha256") != result.get("sha256")):
            binding = "reference_mismatch"
        yield value, {
            "device": record["name"], "dataset": key, "row": row,
            "sha256": result.get("sha256"), "captured": result.get("captured"),
            "binding": binding, **origin,
        }


def explain_fact_rows(snapshot, device, table, *, offset=0, limit=64):
    """Explain one verified direct device's normalized rows in existing order.

    The offset is zero-based. Only the page is retained, but all observations
    are checked, including those before and after it. Individual bound receipts
    remain visible when a separate input prevents report qualification.
    """
    if not isinstance(device, str) or not device.strip():
        raise ValueError("expected one exact device name")
    if table not in TABLES:
        raise ValueError("expected interfaces, addresses, components or peers")
    if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= MAX_LIMIT:
        raise ValueError("expected a nonnegative offset and a limit from 1 to 256")
    matches = [(i, d) for i, d in enumerate(snapshot["devices"]) if d["name"] == device]
    if len(matches) != 1:
        raise ValueError("expected one exact device name")
    index, record = matches[0]
    platform = record["platform"]
    origin = _origin(snapshot, index)
    report = {
        "schema": 1, "snapshot": snapshot["id"], "snapshot_source": snapshot.get("source"),
        "device": device, "platform": platform, "table": table, **origin,
        "applicable_datasets": [], "requested_datasets": [], "coverage": [],
        "offset": offset, "limit": limit, "total": 0, "next_offset": None, "rows": [],
        "scope": _SCOPE,
    }
    if (snapshot.get("source") not in {"files", "toolkit", "ssh", "network", "recovery"}
            or snapshot.get("provider") or snapshot.get("controller")
            or record.get("transport", "ssh") != "ssh"
            or any(r.get("api") is not None for r in record["results"])):
        return {**report, "status": "unsupported", "evidence_gaps": ["unsupported_source"]}
    if platform == "auto":
        return {**report, "status": "inconclusive", "evidence_gaps": ["unresolved_platform"]}
    eligible = _inputs(platform, table) if platform in COMMANDS else []
    if not eligible:
        return {**report, "status": "unsupported", "evidence_gaps": ["unsupported_projection"]}

    requested = [key for key in record["datasets"] if key in eligible]
    gaps = set()
    if not requested:
        gaps.add("no_relevant_dataset_requested")
    coverage, selected = _coverage(record, eligible, requested, gaps)
    total = 0
    rows = []
    for total, (value, receipt) in enumerate(_observations(record, table, selected, origin), 1):
        if receipt["binding"] != "bound":
            gaps.add(receipt["binding"])
        if not any(value.get(k) for k in _VALUE_FIELDS[table]):
            gaps.add("missing_fact_value")
        if offset < total <= offset + limit:
            rows.append({"position": total, "value": deepcopy(value), "receipt": receipt})

    if offset and offset >= total:
        gaps.add("offset_out_of_range")
    if gaps:
        status = "inconclusive"
    elif total == 0:
        status = "empty"
    elif origin["basis"] != "current":
        status = "historical"
    else:
        status = "qualified"
    if origin["basis"] != "current":
        gaps.add("origin_" + origin["basis"])
    for item in rows:
        item["qualifies"] = status == "qualified"
    return {
        **report, "status": status, "evidence_gaps": sorted(gaps),
        "applicable_datasets": eligible, "requested_datasets": requested,
        "coverage": coverage, "total": total, "rows": rows,
        "next_offset": offset + limit if offset + limit < total else None,
    }
