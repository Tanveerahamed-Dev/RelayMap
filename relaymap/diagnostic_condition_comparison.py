"""Compare fixed diagnostic conditions across two verified local saved runs."""

from collections import Counter
from hashlib import sha256
import json

from .coverage_comparison import _boundary, _continuity, _device_index
from .diagnostic_correlations import _DIRECT, _Hold, _ordinal, _pin
from .diagnostic_expectations import _selection, evaluate_saved_conditions, validate_saved_conditions
from .engine import digest, encode
from .pages import manifest_value


_ENCODER = json.JSONEncoder(sort_keys=True, ensure_ascii=True, allow_nan=False,
                            separators=(",", ":"), default=manifest_value)
_AVAILABILITIES = ("known_in_both", "known_only_before", "known_only_after", "known_in_neither")
_COMPARISONS = ("reported_value_comparison", "same_independent_acl_model", "inconclusive")
_RELATIONS = ("same_recorded_value", "different_recorded_value", "same_modeled_decision")
_ROUTE_FIELDS = {
    "forward_rib": ("forward_rib",), "return_rib": ("return_rib",),
    "forward_rib_fib": ("forward_rib", "forward_fib"), "return_rib_fib": ("return_rib", "return_fib"),
    "forward_fib": ("forward_fib",), "return_fib": ("return_fib",),
    "forward_path_lldp": ("forward_rib",), "forward_egress_port": ("forward_rib",),
}
_PORT_FIELDS = {"port_status", "vlan_membership", "stp_state", "forward_egress_port"}
_SCOPE = (
    "Compare the same closed, reviewed conditions in two verified saved runs. Before and after label the "
    "selected sides, not proven chronological order, freshness or simultaneity. Availability changes mean "
    "that evidence now differs between these inputs, not recovery or a fault. A reported value comparison "
    "requires matching literal evidence scope and contributing reported device identities, not a physical "
    "identity attestation. An independent ACL comparison describes only the same reviewed model. No "
    "readiness, policy attachment or enforcement, actual forwarding, delivery, fault, or cause is established."
)


def _snapshot_sha(snapshot):
    # engine.encode uses the same canonical options and LF terminator. Its
    # manifest serializer projects paged receipts, never opens native pages.
    hashed = sha256()
    buffer = bytearray()
    for part in _ENCODER.iterencode(snapshot):
        buffer.extend(part.encode("ascii"))
        if len(buffer) >= 32768:
            hashed.update(buffer)
            buffer.clear()
    buffer.extend(b"\n")
    hashed.update(buffer)
    return hashed.hexdigest()


def _child(snapshot, diagnostic):
    if (type(snapshot) is not dict or type(diagnostic) is not dict
            or snapshot.get("id") != diagnostic.get("snapshot")
            or snapshot.get("source") != diagnostic.get("snapshot_source")
            or not _pin(diagnostic.get("snapshot_sha256"))):
        raise ValueError("diagnostic does not echo its supplied verified snapshot")
    try:
        actual = _snapshot_sha(snapshot)
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise ValueError("invalid verified snapshot manifest") from None
    if actual != diagnostic["snapshot_sha256"]:
        raise ValueError("diagnostic does not echo its supplied verified snapshot SHA-256")


def _question(before, after, reviewed):
    if type(before) is not dict or type(after) is not dict:
        raise ValueError("select two internally rebuilt saved diagnostics")
    request = reviewed["diagnostic_request_sha256"]
    versions = (before.get("schema"), after.get("schema"))
    if (not all(type(v) is int and v in (1, 2) for v in versions) or versions[0] != versions[1]
            or before.get("request_sha256") != request or after.get("request_sha256") != request):
        raise ValueError("use the same diagnostic schema and exact pinned diagnostic request on both sides")
    try:
        left, right = _selection(before), _selection(after)
    except (_Hold, KeyError, TypeError, ValueError, AttributeError):
        raise ValueError("diagnostic comparison requires the exact normalized request on both sides") from None
    if left != right:
        raise ValueError("diagnostic comparison requires the exact normalized request on both sides")
    acl = before.get("acl_display_sha256")
    if (acl != after.get("acl_display_sha256")
            or (not _pin(acl) if left["acl"] is not None else acl is not None)):
        raise ValueError("use the same independently pinned ACL display on both sides, or no ACL")
    return left, acl


def _observations(diagnostic, reviewed):
    output = evaluate_saved_conditions(diagnostic, reviewed)
    rows = output["conditions"]
    if (not isinstance(rows, list) or len(rows) != len(reviewed["conditions"])
            or output["snapshot"] != diagnostic["snapshot"]
            or output["snapshot_sha256"] != diagnostic["snapshot_sha256"]
            or output["diagnostic_request_sha256"] != reviewed["diagnostic_request_sha256"]
            or output["conditions_sha256"] != digest(encode(reviewed))
            or any(any(row[k] != clause[k] for k in ("id", "field", "expected"))
                   for clause, row in zip(reviewed["conditions"], rows, strict=True))):
        raise ValueError("condition evaluation changed the fixed reviewed denominator or source pin")
    return output


def _acquisition_boundary(before, after):
    boundary = _boundary(before, after)
    if boundary is not None:
        return boundary
    if any(snapshot.get("controller") for snapshot in (before, after)):
        return "requires_direct_schema3_both_runs"
    method = before.get("source")
    if method not in _DIRECT or method != after.get("source"):
        return "acquisition_method_changed_or_unpaired"
    return None


def _summarize(evaluation, diagnostic):
    return {**{key: evaluation[key] for key in ("snapshot", "snapshot_sha256", "status", "counts")},
            "snapshot_source": diagnostic["snapshot_source"]}


def _record(row):
    return {key: row[key] for key in ("actual", "state", "basis", "reason", "locators")}


def _availability(before, after):
    a, b = (row["state"] in {"met", "mismatch"} for row in (before, after))
    return _AVAILABILITIES[(0 if b else 1) if a else (2 if b else 3)]


def _view(diagnostic, layer):
    return diagnostic["layers"][layer]["evidence"]


def _route_shape(route, devices):
    branch, = route["branches"]
    steps = []
    for item in branch["steps"]:
        devices.add(item["device"])
        for owner in item["owners"]:
            devices.add(owner["device"])
        # Ordinals, raw hashes and capture clocks can legitimately change.
        # A different literal next hop, port, owner or selected prefix cannot.
        steps.append((
            item["device"], item["dataset"], item["vrf"], item["prefix"], item["via"],
            tuple(item["interfaces"]), item["next_vrf"], item["terminal"],
            tuple((owner["device"], owner["dataset"], owner["address"],
                   owner["interface"], owner["vrf"], owner["family"]) for owner in item["owners"]),
        ))
    return (branch["device"], branch["stop"], tuple(steps))


def _network_scope(diagnostic, selection, field, row):
    locators = row["locators"]
    if not isinstance(locators, list) or not locators:
        raise ValueError("missing condition locators")
    slots = tuple((pin["role"], pin["hop"], pin["device"], pin["dataset"]) for pin in locators)
    devices = {slot[2] for slot in slots}
    shapes = []
    directional = _ROUTE_FIELDS.get(field, ())
    if directional:
        # Include the declared anchors even if a plain local FIB view ended
        # elsewhere. These are scope labels, not proof of endpoint ownership.
        devices.update(selection["flow"][side]["device"] for side in ("source", "destination"))
    for layer in directional:
        view = _view(diagnostic, layer)
        route = view["route"] if layer.endswith("_fib") else view
        shapes.append((layer, _route_shape(route, devices)))
        if layer.endswith("_fib"):
            shapes.append(tuple((hop["position"], hop["device"], hop["selection"],
                                 hop["lookup"]["routing"]["scope"], hop["lookup"]["forwarding"]["scope"])
                                for hop in view["hops"]))
    if field in {"detailed_lldp", "forward_path_lldp"}:
        edge = _view(diagnostic, "detailed_lldp")["edge"]
        devices.update((edge["from"], edge["to"]))
        shapes.append(("detailed_lldp", *(edge[k] for k in ("from", "from_port", "to", "to_port"))))
    if field in _PORT_FIELDS:
        port = _view(diagnostic, "local_port_vlan")
        devices.add(port["device"])
        shapes.append(("local_port_vlan", *(port[k] for k in (
            "device", "platform", "port", "switchport", "vlan", "stp_dataset", "label_basis",
        ))))
        if field == "vlan_membership":
            # An access-VLAN projection and an allowed trunk-list projection
            # are different observed fields even if both say "listed".
            shapes.append(port["switchport_evidence"]["raw_audit"]["witness"]["source_field"])
    return slots, tuple(shapes), devices


def _locators_bound(row, index, tables, run):
    for loc in row["locators"]:
        device = loc["device"]
        if device not in tables:
            selected = index.get(device)
            tables[device] = {table["dataset"]: table for table in selected[1]["results"]} if selected else {}
        table = tables[device].get(loc["dataset"])
        number = loc["row"]
        if (table is None or table.get("status") != "ok" or not _ordinal(number)
                or number > len(table["rows"]) or not _pin(loc.get("sha256"))
                or table["sha256"] != loc["sha256"] or loc["origin_snapshot"] != run):
            return False
    return True


def _compared(status="inconclusive", reason=None, value_relation=None, devices=()):
    return {"status": status, "reason": reason, "value_relation": value_relation, "devices": list(devices)}


def _comparison(field, a, b, availability, boundary, question, sides, indexes, tables, identity_cache):
    if boundary is not None:
        return _compared(reason=boundary)
    if availability != "known_in_both":
        return _compared(reason="not_both_conditions_qualified")
    if a["basis"] != b["basis"]:
        return _compared(reason="condition_observation_basis_changed")
    before, left = sides[0]
    after, right = sides[1]
    if a["basis"] == "modeled_only":
        if (field != "acl_decision" or a["actual"] != b["actual"] or a["locators"] != b["locators"]):
            return _compared(reason="independent_acl_model_disagrees")
        return _compared("same_independent_acl_model", value_relation="same_modeled_decision")
    if a["basis"] not in {"recorded", "projection"}:
        return _compared(reason="condition_observation_basis_unknown")
    try:
        x, xx, left_devices = _network_scope(left, question, field, a)
        y, yy, right_devices = _network_scope(right, question, field, b)
        devices = sorted(left_devices | right_devices)
        bound = (_locators_bound(a, indexes[0], tables[0], before["id"])
                 and _locators_bound(b, indexes[1], tables[1], after["id"]))
    except (ValueError, TypeError, KeyError, IndexError, AttributeError):
        return _compared(reason="condition_observation_scope_unrecognized")
    if not bound:
        return _compared(reason="condition_locator_not_bound_to_supplied_run", devices=devices)
    for device in devices:
        if device not in identity_cache:
            identity_cache[device] = _continuity(before, after, indexes[0].get(device), indexes[1].get(device), None)
    if x != y or xx != yy:
        return _compared(reason="literal_evidence_scope_or_path_changed", devices=devices)
    for device in devices:
        proof = identity_cache[device]
        if proof["status"] != "reported_identity_matches":
            return _compared(reason=proof["reason"] or "reported_device_continuity_unqualified", devices=devices)
    if not devices:
        return _compared(reason="missing_contributing_device_receipts")
    value = "same_recorded_value" if a["actual"] == b["actual"] else "different_recorded_value"
    return _compared("reported_value_comparison", value_relation=value, devices=devices)


def compare_diagnostic_conditions(before_snapshot, before_diagnostic, after_snapshot, after_diagnostic, spec):
    """Keep separate evidence on both sides; compare neither operational readiness nor packets."""
    reviewed = validate_saved_conditions(spec)
    selection, acl = _question(before_diagnostic, after_diagnostic, reviewed)
    _child(before_snapshot, before_diagnostic)
    _child(after_snapshot, after_diagnostic)
    first = _observations(before_diagnostic, reviewed)
    second = _observations(after_diagnostic, reviewed)
    boundary = _acquisition_boundary(before_snapshot, after_snapshot)
    sides = ((before_snapshot, before_diagnostic), (after_snapshot, after_diagnostic))
    indexes = tuple(_device_index(snapshot) for snapshot, _ in sides) if boundary is None else ({}, {})
    # Correctness depends on exact source tables; index their metadata lazily
    # only for referenced devices, not every device in the saved fleet.
    tables = ({}, {})
    identity_cache = {}
    rows = []
    for clause, earlier, later in zip(reviewed["conditions"], first["conditions"], second["conditions"], strict=True):
        a, b = _record(earlier), _record(later)
        coverage = _availability(a, b)
        comparison = _comparison(clause["field"], a, b, coverage, boundary, selection, sides, indexes,
                                 tables, identity_cache)
        rows.append({**clause, "before": a, "after": b, "availability": coverage,
                     "state_transition": a["state"] + "->" + b["state"], "comparison": comparison})
    coverage = Counter(row["availability"] for row in rows)
    comparisons = Counter(row["comparison"]["status"] for row in rows)
    relations = Counter(row["comparison"]["value_relation"] for row in rows)
    return {
        "schema": 1, "kind": "diagnostic_condition_comparison",
        "status": "inconclusive" if boundary else "recorded_condition_comparison", "reason": boundary,
        "diagnostic_schema": before_diagnostic["schema"],
        "diagnostic_request_sha256": reviewed["diagnostic_request_sha256"],
        "conditions_sha256": first["conditions_sha256"], "acl_display_sha256": acl,
        "before": _summarize(first, before_diagnostic), "after": _summarize(second, after_diagnostic),
        "conditions": rows, "continuity": [{"device": key, **identity_cache[key]} for key in sorted(identity_cache)],
        "counts": {"conditions": len(rows), "availability": {k: coverage[k] for k in _AVAILABILITIES},
                   "comparisons": {k: comparisons[k] for k in _COMPARISONS},
                   "relations": {k: relations[k] for k in _RELATIONS}},
        "statement_scope": _SCOPE,
    }
