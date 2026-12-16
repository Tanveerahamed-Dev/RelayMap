"""Evaluate explicit conditions on internally rebuilt, pinned saved diagnostics."""

from collections import Counter
from copy import deepcopy
import re

from .diagnostic_correlations import (
    _DIRECT, _Hold, _display_loc, _echo, _fib_link, _loc, _need, _ordinal,
    _pin, _route_branch, _same_origin, correlate_saved_diagnostic,
)
from .diagnostic_request import model_flow, validate_diagnostic_request
from .engine import digest, encode
from .inventory import decode_json


MAX_CONDITIONS = 24
MAX_CONDITIONS_BYTES = 16 << 10
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", re.ASCII)
_RUN_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_RIB = {"forward_rib", "return_rib"}
_RELATIONS = ("forward_rib_fib", "forward_path_lldp", "forward_egress_port")
_RETURN_FIELDS = {"return_fib", "return_rib_fib"}
_V2_RELATIONS = (*_RELATIONS, "return_rib_fib")
_REC = "recorded"
_MATCHED = "matched_recorded_observations"
_FIELDS = {
    **dict.fromkeys((*_RIB, "forward_fib", "return_fib", "detailed_lldp"), frozenset({_REC})),
    **dict.fromkeys(_V2_RELATIONS, frozenset({_MATCHED})),
    "port_status": frozenset({
        "connected", "notconnect", "notconnec", "disabled", "err-disabled", "suspended",
        "monitoring", "xcvrAbsen", "sfpAbsent", "channelDo", "noOperMem",
    }),
    "vlan_membership": frozenset({"listed", "unlisted"}),
    "stp_state": frozenset({"BLK", "FWD"}),
    "acl_decision": frozenset({"permit", "deny"}),
}
_SCOPE = (
    "Conditions compare only the explicitly selected saved observations and one independent ACL model, if selected. "
    "A missing, withheld, unselected or unsupported observation is unknown, not a negative result. A mismatch is "
    "a contradictory qualified value, not an observed network fault. Meeting all reviewed conditions does not "
    "establish authorization, readiness, live reachability, forwarding, delivery, physical attachment, "
    "or an ACL's placement or enforcement."
)


def validate_saved_conditions(spec):
    """Return one closed, ordered and bounded operator expectation set."""
    if (type(spec) is not dict or set(spec) != {"schema", "diagnostic_request_sha256", "conditions"}
            or type(spec["schema"]) is not int or spec["schema"] != 1):
        raise ValueError("use the schema-1 saved diagnostic conditions format")
    pin = spec["diagnostic_request_sha256"]
    if not _pin(pin):
        raise ValueError("supply the separately pinned diagnostic request SHA-256")
    conditions = spec["conditions"]
    if type(conditions) is not list or not 1 <= len(conditions) <= MAX_CONDITIONS:
        raise ValueError("review 1 to 24 diagnostic conditions")
    seen, ordered = set(), []
    for row in conditions:
        if type(row) is not dict or set(row) != {"id", "field", "expected"}:
            raise ValueError("each diagnostic condition requires only id, field and expected")
        key, field, value = row["id"], row["field"], row["expected"]
        if not isinstance(key, str) or not _ID.fullmatch(key) or key.casefold() in seen:
            raise ValueError("choose distinct literal diagnostic condition IDs")
        if (not isinstance(field, str) or field not in _FIELDS
                or not isinstance(value, str) or value not in _FIELDS[field]):
            raise ValueError("use a supported diagnostic field and exact expected value")
        seen.add(key.casefold())
        ordered.append({"id": key, "field": field, "expected": value})
    return {"schema": 1, "diagnostic_request_sha256": pin, "conditions": ordered}


def decode_saved_conditions(data):
    if type(data) is not bytes or not 0 < len(data) <= MAX_CONDITIONS_BYTES:
        raise ValueError("diagnostic conditions file is empty or exceeds its length bound")
    return validate_saved_conditions(decode_json(data))


def _layer(diagnostic, name, state=_REC):
    available = diagnostic.get("layers")
    _need(isinstance(available, dict) and isinstance(available.get(name), dict), "diagnostic_layer_missing")
    layer = available[name]
    actual = layer.get("state")
    if actual != state:
        raise _Hold({"not_selected": "diagnostic_layer_not_selected", "held": "diagnostic_layer_held"}
                    .get(actual, "diagnostic_layer_unqualified"))
    evidence = layer.get("evidence")
    _need(isinstance(evidence, dict) and layer.get("reasons") == [], "diagnostic_layer_unqualified")
    return evidence


def _selection(diagnostic):
    selection = diagnostic.get("selection")
    version = diagnostic["schema"]
    keys = {"schema", "flow", "max_hops", "forward_fib", "adjacency", "port", "acl"}
    if version == 2:
        keys.add("return_fib")
    _need(type(selection) is dict and type(selection.get("schema")) is int
          and selection["schema"] == version and selection.keys() == keys
          and type(selection["max_hops"]) is int and 1 <= selection["max_hops"] <= 16,
          "diagnostic_selection_unbound")
    try:
        if version == 1:
            validated = validate_diagnostic_request(selection)
        else:
            # Use the same exact reviewed-selection validator independently
            # on each direction's explicit map; no implicit copying.
            base = {**{key: value for key, value in selection.items() if key != "return_fib"}, "schema": 1}
            forward = validate_diagnostic_request(base)
            returned = validate_diagnostic_request({**base, "forward_fib": selection["return_fib"]})
            validated = {**forward, "schema": 2, "return_fib": returned["forward_fib"]}
    except ValueError:
        raise _Hold("diagnostic_selection_unbound") from None
    _need(validated == selection, "diagnostic_selection_unbound")
    return {key: val for key, val in validated.items() if key != "schema"}


def _return_query(selection):
    # The underlying saved FIB reader takes a directional query. Supply the
    # original requested target as the start and original source as the
    # destination; keep only the separately reviewed return table map.
    flow = selection["flow"]
    return {"flow": {**flow, "source": flow["destination"], "destination": flow["source"]},
            "max_hops": selection["max_hops"], "forward_fib": selection["return_fib"],
            "adjacency": None, "port": None, "acl": None}


def _route_envelope(diagnostic, selection, selected, view):
    source, target = (selection["flow"][key] for key in ("source", "destination"))
    if selected == "return_rib":
        selection = {**selection, "flow": {**selection["flow"], "source": target, "destination": source}}
        source, target = target, source
    return selection, {"snapshot": diagnostic["snapshot"], "snapshot_source": diagnostic.get("snapshot_source"),
                       "source": source, "destination": target, "forward": view}


def _route_field(diagnostic, selection, name):
    view = _layer(diagnostic, name)
    selected, projected = _route_envelope(diagnostic, selection, name, view)
    run = diagnostic["snapshot"]
    _, branch = _route_branch(projected, run, selected)
    return _REC, _REC, [
        _loc(name, hop, step["device"], step["route_receipt"], run)
        for hop, step in enumerate(branch["steps"], 1)
    ]


def _fib_field(diagnostic, selection, name="forward_fib"):
    view = _layer(diagnostic, name)
    if name == "return_fib":
        selection = _return_query(selection)
    method, run = diagnostic.get("snapshot_source"), diagnostic["snapshot"]
    _need(selection["forward_fib"] is not None and method in _DIRECT, f"{name}_not_bound_to_selection")
    branches = (view.get("route") or {}).get("branches")
    _need(isinstance(branches, list) and len(branches) == 1
          and isinstance(branches[0].get("steps"), list)
          and 1 <= len(branches[0]["steps"]) <= selection["max_hops"], f"{name}_not_bound_to_branch")
    # This independently audits the recorded FIB layer. Matching the named
    # diagnostic's separate forward branch is a different condition.
    branch = branches[0]
    steps = branch["steps"]
    devices = [step["device"] for step in steps]
    _need(devices[0] == selection["flow"]["source"]["device"] and devices[-1] == branch.get("device")
          and len(devices) == len(set(devices)) and branch.get("stop") in {"connected_route", "local_route"}
          and steps[-1].get("terminal") == branch["stop"] and steps[-1].get("via") is None
          and steps[-1].get("owners") == [], f"{name}_not_bound_to_branch")
    return _REC, _REC, _fib_link(run, selection, method, branch, view)


def _lldp_field(diagnostic, selection):
    view = _layer(diagnostic, "detailed_lldp")
    query = selection["adjacency"]
    run = diagnostic["snapshot"]
    method = diagnostic.get("snapshot_source")
    edge, sides = view.get("edge"), view.get("inputs")
    _need(isinstance(query, dict) and (view.get("snapshot"), view.get("snapshot_source")) == (run, method)
          and method in _DIRECT and _echo(view, query, ("source", "target"))
          and view.get("status") == "recorded_reciprocal_lldp_detail" and view.get("evidence_gaps") == []
          and view.get("projection_status") == "recorded_adjacency" and type(view.get("selected_hop_count")) is int
          and view["selected_hop_count"] == 1 and isinstance(edge, dict)
          and (edge.get("from"), edge.get("to")) == (query["source"], query["target"])
          and isinstance(sides, list) and len(sides) == 2, "detailed_lldp_not_bound_to_selection")
    out = []
    for i, side in enumerate(sides):
        direction, device, local, remote = (
            ("forward", edge["from"], edge["from_port"], edge["to_port"]) if i == 0
            else ("reverse", edge["to"], edge["to_port"], edge["from_port"])
        )
        native, table = side.get("receipt") or {}, side.get("table_receipt") or {}
        audit = side.get("raw_audit") or {}
        witness = audit.get("witness") or {}
        _need((side.get("direction"), side.get("device"), side.get("local_port"), side.get("remote_port")) ==
              (direction, device, local, remote) and side.get("snapshot_source") == method
              and side.get("status") == "recorded_lldp_detail_ports" and side.get("reason") is None
              and audit.get("status") == "qualified" and native.get("binding") == "bound"
              and _echo(native, table, ("dataset", "sha256", "captured")) and _ordinal(native.get("row"))
              and native["row"] == witness.get("row_number")
              and (witness.get("local_port"), witness.get("remote_port")) == (local, remote),
              "detailed_lldp_witness_unbound")
        out.append(_display_loc("lldp_" + direction, None, side, table, witness, run, "lldp",
                                (witness.get("local_line"), witness.get("remote_line"))))
    return _REC, _REC, out


def _port_field(diagnostic, selection, field):
    view = _layer(diagnostic, "local_port_vlan")
    query, run, method = selection["port"], diagnostic["snapshot"], diagnostic.get("snapshot_source")
    _need(isinstance(query, dict) and (view.get("snapshot"), view.get("snapshot_source")) == (run, method)
          and method in _DIRECT and _echo(view, query, ("device", "port", "switchport", "vlan"))
          and type(view["vlan"]) is int and view.get("stp_dataset") == query["dataset"]
          and _same_origin(view, run) and view.get("status") == "recorded_local_port_vlan_fields"
          and view.get("evidence_gaps") == [], "local_port_vlan_not_bound_to_selection")
    table, status, dataset, label, expected_port, value_key = {
        "port_status": ("port_status_evidence", "recorded_port_status", "ports", "port", query["port"], "status"),
        "vlan_membership": ("switchport_evidence", "recorded_switchport_membership",
                            "switchports", "port", query["switchport"], None),
        "stp_state": ("stp_evidence", "recorded_stp_port_fields", query["dataset"], "interface", query["port"], "status"),
    }[field]
    child = view.get(table) or {}
    audit = child.get("raw_audit") or {}
    witness = audit.get("witness") or {}
    _need(child.get("status") == status and child.get("reason") is None
          and child.get("device") == query["device"] and child.get("platform") == view.get("platform")
          and child.get("snapshot_source") == method and audit.get("status") == "qualified"
          and witness.get(label) == expected_port, "local_port_vlan_witness_unbound")
    actual = witness.get(value_key) if value_key is not None else audit.get("membership")
    _need(isinstance(actual, str) and actual in _FIELDS[field]
          and (view.get("printed_fields") or {}).get(field) == actual, "diagnostic_value_unbound_or_unsupported")
    lines = [witness.get("line_number")]
    if field == "vlan_membership":
        _need(type(witness.get("vlan")) is int and witness["vlan"] == query["vlan"], "local_port_vlan_witness_unbound")
        source = witness.get("source_line")
        lines.extend((witness.get("mode_line"), source, witness.get("source_end_line", source)))
    elif field == "stp_state":
        _need(witness.get("vlan_id") == str(query["vlan"]), "local_port_vlan_witness_unbound")
        lines.append(witness.get("vlan_line"))
    return actual, "projection" if field == "vlan_membership" else _REC, [
        _display_loc(field, None, child, child.get("receipt"), witness, run, dataset, lines)
    ]


def _guard(diagnostic, route):
    proof = diagnostic.get("correlation_source_guard") or {}
    seen = proof.get("route_inputs")
    steps = route["branches"][0]["steps"]
    _need(proof.get("status") == "qualified" and proof.get("reasons") == []
          and _ordinal(proof.get("owner_bodies_checked")) and isinstance(seen, list)
          and len(seen) == len(steps), "correlation_source_guard_unqualified")
    for position, (audit, step) in enumerate(zip(seen, steps, strict=True), 1):
        _need(_ordinal(audit.get("hop")) and audit["hop"] == position and _ordinal(audit.get("row"))
              and audit.get("status") == "qualified" and audit.get("reason") is None
              and _echo(audit, step["route_receipt"], ("device", "dataset", "row", "sha256")),
              "correlation_source_guard_unbound")


def _relation_field(diagnostic, selection, field):
    rows = diagnostic.get("correlations")
    admitted = _V2_RELATIONS if diagnostic["schema"] == 2 else _RELATIONS
    _need(isinstance(rows, list) and len(rows) == len(admitted), "diagnostic_correlation_missing")
    index = {row.get("kind"): row for row in rows}
    _need(index.keys() == set(admitted), "diagnostic_correlation_ambiguous")
    row = index[field]
    if row.get("status") != _MATCHED:
        raise _Hold("diagnostic_correlation_not_selected" if row.get("status") == "not_selected"
                    else "diagnostic_correlation_held")
    _need(row.get("reason") is None, "diagnostic_correlation_unqualified")
    if field == "return_rib_fib":
        return _return_relation(diagnostic, selection, row)
    wanted, layer_name, argument = {
        "forward_rib_fib": ("forward_fib", "forward_fib", "fib"),
        "forward_path_lldp": ("adjacency", "detailed_lldp", "lldp"),
        "forward_egress_port": ("port", "local_port_vlan", "port"),
    }[field]
    forward = _layer(diagnostic, "forward_rib")
    view = _layer(diagnostic, layer_name)
    _, projected = _route_envelope(diagnostic, selection, "forward_rib", forward)
    _need(selection[wanted] is not None, "diagnostic_correlation_not_selected")
    only = {key: value for key, value in selection.items() if key != "return_fib"}
    only.update({key: None for key in ("forward_fib", "adjacency", "port") if key != wanted})
    run = diagnostic["snapshot"]
    fresh = correlate_saved_diagnostic(run, only, routing=projected, **{argument: view})[_RELATIONS.index(field)]
    _need(fresh == row and bool(fresh["receipts"]), "diagnostic_correlation_receipt_mismatch")
    if field != "forward_rib_fib":
        _guard(diagnostic, forward)
    return _MATCHED, _REC, fresh["receipts"]


def _return_relation(diagnostic, selection, row):
    selected = _return_query(selection)
    _need(selected["forward_fib"] is not None, "diagnostic_correlation_not_selected")
    returned = _layer(diagnostic, "return_rib")
    fib = _layer(diagnostic, "return_fib")
    _, projected = _route_envelope(diagnostic, selected, "forward_rib", returned)
    run = diagnostic["snapshot"]
    method, branch = _route_branch(projected, run, selected)
    receipts = _fib_link(run, selected, method, branch, fib)
    _need(row == {"kind": "return_rib_fib", "status": _MATCHED, "reason": None, "receipts": receipts}
          and bool(receipts), "diagnostic_correlation_receipt_mismatch")
    return _MATCHED, _REC, receipts


def _acl_field(diagnostic, selection):
    view = _layer(diagnostic, "acl_model", "modeled_only")
    reviewed, pin = selection["acl"], diagnostic.get("acl_display_sha256")
    source, closure = view.get("source") or {}, view.get("closure") or {}
    _need(isinstance(reviewed, dict) and _pin(pin) and view.get("kind") == "ipv4_acl_evidence"
          and type(view.get("schema_version")) is int and view["schema_version"] == 1
          and view.get("acl") == reviewed["name"] and view.get("flow") == model_flow(selection["flow"])
          and source.get("sha256") == source.get("expected_sha256") == pin and source.get("sha256_matches") is True
          and source.get("header_line") == 1 and _ordinal(source["header_line"])
          and closure.get("qualified") is True and closure.get("sequences_match") is True
          and isinstance(reviewed["sequences"], list) and 1 <= len(reviewed["sequences"]) <= 512
          and closure.get("expected_sequences") == closure.get("observed_sequences") == reviewed["sequences"]
          and type(source.get("row_count")) is int and source["row_count"] == len(reviewed["sequences"])
          and type(closure.get("supported_ace_count")) is int
          and closure["supported_ace_count"] == len(reviewed["sequences"])
          and type(view.get("gap_count")) is int and view["gap_count"] == 0 and view.get("gaps") == []
          and "advisory_match" in view and view["advisory_match"] is None,
          "independent_acl_model_unbound")
    decision = view.get("decision") or {}
    action, kind = decision.get("action"), decision.get("kind")
    seq, line, line_pin = (decision.get(k) for k in ("sequence", "line", "line_sha256"))
    _need(action in {"permit", "deny"} and view.get("status") == "modeled_" + action and view.get("reason") == kind,
          "independent_acl_decision_unbound")
    if kind == "first_recorded_match":
        _need(_ordinal(seq) and seq in reviewed["sequences"] and _ordinal(line)
              and line == reviewed["sequences"].index(seq) + 2 and _pin(line_pin),
              "independent_acl_decision_unbound")
    else:
        _need(kind == "implicit_deny" and action == "deny" and seq is line is line_pin is None,
              "independent_acl_decision_unbound")
    return action, "modeled_only", [{"role": "independent_acl_definition", "acl": reviewed["name"], "sha256": pin,
                                     "decision_kind": kind, "sequence": seq, "line": line, "line_sha256": line_pin,
                                     "header_line": source["header_line"]}]


def _observe(diagnostic, field):
    try:
        _need(field not in _RETURN_FIELDS or diagnostic["schema"] == 2, "diagnostic_schema_2_required")
        selection = _selection(diagnostic)
        if field in _RIB:
            observed = _route_field(diagnostic, selection, field)
        elif field in {"forward_fib", "return_fib"}:
            observed = _fib_field(diagnostic, selection, field)
        elif field == "detailed_lldp":
            observed = _lldp_field(diagnostic, selection)
        elif field in _V2_RELATIONS:
            observed = _relation_field(diagnostic, selection, field)
        elif field == "acl_decision":
            observed = _acl_field(diagnostic, selection)
        else:
            observed = _port_field(diagnostic, selection, field)
        return (*observed, None)
    except _Hold as exc:
        return None, None, [], str(exc)
    except (KeyError, TypeError, AttributeError, IndexError):
        return None, None, [], "diagnostic_evidence_shape_unrecognized"


def evaluate_saved_conditions(diagnostic, spec):
    """Evaluate a set of reviewed exact conditions without interpreting packet behavior."""
    reviewed = validate_saved_conditions(spec)
    if (type(diagnostic) is not dict or type(diagnostic.get("schema")) is not int or diagnostic["schema"] not in (1, 2)
            or diagnostic.get("kind") != "saved_reachability_diagnostic"
            or diagnostic.get("status") != "diagnostic_report" or not _pin(diagnostic.get("snapshot_sha256"))
            or not isinstance(diagnostic.get("snapshot"), str) or not _RUN_ID.fullmatch(diagnostic["snapshot"])):
        raise ValueError("use the internally rebuilt saved diagnostic and original snapshot pin")
    if diagnostic.get("request_sha256") != reviewed["diagnostic_request_sha256"]:
        raise ValueError("condition set does not match the pinned diagnostic request SHA-256")
    observations, rows = {}, []
    for requirement in reviewed["conditions"]:
        field = requirement["field"]
        if field not in observations:
            observations[field] = _observe(diagnostic, field)
        actual, basis, locators, reason = observations[field]
        state = "unknown" if reason else "met" if actual == requirement["expected"] else "mismatch"
        rows.append({**requirement, "actual": actual, "state": state, "basis": basis,
                     "reason": reason if state != "mismatch" else "qualified_observed_value_differs",
                     "locators": deepcopy(locators)})
    by_state = Counter(row["state"] for row in rows)
    status = ("recorded_condition_mismatch" if by_state["mismatch"] else
              "insufficient_recorded_evidence" if by_state["unknown"] else "recorded_conditions_met")
    return {
        "schema": 1, "kind": "saved_diagnostic_conditions", "status": status,
        "snapshot": diagnostic["snapshot"], "snapshot_sha256": diagnostic["snapshot_sha256"],
        "diagnostic_request_sha256": reviewed["diagnostic_request_sha256"],
        "conditions_sha256": digest(encode(reviewed)), "conditions": rows,
        "counts": {"total": len(rows), **{key: by_state[key] for key in ("met", "mismatch", "unknown")}},
        "statement_scope": _SCOPE,
    }
