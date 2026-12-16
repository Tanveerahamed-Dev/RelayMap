"""Compose optional recorded layers without computing any reachability verdict."""

import json
from pathlib import Path
import re

from .diagnostic_request import MAX_DIAGNOSTIC_REQUEST, decode_diagnostic_request, model_flow
from .diagnostic_route_guard import guard_literal_route_links
from .engine import digest, verify
from .forwarding_path_review import explain_forwarding_path
from .inventory import read_file
from .ipv4_acl_evidence import MAX_ACL_BYTES, explain_ipv4_acl
from .lldp_port_review import explain_saved_lldp_pair
from .port_vlan_review import explain_saved_port_vlan
from .route_pair_evidence import explain_route_pair
from .storage import local_folder, local_output


_LAYER_MAX = 512 << 10
_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
_ENCODER = json.JSONEncoder(ensure_ascii=True, allow_nan=False, separators=(",", ":"), sort_keys=True)
_SCOPE = (
    "An offline diagnostic of separate exact observations from one pinned saved run. "
    "No result here proves reachability, drop, delivery, deployed policy or correct packet path. "
    "Current means assigned to this saved run, not synchronized or current network time. "
    "The optional ACL is an independent reviewed packet model with no attachment."
)
_UNESTABLISHED = {
    "live_reachability": "not_evaluated", "physical_path_or_attachment": "not_evaluated",
    "policy_attachment_and_enforcement": "not_evaluated", "nat_or_state": "not_evaluated",
    "asic_or_frames": "not_evaluated", "service_or_delivery": "not_evaluated",
    "return_fib": "not_evaluated", "synchronized_capture": "not_evaluated",
}
_DESCRIPTIONS = {
    "forward_rib": "One forward RIB direction toward the explicitly declared terminal.",
    "return_rib": "A separately evaluated return RIB direction, not an assumed inverse.",
    "forward_fib": "Explicit selected local FIB evidence for the original forward destination.",
    "return_fib": "Independently selected local FIB evidence toward the original declared source address.",
    "detailed_lldp": "One separate exact two-sided saved LLDP detail observation.",
    "local_port_vlan": "Separate printed port status, selected VLAN membership and STP fields.",
    "acl_model": "A separate reviewed model for this declared tuple, not deployed policy.",
}


def _pin(value, label):
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise ValueError(f"{label} requires a separate lowercase SHA-256")
    return value


def _read_pinned(file, limit, expected, label):
    body = read_file(local_output(Path(file)), limit)
    if digest(body) != expected:
        raise ValueError(f"{label} digest mismatch")
    return body


def _fits(value):
    length = 1
    for part in _ENCODER.iterencode(value):
        length += len(part)
        if length > _LAYER_MAX:
            return False
    return True


def _reasons(values, default):
    result = []
    for item in values:
        token = item.get("reason") if isinstance(item, dict) else item
        if isinstance(token, str) and token and token not in result:
            result.append(token)
            if len(result) >= 16:
                break
    return result or [default]


def _read_question(request, expected_request, acl_display, expected_acl):
    request_pin = _pin(expected_request, "diagnostic request")
    manifest = decode_diagnostic_request(_read_pinned(request, MAX_DIAGNOSTIC_REQUEST, request_pin, "diagnostic request"))
    if (manifest["acl"] is not None) != (acl_display is not None and expected_acl is not None) or (
            (acl_display is None) != (expected_acl is None)):
        raise ValueError("supply a separately pinned ACL display only when the request selects an ACL model")
    return manifest, request_pin


def _read_acl(acl_display, expected_acl):
    if acl_display is None:
        return None, None
    pin = _pin(expected_acl, "independent ACL display")
    return _read_pinned(acl_display, MAX_ACL_BYTES, pin, "independent ACL display"), pin


def build_saved_diagnostic(run, request, *, expected, expected_request, acl_display=None, expected_acl=None):
    """Pin one snapshot and one question before asking any saved-layer reader."""
    source_pin = _pin(expected, "saved snapshot")
    manifest, request_pin = _read_question(request, expected_request, acl_display, expected_acl)
    root = local_folder(Path(run), strict=True)
    snapshot = verify(root, expected=source_pin)
    body, independent_acl_sha = _read_acl(acl_display, expected_acl)
    return _assemble(root, snapshot, manifest, source_pin, request_pin, body, independent_acl_sha)


def _return_link(correlate, snapshot, selection, paired, independent_fib):
    # Role orientation selects the already evaluated return branch. Never
    # reverse a forward path or copy the original forward dataset map.
    flow = selection["flow"]
    reversed_flow = {**flow, "source": flow["destination"], "destination": flow["source"]}
    directed = {
        "flow": reversed_flow, "max_hops": selection["max_hops"], "forward_fib": selection["return_fib"],
        "adjacency": None, "port": None, "acl": None,
    }
    return_routing = None if paired is None else {
        **paired, "source": paired["destination"], "destination": paired["source"],
        "forward": paired["return"], "return": paired["forward"],
    }
    matched = correlate(snapshot["id"], directed, routing=return_routing, fib=independent_fib)[0]
    reason = matched["reason"]
    if reason is not None:
        reason = "_".join("return" if part == "forward" else part for part in reason.split("_"))
    return {**matched, "kind": "return_rib_fib", "reason": reason}


def _assemble(root, snapshot, selection, source_pin, request_pin, acl_body, acl_sha):
    from .diagnostic_correlations import correlate_saved_diagnostic

    flow = selection["flow"]
    source, target = flow["source"], flow["destination"]
    max_hops = selection["max_hops"]
    devices = {item["name"] for item in snapshot["devices"]}
    direct = snapshot.get("schema") == 3 and not (snapshot.get("provider") or snapshot.get("controller"))
    layers = {}

    def layer(key, state, why=(), view=None):
        if view is not None and not _fits(view):
            state, why, view = "held", ["whole_layer_projection_limit"], None
        layers[key] = {"state": state, "description": _DESCRIPTIONS[key], "reasons": list(why), "evidence": view}
        return view

    route_query = source["device"] in devices and target["device"] in devices
    routing = paired = None
    if direct and route_query:
        routing = paired = explain_route_pair(snapshot, source["device"], source["ip"], target["device"], target["ip"],
                                              source_vrf=source["vrf"], destination_vrf=target["vrf"], max_hops=max_hops)
        for key, direction in (("forward_rib", "forward"), ("return_rib", "return")):
            view = routing[direction]
            good = view["pair_status"] == "recorded_rib_direction"
            layer(key, "recorded" if good else "held",
                  () if good else _reasons(view["pair_gaps"], "saved_rib_direction_withheld"), view)
        if layers["forward_rib"]["evidence"] is None:
            # A report does not link evidence omitted by its projection cap.
            routing = None
    else:
        problem = "requires_direct_schema3" if not direct else "declared_routing_device_not_in_run"
        layer("forward_rib", "held", [problem])
        layer("return_rib", "held", [problem])

    def fib_layer(key, origin, endpoint, chosen):
        if chosen is None:
            return layer(key, "not_selected")
        if not direct or origin["device"] not in devices or not chosen.keys() <= devices:
            return layer(key, "held", ["requires_direct_schema3" if not direct else "selected_forwarding_device_not_in_run"])
        view = explain_forwarding_path(root, snapshot, origin["device"], endpoint["ip"], vrf=origin["vrf"],
                                       selections=chosen, max_hops=max_hops)
        good = view["status"] == "recorded_rib_fib_path"
        return layer(key, "recorded" if good else "held",
                     () if good else _reasons(view["evidence_gaps"], "saved_fib_direction_withheld"), view)

    fib = fib_layer("forward_fib", source, target, selection["forward_fib"])
    independent_return = None
    if selection["schema"] == 2:
        independent_return = fib_layer("return_fib", target, source, selection["return_fib"])

    edge = None
    selected = selection["adjacency"]
    if selected is None:
        layer("detailed_lldp", "not_selected")
    elif not direct or not set(selected.values()) <= devices:
        layer("detailed_lldp", "held", ["requires_direct_schema3" if not direct else "selected_lldp_device_not_in_run"])
    else:
        edge = explain_saved_lldp_pair(root, snapshot, selected["source"], selected["target"])
        good = edge["status"] == "recorded_reciprocal_lldp_detail"
        edge = layer("detailed_lldp", "recorded" if good else "held",
                     () if good else _reasons([edge["reason"], *edge["evidence_gaps"]], "saved_lldp_edge_withheld"), edge)

    port = None
    selected = selection["port"]
    if selected is None:
        layer("local_port_vlan", "not_selected")
    elif not direct or selected["device"] not in devices:
        layer("local_port_vlan", "held", ["requires_direct_schema3" if not direct else "selected_port_device_not_in_run"])
    else:
        port = explain_saved_port_vlan(root, snapshot, selected["device"], selected["port"], selected["switchport"],
                                       selected["vlan"], dataset=selected["dataset"])
        good = port["status"] == "recorded_local_port_vlan_fields"
        port = layer("local_port_vlan", "recorded" if good else "held",
                     () if good else _reasons([port["reason"], *port["evidence_gaps"]], "saved_port_fields_withheld"), port)

    selected = selection["acl"]
    if selected is None:
        layer("acl_model", "not_selected")
    else:
        modeled = explain_ipv4_acl(acl_body, model_flow(flow), acl=selected["name"], expected_sha256=acl_sha,
                                   expected_sequences=selected["sequences"])
        good = modeled["status"] in {"modeled_permit", "modeled_deny"}
        layer("acl_model", "modeled_only" if good else "held",
              () if good else _reasons([modeled["reason"], *modeled["gaps"]], "acl_model_withheld"), modeled)

    picks = {key: value for key, value in selection.items() if key not in {"schema", "return_fib"}}
    correlations = correlate_saved_diagnostic(snapshot["id"], picks, routing=routing, fib=fib, lldp=edge, port=port)
    correlations, source_guard = guard_literal_route_links(root, snapshot, routing, correlations)
    limits = dict(_UNESTABLISHED)
    if selection["schema"] == 2:
        return_rib = paired if layers["return_rib"]["evidence"] is not None else None
        correlations.append(_return_link(correlate_saved_diagnostic, snapshot, selection, return_rib, independent_return))
        del limits["return_fib"]
        limits["actual_return_delivery"] = "not_evaluated"
    counts = {word: sum(item["state"] == word for item in layers.values())
              for word in ("recorded", "held", "not_selected", "modeled_only")}
    return {"schema": selection["schema"], "kind": "saved_reachability_diagnostic", "status": "diagnostic_report",
            "snapshot": snapshot["id"], "snapshot_sha256": source_pin, "snapshot_source": snapshot["source"],
            "request_sha256": request_pin, "acl_display_sha256": acl_sha, "selection": selection,
            "layers": layers, "correlations": correlations, "correlation_source_guard": source_guard,
            "counts": counts, "unestablished": limits, "statement_scope": _SCOPE}
