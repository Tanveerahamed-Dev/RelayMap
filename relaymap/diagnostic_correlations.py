"""Join only exact observations from existing offline, verified readers.

No collection, network I/O, inferred labels, packet behavior, or policy
conclusion is produced. The caller retains the complete independent views.
"""

import re


_KINDS = (
    "forward_rib_fib", "forward_path_lldp", "forward_egress_port",
)
_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
_DIRECT = {"files", "toolkit", "ssh", "network"}
_TERMINAL = {"connected_route": "attached", "local_route": "receive"}
_PORT = re.compile(
    r"(?:Eth(?:ernet)?[1-9][0-9]{0,2}/[1-9][0-9]{0,2}"
    r"|(?:Gi|Fa)(?:0|[1-9][0-9]{0,2})(?:/(?:0|[1-9][0-9]{0,2})){1,2})", re.ASCII,
)
_STEP = ("device", "dataset", "row", "sha256", "vrf", "via", "prefix", "interfaces", "next_vrf", "terminal")
_REF = ("device", "dataset", "row", "sha256")


class _Hold(Exception):
    pass


def _need(condition, reason):
    if not condition:
        raise _Hold(reason)


def _ordinal(value):
    return type(value) is int and value > 0


def _pin(value):
    return isinstance(value, str) and _SHA.fullmatch(value) is not None


def _same_origin(view, run):
    return view.get("basis") == "current" and view.get("origin_snapshot") == run


def _echo(view, other, keys):
    return all(key in view and key in other and view[key] == other[key] for key in keys)


def _bound(view, ref, run):
    return (isinstance(view, dict) and _echo(view, ref, _REF) and _ordinal(view["row"])
            and _pin(view["sha256"]) and _same_origin(view, run)
            and view.get("binding") == "bound" and bool(view.get("captured")))


def _loc(role, hop, device, ref, run, *, row=None, lines=()):
    row = ref["row"] if row is None else row
    _need(_ordinal(row) and _pin(ref["sha256"]) and all(_ordinal(i) for i in lines), "raw_locator_unbound")
    return {
        "role": role, "hop": hop, "device": device, "dataset": ref["dataset"], "row": row,
        "sha256": ref["sha256"], "origin_snapshot": run, "raw_lines": list(dict.fromkeys(lines)),
    }


def _native_scope(label):
    return "" if label == "@unnamed" else label


def _route_branch(routing, run, selection):
    _need(isinstance(routing, dict), "route_pair_unavailable")
    _need(routing.get("snapshot") == run, "routing_snapshot_mismatch")
    method = routing.get("snapshot_source")
    _need(method in _DIRECT, "routing_not_current_direct_run")
    forward = routing.get("forward")
    _need(isinstance(forward, dict), "forward_rib_direction_unavailable")
    _need(forward.get("snapshot") == run and forward.get("snapshot_source") == method,
          "routing_snapshot_mismatch")
    source, dest = (selection["flow"][k] for k in ("source", "destination"))
    native = _native_scope(source["vrf"])
    _need((routing.get("source"), routing.get("destination"),
           forward.get("declared_start"), forward.get("declared_terminal"),
           forward.get("source"), forward.get("destination")) ==
          (source, dest, source, dest, source["device"], dest["ip"]), "routing_endpoint_anchor_mismatch")
    _need(forward.get("vrf_requested") == native, "routing_scope_mismatch")
    branches = forward.get("branches")
    _need(forward.get("truncated") is False and isinstance(branches, list) and len(branches) == 1,
          "single_complete_forward_branch_required")
    _need(forward.get("pair_status") == "recorded_rib_direction" and forward.get("status") == "candidate"
          and forward.get("pair_gaps") == [] and forward.get("evidence_gaps") == [],
          "forward_rib_direction_unqualified")
    branch = branches[0]
    steps = branch.get("steps")
    _need(branch.get("evidence_status") == "recorded_candidate" and branch.get("evidence_gaps") == []
          and isinstance(steps, list) and 1 <= len(steps) <= selection["max_hops"],
          "forward_branch_count_or_evidence_mismatch")
    devices = [step["device"] for step in steps]
    _need(devices[0] == source["device"] and devices[-1] == dest["device"] == branch.get("device")
          and len(devices) == len(set(devices)) and branch.get("stop") in _TERMINAL
          and steps[-1].get("terminal") == branch["stop"], "forward_branch_endpoint_or_order_mismatch")
    _need(all(step.get("vrf") == native for step in steps) and steps[-1]["vrf"] == _native_scope(dest["vrf"]),
          "forward_branch_scope_mismatch")

    for index, step in enumerate(steps):
        _need(_bound(step.get("route_receipt"), step, run), "forward_native_route_receipt_unbound")
        owners = step.get("owners")
        _need(isinstance(owners, list), "forward_owner_receipt_unbound")
        if index == len(steps) - 1:
            _need(not owners and step.get("via") is None, "forward_terminal_mismatch")
            continue
        _need(step.get("terminal") is None and owners, "forward_branch_endpoint_or_order_mismatch")
        _need(all(
            owner.get("device") == devices[index + 1] and owner.get("address") == step.get("via")
            and owner.get("vrf") == (native or None) and owner.get("interface")
            and type(owner.get("family")) is int and owner["family"] == 4
            and _bound(owner.get("receipt"), owner, run)
            for owner in owners
        ), "forward_owner_receipt_unbound")
    return method, branch


def _one(values):
    return values[0] if isinstance(values, list) and len(values) == 1 else {}


def _raw_row(audit, row):
    _need(isinstance(audit, dict) and audit.get("status") == "qualified", "strict_fib_hop_audit_unqualified")
    witness = _one(audit.get("witnesses"))
    _need(_ordinal(witness.get("row_number")) and witness["row_number"] == row,
          "strict_fib_raw_row_mismatch")
    return witness


def _lookup_echo(hop, step, ref, run, destination, selection):
    lookup = hop.get("lookup") or {}
    _need((lookup.get("snapshot"), lookup.get("device"), lookup.get("address"), lookup.get("basis"),
           lookup.get("table")) == (run, step["device"], destination, "current", selection),
          "fib_local_lookup_anchor_mismatch")
    action = _TERMINAL.get(step["terminal"], "via")
    for side, proof, scope in (("routing", step["route_receipt"], step["vrf"]),
                               ("forwarding", ref, "default/base")):
        table = lookup.get(side) or {}
        path = _one(table.get("paths"))
        _need((table.get("prefix"), table.get("scope"), table.get("sha256")) ==
              (step["prefix"], scope, proof["sha256"]) and type(table.get("candidates")) is int
              and table["candidates"] == 1 and table.get("state") == "matched"
              and _ordinal(path.get("row")) and path["row"] == proof["row"]
              and path.get("action") == action and step["interfaces"] == [path.get("interface")]
              and isinstance(path["interface"], str) and bool(path["interface"]),
              "fib_local_path_echo_mismatch")
        if action == "via":
            _need(path.get("token") == step["via"], "fib_local_next_hop_mismatch")
        elif side == "forwarding":
            _need(isinstance(path.get("token"), str) and path["token"].casefold() == action,
                  "fib_local_terminal_echo_mismatch")


def _raw_owner_locator(hop, step, item, run, position):
    owner = _one(step["owners"])
    _need(owner and hop.get("raw_owner_evidence") == item and
          item.get("status") == "qualified" and item.get("evidence_gaps") == []
          and (item.get("address"), item.get("vrf")) == (owner["address"], owner["vrf"]),
          "strict_fib_owner_hop_unqualified")
    matches = [
        witness for witness in item.get("witnesses", [])
        if (witness.get("device"), witness.get("dataset"), witness.get("row_number"),
            witness.get("sha256"), witness.get("origin_snapshot"), witness.get("address"),
            witness.get("interface"), witness.get("vrf"), witness.get("role"), witness.get("captured"))
        == (owner["device"], owner["dataset"], owner["row"], owner["sha256"], run, owner["address"],
            owner["interface"], owner["vrf"], "primary", owner["receipt"]["captured"])
    ]
    _need(len(matches) == 1 and _ordinal(matches[0].get("row_number")), "strict_fib_owner_source_mismatch")
    return _loc("next_hop_owner", position, owner["device"], owner["receipt"], run,
                lines=(matches[0].get("line_number"),))


def _fib_link(run, selection, method, branch, fib):
    _need(isinstance(fib, dict), "strict_fib_view_unavailable")
    _need(fib.get("snapshot") == run and fib.get("snapshot_source") == method, "fib_snapshot_mismatch")
    source, dest = (selection["flow"][k] for k in ("source", "destination"))
    _need((fib.get("source"), fib.get("destination")) == (source["device"], dest["ip"]),
          "fib_endpoint_anchor_mismatch")
    _need(fib.get("vrf") == source["vrf"], "fib_scope_mismatch")
    chosen = selection["forward_fib"]
    _need(fib.get("selections") == chosen and type(fib.get("max_hops")) is int
          and fib["max_hops"] == selection["max_hops"], "fib_selection_or_budget_mismatch")
    _need(fib.get("status") == "recorded_rib_fib_path" and fib.get("parsed_status") == "parsed_rib_fib_path"
          and fib.get("evidence_gaps") == [], "strict_fib_direction_unqualified")
    owners = fib.get("raw_owner_audit") or {}
    _need(fib.get("raw_rib_status") == fib.get("raw_fib_status") == owners.get("status") == "qualified"
          and owners.get("evidence_gaps") == [], "strict_fib_raw_audits_unqualified")
    route = fib.get("route") or {}
    _need((route.get("snapshot"), route.get("snapshot_source"), route.get("source"), route.get("destination"),
           route.get("vrf_requested")) == (run, method, source["device"], dest["ip"], _native_scope(source["vrf"])),
          "fib_embedded_route_anchor_mismatch")
    inner = _one(route.get("branches"))
    _need(route.get("status") == "candidate" and route.get("truncated") is False
          and route.get("evidence_gaps") == [] and inner.get("evidence_status") == "recorded_candidate"
          and inner.get("evidence_gaps") == [] and _echo(inner, branch, ("device", "stop")),
          "fib_embedded_branch_mismatch")

    steps = branch["steps"]
    other, hops, owner_hops = inner.get("steps"), fib.get("hops"), owners.get("per_hop")
    _need(all(isinstance(items, list) for items in (other, hops, owner_hops))
          and len(other) == len(hops) == len(steps) and len(owner_hops) == len(steps) - 1
          and set(chosen) == {step["device"] for step in steps}, "fib_ordered_hop_count_mismatch")
    receipts = []
    for i, (step, copy, hop) in enumerate(zip(steps, other, hops, strict=True), 1):
        _need(_echo(copy, step, (*_STEP, "route_receipt", "owners"))
              and _ordinal(copy.get("row")) and _ordinal(hop.get("position")) and hop["position"] == i,
              "fib_ordered_route_step_mismatch")
        device, selected = step["device"], chosen[step["device"]]
        _need((hop.get("device"), hop.get("destination"), hop.get("vrf"), hop.get("selection")) ==
              (device, dest["ip"], step["vrf"], selected) and _same_origin(hop, run),
              "fib_hop_query_or_scope_mismatch")
        _need(hop.get("status") == "recorded_rib_fib_hop" and hop.get("parsed_status") == "parsed_rib_fib_hop"
              and hop.get("evidence_gaps") == [], "strict_fib_hop_unqualified")
        rib = hop.get("route_receipt")
        fb = hop.get("forwarding_receipt")
        _need(rib == step["route_receipt"] and _bound(rib, step, run)
              and isinstance(fb, dict) and _bound(fb, {**fb, "device": device, "dataset": selected}, run),
              "fib_hop_receipt_mismatch")
        a = _raw_row(hop.get("raw_rib_audit"), rib["row"])
        b = _raw_row(hop.get("raw_fib_audit"), fb["row"])
        _need(type(b.get("path_position")) is int and b["path_position"] == 1 and b.get("marked") is False,
              "strict_fib_raw_path_mismatch")
        _lookup_echo(hop, step, fb, run, dest["ip"], selected)
        receipts.extend((
            _loc("rib", i, device, rib, run, lines=(a.get("prefix_line"), a.get("nexthop_line"))),
            _loc("fib", i, device, fb, run, lines=(b.get("prefix_line"), b.get("nexthop_line"))),
        ))
        if i < len(steps):
            item = owner_hops[i - 1]
            _need(type(item.get("hop")) is int and item["hop"] == i, "strict_fib_owner_order_mismatch")
            receipts.append(_raw_owner_locator(hop, step, item, run, i))
    return receipts


def _literal(value):
    return isinstance(value, str) and _PORT.fullmatch(value) is not None


def _egress(step):
    port = _one(step.get("interfaces"))
    _need(_literal(port), "forward_literal_single_egress_required")
    return port


def _display_loc(role, hop, view, receipt, witness, run, dataset, lines):
    row = witness.get("row_number")
    _need(_same_origin(view, run) and view.get("snapshot") == run and _ordinal(row)
          and isinstance(receipt, dict) and receipt.get("dataset") == dataset and receipt.get("status") == "ok"
          and _ordinal(receipt.get("parsed_rows")) and row <= receipt["parsed_rows"] and receipt.get("captured"),
          "current_display_receipt_unbound")
    return _loc(role, hop, view["device"], receipt, run, row=row, lines=lines)


def _lldp_link(run, query, method, branch, view):
    _need(isinstance(view, dict), "detailed_lldp_view_unavailable")
    _need(view.get("snapshot") == run and view.get("snapshot_source") == method, "lldp_snapshot_mismatch")
    source, target = query["source"], query["target"]
    _need(view.get("source") == source and view.get("target") == target, "lldp_edge_selection_mismatch")
    steps = branch["steps"]
    chosen = [(i + 1, current) for i, (current, following) in enumerate(zip(steps, steps[1:]))
              if current["device"] == source and following["device"] == target]
    _need(len(chosen) == 1, "selected_edge_not_unique_directed_forward_step")
    position, step = chosen[0]
    from_port = _egress(step)
    owner = _one(step.get("owners"))
    _need(owner and _literal(owner["interface"]), "forward_literal_single_owner_port_required")
    to_port = owner["interface"]
    _need(view.get("status") == "recorded_reciprocal_lldp_detail" and view.get("evidence_gaps") == []
          and view.get("projection_status") == "recorded_adjacency"
          and type(view.get("selected_hop_count")) is int and view["selected_hop_count"] == 1,
          "strict_lldp_detail_unqualified")
    _need(view.get("edge") == {"from": source, "from_port": from_port, "to": target, "to_port": to_port},
          "lldp_literal_port_echo_mismatch")
    inputs = view.get("inputs")
    _need(isinstance(inputs, list) and len(inputs) == 2, "strict_lldp_two_sources_required")
    receipts = [_loc("rib", position, source, step["route_receipt"], run),
                _loc("next_hop_owner", position, target, owner["receipt"], run)]
    for item, direction, device, local, remote in (
        (inputs[0], "forward", source, from_port, to_port),
        (inputs[1], "reverse", target, to_port, from_port),
    ):
        _need((item.get("device"), item.get("direction"), item.get("local_port"), item.get("remote_port")) ==
              (device, direction, local, remote) and item.get("snapshot_source") == method
              and item.get("status") == "recorded_lldp_detail_ports" and item.get("reason") is None,
              "lldp_source_direction_or_label_mismatch")
        declared = item.get("receipt") or {}
        table = item.get("table_receipt") or {}
        audit = item.get("raw_audit") or {}
        witness = audit.get("witness") or {}
        _need(declared.get("binding") == "bound" and _echo(declared, table, ("dataset", "sha256", "captured"))
              and _ordinal(declared.get("row")) and declared["row"] == witness.get("row_number")
              and audit.get("status") == "qualified"
              and (witness.get("local_port"), witness.get("remote_port")) == (local, remote),
              "lldp_raw_witness_mismatch")
        receipts.append(_display_loc("lldp_" + direction, position, item, table, witness, run, "lldp",
                                     (witness.get("local_line"), witness.get("remote_line"))))
    return receipts


def _port_link(run, query, method, branch, view):
    _need(isinstance(view, dict), "saved_port_vlan_view_unavailable")
    _need(view.get("snapshot") == run and view.get("snapshot_source") == method, "port_snapshot_mismatch")
    device = query["device"]
    _need(_echo(view, query, ("device", "port", "switchport", "vlan"))
          and type(view["vlan"]) is int and view.get("stp_dataset") == query["dataset"],
          "port_vlan_selection_mismatch")
    chosen = [(i + 1, step) for i, step in enumerate(branch["steps"][:-1]) if step["device"] == device]
    _need(len(chosen) == 1, "selected_device_not_unique_forward_egress")
    position, step = chosen[0]
    _need(_egress(step) == query["port"], "egress_literal_port_echo_mismatch")
    _need(view.get("status") == "recorded_local_port_vlan_fields" and view.get("evidence_gaps") == []
          and _same_origin(view, run), "saved_port_vlan_fields_unqualified")
    receipts = [_loc("rib", position, device, step["route_receipt"], run)]
    for name, status, dataset, label, port in (
        ("port_status_evidence", "recorded_port_status", "ports", "port", query["port"]),
        ("switchport_evidence", "recorded_switchport_membership", "switchports", "port", query["switchport"]),
        ("stp_evidence", "recorded_stp_port_fields", query["dataset"], "interface", query["port"]),
    ):
        child = view.get(name) or {}
        audit = child.get("raw_audit") or {}
        witness = audit.get("witness") or {}
        _need(child.get("status") == status and child.get("reason") is None and child.get("device") == device
              and child.get("platform") == view.get("platform") and child.get("snapshot_source") == method
              and audit.get("status") == "qualified" and witness.get(label) == port,
              "port_vlan_raw_witness_mismatch")
        lines = [witness.get("line_number")]
        if name == "switchport_evidence":
            _need(type(witness.get("vlan")) is int and witness["vlan"] == query["vlan"],
                  "port_vlan_raw_witness_mismatch")
            lines.extend((witness.get("mode_line"), witness.get("source_line")))
            if "source_end_line" in witness:
                lines.append(witness["source_end_line"])
        elif name == "stp_evidence":
            _need(witness.get("vlan_id") == str(query["vlan"]), "port_vlan_raw_witness_mismatch")
            lines.append(witness.get("vlan_line"))
        receipts.append(_display_loc(name.removesuffix("_evidence"), position, child, child.get("receipt"),
                                     witness, run, dataset, lines))
    return receipts


def _checked(call, *args):
    try:
        return None, call(*args)
    except _Hold as error:
        return str(error), None
    except (KeyError, TypeError, AttributeError, IndexError):
        # A mismatched internal result schema is not correlation evidence.
        return "evidence_shape_unrecognized", None


def correlate_saved_diagnostic(snapshot_id, selection, *, routing=None, fib=None, lldp=None, port=None):
    """Correlate internally generated saved views for one normalized selection."""
    if (type(selection) is not dict or set(selection) != {"flow", "max_hops", "forward_fib", "adjacency", "port", "acl"}
            or not isinstance(snapshot_id, str) or not snapshot_id
            or type(selection["max_hops"]) is not int or not 1 <= selection["max_hops"] <= 16):
        raise ValueError("choose one normalized bounded saved diagnostic")
    chosen = (selection["forward_fib"], selection["adjacency"], selection["port"])
    issue, route = (_checked(_route_branch, routing, snapshot_id, selection)
                    if any(item is not None for item in chosen) else (None, None))
    requests = (
        (_fib_link, selection, fib), (_lldp_link, selection["adjacency"], lldp), (_port_link, selection["port"], port),
    )
    results = []
    for kind, requested, (correlate, query, view) in zip(_KINDS, chosen, requests, strict=True):
        if requested is None:
            status, reason, references = "not_selected", None, []
        elif issue is not None:
            status, reason, references = "inconclusive", issue, []
        else:
            reason, references = _checked(correlate, snapshot_id, query, *route, view)
            status = "inconclusive" if reason is not None else "matched_recorded_observations"
        results.append({"kind": kind, "status": status, "reason": reason, "receipts": references or []})
    return results
