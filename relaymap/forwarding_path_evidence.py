"""Compare one recorded RIB branch to explicit per-device forwarding tables.

Only saved observations are used. The caller must first verify the snapshot.
Neither an accepted comparison nor a terminal route proves packet delivery.
"""

from collections import defaultdict
from datetime import datetime
from ipaddress import IPv4Address, IPv4Network

from . import facts, forwarding
from . import forwarding_tables as tables
from .ip_observations import _nx_ips
from .review_request import _hops, _ip, _vrf
from .route_evidence import _origin, _receipt, explain_route_evidence
from .routing import prefix, terminal_route


_TERMINALS = {"connected_route": "attached", "local_route": "receive"}
_UNKNOWN = (
    "hardware_programming", "synchronized_state", "scope_equivalence", "adjacency",
    "physical_attachment", "endpoint_ownership", "policy", "nat", "return_path",
    "service", "reachability", "delivery",
)
_SCOPE = (
    "One direction, one parsed IPv4 RIB branch. This projection alone does not audit raw "
    "route bodies or establish complete address ownership. Each selected local RIB and FIB "
    "is compared for the original destination, not a recursive next hop. Qualification "
    "requires the captured Nexus default RIB and default/base FIB labels. Matching "
    "labels do not establish a shared routing domain. Hop status is local only; a single "
    "matching hop cannot qualify the whole direction. Receipts locate one-based native "
    "parsed rows, not raw lines. Current means this run; times can be import times. "
    "No adjacency, ASIC state, physical attachment, policy, NAT, return path or packet "
    "delivery is established."
)


def _bound(origins, results, ref, role, gaps, reported=None):
    """Rebind instead of assuming a nested lookup's local basis covers continuation."""
    receipt = _receipt(origins, results, ref)
    if receipt["binding"] == "bound":
        try:
            if datetime.fromisoformat(receipt["captured"]).utcoffset() is None:
                receipt["binding"] = "capture_time_missing"
        except (TypeError, ValueError):
            receipt["binding"] = "capture_time_missing"
    if receipt["binding"] != "bound":
        gaps.add(role + "_" + receipt["binding"])
    if receipt["basis"] != "current":
        gaps.add(role + "_origin_" + receipt["basis"])
    if reported is not None and (receipt != reported or type(reported.get("row")) is not int):
        gaps.add(role + "_receipt_mismatch")
    return receipt


def _check_owner(step, following, devices, origins, results, gaps):
    owners = step["owners"]
    if following is None:
        if step["terminal"] not in _TERMINALS or owners:
            gaps.add("terminal_route_not_established")
        return
    if step["terminal"] or len(owners) != 1:
        gaps.add("single_next_hop_owner_required")
        return
    owner = owners[0]
    _bound(origins, results, owner, "owner", gaps, owner["receipt"])
    if (owner["device"] != following["device"] or owner["address"] != step["via"]
            or not owner["interface"] or owner["family"] != 4
            or owner["vrf"] != step["vrf"] or owner["vrf"] != following["vrf"]):
        gaps.add("owner_chain_mismatch")
        return
    # A hashed table alone cannot tell two native owner rows apart.
    claimed = {k: v for k, v in owner.items() if k != "receipt"}
    observed = facts.addresses(facts.interfaces(devices[owner["device"]]))
    if not any(row == claimed for row in observed):
        gaps.add("owner_reference_mismatch")


def _detail_reason(row, via, secondary):
    # Use the same primary/subnet and aligned secondary validation as the
    # existing IP comparison. A borrowed address is not an ownership witness.
    try:
        _, mode, problem = _nx_ips(row)
    except (KeyError, TypeError):
        return "owner_address_scope_unknown"
    if mode == "unnumbered":
        return "owner_unnumbered"
    if problem or mode != "numbered":
        return "owner_address_scope_unknown"
    if via in secondary:
        return "owner_secondary_conflict"
    if row.get("ip_address") != via:
        return "owner_address_conflict"
    return None


def _owner_details(steps, devices, origins, results):
    """Cross-check omitted native details, never create a new next-hop owner.

    The ordinary projection emits only the primary Nexus IP address. Inspect
    selected detailed tables once for competing secondary addresses or a
    contradiction on the exact owner interface. A different explicit VRF is
    not this question; missing scope is NOT the default VRF.
    """
    checks = [(set(), {"conflict_count": 0, "conflicts": [], "truncated": False}) for _ in steps]
    by_via, by_slot, by_device = defaultdict(set), defaultdict(set), defaultdict(set)
    for i, step in enumerate(steps):
        if step["via"] and len(step["owners"]) == 1:
            owner = step["owners"][0]
            by_via[step["via"]].add(i)
            by_slot[owner["device"], owner["interface"]].add(i)
            by_device[owner["device"]].add(i)
    if not by_via:
        return checks

    def hold(i, reason, name, table, number=None, port=None, vrf=None, field=None):
        gaps, detail = checks[i]
        gaps.add(reason)
        detail["conflict_count"] += 1
        ref = {"device": name, "dataset": "ip_interfaces", "row": number,
               "sha256": table.get("sha256") if table else None}
        if number is None:
            receipt = {**ref, **origins[name], "binding": "dataset_unavailable", "captured": None}
        else:
            receipt = _bound(origins, results, ref, "owner_detail", gaps)
        if len(detail["conflicts"]) >= 8:
            detail["truncated"] = True
            return
        detail["conflicts"].append({
            "reason": reason, "interface": port, "vrf": vrf, "field": field, "receipt": receipt,
        })

    for name, device in devices.items():
        if device["platform"] != tables.NX:
            continue
        requested = device["datasets"].count("ip_interfaces")
        found = [r for r in device["results"] if r["dataset"] == "ip_interfaces"]
        if not requested and not found:
            continue  # The optional detail is not a prerequisite for a brief observation.
        table = found[0] if len(found) == 1 else None
        if requested != 1 or not table or table["status"] != "ok":
            for i in by_device.get(name, ()):
                hold(i, "owner_detail_unavailable", name, table)
            continue
        for number, row in enumerate(table["rows"], 1):
            port, scope = facts._label(row.get("interface")), facts._label(row.get("vrf"))
            # Index malformed CIDR-shaped values for a possible hold only;
            # _nx_ips below still has to validate the original native fields.
            primary = facts._label(row.get("ip_address")) or ""
            primary = primary.partition("/")[0]
            secondary = {s.partition("/")[0] for s in facts._strings(row.get("secondary_ip_address"))}
            relevant = set(by_slot.get((name, port), ()))
            for address in (primary, *secondary):
                relevant.update(by_via.get(address, ()))
            for i in relevant:
                step = steps[i]
                if scope and scope != step["vrf"]:
                    continue
                via = step["via"]
                reason = _detail_reason(row, via, secondary) if scope else "owner_scope_unconfirmed"
                if reason:
                    field = "secondary_ip_address" if via in secondary else "ip_address"
                    hold(i, reason, name, table, number, port, scope, field)
    return checks


def _proof_complete(platform, table):
    if table["status"] != "ok":
        return True  # Existing lookup reports the read/parse failure.
    proof = table.get("forwarding_proof", {})
    count = len(table["rows"])
    if (not proof.get("scope") or type(proof.get("prefix_lines")) is not int
            or proof["prefix_lines"] != count):
        return False
    if platform == tables.NX:
        try:
            return len(forwarding._markers(table)) == (count + 7) // 8
        except (ValueError, TypeError):
            return False
    return table["dataset"] != tables.DETAIL or proof.get("declared") == count


def _lookup(snapshot, record, destination, requested, step, selection, gaps):
    platform = record["platform"]
    if step["vrf"] != requested:
        gaps.add("route_scope_changed_or_unconfirmed")
    if not requested:
        gaps.add("routing_context_unverified")
    if selection is None:
        gaps.add("forwarding_selection_missing")
        return None
    if not tables.has(platform, selection):
        gaps.add("unsupported_forwarding_selection")
        return None
    # The legacy comparator uses only the ordinary routes table, and hard-codes
    # the scope. Never silently substitute it for an explicit named table.
    if (step["dataset"] != "routes" or step["vrf"] != requested
            or requested != ("default" if platform == tables.NX else "")):
        gaps.add("unsupported_routing_scope")
        return None
    keys = [r["dataset"] for r in record["results"]]
    for key in ("routes", selection, tables.ADJ):
        if key == tables.ADJ and key not in keys and key not in record["datasets"]:
            continue
        if key not in keys and key not in record["datasets"]:
            gaps.add("forwarding_table_not_requested")
            return None
        if keys.count(key) != 1 or record["datasets"].count(key) != 1:
            gaps.add("dataset_mismatch")
            return None
    table = record["results"][keys.index(selection)]
    if not _proof_complete(platform, table):
        gaps.add("forwarding_proof_mismatch")
        return None
    return forwarding.lookup(snapshot, record["name"], destination, selection)


def _one_path(view, table, role, gaps):
    if view["state"] != "matched":
        gaps.add(role + "_" + view["state"])
        return None
    if (view["candidates"] != 1 or len(view["paths"]) != 1
            or type(view["candidates"]) is not int):
        gaps.add("single_" + role + "_path_required")
        return None
    if any(view.get(k) != v for k, v in forwarding._receipt(table).items()):
        gaps.add(role + "_receipt_mismatch")
    return view["paths"][0]


def _terminal_token_valid(terminal, network, via):
    # A contradictory local prefix or apparent on-link token is not evidence
    # for this narrow interpretation. Do not infer any unnumbered context.
    if terminal == "local_route" and network.prefixlen != 32:
        return False
    if not via:
        return True
    try:
        token = IPv4Address(via)
    except ValueError:
        return False
    return (token in network and not token.is_unspecified and not token.is_multicast
            and (network.prefixlen >= 31 or token not in (network.network_address, network.broadcast_address)))


def _check_native(platform, step, rib, fib, rp, fp, target, gaps):
    """Do not compare the ordinal of one table with the ordinal of another."""
    r = rib["rows"][rp["row"] - 1]
    f = fib["rows"][fp["row"] - 1]
    network = prefix(platform, r)
    if (str(network) != step["prefix"] or IPv4Address(target) not in network
            or network != IPv4Network((f["ip_address"], int(f["prefix_length"])))):
        gaps.add("native_prefix_mismatch")
    if (r.get("vrf") != step["vrf"] or step["next_vrf"]
            or any(r.get(k) for k in ("nexthop_vrf", "tunnelid", "segid", "encap"))):
        gaps.add("unsupported_route_context")
    terminal = terminal_route(platform, r)
    action = _TERMINALS.get(terminal, "via")
    # On a local or direct route NX-OS can print its own address in the via
    # column. Preserve that token but never follow it as a separate next hop.
    via = r["nexthop_ip"] or None
    if terminal and platform == tables.NX and not _terminal_token_valid(terminal, network, via):
        gaps.add("terminal_token_unconfirmed")
    if (terminal != step["terminal"] or step["via"] != (None if terminal else via)
            or rp["token"] != via or rp["protocol"] != r["protocol"]
            or rp["action"] != action or fp["action"] != action
            or f["nexthop"] != [fp["token"]]
            or ((fp["token"] or "").casefold() != action if terminal else fp["token"] != via)):
        gaps.add("native_path_mismatch")
    port = r["nexthop_if"]
    if (not port or step["interfaces"] != [port] or rp["interface"] != port
            or fp["interface"] != port or f["interface"] != [port]):
        gaps.add("native_interface_mismatch")
    if port and port.casefold().startswith("null"):
        gaps.add("null_interface")
    if fp["marked"] or any(forwarding.marked(fib, fp["row"] - 1, fp["row"])):
        gaps.add("marked_prefix")


def _compare(snapshot, record, step, view, selection, destination, origins, results, route, gaps):
    name = record["name"]
    rib, fib = results[name, "routes"], results[name, selection]
    if (view["snapshot"], view["device"], view["address"], view["table"]) != (
        snapshot["id"], name, destination, selection,
    ):
        gaps.add("lookup_query_mismatch")
    if view["basis"] != origins[name]["basis"]:
        gaps.add("lookup_origin_mismatch")
    gaps.update(view["review"])
    if view["comparison"] != forwarding.MATCH:
        gaps.add(view["comparison"])
    routing, forwarding_view = view["routing"], view["forwarding"]
    adjacency = view["adjacency"]
    if adjacency["state"] not in {"not_selected", "no_joinable_pair"}:
        if adjacency["state"] == "observed":
            # The supported adjacency display does not identify a VRF.
            gaps.add("adjacency_scope_unverified")
        else:
            gaps.add("adjacency_" + adjacency["state"])
    rp = _one_path(routing, rib, "routing", gaps)
    fp = _one_path(forwarding_view, fib, "forwarding", gaps)
    if not fp:
        return None
    ref = {"device": name, "dataset": selection, "row": fp["row"], "sha256": forwarding_view["sha256"]}
    receipt = _bound(origins, results, ref, "forwarding", gaps)
    if (record["platform"] != tables.NX or step["vrf"] != "default"
            or routing["scope"] != "default" or forwarding_view["scope"] != "default/base"
            or fib["forwarding_proof"]["scope"] != forwarding_view["scope"]):
        gaps.add("routing_context_unverified")
    if not rp:
        return receipt
    if routing["prefix"] != step["prefix"] or forwarding_view["prefix"] != step["prefix"]:
        gaps.add("selected_prefix_mismatch")
    if (type(rp["row"]) is not int or rp["row"] != step["row"]
            or routing["sha256"] != step["sha256"]):
        gaps.add("route_reference_mismatch")
    elif route["binding"] == receipt["binding"] == "bound":
        _check_native(record["platform"], step, rib, fib, rp, fp, destination, gaps)
    return receipt


def corroborate_forwarding_path(snapshot, source, destination, *, vrf, selections, max_hops=16):
    """Reconcile one saved directional branch; do not launch any acquisition.

    Supply a literal routing scope (or @unnamed) and a mapping from each
    participating device name to fib or cef_detail. No table is auto-selected.
    A hold on one hop prevents qualification of the entire direction.
    """
    devices = {d["name"]: d for d in snapshot["devices"]}
    if (len(devices) != len(snapshot["devices"]) or not isinstance(source, str)
            or source not in devices):
        raise ValueError("choose an exact, unique device in this snapshot")
    destination, vrf, max_hops = _ip(destination), _vrf(vrf), _hops(max_hops)
    if (type(selections) is not dict or len(selections) > 64
            or any(name not in devices or key not in (tables.FIB, tables.DETAIL)
                   for name, key in selections.items())):
        raise ValueError("choose fib or cef_detail for up to 64 exact inventory device names")
    requested = "" if vrf == "@unnamed" else vrf
    report = {
        "schema": 1, "snapshot": snapshot["id"], "snapshot_source": snapshot.get("source"),
        "source": source, "destination": destination, "vrf": vrf, "selections": dict(selections),
        "max_hops": max_hops, "unestablished": list(_UNKNOWN), "scope": _SCOPE,
    }
    if (snapshot.get("provider") or snapshot.get("controller")
            or snapshot.get("source") not in {"files", "toolkit", "ssh", "network", "recovery"}):
        return {**report, "route": None, "hops": [], "status": "inconclusive",
                "evidence_gaps": ["not_direct_device_receipts"]}
    trace = explain_route_evidence(snapshot, source, destination, requested, max_hops=max_hops)
    gaps = set(trace["evidence_gaps"])
    if (trace["snapshot"], trace["source"], trace["destination"], trace["vrf_requested"]) != (
        snapshot["id"], source, destination, requested,
    ):
        gaps.add("route_query_mismatch")
    if trace["status"] != "candidate" and not gaps:
        gaps.add("rib_direction_withheld")
    if trace["truncated"]:
        gaps.add("branch_limit")
    if len(trace["branches"]) != 1:
        gaps.add("single_rib_branch_required")
    if not requested:
        gaps.add("routing_context_unverified")
    elif requested != "default":
        gaps.add("unsupported_routing_scope")
    hops = []
    if len(trace["branches"]) == 1 and not trace["truncated"]:
        branch = trace["branches"][0]
        if branch["evidence_status"] != "recorded_candidate":
            gaps.update(branch["evidence_gaps"] or ["rib_branch_withheld"])
        steps = branch["steps"]
        if not steps or branch["stop"] not in _TERMINALS:
            gaps.add("terminal_route_not_established")
        if steps and (steps[0]["device"] != source or (branch["stop"] in _TERMINALS and (
                steps[-1]["device"] != branch["device"] or steps[-1]["terminal"] != branch["stop"]))):
            gaps.add("route_chain_mismatch")
        if len(steps) > max_hops or len({s["device"] for s in steps}) != len(steps):
            gaps.add("route_chain_mismatch")
        if set(selections) - {s["device"] for s in steps}:
            gaps.add("unused_forwarding_selection")
        origins = {d["name"]: _origin(snapshot, i) for i, d in enumerate(snapshot["devices"])}
        results = {(d["name"], r["dataset"]): r for d in snapshot["devices"] for r in d["results"]}
        owner_checks = _owner_details(steps, devices, origins, results)
        for i, step in enumerate(steps):
            name = step["device"]
            selection = selections.get(name)
            issues, owner_detail = owner_checks[i]
            route = _bound(origins, results, step, "route", issues, step["route_receipt"])
            following = steps[i + 1] if i + 1 < len(steps) else None
            _check_owner(step, following, devices, origins, results, issues)
            view = _lookup(snapshot, devices[name], destination, requested, step, selection, issues)
            fib = None
            if view:
                fib = _compare(snapshot, devices[name], step, view, selection, destination,
                               origins, results, route, issues)
            hops.append({
                "position": i + 1, "device": name, "destination": destination,
                "vrf": step["vrf"], "selection": selection, **origins[name],
                "route_receipt": route, "forwarding_receipt": fib, "owner_detail": owner_detail,
                "comparison": view["comparison"] if view else None,
                "review": list(view["review"]) if view else [], "lookup": view,
                "status": "inconclusive" if issues else "parsed_rib_fib_hop",
                "evidence_gaps": sorted(issues),
            })
            gaps.update(issues)
    return {
        **report, "route": trace, "hops": hops, "evidence_gaps": sorted(gaps),
        "status": "inconclusive" if gaps else "parsed_rib_fib_path",
    }
