"""Compose one selected saved reciprocal chain with exact local VLAN field receipts."""

import re

from .ios_switchport_audit import ios_switchport_selector
from .neighbor_evidence import explain_neighbor_evidence
from .nxos_switchport_audit import nxos_ethernet_pair, nxos_switchport_selector
from .switchport_review import explain_saved_switchport

MAX_HOPS = 16
_MAX_ADJACENCY_WITNESSES = 64
_SHA256 = re.compile(r"[0-9a-f]{64}")
_NX_SHORT = re.compile(r"Eth[1-9][0-9]{0,3}/[1-9][0-9]{0,3}")
_IOS_MODES = {"trunk": "trunk", "static access": "access"}
_NX_MODES = {"trunk": "trunk", "access": "access"}
_UNKNOWN = (
    "unique_topology_path", "physical_wiring", "port_channel_membership", "cross_device_vlan_domain",
    "simultaneous_capture", "active_vlan", "tag_treatment", "stp", "fib", "forwarding",
    "reachability", "service_delivery",
)
_SCOPE = (
    "One selected reciprocal recorded chain and literal saved switchport fields for an explicit VLAN. "
    "This narrow model admits consistent access pairs or uniformly matching recorded trunk native fields; "
    "a withheld combination is not proof of failure. Current means assigned to this saved run, "
    "not synchronized, live, active, or forwarding evidence. Neither uniqueness, physical wiring nor "
    "packet or service delivery is established."
)


def _valid_sha(value):
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def _device_index(snapshot):
    records = snapshot["devices"]
    index = {row["name"]: (i, row) for i, row in enumerate(records, 1)}
    if len(index) != len(records):
        raise ValueError("choose a run with unique literal device names")
    return index


def _chain_binding(trace, snapshot, source, target):
    if (trace.get("snapshot") != snapshot["id"] or trace.get("snapshot_source") != snapshot.get("source")
            or trace.get("source") != source or trace.get("target") != target
            or trace.get("include_one_sided") is not False):
        return False
    hops, devices = trace["hops"], trace["devices"]
    if not hops:
        return not devices or (source == target and devices == [source])
    return (
        len(devices) == len(hops) + 1 and devices[0] == source and devices[-1] == target
        and len(set(devices)) == len(devices)
        and all((hop["from"], hop["to"]) == (devices[i], devices[i + 1])
                for i, hop in enumerate(hops))
    )


def _observation_bound(receipt, device):
    if (not receipt or receipt.get("binding") != "bound" or type(receipt.get("row")) is not int
            or receipt["row"] < 1 or not _valid_sha(receipt.get("sha256")) or not receipt.get("captured")):
        return False
    tables = [row for row in device["results"] if row["dataset"] == receipt.get("dataset")]
    return (len(tables) == 1 and tables[0]["status"] == "ok" and tables[0]["sha256"] == receipt["sha256"]
            and tables[0].get("captured") == receipt["captured"] and receipt["row"] <= len(tables[0]["rows"]))


def _witness_link(hop, witness, direction, snapshot):
    position = witness.get("observation")
    if type(position) is not int or not 1 <= position <= len(snapshot["links"]):
        return False
    raw = snapshot["links"][position - 1]
    left = hop["from"], hop["from_port"]
    right = hop["to"], hop["to_port"]
    start, end = (left, right) if direction == "forward" else (right, left)
    receipt = witness.get("receipt") or {}
    support = witness.get("local_port_receipt")
    raw_support = raw.get("support") or {}
    needs_support = raw.get("local_port_source") in {"summary", "corroborated"}
    if needs_support and (
        not support or any(raw_support.get(key) != support.get(key) for key in ("dataset", "row", "sha256"))
    ):
        return False
    if not needs_support and support is not None:
        return False
    return (
        (raw["source"], raw["local_port"]) == start and (raw["target"], raw["remote_port"]) == end
        and raw["protocol"] == witness.get("protocol") and raw.get("match") in {"management_ip", "exact_name"}
        and receipt.get("dataset") == {"LLDP": "lldp", "CDP": "cdp"}.get(raw["protocol"])
        and raw.get("row") == receipt.get("row") and raw.get("sha256") == receipt.get("sha256")
        and raw.get("local_port_source") == witness.get("local_port_source")
    )


def _adjacency_gaps(hop, snapshot, devices):
    reasons = set(hop["evidence_gaps"])
    witnesses = hop["witnesses"]
    if len(witnesses) > _MAX_ADJACENCY_WITNESSES:
        return {"adjacency_witness_limit"}
    if hop["evidence_status"] != "recorded_adjacency" or hop.get("both_ends") is not True:
        reasons.add("reciprocal_recorded_adjacency_required")
    directions = set()
    for witness in witnesses:
        direction = witness.get("direction")
        direction_device = {"forward": hop["from"], "reverse": hop["to"]}.get(direction)
        if direction_device not in devices or witness.get("source") != direction_device or not _witness_link(
            hop, witness, direction, snapshot
        ):
            reasons.add("adjacency_witness_endpoint_mismatch")
            continue
        if witness.get("basis") != "current" or witness.get("origin_snapshot") != snapshot["id"]:
            reasons.add("adjacency_witness_not_current_same_run")
        support = witness.get("local_port_receipt")
        record = devices[direction_device][1]
        if (witness.get("qualifies") is not True or not _observation_bound(witness.get("receipt"), record)
                or (witness.get("local_port_source") in {"summary", "corroborated"}
                    and (not _observation_bound(support, record) or support["dataset"] != "lldp_summary"))):
            reasons.add("adjacency_witness_unqualified")
        directions.add(direction)
    if directions != {"forward", "reverse"}:
        reasons.add("reciprocal_witnesses_required")
    return reasons


def _local_label(device, observed, vlan):
    platform = device["platform"]
    if platform not in {"cisco_ios", "cisco_nxos"}:
        return None, None, "unsupported_switchport_profile"
    if not isinstance(observed, str) or not observed:
        return None, None, "exact_neighbor_port_missing"
    if observed.casefold().startswith(("po", "port-channel")):
        return None, None, "bundle_label_unmodeled"
    selector = ios_switchport_selector if platform == "cisco_ios" else nxos_switchport_selector
    try:
        selector(observed, vlan)
        return observed, "literal_exact", None
    except ValueError:
        if platform != "cisco_nxos" or not _NX_SHORT.fullmatch(observed):
            return None, None, "unqualified_exact_neighbor_port_label"

    # A transformation is not a witness by itself. Only a single actually
    # recorded local Native Name may be paired with this Nexus abbreviation.
    tables = [result for result in device["results"] if result["dataset"] == "switchports"]
    if len(tables) != 1 or tables[0]["status"] != "ok":
        return None, None, "native_name_table_unavailable"
    candidates = [row["interface"] for row in tables[0]["rows"]
                  if nxos_ethernet_pair(observed, row.get("interface"))]
    if len(candidates) != 1:
        return None, None, "ambiguous_native_port_name" if candidates else "corresponding_native_port_name_missing"
    return candidates[0], "nxos_eth_and_ethernet", None


def _switchport_echo(proof, snapshot, device, port, vlan):
    return (
        proof.get("snapshot") == snapshot["id"] and proof.get("snapshot_source") == snapshot.get("source")
        and proof.get("device") == device["name"] and proof.get("platform") == device["platform"]
        and proof.get("port") == port and type(proof.get("vlan")) is int and proof["vlan"] == vlan
    )


def _switchport_bound(proof, snapshot, device_number, device, port, vlan):
    receipt, audit = proof.get("receipt"), proof.get("raw_audit")
    if (proof.get("basis") != "current" or proof.get("origin_snapshot") != snapshot["id"]
            or not receipt or receipt.get("dataset") != "switchports" or receipt.get("device_number") != device_number
            or receipt.get("status") != "ok" or not _valid_sha(receipt.get("sha256")) or not receipt.get("captured")
            or not audit or audit.get("status") != "qualified" or audit.get("match_count") != 1):
        return False
    number, witness = receipt.get("result_number"), audit.get("witness")
    if (type(number) is not int or not 1 <= number <= len(device["results"]) or not witness
            or witness.get("port") != port or type(witness.get("vlan")) is not int or witness["vlan"] != vlan
            or any(type(witness.get(key)) is not int or witness[key] < 1
                   for key in ("row_number", "line_number", "mode_line", "source_line"))):
        return False
    table = device["results"][number - 1]
    if (table.get("dataset") != "switchports" or table.get("status") != "ok"
            or table.get("sha256") != receipt["sha256"] or table.get("captured") != receipt["captured"]
            or not 1 <= witness["row_number"] <= len(table["rows"])):
        return False
    return table["rows"][witness["row_number"] - 1].get("interface") == port


def _side(root, snapshot, devices, name, observed, vlan):
    out = {
        "device": name, "platform": None, "neighbor_port": observed, "switchport_name": None,
        "port_label_basis": None, "status": "inconclusive", "reason": None,
        "membership": None, "mode_family": None, "native_vlan": None,
    }
    if name not in devices:
        return {**out, "reason": "neighbor_device_not_in_saved_run"}
    number, device = devices[name]
    native, basis, gap = _local_label(device, observed, vlan)
    out.update(platform=device["platform"], switchport_name=native, port_label_basis=basis)
    if gap:
        return {**out, "reason": gap}
    proof = explain_saved_switchport(root, snapshot, name, native, vlan)
    if not _switchport_echo(proof, snapshot, device, native, vlan):
        return {**out, "reason": "switchport_query_binding_mismatch"}
    out["membership"] = proof
    if proof["status"] != "recorded_switchport_membership":
        return {**out, "reason": proof.get("reason") or "switchport_membership_unqualified"}
    if not _switchport_bound(proof, snapshot, number, device, native, vlan):
        return {**out, "reason": "switchport_receipt_binding_mismatch"}
    audit = proof["raw_audit"]
    witness = audit["witness"]
    mode = (_IOS_MODES if device["platform"] == "cisco_ios" else _NX_MODES).get(witness["mode"])
    if mode not in {"access", "trunk"}:
        return {**out, "reason": "unsupported_recorded_mode"}
    field = "access_vlan" if mode == "access" else "trunking_vlans"
    if witness.get("source_field") != field:
        return {**out, "reason": "switchport_mode_field_mismatch"}
    out["mode_family"] = mode
    if mode == "trunk":
        number = witness.get("native_vlan")
        native_line = witness.get("native_line")
        if type(number) is not int or not 1 <= number <= 4094 or type(native_line) is not int or native_line < 1:
            return {**out, "reason": "recorded_native_vlan_unconfirmed"}
        out["native_vlan"] = number
    if audit["membership"] != "listed":
        return {**out, "reason": ("vlan_unlisted_in_saved_field" if audit["membership"] == "unlisted"
                                   else "vlan_membership_unknown")}
    if mode == "access" and witness.get("access_vlan") != vlan:
        return {**out, "reason": "access_vlan_witness_does_not_match"}
    return {**out, "status": "recorded_listed_vlan_field"}


def explain_saved_vlan_chain(root, snapshot, source, target, vlan, *, max_hops=MAX_HOPS):
    """Use the already verified saved run at root. No retries or path search alternatives."""
    if type(vlan) is not int or not 1 <= vlan <= 4094:
        raise ValueError("choose one VLAN from 1 to 4094")
    if type(max_hops) is not int or not 1 <= max_hops <= MAX_HOPS:
        raise ValueError("choose a saved chain hop limit from 1 to 16")
    devices = _device_index(snapshot)
    if not isinstance(source, str) or not isinstance(target, str) or source not in devices or target not in devices:
        raise ValueError("choose two exact inventory device names")
    out = {
        "schema_version": 1, "kind": "saved_vlan_chain_evidence", "snapshot": snapshot["id"],
        "snapshot_source": snapshot.get("source"), "source": source, "target": target, "vlan": vlan,
        "max_hops": max_hops, "selected_hop_count": None, "status": "inconclusive", "reason": None,
        "evidence_gaps": [], "adjacency": None, "hops": [], "mode_family": None, "uniform_native_vlan": None,
        "unestablished": list(_UNKNOWN), "statement_scope": _SCOPE,
    }

    def gap(reason, hop=None, side=None):
        item = {"reason": reason, "hop": hop, "side": side}
        if item not in out["evidence_gaps"]:
            out["evidence_gaps"].append(item)

    def hold(reason):
        out["reason"] = reason
        gap(reason)
        return out

    if snapshot.get("schema") != 3 or snapshot.get("provider") or snapshot.get("controller"):
        return hold("requires_direct_schema3")
    trace = explain_neighbor_evidence(snapshot, source, target)
    if not _chain_binding(trace, snapshot, source, target):
        return hold("neighbor_chain_query_binding_mismatch")
    hops = trace["hops"]
    out["selected_hop_count"] = len(hops)
    out["adjacency"] = {
        "status": trace["status"], "chain_status": trace["chain_status"],
        "devices": trace["devices"] if len(hops) <= max_hops else [],
        "evidence_gaps": trace["evidence_gaps"],
    }
    if not hops:
        return hold("nonempty_reciprocal_chain_required")
    if len(hops) > max_hops:
        return hold("selected_chain_hop_limit")

    any_adjacency_gap = trace["status"] != "recorded_adjacency" or trace["chain_status"] != "reciprocal_chain"
    port_pairs = set()
    for number, hop in enumerate(hops, 1):
        reasons = _adjacency_gaps(hop, snapshot, devices)
        for name, port in ((hop["from"], hop["from_port"]), (hop["to"], hop["to_port"])):
            if not isinstance(port, str) or not port:
                reasons.add("exact_neighbor_port_missing")
            elif (name, port) in port_pairs:
                reasons.add("neighbor_port_reused_in_selected_chain")
            else:
                port_pairs.add((name, port))
        any_adjacency_gap |= bool(reasons)
        witnesses = hop["witnesses"]
        out["hops"].append({
            "number": number,
            **{field: hop[field] for field in ("from", "to", "from_port", "to_port")},
            "adjacency": {
                "status": "inconclusive" if reasons else hop["evidence_status"],
                "witness_count": len(witnesses),
                "witnesses": witnesses if len(witnesses) <= _MAX_ADJACENCY_WITNESSES else [],
                "evidence_gaps": sorted(reasons),
            },
            "left": None, "right": None, "status": "inconclusive", "evidence_gaps": [],
        })
        for reason in sorted(reasons):
            gap(reason, number)
    if any_adjacency_gap:
        out["adjacency"]["selected_status"] = out["adjacency"]["status"]
        out["adjacency"]["status"] = "inconclusive"
        return hold("neighbor_chain_not_qualified")

    all_modes, all_natives, switchport_pairs = set(), set(), set()
    for hop in out["hops"]:
        number = hop["number"]
        for side, device, port in (("left", hop["from"], hop["from_port"]), ("right", hop["to"], hop["to_port"])):
            facts = hop[side] = _side(root, snapshot, devices, device, port, vlan)
            if facts["status"] != "recorded_listed_vlan_field":
                hop["evidence_gaps"].append({"reason": facts["reason"], "side": side})
            else:
                pair = (device, facts["switchport_name"])
                if pair in switchport_pairs:
                    hop["evidence_gaps"].append({"reason": "switchport_name_reused_in_selected_chain", "side": side})
                switchport_pairs.add(pair)
                all_modes.add(facts["mode_family"])
                if facts["mode_family"] == "trunk":
                    all_natives.add(facts["native_vlan"])
        a, b = hop["left"], hop["right"]
        if a["mode_family"] and b["mode_family"] and a["mode_family"] != b["mode_family"]:
            hop["evidence_gaps"].append({"reason": "recorded_modes_disagree", "side": None})
        elif (a["mode_family"] == b["mode_family"] == "trunk" and a["native_vlan"] is not None
              and b["native_vlan"] is not None and a["native_vlan"] != b["native_vlan"]):
            hop["evidence_gaps"].append({"reason": "recorded_native_vlans_disagree", "side": None})
        if not hop["evidence_gaps"]:
            hop["status"] = "recorded_both_vlan_fields"
        for issue in hop["evidence_gaps"]:
            gap(issue["reason"], number, issue["side"])
    if any(hop["evidence_gaps"] for hop in out["hops"]):
        return hold("selected_chain_vlan_fields_not_qualified")
    if len(all_modes) != 1:
        return hold("recorded_chain_modes_not_uniform")
    mode = next(iter(all_modes))
    if mode == "trunk" and len(all_natives) != 1:
        return hold("recorded_chain_native_vlans_not_uniform")
    out.update(status="recorded_vlan_field_chain", reason="selected_chain_records_compatible_vlan_fields",
               mode_family=mode, uniform_native_vlan=next(iter(all_natives)) if mode == "trunk" else None)
    return out
