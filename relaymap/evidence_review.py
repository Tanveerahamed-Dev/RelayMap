"""Review bounded questions against saved, verified snapshots without networking."""

from html import escape
from json import JSONEncoder
from pathlib import Path
import os
import re

from .changes import CONTINUED_COMPARISON_CAVEATS, changes
from .endpoint_evidence import explain_scoped_endpoint
from .engine import digest, encode, verify, write
from .inventory import decode_json, read_file
from .neighbor_evidence import explain_neighbor_evidence
from .refresh import assert_lineage
from .review_request import validate_review_request
from .route_evidence import explain_route_evidence
from .route_pair_evidence import explain_route_pair
from .storage import inside_local_folder, create_local_folder, local_folder, local_output


_LATEST_SCHEMA = 2
_REQUEST_MAX = 64 << 10
_ITEM_MAX = 512 << 10
_REVIEW_MAX = 16 << 20
_PAGE_MAX = 2 << 20
_ENCODER = JSONEncoder(ensure_ascii=True, allow_nan=False, separators=(",", ":"), sort_keys=True)
_DEVICE_KEYS = {
    "facts": ("device",), "endpoint": ("device",), "adjacency": ("source", "target"),
    "rib": ("device",), "rib_pair": ("source_device", "destination_device"), "changes": (),
    "fib_path": ("source",),
    "feature_plan": ("device",),
    "vendor_endpoint": ("device",), "vlan_chain": ("source", "target"), "lldp_pair": ("source", "target"),
    "acl_reference": ("device",), "bundle_members": ("device",), "port_status": ("device",),
    "port_vlan": ("device",), "port_vlan_compare": ("device",), "cdp_pair": ("source", "target"),
    "command_receipt": ("device",),
}
_GOOD = {
    "facts": "qualified", "endpoint": "scoped_candidate", "adjacency": "recorded_adjacency",
    "rib": "candidate", "rib_pair": "recorded_rib_pair", "changes": "recorded_comparison",
    "fib_path": "recorded_rib_fib_path",
    "feature_plan": "inputs_recorded",
    "vendor_endpoint": "scoped_candidate", "vlan_chain": "recorded_vlan_field_chain",
    "acl_reference": "recorded_reference", "bundle_members": "recorded_bundle_members",
    "port_status": "recorded_port_status",
    "port_vlan": "recorded_local_port_vlan_fields",
    "port_vlan_compare": "recorded_field_comparison",
    "lldp_pair": "recorded_reciprocal_lldp_detail",
    "cdp_pair": "recorded_reciprocal_ios_cdp_detail",
    "command_receipt": "recorded_native_receipt",
}
_TITLES = {
    "facts": "Normalized fact receipts", "endpoint": "Local ARP/FDB candidate", "adjacency": "Observed adjacency",
    "rib": "IPv4 RIB candidate", "rib_pair": "Independent forward and return RIB", "changes": "Snapshot comparison",
    "fib_path": "Saved RIB and FIB corroboration",
    "feature_plan": "Explained feature task selection",
    "vendor_endpoint": "Named-context NX-OS or EOS local endpoint",
    "vlan_chain": "Selected saved VLAN field chain",
    "acl_reference": "Saved IOS interface ACL name reference",
    "bundle_members": "Saved logical bundle member labels",
    "port_status": "Printed port status fields",
    "port_vlan": "Local port: status, VLAN field and STP",
    "port_vlan_compare": "Before/after local port and VLAN fields",
    "lldp_pair": "Two exact detailed LLDP port IDs",
    "cdp_pair": "Two exact detailed IOS CDP port IDs",
    "command_receipt": "Saved reply reader receipt",
}
_SCOPE = (
    "Saved observations only. Current means assigned to this recorded run. These results do not prove "
    "physical state, forwarding, policy, NAT, a service transaction, packet delivery or current network state."
)


def _receipt(snapshot):
    return {"id": snapshot["id"], "source": snapshot["source"], "finished": snapshot["finished"],
            "sha256": digest(encode(snapshot))}


def _scope(label):
    # The old unqualified route helper treats None as auto-selection, which
    # is not the operator explicitly asking for the unnamed routing table.
    return "" if label == "@unnamed" else label


def _fitted(value):
    """Count the JSON without materializing a second copy of an oversized trace."""
    size = 1  # canonical JSON has a terminal newline
    for piece in _ENCODER.iterencode(value):
        size += len(piece)  # all encoder output is ASCII
        if size > _ITEM_MAX:
            return False
    return True


def _evaluate(root, snap, baseline, q, available, *, expected=None):
    kind = q["kind"]
    wanted = {q[key] for key in _DEVICE_KEYS[kind]}
    if kind == "fib_path":
        wanted.update(q["selections"])
    missing = sorted(wanted - available)
    if missing:
        return {"status": "inconclusive", "evidence_gaps": ["unknown_inventory_device"], "devices": missing}
    if kind == "facts":
        from .fact_provenance import explain_fact_rows
        return explain_fact_rows(snap, q["device"], q["table"], offset=q["offset"], limit=q["limit"])
    if kind == "endpoint":
        return explain_scoped_endpoint(root, snap, q["device"], q["address"], q["vlan"])
    if kind == "vendor_endpoint":
        from .vendor_endpoint_review import explain_saved_vendor_endpoint
        return explain_saved_vendor_endpoint(root, snap, q["device"], q["address"], q["vlan"], vrf=q["vrf"],
                                             allow_port_channel_labels=q.get("allow_port_channel_labels", False))
    if kind == "vlan_chain":
        from .vlan_chain_evidence import explain_saved_vlan_chain
        return explain_saved_vlan_chain(root, snap, q["source"], q["target"], q["vlan"], max_hops=q["max_hops"])
    if kind == "acl_reference":
        from .ios_acl_review import explain_saved_acl_reference
        return explain_saved_acl_reference(root, snap, q["device"], q["interface"], q["direction"], q["acl"])
    if kind == "port_vlan":
        from .port_vlan_review import explain_saved_port_vlan
        return explain_saved_port_vlan(root, snap, q["device"], q["port"], q["switchport"],
                                       q["vlan"], dataset=q["dataset"])
    if kind == "port_status":
        from .port_status_review import explain_saved_port_status
        return explain_saved_port_status(root, snap, q["device"], q["port"])
    if kind == "bundle_members":
        from .bundle_review import explain_saved_bundle
        return explain_saved_bundle(root, snap, q["device"], q["bundle"])
    if kind == "cdp_pair":
        from .ios_cdp_port_review import explain_saved_ios_cdp_pair
        return explain_saved_ios_cdp_pair(root, snap, q["source"], q["target"])
    if kind == "lldp_pair":
        from .lldp_port_review import explain_saved_lldp_pair
        return explain_saved_lldp_pair(root, snap, q["source"], q["target"])
    if kind == "adjacency":
        return explain_neighbor_evidence(snap, q["source"], q["target"], one_sided=q["one_sided"])
    if kind == "rib":
        return explain_route_evidence(snap, q["device"], q["destination"], _scope(q["vrf"]), max_hops=q["max_hops"])
    if kind == "rib_pair":
        return explain_route_pair(
            snap, q["source_device"], q["source_ip"], q["destination_device"], q["destination_ip"],
            source_vrf=q["source_vrf"], destination_vrf=q["destination_vrf"], max_hops=q["max_hops"],
        )
    if kind == "command_receipt":
        from .saved_command_receipt_entry import inspect_verified_saved_command

        detail = inspect_verified_saved_command(root, snap, q["device"], q["dataset"],
                                               expected=expected, native_row=q["native_row"])
        reader = detail["installed_reader"]
        if reader is not None:
            # Keep the exact configured bytes, not the release label of the
            # application reopening this detached review.
            detail["installed_reader"] = {k: v for k, v in reader.items() if k != "installed_relaymap_version"}
        return detail
    if kind == "feature_plan":
        from .feature_plan_review import explain_saved_feature_plan
        return explain_saved_feature_plan(root, snap, q["device"], q["goal"], scope=q["vrf"])
    if kind == "fib_path":
        from .forwarding_path_review import explain_forwarding_path
        return explain_forwarding_path(
            root, snap, q["source"], q["destination"], vrf=q["vrf"], selections=q["selections"],
            max_hops=q["max_hops"],
        )
    if kind == "changes" and baseline is not None:
        delta = changes(baseline, snap)
        gaps = sorted(delta["caveats"])
        return {"status": "inconclusive" if gaps else "recorded_comparison", "evidence_gaps": gaps,
                "before": delta["before"], "after": delta["after"], "summary": delta["summary"],
                "reviewed_datasets": len(delta["datasets"]), "inventory_notices": len(delta["inventory"]),
                "scope": "Comparison summary only. Use changes or compare for the complete table diff."}
    return {"status": "inconclusive", "evidence_gaps": ["baseline_not_supplied"]}


def _command_review(spec, *, schema, external_run, external_review=None):
    if not any(item["kind"] == "command_receipt" for item in spec["questions"]):
        return False
    if schema != 2:
        raise ValueError("saved reply questions require a schema-2 review")
    if external_run is None and external_review is None:
        raise ValueError("saved reply questions require a separately kept run or review SHA-256")
    if external_run is not None and (
        not isinstance(external_run, str) or not re.fullmatch("[0-9a-f]{64}", external_run)
    ):
        raise ValueError("saved reply questions require a separate lowercase run SHA-256")
    # The caller has already checked external_review against exact review bytes.
    return True


def _build(current, request, baseline, *, expected, before_expected, schema=_LATEST_SCHEMA, spec=None):
    if spec is None:
        spec = validate_review_request(decode_json(request))
    command_review = _command_review(spec, schema=schema, external_run=expected)
    run = local_folder(Path(current), strict=command_review)
    original = verify(run, expected=expected)
    if before_expected is not None and baseline is None:
        raise ValueError("--before-expected requires --before")
    before = verify(local_folder(Path(baseline), strict=command_review), expected=before_expected) if baseline is not None else None
    if before is not None and original["id"] == before["id"]:
        raise ValueError("the baseline must be a different snapshot")
    available = {item["name"] for item in original["devices"]}
    questions = []
    # Multiple report cards may ask an identical question with different IDs.
    # Reuse exact work only inside this one verified build. The selectors,
    # routing scopes, table keys, limits and baseline are never mixed.
    evaluated = {}
    for q in spec["questions"]:
        key = encode({name: value for name, value in q.items() if name != "id"})
        if key not in evaluated:
            if q["kind"] == "port_vlan_compare":
                if before is None:
                    detail = {"status": "inconclusive", "evidence_gaps": ["baseline_not_supplied"],
                              "statement_scope": "Choose the exact related baseline and current snapshots."}
                else:
                    from .port_vlan_comparison import compare_saved_port_vlan

                    detail = compare_saved_port_vlan(
                        Path(baseline), before, run, original, device=q["device"], port=q["port"],
                        switchport=q["switchport"], vlan=q["vlan"], dataset=q["dataset"],
                    )
            else:
                detail = _evaluate(run, original, before, q, available, expected=expected)
            if not _fitted(detail):
                detail = {"status": "inconclusive", "evidence_gaps": ["review_projection_limit"],
                          "scope": "The whole result exceeds this view's bound. Narrow the question or use the per-question CLI."}
            evaluated[key] = detail
        detail = evaluated[key]
        questions.append({"request": q, "qualification": "recorded" if detail["status"] == _GOOD[q["kind"]]
                          else "needs_review", "evidence": detail})
    lineage = None
    if before is not None and original.get("refresh", {}).get("parent_id") == before["id"]:
        lineage = assert_lineage(before, original)
    recorded = sum(q["qualification"] == "recorded" for q in questions)
    return {
        "schema": schema, "kind": "saved_snapshot_evidence_review", "request_sha256": digest(request),
        "run": _receipt(original), "baseline": _receipt(before) if before is not None else None,
        "lineage": lineage, "questions": questions,
        "counts": {"recorded": recorded, "needs_review": len(questions) - recorded}, "scope": _SCOPE,
    }


def _outline(question):
    values = question["request"]
    if values["kind"] == "command_receipt":
        from .saved_command_receipt_report import _ADDRESS

        dataset, row = values["dataset"], values["native_row"]
        label = "Address-like dataset label withheld" if _ADDRESS.search(dataset) else dataset
        return f"dataset: {label} · " + ("table only" if row is None else f"requested native row: {row}")
    fields = ((k.replace("_", " "), "yes" if v is True else "no" if v is False else str(v))
              for k, v in values.items() if k not in {"id", "kind"})
    return " · ".join(f"{k}: {v}" for k, v in fields)


def _gaps(evidence):
    gaps = set()
    if evidence.get("reason") and evidence.get("kind") in {"saved_ios_acl_reference", "saved_bundle_evidence",
                                                            "saved_vlan_chain_evidence", "saved_port_status_evidence",
                                                            "saved_port_vlan_evidence", "saved_lldp_port_pair",
                                                            "saved_ios_cdp_port_pair", "saved_command_receipt"}:
        if evidence.get("status") == "inconclusive":
            gaps.add(evidence["reason"])
    for field in ("evidence_gaps", "coverage_gaps"):
        for item in evidence.get(field, ()):
            if isinstance(item, str):
                gaps.add(item)
            else:
                gaps.add(item.get("reason", item.get("status", "unresolved")))
    return sorted(gaps)


def _port_vlan_receipts(evidence, phase=""):
    for key in ("port_status_evidence", "switchport_evidence", "stp_evidence"):
        source = evidence.get(key) or {}
        receipt = source.get("receipt")
        ref = (source.get("raw_audit") or {}).get("witness")
        if receipt and ref:
            yield {**receipt, "device": source["device"], "row": ref["row_number"],
                   "line": ref.get("source_line", ref["line_number"]), "basis": source["basis"],
                   "binding": phase + "saved raw field"}


def _walk_receipts(question):
    kind = question["request"]["kind"]
    evidence = question["evidence"]
    if kind == "facts":
        for row in evidence.get("rows", ()):
            yield row["receipt"]
    elif kind == "endpoint":
        for name in ("arp", "mac"):
            lines = {item["row_number"]: item["line_number"]
                     for item in evidence.get("raw_audit", {}).get(name, {}).get("witnesses", ())}
            for row in evidence.get(name, ()):
                # The raw line is present only after strict body reconciliation.
                yield {**row, "row": row["row_number"], "line": lines.get(row["row_number"]),
                       "basis": evidence["basis"]}
    elif kind == "vendor_endpoint":
        receipts = {item["dataset"]: item for item in evidence.get("coverage", ())}
        audit = evidence.get("raw_audit") or {}
        for name in ("arp", "mac"):
            for row in audit.get(name, {}).get("witnesses", ()):
                yield {"device": evidence["device"], "dataset": name, "row": row["row_number"],
                       "line": row["line_number"], "basis": evidence["basis"],
                       "sha256": receipts[name]["sha256"], "binding": "saved raw row"}
    elif kind == "vlan_chain":
        for hop in evidence.get("hops", ()):
            for key in ("left", "right"):
                side = hop.get(key) or {}
                local = side.get("membership") or {}
                receipt = local.get("receipt") or {}
                witness = (local.get("raw_audit") or {}).get("witness")
                if receipt and witness:
                    yield {**receipt, "device": side["device"], "row": witness["row_number"],
                           "line": witness["source_line"], "basis": local["basis"], "binding": "saved raw field"}
            for item in hop.get("adjacency", {}).get("witnesses", ()):
                receipt = item.get("receipt") or {}
                if receipt.get("binding") == "bound":
                    yield {**receipt, "device": item["source"], "basis": item["basis"]}
    elif kind == "port_vlan":
        yield from _port_vlan_receipts(evidence)
    elif kind == "port_vlan_compare":
        for phase in ("before", "after"):
            yield from _port_vlan_receipts(evidence.get(phase) or {}, phase + " ")
    elif kind in {"acl_reference", "bundle_members", "port_status"}:
        checked = evidence.get("raw_audit") or {}
        receipt = evidence.get("receipt")
        ref = checked.get("observation") if kind == "acl_reference" else checked.get("witness")
        if receipt and ref and ref.get("line_number") is not None:
            yield {**receipt, "device": evidence["device"],
                   "row": ref["native_row" if kind == "acl_reference" else "row_number"],
                   "line": ref["line_number"], "basis": evidence["basis"], "binding": "saved raw field"}
    elif kind in {"lldp_pair", "cdp_pair"}:
        for side in evidence.get("inputs", ()):
            ref = (side.get("raw_audit") or {}).get("witness")
            receipt = side.get("table_receipt")
            if ref and receipt:
                for label, key in (("saved local port ID", "local_line"), ("saved remote port ID", "remote_line")):
                    yield {**receipt, "device": side["device"], "row": ref["row_number"],
                           "line": ref[key], "basis": side["basis"], "binding": label}
    elif kind == "adjacency":
        for hop in evidence.get("hops", ()):
            for witness in hop["witnesses"]:
                provenance = {"device": witness["source"], "basis": witness["basis"]}
                yield {**witness["receipt"], **provenance}
                supporting = witness.get("local_port_receipt")
                if supporting:
                    yield {**supporting, **provenance}
    elif kind == "fib_path":
        for hop in evidence.get("hops", ()):
            for name in ("route_receipt", "forwarding_receipt"):
                witness = hop.get(name)
                if witness and witness.get("row") is not None:
                    if name == "route_receipt":
                        raw = hop.get("raw_rib_audit", {}).get("witnesses", ())
                        line = next((ref["nexthop_line"] for ref in raw if ref["row_number"] == witness["row"]), None)
                        yield {**witness, "line": line}
                    else:
                        raw = hop.get("raw_fib_audit", {}).get("witnesses", ())
                        matched = [ref for ref in raw if ref["row_number"] == witness["row"]]
                        if matched:
                            for ref in matched:
                                yield {**witness, "line": ref["nexthop_line"]}
                        else:
                            yield witness
            for witness in hop.get("raw_owner_evidence", {}).get("witnesses", ()):
                yield {**witness, "row": witness["row_number"], "line": witness["line_number"], "basis": "current"}
    elif kind in {"rib", "rib_pair"}:
        directions = (evidence,) if kind == "rib" else tuple(evidence.get(k, {}) for k in ("forward", "return"))
        for direction in directions:
            for branch in direction.get("branches", ()):
                for step in branch["steps"]:
                    yield step["route_receipt"]
                    for owner in step["owners"]:
                        yield owner["receipt"]


def _command_receipt_lines(evidence):
    """Typed locators only; callers use this after exact review verification."""
    lines = []
    if origin := evidence.get("origin"):
        lines.append(f'Saved origin: {origin["basis"]} · {origin["snapshot"]}')
        if origin["snapshot_sha256"] is not None:
            lines.append(f'Earlier snapshot SHA-256: {origin["snapshot_sha256"]}')
    if saved := evidence.get("saved_result"):
        lines.append(f'One-based saved result position {saved["result_number"]} · '
                     f'zero-based device file index {saved["device_index"]}')
        lines.append(f'Saved result: {saved["status"]} · {saved["phase"]} · {saved["delivery"]}')
        if saved["raw_sha256"] is not None:
            lines.append(f'Saved response SHA-256: {saved["raw_sha256"]}')
        else:
            lines.append("No saved response digest was recorded.")
    if reader := evidence.get("installed_reader"):
        lines.append(f'Installed source index SHA-256: {reader["source_index_sha256"]}')
        if reader["command_binding"] == "observed_files_literal":
            lines.append(f'Saved catalog label (not a command to run): {reader["catalog_command"]}')
        else:
            lines.append("The installed catalog entry does not establish an observed saved command label.")
        lines.append("Configured templates, in catalog order (not a reader execution trace):")
        for t in reader["configured_templates"]:
            lines.append(f'{t["name"]} · {t["sha256"]}')
    if native := evidence.get("native_table"):
        lines.append(f'Saved native table rows: {native["row_count"]}')
        if native["row_number"] is not None:
            lines.append(f'Selected one-based native row {native["row_number"]}; not a raw reply line.')
            lines.extend(f'Nonempty native field name: {name}' for name in native["recorded_nonempty_fields"])
    return lines


def _witnesses(question):
    from itertools import islice

    if question["request"]["kind"] == "command_receipt":
        lines = _command_receipt_lines(question["evidence"])
        return ("<ul>" + "".join(f"<li><small>{escape(line)}</small></li>" for line in lines) + "</ul>"
                if lines else "<p>No qualifying saved command receipt locator for this question.</p>")
    rows = []
    # A fixed local before/after port comparison has only three inputs
    # per side; keep both sets in its view rather than showing just the
    # before witnesses and one unrelated after row.
    limit = 6 if question["request"]["kind"] == "port_vlan_compare" else 4
    for ref in islice(_walk_receipts(question), limit):
        position = f'row {ref.get("row", "?")}'
        if ref.get("line") is not None:
            position += f', raw line {ref["line"]}'
        text = f'{ref.get("device", "?")} · {ref.get("dataset", "?")} · {position}'
        meta = f'{ref.get("basis", "scope unknown")} · {ref.get("binding", "saved projection")} · {ref.get("sha256") or "digest unknown"}'
        rows.append(f"<li>{escape(text)}<small>{escape(meta)}</small></li>")
    return "<ol>" + "".join(rows) + "</ol>" if rows else "<p>No example row locator for this question.</p>"


def _result_samples(question):
    """Short typed values; full receipts and negatives stay in review.json."""
    kind, evidence = question["request"]["kind"], question["evidence"]
    if kind == "facts":
        samples = []
        for item in evidence.get("rows", ())[:3]:
            row = item["value"]
            if "address" in row and row["address"] is not None:
                length = row.get("prefix_length")
                suffix = f"/{length}" if length is not None else " (prefix length not recorded)"
                interface = f" on {row['interface']}" if row.get("interface") else ""
                samples.append(str(row["address"]) + suffix + interface)
                continue
            if row.get("peer"):
                detail = f" · {row['state']}" if row.get("state") else ""
                if row.get("prefixes") is not None:
                    detail += f" · {row['prefixes']} received prefixes"
                samples.append(f"{row.get('protocol') or 'Peer'} {row['peer']}{detail}")
                continue
            if question["request"]["table"] == "components":
                values = [str(row[key]) for key in ("label", "part", "model") if row.get(key)]
                if not values and row.get("serials"):
                    values = ["Component serial present; inspect original normalized record"]
            else:
                values = [str(row[key]) for key in ("name", "admin", "link", "protocol") if row.get(key) is not None]
            if values:
                samples.append(" · ".join(values))
        return samples
    if kind == "endpoint":
        selected = evidence.get("candidate")
        if selected:
            return [f"Learned label {selected['port']} for MAC {selected['mac']}."]
        return []
    if kind == "vendor_endpoint":
        selected = evidence.get("candidate")
        scope = evidence.get("arp_vrf_observed")
        samples = [f"Printed ARP context {scope}. FDB VRF is unprinted."] if scope else []
        if selected:
            samples.append(f"Learned label {selected['port']} for MAC {selected['mac']} in VLAN {evidence['vlan']}.")
        return samples
    if kind == "vlan_chain":
        samples = []
        for hop in evidence.get("hops", ())[:3]:
            states = []
            for key in ("left", "right"):
                side = hop.get(key) or {}
                audit = (side.get("membership") or {}).get("raw_audit") or {}
                states.append(audit.get("membership") or "unresolved")
            samples.append(f"{hop['from']} {hop['from_port']} → {hop['to']} {hop['to_port']} · "
                           f"saved fields {states[0]} / {states[1]}")
        return samples
    if kind == "acl_reference":
        observed = (evidence.get("raw_audit") or {}).get("observation")
        if not observed:
            return []
        return [f"{evidence['interface']} · {evidence['direction']} · {observed['state'].replace('_', ' ')}",
                "Captured name reference only; no attached policy or packet decision."]
    if kind == "port_vlan_compare":
        fields = evidence.get("fields", ())
        changes = [f"{item['field'].replace('_', ' ')}: {item['before']} → {item['after']}"
                   for item in fields if item["relation"] == "different_recorded_value"]
        if changes:
            return changes[:3]
        if fields:
            return ["All compared saved fields have the same recorded values."]
        readiness = [f"{label.title()}: {side['status'].replace('_', ' ')}"
                     for label in ("before", "after") if (side := evidence.get(label))]
        return readiness
    if kind == "port_vlan":
        samples = []
        for key, label in (("port_status_evidence", "Port status"),
                           ("switchport_evidence", "VLAN field"),
                           ("stp_evidence", "STP printed role/state")):
            audit = ((evidence.get(key) or {}).get("raw_audit") or {})
            row = audit.get("witness")
            if row:
                token = (audit["membership"] if key == "switchport_evidence" else
                         f"{row['role']} / {row['status']}" if key == "stp_evidence" else row["status"])
                samples.append(f"{label}: {token}")
        return samples
    if kind == "port_status":
        witness = (evidence.get("raw_audit") or {}).get("witness")
        return ([f"{witness['port']} · printed {witness['status']} · VLAN field {witness['vlan_id']}",
                 f"Printed duplex {witness['duplex'] or 'blank'} · speed {witness['speed'] or 'blank'}"]
                if witness else [])
    if kind == "bundle_members":
        witness = (evidence.get("raw_audit") or {}).get("witness")
        return ([f"{witness['bundle_name']} · {m['interface']} · printed {m['status']}"
                 for m in witness["members"][:3]] if witness else [])
    if kind in {"lldp_pair", "cdp_pair"}:
        return [f"{side['device']} · local {side['local_port']} · remote {side['remote_port']}"
                for side in evidence.get("inputs", ()) if side["status"] in {"recorded_lldp_detail_ports", "recorded_ios_cdp_detail_ports"}]
    if kind == "adjacency":
        return [f"{h['from']} {h['from_port']} → {h['to']} {h['to_port']}"
                for h in evidence.get("hops", ())[:3]]
    if kind in {"rib", "rib_pair"}:
        traces = (("RIB", evidence),) if kind == "rib" else (
            ("Forward", evidence.get("forward", {})), ("Return", evidence.get("return", {})),
        )
        samples = []
        for label, trace in traces:
            branches = trace.get("branches", ())
            if not branches:
                continue
            steps = branches[0]["steps"]
            if steps:
                devices = " → ".join(item["device"] for item in steps[:5])
                suffix = " (first five steps)" if len(steps) > 5 else ""
                coverage = f" · {len(branches)} branches in this result"
                if trace.get("truncated"):
                    coverage += " (truncated)"
                samples.append(f"{label}, first branch: {devices}{suffix} · first prefix {steps[0]['prefix']}{coverage}")
        return samples
    if kind == "feature_plan":
        profile = evidence.get("profile") or {}
        summary = []
        if profile.get("effective"):
            summary.append(f"Declared {profile.get('declared') or 'unavailable'} · selected {profile['effective']}")
        for item in evidence.get("tables", ())[:3]:
            coverage = item.get("coverage")
            if isinstance(coverage, dict):
                coverage = coverage.get("state") or coverage.get("status")
            summary.append(f"{item['dataset']} · {str(coverage or 'unknown coverage').replace('_', ' ')}")
        return summary
    if kind == "fib_path":
        return [
            f"{hop['device']} · {hop['status'].replace('_', ' ')}"
            for hop in evidence.get("hops", ())[:3]
        ]
    if kind == "changes":
        pairs = [(key, val) for key, val in evidence.get("summary", {}).items() if val]
        return [f"{val} {key.replace('_', ' ')}" for key, val in sorted(pairs)[:6]]
    return []


def _next_recheck(kind, reasons):
    if not reasons:
        return ""
    if "unknown_inventory_device" in reasons:
        return "Check the exact device name in the verified inventory."
    if "baseline_not_supplied" in reasons:
        return "Provide the original baseline folder to ask this comparison question."
    if "review_projection_limit" in reasons:
        return "Narrow the question or open its individual CLI view. No arbitrary subset was accepted."
    if any("retained" in issue or "recover" in issue or "continued" in issue for issue in reasons):
        return "Compare the selected and earlier run IDs before using this observation as current."
    return {
        "facts": "Check which source tables were selected and which native rows were accepted.",
        "endpoint": "Check both saved ARP and MAC replies for this device and VLAN. Do not substitute another scope.",
        "vendor_endpoint": "Check the exact printed ARP context and both original replies on this device. The FDB gives no VRF.",
        "adjacency": "Inspect the neighbor replies from both device ports. One direction is only one observation.",
        "rib": "Check the captured route and exact next-hop interface scope for this destination.",
        "rib_pair": "Check the forward and return receipts separately; a recorded direction does not verify the other.",
        "fib_path": "Check the original destination, exact prefix and matching FIB table at every recorded hop.",
        "feature_plan": "Review the recorded profile decision and each selected prerequisite or missing input.",
        "vlan_chain": "Check each direction of the saved adjacency and the two printed VLAN fields per hop.",
        "acl_reference": "Check the exact printed interface and direction. Do not substitute a separate model for a missing name.",
        "bundle_members": "Check the full original bundle display, printed states and member lines. Do not infer cabling.",
        "port_status": "Check the exact saved port spelling and original column boundaries. Do not infer live link state.",
        "port_vlan": "Check the separate status, VLAN and exact selected spanning-tree inputs. Do not infer delivery.",
        "port_vlan_compare": "Verify both saved inputs and matching reported device scope. A changed token is not recovery.",
        "lldp_pair": "Check both exact detailed LLDP port IDs for this one saved edge. Do not substitute a port description.",
        "cdp_pair": "Check the literal IOS CDP port IDs and explicit saved management entries. Do not substitute entry addresses.",
        "command_receipt": "Check the exact saved dataset, native row choice, and configured reader. Do not substitute another reply.",
        "changes": "Open the table diff and check the missing or incomparable inputs before calling a change.",
    }[kind]


def _page(review):
    def tag(text):
        return escape(str(text))
    def anchor(title, item):
        if item is None:
            return ""
        return (f"<div><strong>{title}</strong><small>{tag(item['source'])} · {tag(item['id'])}</small>"
                f"<code>{tag(item['sha256'])}</code></div>")
    cards = []
    for item in review["questions"]:
        q, detail = item["request"], item["evidence"]
        state = item["qualification"]
        name = _TITLES[q["kind"]]
        status = detail["status"].replace("_", " ")
        reasons = _gaps(detail)
        note = "<p>" + tag(" · ".join(reasons[:6]).replace("_", " ")) + "</p>" if reasons else ""
        scope = detail.get("scope") or detail.get("receipt_scope") or detail.get("statement_scope")
        summary = f"<p>{tag(scope)}</p>" if scope else ""
        split = ""
        if q["kind"] == "rib_pair" and "forward" in detail:
            split = ("<p><strong>Forward:</strong> " + tag(detail["forward"]["pair_status"].replace("_", " "))
                     + " · <strong>Return:</strong> " + tag(detail["return"]["pair_status"].replace("_", " ")) + "</p>")
        display, prompt = "", "Open receipt examples"
        if review["schema"] >= 2:
            values = _result_samples(item)
            if values:
                display = "<small>Result examples</small><ul>" + "".join(f"<li>{tag(value)}</li>" for value in values) + "</ul>"
            next_step = _next_recheck(q["kind"], reasons)
            if next_step:
                note = f"<p><strong>Next recheck:</strong> {tag(next_step)}</p>" + note
            prompt = f"Receipts for {q['id']}: {name}"
        cards.append(f'<article id="q-{tag(q["id"])}"><header><h2>{tag(name)}</h2><span>{tag(q["id"])}</span></header>'
                     f'<p class="input">{tag(_outline(item))}</p>'
                     f'<div class="status {tag(state)}">{tag(status)}</div>{display}{note}{split}'
                     f'<details><summary>{tag(prompt)}</summary>{summary}{_witnesses(item)}</details></article>')
    counts = review["counts"]
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>RelayMap | Saved evidence review</title><style>
:root{{color-scheme:light;--ink:#1c3341;--bg:#f3f6f2;--border:#c7d6d3}}
*{{box-sizing:border-box}}body{{margin:0;font:1rem/1.5 system-ui,sans-serif;background:var(--bg);color:var(--ink)}}
.hero{{background:#154552;color:white;padding:2rem max(1rem,calc((100vw - 1120px) / 2))}}
.hero h1{{font-size:clamp(1.65rem,4vw,3.3rem);margin:.45rem 0}}.hero p{{max-width:44rem}}
main{{max-width:1152px;margin:auto;padding:1rem}}a,summary{{color:#115c53}}
a:focus-visible,summary:focus-visible{{outline:3px solid #ac5708;outline-offset:4px}}summary{{cursor:pointer}}
.anchors,.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,285px),1fr));gap:1rem}}
.anchors>div,article{{background:white;border:1px solid var(--border);border-radius:12px;padding:1rem;min-width:0}}
small,code{{display:block;overflow-wrap:anywhere}}code{{font-size:.9rem}}
h2{{font-size:1.2rem;line-height:1.2;margin:.2rem 0}}article header span,.input{{font-size:.93rem;overflow-wrap:anywhere}}
article header span{{color:#435b64}}.status{{display:inline-block;border-radius:.5rem;padding:.24rem .5rem;font-weight:650}}
.recorded{{background:#def1e8;color:#1a5341}}.needs_review{{background:#f1e9df;color:#70390e}}
article details{{margin-top:.7rem}}ol{{padding-left:1.4rem}}li{{margin:.6rem 0}}
.skip{{position:absolute;top:-4rem;color:#fff}}.skip:focus{{top:.5rem}}#main:focus-visible{{outline:3px solid #ac5708}}
</style></head><body><header class="hero"><a href="#main" class="skip">Skip to review</a><span>RelayMap / Local project</span>
<h1>Saved evidence review</h1><p>{tag(review["scope"])}</p>
<p><strong>{counts["recorded"]}</strong> recorded questions · <strong>{counts["needs_review"]}</strong> need review</p></header>
<main id="main" tabindex="-1"><section><h2>Verified files</h2><div class="anchors">{anchor('Selected run',review["run"])}
{anchor('Comparison run',review["baseline"])}</div><p>Keep the original snapshot folders and a trusted copy of their digests.
This page is a local result, not a statement about an active network.</p></section>
<section aria-label="Reviewed questions"><div class="cards">{"".join(cards)}</div></section>
<p><a href="review.json">Full machine-readable receipts</a> · <a href="request.json">Original question file</a></p>
</main></body></html>""".encode("utf-8")


def _bound_review(review):
    data, page = encode(review), _page(review)
    if len(data) > _REVIEW_MAX or len(page) > _PAGE_MAX:
        raise ValueError("saved review exceeds its output limit")
    return data, page


def _summary(folder, review, data, page, *, expected_review, expected_run, expected_before):
    return {"kind": review["kind"], "integrity": "verified", "review_sha256": digest(data),
            "report_sha256": digest(page), "run": review["run"], "baseline": review["baseline"],
            "counts": review["counts"], "expected_review_checked": expected_review is not None,
            "expected_run_checked": expected_run is not None, "expected_baseline_checked": expected_before is not None,
            "report": str(folder / "index.html"), "review": str(folder / "review.json"), "scope": _SCOPE}


def build_saved_review(current, request_file, out, *, before=None, expected_run=None, expected_before=None):
    """Read only the caller's listed inputs; never write inside either run folder."""
    request = read_file(Path(request_file), _REQUEST_MAX)
    spec = validate_review_request(decode_json(request))
    command_review = _command_review(spec, schema=_LATEST_SCHEMA, external_run=expected_run)
    examined = [current] if before is None else [current, before]
    # Validate a local, existing output parent before samefile() can follow
    # an alias. In particular, never probe a UNC/reparse-point output.
    absolute_out = local_output(Path(out))
    for path in examined:
        source = Path(os.path.abspath(local_folder(Path(path), strict=command_review)))
        if inside_local_folder(absolute_out, source):
            raise ValueError("choose an output directory outside the original snapshots")
    review = _build(current, request, before, expected=expected_run, before_expected=expected_before, spec=spec)
    data, page = _bound_review(review)
    target = create_local_folder(absolute_out)
    for name, value, limit in (("request.json", request, _REQUEST_MAX), ("review.json", data, _REVIEW_MAX),
                               ("index.html", page, _PAGE_MAX)):
        file = target / name
        write(file, value)
        if read_file(file, limit) != value:
            raise ValueError("saved review write verification failed")
    return _summary(target, review, data, page, expected_review=None,
                    expected_run=expected_run, expected_before=expected_before)


def verify_saved_review(folder, current, *, before=None, expected_review=None, expected_run=None, expected_before=None):
    """Check detached original inputs and the exact saved view without writing."""
    target = local_folder(Path(folder))
    data = read_file(target / "review.json", _REVIEW_MAX)
    if expected_review is not None and digest(data) != expected_review:
        raise ValueError("saved review digest mismatch")
    manifest = decode_json(data)
    if (not isinstance(manifest, dict) or type(manifest.get("schema")) is not int or manifest["schema"] not in (1, _LATEST_SCHEMA)
            or manifest.get("kind") != "saved_snapshot_evidence_review"
            or not isinstance(manifest.get("run"), dict)):
        raise ValueError("invalid saved review")
    questions = manifest.get("questions")
    if not isinstance(questions, list):
        raise ValueError("invalid saved review questions")
    for item in questions:
        if not isinstance(item, dict):
            raise ValueError("invalid saved review question")
        q, detail = item.get("request"), item.get("evidence")
        if not isinstance(q, dict) or not isinstance(detail, dict):
            raise ValueError("invalid saved review question")
        if (q.get("kind") == "fib_path" and "route" in detail and "hops" in detail
                and "raw_rib_status" not in detail):
            raise ValueError("saved forwarding review predates the raw RIB check; rebuild it from the original inputs")
        if q.get("kind") == "command_receipt" and manifest["schema"] != 2:
            raise ValueError("saved reply questions require a schema-2 review")
        if q.get("kind") == "fib_path" and detail.get("parsed_status") == "recorded_rib_fib_path":
            raise ValueError("saved forwarding review predates the native owner guard; rebuild it from the original inputs")
        if (q.get("kind") == "fib_path" and "route" in detail and "hops" in detail
                and "raw_owner_audit" not in detail):
            raise ValueError("saved forwarding review predates the raw owner audit; rebuild it from the original inputs")
        if (q.get("kind") == "fib_path" and "route" in detail and "hops" in detail
                and "raw_fib_status" not in detail):
            raise ValueError("saved forwarding review predates the raw FIB audit; rebuild it from the original inputs")
    recorded = manifest.get("baseline")
    if recorded is not None and not isinstance(recorded, dict):
        raise ValueError("invalid saved baseline")
    if (recorded is not None) != (before is not None):
        raise ValueError("supply the same baseline input as the original review")
    stored = manifest["run"].get("sha256")
    prior = recorded.get("sha256") if recorded is not None else None
    if (not isinstance(stored, str) or not re.fullmatch("[0-9a-f]{64}", stored)
            or recorded is not None and (not isinstance(prior, str) or not re.fullmatch("[0-9a-f]{64}", prior))):
        raise ValueError("invalid saved run anchor")
    if expected_run is not None and expected_run != stored:
        raise ValueError("expected run digest differs from saved review")
    if expected_before is not None and expected_before != prior:
        raise ValueError("expected baseline digest differs from saved review")
    request = read_file(target / "request.json", _REQUEST_MAX)
    if digest(request) != manifest.get("request_sha256"):
        raise ValueError("saved question file changed")
    spec = validate_review_request(decode_json(request))
    _command_review(spec, schema=manifest["schema"], external_run=expected_run, external_review=expected_review)
    review = _build(current, request, before, expected=stored, before_expected=prior, schema=manifest["schema"],
                    spec=spec)
    rebuilt, page = _bound_review(review)
    if data != rebuilt and any(
        question["request"]["kind"] == "changes"
        and CONTINUED_COMPARISON_CAVEATS.intersection(question["evidence"].get("evidence_gaps", ()))
        for question in review["questions"]
    ):
        raise ValueError("saved comparison review differs with the continued-evidence check; "
                         "rebuild it from the verified original snapshots in a new folder")
    if data != rebuilt or read_file(target / "index.html", _PAGE_MAX) != page:
        raise ValueError("saved review differs from verified inputs")
    return _summary(target, review, rebuilt, page, expected_review=expected_review,
                    expected_run=expected_run, expected_before=expected_before)
