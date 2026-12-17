"""Explain a narrow saved source-endpoint hold without changing its worksheet."""

from csv import writer
from html import escape
from io import StringIO
from pathlib import Path

from .endpoint import _mac
from .engine import verify
from .migration_project import _verify_tree
from .migration_project_index import INDEX_PATH, WORKSHEET_LIMITS, validate_migration_project_index
from .migration_worksheet import _row_ref
from .migration_worksheet_csv import _cell
from .migration_worksheet_labels import display_migration_label, display_migration_port
from .project_index import MAX_INDEX_BYTES
from .project_transfer import _anchored, _pin, _read
from .storage import local_folder, write_new_local_csv, write_new_local_html
from .vendor_endpoint_review import explain_saved_vendor_endpoint

_WITNESS_LIMIT = 8
_REASON = "mac_multiple_matches"
_SCOPE = (
    "This check is limited to the declared source device and VLAN. It reports a printed ARP context "
    "only when bound to a saved reply. The FDB does not identify a VRF. The L2 scope is declared, "
    "not proof of site identity. The raw FDB audit count can include gateway rows from another VLAN "
    "and non-dynamic rows in the selected VLAN. This is not a count of qualified locators. "
    "A saved learned label does not verify physical attachment, "
    "a target port, current service or approval to move an endpoint."
)
_NEXT = {
    "competing_saved_learned_labels": (
        "Compare the saved source FDB rows below. Ask for evidence that resolves the different "
        "learned labels in the same reviewed VLAN before selecting a port."
    ),
    "repeated_saved_learned_label": (
        "Compare the separate saved FDB rows below. They repeat one label, not two different "
        "ports. Do not assume that this identifies a single attachment."
    ),
    "witness_limit": (
        "The raw FDB audit count exceeds this view. No individual locator is qualified here. "
        "Inspect the complete saved source FDB reply before selecting a port."
    ),
    "witnesses_unavailable": "The saved witness rows could not be bound here. Keep the selected row under review.",
    "not_this_endpoint_hold": "This view only explains multiple matching Nexus source FDB rows.",
}


def _native_pointer(view, coverage, run, native, index, dataset, hit):
    reference = _row_ref(
        view, coverage, native, run, dataset=dataset, index=index, witness=hit,
        lines={"row_line": hit.get("line_number")},
    )
    if reference is None:
        return None, None
    native_row = native["results"][reference["result_number"] - 1]["rows"][reference["row"] - 1]
    pointer = {
        "dataset": dataset, "device_number": reference["device_number"],
        "result_number": reference["result_number"], "native_row": reference["row"],
        "physical_line": reference["raw_lines"]["row_line"], "sha256": reference["sha256"],
        "captured": reference["captured"],
        "source_member": f"source/raw/{index}-{dataset}.bin",
    }
    return pointer, native_row


def _qualify_source(root, run, row):
    source, endpoint = row["source"], row["source_endpoint"]
    if (run["source"] != "files" or source["platform"] != "cisco_nxos"
            or source["basis"] != "current" or endpoint["selection"] is None):
        return "witnesses_unavailable", [], None

    port = source["selection"]
    address, context = (endpoint["selection"][k] for k in ("address", "arp_context"))
    device, vlan = port["device"], port["vlan"]
    native = [(i, d) for i, d in enumerate(run["devices"]) if d["name"] == device]
    if len(native) != 1:
        return "witnesses_unavailable", [], None
    index, native = native[0]
    view = explain_saved_vendor_endpoint(root, run, device, address, vlan, vrf=context)
    audit = view.get("raw_audit") or {}
    coverage = {r["dataset"]: r for r in view["coverage"]}
    if (
        (view["status"], view["basis"], view["device"], view["query"], view["vlan"],
         view["arp_vrf_observed"], view["fdb_vrf_observed"], view["origin_snapshot"])
        != ("inconclusive", "current", device, address, vlan, context, None, run["id"])
        or view["candidate"] is not None or audit.get("reason") != _REASON
        or (audit.get("address"), audit.get("vlan"), audit.get("vrf")) != (address, vlan, context)
        or set(coverage) != {"arp", "mac"}
    ):
        return "witnesses_unavailable", [], None

    arp, mac = audit["arp"], audit["mac"]
    if (arp["status"] != "qualified" or arp["match_count"] != 1 or len(arp["witnesses"]) != 1
            or mac["truncated"] or mac["reason"] != "multiple_matches"
            or type(mac["match_count"]) is not int or mac["match_count"] != len(mac["witnesses"])
            or mac["match_count"] < 2):
        return "witnesses_unavailable", [], None
    # The raw audit includes reasons such as gateway_mac and not_dynamic.
    # This count is useful even when no individual row qualifies here.
    count = mac["match_count"]
    if count > _WITNESS_LIMIT:
        return "witness_limit", [], count

    arp_hit = arp["witnesses"][0]
    arp_pointer, arp_row = _native_pointer(view, coverage["arp"], run, native, index, "arp", arp_hit)
    if (
        arp_pointer is None or arp_hit["reason"] is not None
        or (arp_hit["address"], arp_hit["interface"]) != (address, f"Vlan{vlan}")
        or (arp_row["ip_address"], arp_row["interface"], _mac(arp_row["mac_address"]))
        != (address, f"Vlan{vlan}", arp_hit["mac"])
        or not arp_hit["mac"]
    ):
        return "witnesses_unavailable", [], count

    witnesses = [arp_pointer]
    labels, positions, physical_lines = set(), set(), set()
    for hit in mac["witnesses"]:
        ref, native_row = _native_pointer(view, coverage["mac"], run, native, index, "mac", hit)
        label = display_migration_port(hit["port"])
        if (
            ref is None or label != hit["port"] or hit["reason"] is not None
            or (hit["vlan"], hit["mac"], hit["type"], hit["marker"]) != (vlan, arp_hit["mac"], "dynamic", "*")
            or (native_row["vlan_id"], _mac(native_row["mac_address"]), native_row["type"], native_row["ports"])
            != (str(vlan), arp_hit["mac"], "dynamic", label)
            or ref["native_row"] in positions or ref["physical_line"] in physical_lines
        ):
            return "witnesses_unavailable", [], count
        positions.add(ref["native_row"])
        physical_lines.add(ref["physical_line"])
        labels.add(label)
        witnesses.append({**ref, "saved_learned_label": label})
    return ("competing_saved_learned_labels" if len(labels) > 1 else "repeated_saved_learned_label",
            witnesses, count)


def explain_migration_held_row(folder, row_id, *, expected_index, csv_file=None, report=None):
    """Replay an existing pinned project and explain, without revising the saved worksheet."""
    if csv_file is not None and report is not None:
        raise ValueError("choose only one new held row output at a time")
    pin = _pin(expected_index, "worksheet project index")
    root = local_folder(Path(folder), strict=True)
    index_path = root / INDEX_PATH
    index_raw = _anchored(_read(index_path, MAX_INDEX_BYTES), pin, "worksheet project index")
    index = validate_migration_project_index(index_raw)
    proof = _verify_tree(root, index, index_present=True)
    selected = [(i, r) for i, r in enumerate(proof["rows"], 1) if r["id"] == row_id]
    if len(selected) != 1:
        raise ValueError("choose one exact reviewed worksheet row ID")
    ordinal, row = selected[0]
    anchors = index["anchors"]
    endpoint = row["source_endpoint"]
    state, witnesses, count = "not_this_endpoint_hold", [], None
    if endpoint["status"] == "needs_review" and endpoint["reason"] == _REASON:
        source = local_folder(root / "source", strict=True)
        # Do not use data re-read by path alone after the project proof.
        saved = verify(source, expected=anchors["source"])
        state, witnesses, count = _qualify_source(source, saved, row)
    _anchored(_read(index_path, MAX_INDEX_BYTES), pin, "worksheet project index")
    _anchored(_read(root / "worksheet" / "receipt.json", WORKSHEET_LIMITS["receipt.json"]),
              anchors["receipt"], "worksheet receipt")
    choice = row["source"]["selection"]
    result = {
        "schema": 1, "kind": "saved_migration_held_row",
        "worksheet_row_status": row["status"], "source_endpoint_status": endpoint["status"],
        "source_endpoint_reason": endpoint["reason"],
        "inspection_status": state, "raw_fdb_audit_match_count": count,
        "row": {"ordinal": ordinal, "id": display_migration_label(row["id"]),
                "source_device": display_migration_label(choice["device"]),
                "declared_source_port": display_migration_port(choice["port"]), "vlan": choice["vlan"],
                "declared_source_l2_scope": display_migration_label(choice["l2_scope"])},
        "recorded_source_arp_context": (display_migration_label(endpoint["selection"]["arp_context"])
                                        if witnesses else None),
        "anchors": {"project_index_sha256": pin, "source_snapshot_sha256": anchors["source"],
                    "target_snapshot_sha256": anchors["target"], "plan_file_sha256": anchors["plan"],
                    "worksheet_receipt_sha256": anchors["receipt"]},
        "witnesses": witnesses, "next_check": _NEXT[state], "scope": _SCOPE,
    }
    message = "choose a new local output outside the original worksheet project"
    if csv_file is not None:
        write_new_local_csv(csv_file, _csv(result), source_folders=(root,), limit=64 << 10, outside_message=message)
    if report is not None:
        write_new_local_html(report, _html(result), source_folders=(root,), limit=96 << 10, outside_message=message)
    return result


_POINTERS = ("dataset", "saved_learned_label", "device_number", "result_number", "native_row",
             "physical_line", "sha256", "captured", "source_member")
_HEADINGS = ("Dataset", "Saved learned label", "Device ordinal", "Result ordinal", "Native row",
             "Physical line", "Raw SHA-256", "Capture record", "Project member")
_LABELS = {
    "competing_saved_learned_labels": "Different saved learned labels",
    "repeated_saved_learned_label": "Repeated saved label",
    "witness_limit": "Raw FDB audit exceeds the display limit",
    "witnesses_unavailable": "Saved witness locators unavailable",
    "not_this_endpoint_hold": "No applicable source FDB hold",
}


def _csv(data):
    stream = StringIO(newline="")
    rows = writer(stream, lineterminator="\r\n")
    rows.writerow(("Evidence kind", "Evidence schema", "Plan row ordinal", "Declared plan ID",
                   "Worksheet row status", "Source endpoint status",
                   "Source endpoint reason", "Declared source device", "Declared source port", "Selected VLAN",
                   "Declared source L2 scope", "Recorded ARP context", "Raw FDB audit matches", "Explanation",
                   *_HEADINGS, "Next check", "Scope",
                   "Project index SHA-256", "Source snapshot SHA-256", "Target snapshot SHA-256",
                   "Plan file SHA-256", "Worksheet receipt SHA-256"))
    for item in data["witnesses"] or [{}]:
        a = data["anchors"]
        fields = (data["kind"], data["schema"], data["row"]["ordinal"], data["row"]["id"],
                  data["worksheet_row_status"],
                  data["source_endpoint_status"], data["source_endpoint_reason"], data["row"]["source_device"],
                  data["row"]["declared_source_port"], data["row"]["vlan"],
                  data["row"]["declared_source_l2_scope"], data["recorded_source_arp_context"],
                  data["raw_fdb_audit_match_count"], _LABELS[data["inspection_status"]],
                  *(item.get(k) for k in _POINTERS), data["next_check"], data["scope"],
                  a["project_index_sha256"], a["source_snapshot_sha256"], a["target_snapshot_sha256"],
                  a["plan_file_sha256"], a["worksheet_receipt_sha256"])
        rows.writerow([_cell(v) for v in fields])
    return stream.getvalue().encode("utf-8-sig")


def _html(data):
    def label(value):
        return escape(str(value)) if value is not None else "Not recorded"
    heading = "".join(f'<th scope="col">{label(k)}</th>' for k in _HEADINGS)
    rows = "".join("<tr>" + "".join(f"<td>{label(item.get(k))}</td>" for k in _POINTERS) + "</tr>"
                   for item in data["witnesses"])
    witnesses = (f"<table><caption>Exact saved source locators</caption><thead><tr>{heading}</tr></thead>"
                 f"<tbody>{rows}</tbody></table>") if rows else "<p>No locator is qualified for this explanation.</p>"
    pins = "".join(f"<dt>{label(k.replace('_', ' '))}</dt><dd><code>{label(v)}</code></dd>"
                   for k, v in data["anchors"].items())
    row = data["row"]
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'\">"
        "<title>RelayMap | Saved worksheet row evidence</title></head><body><main>"
        f"<h1>{label(_LABELS[data['inspection_status']])}</h1>"
        f"<p>Evidence kind <code>{label(data['kind'])}</code>, schema {label(data['schema'])}.</p>"
        f"<p>Plan row {label(row['ordinal'])}: {label(row['id'])}. "
        f"Declared source {label(row['source_device'])}, port {label(row['declared_source_port'])}, "
        f"VLAN {label(row['vlan'])}, L2 scope {label(row['declared_source_l2_scope'])}. "
        f"Printed ARP context: {label(data['recorded_source_arp_context'])}.</p>"
        f"<p>Worksheet row: {label(data['worksheet_row_status'].replace('_', ' '))}. "
        f"Source endpoint status: {label(data['source_endpoint_status'].replace('_', ' '))}. "
        f"Source endpoint reason: {label(data['source_endpoint_reason'])}. "
        f"Raw FDB audit matches: {label(data['raw_fdb_audit_match_count'])}.</p>"
        f"<p>{label(data['next_check'])}</p>{witnesses}<h2>Exact project inputs</h2><dl>{pins}</dl>"
        f"<p>{label(data['scope'])}</p></main></body></html>\n"
    ).encode("utf-8")
