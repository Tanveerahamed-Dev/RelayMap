"""Build a bounded worksheet of declared mappings and independent saved port facts."""

from collections import Counter, defaultdict
from datetime import datetime
import re

from .diagnostic_condition_comparison import _snapshot_sha
from .engine import digest, encode
from .inventory import decode_json
from .ios_switchport_audit import ios_switchport_selector
from .nxos_switchport_audit import nxos_ethernet_pair, nxos_switchport_selector
from .port_status_review import explain_saved_port_status
from .review_request import _device
from .saved_display import display_device
from .switchport_review import explain_saved_switchport
from .vendor_endpoint_review import _endpoint_address, endpoint_context, explain_saved_vendor_endpoint


MAX_PLAN_BYTES = 32 << 10
MAX_PLAN_ROWS = 24
_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
_RUN = re.compile(r"[0-9a-f]{32}", re.ASCII)
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", re.ASCII)
_PORT = re.compile(r"[A-Za-z][A-Za-z0-9/-]{0,63}", re.ASCII)
_SCOPE_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", re.ASCII)
_TOKEN = re.compile(r"[a-z][a-z0-9_]{0,95}", re.ASCII)
_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.ASCII)
_LOGICAL = re.compile(r"(?:Po|port-channel)[0-9]+", re.ASCII)
_PRINTED_VLAN = re.compile(r"[1-9][0-9]{0,3}", re.ASCII)
_FIELD_CONFLICT = "saved_port_vlan_fields_disagree"
_METHODS = {"files", "toolkit", "ssh", "network"}
_ORIGINS = {"current", "retained", "continued", "recovery", "controller"}
_SELECTORS = {"cisco_ios": ios_switchport_selector, "cisco_nxos": nxos_switchport_selector}
_SCOPE = (
    "This worksheet records declared cable/port labels and selected facts from separately pinned saved runs. "
    "Source and target are plan roles, not proof of chronology, device identity, a physical cable or a landing. "
    "Matching declared VLAN numbers or L2 labels do not establish an equivalent L2 scope. A printed port "
    "status is not live link health. A source-local learned label, including on a printed trunk, is not a "
    "direct attachment or proof that an endpoint moves to the declared target. No readiness, forwarding, "
    "outage, reachability or permission to execute a change is established."
)


def _matches(regex, value):
    return isinstance(value, str) and regex.fullmatch(value) is not None


def _exact(value, keys, problem):
    if type(value) is not dict or value.keys() != keys:
        raise ValueError(problem)


def _positive(value):
    return type(value) is int and 1 <= value <= (1 << 31) - 1


def _reason(value, fallback):
    return value if _matches(_TOKEN, value) else fallback


def _dated(value):
    try:
        return isinstance(value, str) and len(value) <= 40 and datetime.fromisoformat(value).utcoffset() is not None
    except (ValueError, OverflowError):
        return False


def _selected_port(value):
    _exact(value, {"device", "port", "switchport", "vlan", "l2_scope"}, "invalid migration side fields")
    device = _device(value["device"])
    if not all(_matches(_PORT, value[field]) for field in ("port", "switchport")):
        raise ValueError("choose exact status and switchport labels")
    if type(value["vlan"]) is not int or not 1 <= value["vlan"] <= 4094:
        raise ValueError("choose an explicit migration VLAN from 1 to 4094")
    if not _matches(_SCOPE_LABEL, value["l2_scope"]):
        raise ValueError("use an explicit safe ASCII L2 scope label on each side")
    return {**value, "device": device}


def validate_migration_plan(spec):
    """A cable label is a plan row ID, not a verified physical asset."""
    _exact(spec, {"schema", "source_snapshot_sha256", "target_snapshot_sha256", "rows"}, "invalid migration plan fields")
    if type(spec["schema"]) is not int or spec["schema"] != 1:
        raise ValueError("use the schema-1 migration plan")
    if not all(_matches(_SHA, spec[key]) for key in ("source_snapshot_sha256", "target_snapshot_sha256")):
        raise ValueError("pin the exact designated source and target snapshots")
    if type(spec["rows"]) is not list or not 1 <= len(spec["rows"]) <= MAX_PLAN_ROWS:
        raise ValueError("declare 1 to 24 migration worksheet rows")
    rows, seen = [], set()
    for raw in spec["rows"]:
        _exact(raw, {"id", "source", "target", "source_endpoint"}, "invalid migration row fields")
        label = raw["id"]
        if not _matches(_ID, label) or label.casefold() in seen:
            raise ValueError("use distinct safe literal cable/plan row IDs")
        seen.add(label.casefold())
        endpoint = raw["source_endpoint"]
        if endpoint is not None:
            _exact(endpoint, {"address", "arp_context"}, "select a source IPv4 endpoint and exact ARP context together")
            endpoint = {"address": _endpoint_address(endpoint["address"]), "arp_context": endpoint_context(endpoint["arp_context"])}
        rows.append({"id": label, "source": _selected_port(raw["source"]), "target": _selected_port(raw["target"]),
                     "source_endpoint": endpoint})
    return {**spec, "rows": rows}


def decode_migration_plan(body):
    if type(body) is not bytes or not 0 < len(body) <= MAX_PLAN_BYTES:
        raise ValueError("migration plan file is empty or exceeds its byte limit")
    return validate_migration_plan(decode_json(body))


def _bound_run(snapshot, pin, side):
    problem = f"migration plan does not match the exact verified {side} snapshot SHA-256"
    if type(snapshot) is not dict or not _matches(_RUN, snapshot.get("id")) or not _matches(_TOKEN, snapshot.get("source")):
        raise ValueError(problem)
    try:
        actual = _snapshot_sha(snapshot)
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise ValueError(problem) from None
    if actual != pin:
        raise ValueError(problem)
    return {"snapshot": snapshot["id"], "sha256": pin, "method": snapshot["source"]}


def _mappings(rows, source, target):
    pairs, peer_rows, keys = defaultdict(list), defaultdict(lambda: defaultdict(set)), []
    for row in rows:
        a = (source["id"], row["source"]["device"], row["source"]["port"])
        b = (target["id"], row["target"]["device"], row["target"]["port"])
        pair = tuple(sorted((a, b)))
        keys.append((a, b, pair))
        pairs[pair].append(row["id"])
        peer_rows[a][b].add(row["id"])
        peer_rows[b][a].add(row["id"])
    output = {}
    for row, (a, b, pair) in zip(rows, keys, strict=True):
        related = set(pairs[pair])
        competing = False
        for endpoint, planned_peer in ((a, b), (b, a)):
            for peer, labels in peer_rows[endpoint].items():
                if peer != planned_peer:
                    related.update(labels)
                    competing = True
        related.discard(row["id"])
        status = ("same_declared_endpoint" if a == b else "competing_declared_mapping" if competing
                  else "duplicate_declared_mapping" if len(pairs[pair]) > 1 else "unique_declared_mapping")
        output[row["id"]] = {"status": status, "conflicting_row_ids": sorted(related)}
    return output


def _empty(reason, receipt=None):
    return {"state": "unknown", "value": None, "reason": reason, "receipt": receipt}


def _row_ref(view, receipt, native, run, *, dataset, index, witness=None, lines=None):
    if (not isinstance(receipt, dict) or receipt.get("dataset") != dataset
            or not _positive(receipt.get("device_number")) or receipt["device_number"] != index + 1
            or not _positive(receipt.get("result_number"))
            or not _matches(_SHA, receipt.get("sha256")) or not _dated(receipt.get("captured"))
            or view.get("snapshot") != run["id"] or view.get("snapshot_source") != run["source"]
            or view.get("device") != native["name"] or view.get("platform") != native["platform"]
            or not _matches(_RUN, view.get("origin_snapshot"))):
        return None
    number = receipt["result_number"]
    if number > len(native["results"]):
        return None
    table = native["results"][number - 1]
    if any(table.get(k) != receipt.get(k) for k in ("dataset", "status", "sha256", "captured")):
        return None
    row = witness.get("row_number") if witness is not None else None
    if witness is not None and (view.get("basis") != "current" or view["origin_snapshot"] != run["id"]
                                or table.get("status") != "ok" or not _positive(row) or row > len(table["rows"])
                                or not lines or not all(_positive(n) for n in lines.values())):
        return None
    origin = view["origin_snapshot"]
    basis, origin_pin = view.get("basis"), view.get("origin_snapshot_sha256")
    if (not isinstance(basis, str) or basis not in _ORIGINS
            or (origin_pin is not None and not _matches(_SHA, origin_pin))
            or (basis == "current" and (origin != run["id"] or origin_pin is not None))
            or (basis in {"retained", "continued"} and (origin == run["id"] or origin_pin is None))):
        return None
    return {**{key: receipt[key] for key in ("dataset", "device_number", "result_number", "sha256", "captured")},
            **{key: view[key] for key in ("device", "basis", "snapshot", "origin_snapshot", "origin_snapshot_sha256")},
            "kind": "raw_field_receipt" if witness is not None else "native_table_receipt",
            "row": row, "raw_lines": lines or {}}


def _table_receipt(view, native, snapshot, dataset, index):
    return _row_ref(view, view.get("receipt"), native, snapshot, dataset=dataset, index=index)


def _port_status(root, snapshot, index, native, selected):
    view = explain_saved_port_status(root, snapshot, selected["device"], selected["port"])
    raw = view.get("raw_audit") or {}
    hit = raw.get("witness") or {}
    fallback = _table_receipt(view, native, snapshot, "ports", index)
    if view["status"] != "recorded_port_status":
        return _empty(_reason(view["reason"], "saved_port_status_unqualified"), fallback)
    r = view.get("receipt") or {}
    if (raw.get("status") != "qualified" or r.get("device_number") != index + 1
            or view.get("port") != selected["port"] or hit.get("port") != selected["port"]):
        return _empty("saved_port_status_echo_mismatch", fallback)
    receipt = _row_ref(view, r, native, snapshot, dataset="ports", index=index, witness=hit,
                       lines={"status_line": hit.get("line_number"), "header_line": raw.get("header_line")})
    if receipt is None:
        return _empty("saved_port_status_unbound", fallback)
    return {"state": "recorded", "reason": None, "receipt": receipt,
            "value": {k: hit[k] for k in ("status", "vlan_id", "duplex", "speed", "type")}}


def _membership(root, snapshot, index, native, selected):
    port, vlan = selected["switchport"], selected["vlan"]
    try:
        _SELECTORS[native["platform"]](port, vlan)
    except ValueError:
        return _empty("unsupported_literal_switchport_label")
    # Do not catch this call: a changed saved response is an integrity error.
    view = explain_saved_switchport(root, snapshot, selected["device"], port, vlan)
    raw = view.get("raw_audit") or {}
    hit = raw.get("witness") or {}
    fallback = _table_receipt(view, native, snapshot, "switchports", index)
    if view["status"] != "recorded_switchport_membership":
        return _empty(_reason(view["reason"], "saved_switchport_membership_unqualified"), fallback)
    r = view.get("receipt") or {}
    expected = port, vlan
    if (raw.get("status") != "qualified" or r.get("device_number") != index + 1
            or (view.get("port"), view.get("vlan")) != expected or (hit.get("port"), hit.get("vlan")) != expected
            or raw.get("membership") not in ("listed", "unlisted")):
        return _empty("saved_switchport_membership_echo_mismatch", fallback)
    source_line = hit.get("source_line")
    receipt = _row_ref(view, r, native, snapshot, dataset="switchports", index=index, witness=hit, lines={
        "name_line": hit.get("line_number"), "mode_line": hit.get("mode_line"),
        "membership_line": source_line, "membership_end_line": hit.get("source_end_line", source_line),
    })
    if receipt is None:
        return _empty("saved_switchport_membership_unbound", fallback)
    return {"state": "recorded", "reason": None, "receipt": receipt,
            "value": {"membership": raw["membership"], "mode": hit["mode"], "source_field": hit["source_field"]}}


def _saved_fields_disagree(status, membership, selected_vlan):
    """Hold only an explicit conflict in two qualified local saved fields."""
    if status["state"] != "recorded" or membership["state"] != "recorded":
        return False
    port, switch = status["value"], membership["value"]
    if port["status"] != "connected":
        return False
    reported = port["vlan_id"]
    number = _matches(_PRINTED_VLAN, reported) and int(reported) <= 4094
    if not (number or reported in ("routed", "trunk")):
        return False
    mode = switch["mode"]
    if mode == "trunk":
        return reported != "trunk"
    if mode not in ("access", "static access"):
        return False
    if reported in ("routed", "trunk"):
        return True
    # A listed access field establishes the selected number in that reply.
    # An unlisted selection does not establish a numeric access value here.
    return switch["membership"] == "listed" and int(reported) != selected_vlan


def _side(root, snapshot, exact, selected):
    if selected["device"] not in exact:
        reason = "exact_device_not_in_saved_snapshot"
        return {"selection": selected, "status": "needs_review", "reason": reason, "platform": None,
                "basis": "unavailable", "origin_snapshot": None, "label_basis": None,
                "port_status": _empty(reason), "switchport_membership": _empty(reason)}
    index, native, origin = display_device(snapshot, selected["device"])
    platform = native["platform"]
    if (snapshot.get("schema") != 3 or snapshot.get("source") not in _METHODS | {"recovery"}
            or origin["basis"] == "controller"):
        blocked = "requires_direct_schema3"
    else:
        blocked = None if platform in _SELECTORS else "unsupported_saved_port_profile"
    literal = selected["port"], selected["switchport"]
    spelling = ("literal_same_ios_label" if platform == "cisco_ios" and literal[0] == literal[1]
                else "nxos_eth_and_ethernet" if platform == "cisco_nxos" and nxos_ethernet_pair(*literal) else None)
    if blocked:
        status, membership = _empty(blocked), _empty(blocked)
    else:
        status = _port_status(root, snapshot, index, native, selected)
        membership = _membership(root, snapshot, index, native, selected)
    reason = (blocked or ("exact_local_port_labels_do_not_correspond" if spelling is None else None)
              or status["reason"] or membership["reason"])
    if reason is None and _saved_fields_disagree(status, membership, selected["vlan"]):
        reason = _FIELD_CONFLICT
    return {"selection": selected, "status": "recorded_fields" if reason is None else "needs_review",
            "reason": reason, "platform": platform, "basis": origin["basis"],
            "origin_snapshot": origin["origin_snapshot"], "label_basis": spelling,
            "port_status": status, "switchport_membership": membership}


def _endpoint(root, snapshot, source, selected):
    out = {"selection": selected, "status": "not_selected", "reason": None, "observed_candidate": None,
           "local_label_kind": None, "locators": []}
    if selected is None:
        return out
    out["status"] = "needs_review"
    if source["platform"] != "cisco_nxos" or source["basis"] != "current" or snapshot.get("schema") != 3:
        return {**out, "reason": "requires_current_saved_nexus_source"}
    port = source["selection"]
    view = explain_saved_vendor_endpoint(root, snapshot, port["device"], selected["address"],
                                        port["vlan"], vrf=selected["arp_context"])
    raw = view.get("raw_audit") or {}
    candidate = view.get("candidate") or {}
    if view["status"] != "scoped_candidate":
        reasons = view.get("evidence_gaps") or []
        return {**out, "reason": _reason(reasons[0].get("reason") if reasons else None,
                                        "source_endpoint_evidence_unqualified")}
    if ((view.get("snapshot"), view.get("snapshot_source"), view.get("device"), view.get("platform"),
         view.get("query"), view.get("vlan"), view.get("vrf_requested"), view.get("arp_vrf_observed"),
         view.get("fdb_vrf_observed")) != (snapshot["id"], snapshot["source"], port["device"], "cisco_nxos",
                                         selected["address"], port["vlan"], selected["arp_context"],
                                         selected["arp_context"], None)
            or (raw.get("address"), raw.get("vlan"), raw.get("vrf")) !=
               (selected["address"], port["vlan"], selected["arp_context"])
            or raw.get("status") != "qualified" or raw.get("candidate") != candidate
            or not _matches(_MAC, candidate.get("mac")) or not _matches(_PORT, candidate.get("port"))):
        return {**out, "reason": "source_endpoint_echo_mismatch"}
    index, native, _ = display_device(snapshot, port["device"])
    observed = []
    tables = {r["dataset"]: r for r in view["coverage"]}
    for dataset in ("arp", "mac"):
        table = tables.get(dataset) or {}
        audit = raw.get(dataset) or {}
        hits = audit.get("witnesses") or []
        if (table.get("device_number") != index + 1 or audit.get("status") != "qualified" or len(hits) != 1
                or hits[0].get("reason") is not None or hits[0].get("mac") != candidate["mac"]):
            return {**out, "reason": "source_endpoint_receipt_unbound"}
        hit = hits[0]
        if (dataset == "arp" and (hit.get("address"), hit.get("interface")) !=
                (selected["address"], "Vlan" + str(port["vlan"]))
                or dataset == "mac" and (hit.get("port"), hit.get("type"), hit.get("vlan")) !=
                (candidate["port"], "dynamic", port["vlan"])):
            return {**out, "reason": "source_endpoint_receipt_unbound"}
        receipt = _row_ref(view, table, native, snapshot, dataset=dataset, index=index, witness=hit,
                           lines={"row_line": hit.get("line_number")})
        if receipt is None:
            return {**out, "reason": "source_endpoint_receipt_unbound"}
        observed.append(receipt)
    out.update(observed_candidate={**candidate, "device": port["device"], "vlan": port["vlan"],
                                   "arp_context": selected["arp_context"]}, locators=observed)
    if source["status"] != "recorded_fields":
        reason = ("source_saved_port_vlan_fields_disagree" if source["reason"] == _FIELD_CONFLICT
                  else "source_saved_port_fields_unqualified")
        return {**out, "reason": reason}
    if (candidate["port"] != port["port"] or not nxos_ethernet_pair(candidate["port"], port["switchport"])):
        return {**out, "reason": "learned_label_differs_from_declared_source_port"}
    membership = source["switchport_membership"]["value"]
    if membership["membership"] != "listed":
        return {**out, "reason": "source_selected_vlan_not_listed"}
    mode = membership["mode"]
    if mode not in {"trunk", "access"}:
        return {**out, "reason": "unsupported_source_endpoint_switchport_mode"}
    return {**out, "status": "recorded_source_learned_label", "reason": None,
            "local_label_kind": "selected_trunk_local_learned_label" if mode == "trunk" else
            "selected_access_local_learned_label"}


def _row(row, mapping, source, target, endpoint):
    remarks = []

    def mark(side, code, effect="hold"):
        item = {"side": side, "code": code, "effect": effect}
        if item not in remarks:
            remarks.append(item)

    for label, side in (("source", source), ("target", target)):
        if side["reason"]:
            mark(label, side["reason"])
        if _LOGICAL.fullmatch(side["selection"]["port"]):
            mark(label, "logical_interface_label_not_a_cable")
        for fact in ("port_status", "switchport_membership"):
            if side[fact]["state"] == "unknown":
                mark(label, side[fact]["reason"] or "saved_selected_field_unqualified")
        status = side["port_status"]["value"] or {}
        if status and status["status"] != "connected":
            mark(label, "recorded_port_status_other_than_connected", "observation")
        membership = side["switchport_membership"]["value"] or {}
        if membership.get("membership") == "unlisted":
            mark(label, "selected_vlan_unlisted_in_saved_field")
    if mapping["status"] != "unique_declared_mapping":
        mark("plan", mapping["status"])
    if endpoint["status"] == "needs_review":
        mark("source_endpoint", endpoint["reason"])
    a, b = row["source"], row["target"]
    return {
        "id": row["id"], "source": source, "target": target, "source_endpoint": endpoint, "mapping": mapping,
        "status": "needs_review" if any(mark["effect"] == "hold" for mark in remarks) else "reviewed_fields_recorded",
        "declared_relation": {
            "scope_labels": "same_declared_label" if a["l2_scope"] == b["l2_scope"] else "different_declared_labels",
            "vlan_numbers": "same_declared_vlan_number" if a["vlan"] == b["vlan"] else "different_declared_vlan_numbers",
            "equivalence": "not_established",
        },
        "review_marks": remarks,
    }


def build_migration_worksheet(source_root, source_snapshot, target_root, target_snapshot, spec):
    """Compose existing read-only raw readers for two individually verified designated runs."""
    plan = validate_migration_plan(spec)
    source = _bound_run(source_snapshot, plan["source_snapshot_sha256"], "source")
    target = _bound_run(target_snapshot, plan["target_snapshot_sha256"], "target")
    if source["snapshot"] == target["snapshot"] and source["sha256"] != target["sha256"]:
        raise ValueError("one saved run ID cannot name different source and target manifest bytes")
    mappings = _mappings(plan["rows"], source_snapshot, target_snapshot)
    names = tuple({d["name"] for d in snapshot["devices"]} for snapshot in (source_snapshot, target_snapshot))
    rows = []
    for item in plan["rows"]:
        left = _side(source_root, source_snapshot, names[0], item["source"])
        right = _side(target_root, target_snapshot, names[1], item["target"])
        endpoint = _endpoint(source_root, source_snapshot, left, item["source_endpoint"])
        rows.append(_row(item, mappings[item["id"]], left, right, endpoint))
    states = Counter(r["status"] for r in rows)
    endpoints = Counter(r["source_endpoint"]["status"] for r in rows)
    return {
        "schema": 1, "kind": "saved_migration_worksheet",
        "status": "needs_review" if states["needs_review"] else "reviewed_fields_recorded",
        "plan_sha256": digest(encode(plan)), "source": source, "target": target, "rows": rows,
        "counts": {"rows": len(rows), **{s: states[s] for s in ("reviewed_fields_recorded", "needs_review")},
                   "mapping_conflicts": sum(r["mapping"]["status"] != "unique_declared_mapping" for r in rows),
                   "source_learned_labels": endpoints["recorded_source_learned_label"],
                   "source_endpoint_unselected": endpoints["not_selected"],
                   "source_endpoint_needs_review": endpoints["needs_review"]},
        "statement_scope": _SCOPE,
    }
