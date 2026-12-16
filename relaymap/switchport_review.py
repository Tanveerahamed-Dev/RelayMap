"""Bind exact saved switchport membership and, optionally, local endpoint evidence."""

from datetime import datetime
import re

from .catalog import command_for
from .engine import digest
from .inventory import checked_subdir, read_file
from .ios_switchport_audit import audit_ios_switchport, ios_switchport_selector
from .nxos_switchport_audit import audit_nxos_switchport, nxos_ethernet_pair, nxos_switchport_selector
from .refresh import previous, prior_origin
from .vendor_endpoint_review import explain_saved_vendor_endpoint


_DATASET = "switchports"
_BINDINGS = {
    "cisco_ios": (ios_switchport_selector, audit_ios_switchport),
    "cisco_nxos": (nxos_switchport_selector, audit_nxos_switchport),
}
_SHA256 = re.compile(r"[0-9a-f]{64}")
_SCOPE = (
    "The result describes one explicit field of one saved interface on one device. "
    "Listed and unlisted refer only to supported saved mode/VLAN fields. "
    "No active VLAN, interface link state, STP, physical attachment, port-channel membership, "
    "forwarding or reachability is established. Current means this saved run."
)


def _bound(table, platform):
    captured = table.get("captured")
    try:
        aware = isinstance(captured, str) and datetime.fromisoformat(captured).utcoffset() is not None
    except ValueError:
        aware = False
    return (table.get("command") == command_for(platform, _DATASET) and aware
            and isinstance(table.get("sha256"), str) and _SHA256.fullmatch(table["sha256"]))


def explain_saved_switchport(root, snapshot, device, port, vlan, *, endpoint=None, arp_context=None):
    """The original run has already been verified. Do not select a port automatically."""
    if not isinstance(port, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9/-]{0,63}", port):
        raise ValueError("choose one literal saved switchport name")
    if type(vlan) is not int or not 1 <= vlan <= 4094:
        raise ValueError("choose one VLAN from 1 to 4094")
    if (endpoint is None) != (arp_context is None):
        raise ValueError("supply both the endpoint IPv4 address and the exact ARP context")
    matches = [(i, record) for i, record in enumerate(snapshot["devices"]) if record["name"] == device]
    if len(matches) != 1:
        raise ValueError("choose one exact inventory device name")
    index, record = matches[0]
    prior = prior_origin(snapshot, index)
    provider = bool(snapshot.get("provider") or snapshot.get("controller"))
    basis = ("controller" if provider else
             "recovery" if snapshot.get("source") == "recovery" else
             "retained" if str(index) in previous(snapshot) else
             "continued" if prior else "current")
    platform = record.get("platform")
    result = {
        "schema": 1, "kind": "saved_switchport_evidence", "snapshot": snapshot["id"],
        "snapshot_source": snapshot.get("source"), "device": device, "platform": platform,
        "port": port, "vlan": vlan, "basis": basis,
        "origin_snapshot": prior["id"] if prior else snapshot["id"],
        "origin_snapshot_sha256": prior["sha256"] if prior else None,
        "status": "inconclusive", "reason": None, "raw_audit": None,
        "receipt": None, "association": None, "statement_scope": _SCOPE,
    }

    def held(reason):
        return {**result, "reason": reason}

    if provider or snapshot.get("schema") != 3:
        return held("requires_direct_schema3")
    if platform not in _BINDINGS:
        return held("unsupported_profile")
    selector, audit_display = _BINDINGS[platform]
    selector(port, vlan)
    tables = [(i, table) for i, table in enumerate(record["results"], 1) if table["dataset"] == _DATASET]
    if len(tables) != 1:
        return held("not_recorded" if not tables else "duplicate_dataset")
    number, table = tables[0]
    result["receipt"] = {
        "dataset": _DATASET, "device_number": index + 1, "result_number": number,
        "status": table["status"], "sha256": table.get("sha256"), "captured": table.get("captured"),
        "error": table.get("error"), "parsed_rows": len(table["rows"]) if table["status"] == "ok" else None,
    }
    if table["status"] != "ok":
        return held("native_result_not_accepted")
    if not _bound(table, platform):
        return held("native_receipt_unbound")
    if basis != "current":
        return held("earlier_or_recovered")
    raw = checked_subdir(root, "raw")
    body = read_file(raw / f"{index}-{_DATASET}.bin", snapshot["max_bytes"])
    if digest(body) != table["sha256"]:
        raise ValueError("switchport response changed after verification")
    audit = audit_display(body, table["rows"], port=port, vlan=vlan)
    result["raw_audit"] = audit
    if audit["status"] != "qualified":
        return held(audit["reason"] or "raw_audit_unqualified")
    if endpoint is not None and platform != "cisco_nxos":
        return held("explicit_arp_context_endpoint_join_is_nxos_only")
    if endpoint is not None:
        observed = explain_saved_vendor_endpoint(root, snapshot, device, endpoint, vlan, vrf=arp_context)
        matched = observed["candidate"]
        detail = {
            "status": "inconclusive", "reason": None, "endpoint_observation": observed,
            "learned_label": matched["port"] if matched is not None else None,
            "switchport_label": port, "spelling_basis": None,
        }
        result["association"] = detail
        if observed["status"] != "scoped_candidate" or matched is None:
            detail["reason"] = "endpoint_scope_unqualified"
            return held(detail["reason"])
        if not nxos_ethernet_pair(matched["port"], port):
            detail["reason"] = "exact_local_ethernet_labels_do_not_correspond"
            return held(detail["reason"])
        detail["spelling_basis"] = "nxos_eth_and_ethernet"
        if audit["membership"] != "listed":
            # Keep the agreeing label, the observed learned entry and the
            # unlisted field distinct; do not turn disagreement into a joined result.
            detail["reason"] = "learned_vlan_not_listed_in_saved_switchport_field"
            return held(detail["reason"])
        detail["status"] = "recorded_local_label_correspondence"
    return {**result, "status": "recorded_switchport_membership"}
