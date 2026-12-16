"""Bind one complete saved bundle display without inferring forwarding or wiring."""

from datetime import datetime
import re

from .catalog import command_for
from .engine import digest
from .eos_bundle_audit import audit_eos_bundle, eos_bundle_selector
from .inventory import checked_subdir, read_file
from .ios_bundle_audit import audit_ios_bundle, ios_bundle_selector
from .nxos_bundle_audit import audit_nxos_bundle, nxos_bundle_selector, nxos_port_channel_pair
from .refresh import previous, prior_origin


_DATASET = "bundles"
_PROFILES = {"cisco_ios": (ios_bundle_selector, audit_ios_bundle),
             "cisco_nxos": (nxos_bundle_selector, audit_nxos_bundle),
             "arista_eos": (eos_bundle_selector, audit_eos_bundle)}
_SHA = re.compile(r"[0-9a-f]{64}")
_SCOPE = (
    "The result describes one logical port-channel and the member tokens in one supported saved display. "
    "It does not show which link carries traffic, identify an LACP peer or physical member attachment, "
    "verify hardware, establish cable identity, or prove live health, throughput or reachability."
)


def _capture_bound(value):
    try:
        return isinstance(value, str) and datetime.fromisoformat(value).utcoffset() is not None
    except ValueError:
        return False


def explain_saved_bundle(root, snapshot, device, bundle, *, switchport=None, vlan=None):
    """The caller verifies the saved snapshot first; no groups are discovered."""
    bundle = eos_bundle_selector(bundle)
    if (switchport is None) != (vlan is None):
        raise ValueError("supply both the exact bundle switchport label and one VLAN")
    if vlan is not None and (type(vlan) is not int or not 1 <= vlan <= 4094):
        raise ValueError("choose one VLAN from 1 to 4094")
    found = [(i, d) for i, d in enumerate(snapshot["devices"]) if d["name"] == device]
    if len(found) != 1:
        raise ValueError("choose one exact inventory device name")
    i, record = found[0]
    platform = record.get("platform")
    if platform != "arista_eos":
        ios_bundle_selector(bundle)  # Preserve the earlier literal length boundary.
    prior = prior_origin(snapshot, i)
    provider = bool(snapshot.get("provider") or snapshot.get("controller"))
    basis = ("controller" if provider else
             "recovery" if snapshot.get("source") == "recovery" else
             "retained" if str(i) in previous(snapshot) else
             "continued" if prior else "current")
    result = {
        "schema": 1, "kind": "saved_bundle_evidence", "snapshot": snapshot["id"],
        "snapshot_source": snapshot.get("source"), "device": device, "platform": platform,
        "bundle": bundle, "basis": basis, "status": "inconclusive", "reason": None,
        "origin_snapshot": prior["id"] if prior else snapshot["id"],
        "origin_snapshot_sha256": prior["sha256"] if prior else None,
        "receipt": None, "raw_audit": None, "statement_scope": _SCOPE,
    }

    def held(reason):
        return {**result, "reason": reason}

    if provider or snapshot.get("schema") != 3:
        return held("requires_direct_schema3")
    if platform not in _PROFILES:
        return held("unsupported_profile")
    selector, audit_display = _PROFILES[platform]
    selector(bundle)
    tables = [(number, table) for number, table in enumerate(record["results"], 1) if table["dataset"] == _DATASET]
    if len(tables) != 1:
        return held("not_recorded" if not tables else "duplicate_dataset")
    number, table = tables[0]
    result["receipt"] = {
        "dataset": _DATASET, "device_number": i + 1, "result_number": number, "status": table["status"],
        "captured": table.get("captured"), "sha256": table.get("sha256"), "reason": table.get("error"),
        "native_rows": len(table["rows"]) if table["status"] == "ok" else None,
    }
    if table["status"] != "ok":
        return held("native_result_not_accepted")
    if (table.get("command") != command_for(platform, _DATASET) or not _capture_bound(table.get("captured"))
            or not isinstance(table.get("sha256"), str) or not _SHA.fullmatch(table["sha256"])):
        return held("native_receipt_unbound")
    if basis != "current":
        return held("earlier_or_recovered")
    raw = checked_subdir(root, "raw")
    body = read_file(raw / f"{i}-{_DATASET}.bin", snapshot["max_bytes"])
    if digest(body) != table["sha256"]:
        raise ValueError("bundle response changed after verification")
    audit = audit_display(body, table["rows"], bundle=bundle)
    result["raw_audit"] = audit
    if audit["status"] != "qualified":
        return held(audit["reason"] or "raw_audit_unqualified")
    if switchport is None:
        return {**result, "status": "recorded_bundle_members"}
    association = {"status": "inconclusive", "reason": None, "switchport_name": switchport,
                   "vlan": vlan, "label_basis": None, "switchport_evidence": None}
    result["switchport_context"] = association
    if platform == "arista_eos":
        association["reason"] = "bundle_switchport_join_not_supported_for_profile"
        return held(association["reason"])

    from .switchport_review import explain_saved_switchport

    same = nxos_port_channel_pair(bundle, switchport) if platform == "cisco_nxos" else switchport == bundle
    if not same:
        association["reason"] = "same_bundle_label_not_established"
        return held(association["reason"])
    association["label_basis"] = "nxos_po_and_port_channel" if platform == "cisco_nxos" else "literal_same_ios_label"
    source = explain_saved_switchport(root, snapshot, device, switchport, vlan)
    association["switchport_evidence"] = source
    if source["status"] != "recorded_switchport_membership":
        association["reason"] = "saved_switchport_field_unqualified"
        return held(association["reason"])
    if source["raw_audit"]["membership"] != "listed":
        association["reason"] = "vlan_not_listed_on_saved_bundle_switchport"
        return held(association["reason"])
    association["status"] = "recorded_bundle_label_and_vlan_field"
    return {**result, "status": "recorded_bundle_and_saved_vlan_field"}
