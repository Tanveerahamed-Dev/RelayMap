"""Keep one saved VLAN's printed STP fields separate from other port evidence."""

import re

from .saved_display import display_device, display_payload
from .stp_port_audit import audit_stp_port, stp_port_selector


_PROFILES = {"cisco_ios", "cisco_nxos"}
_PORT = re.compile(r"[A-Za-z0-9][A-Za-z0-9/-]{0,63}", re.ASCII)
_DATASET = re.compile(r"stp\.(?P<vlan>[1-9][0-9]{0,3})", re.ASCII)
_SCOPE = (
    "One exact supported saved spanning-tree row for one explicit local port and VLAN. "
    "Role and state are printed tokens in this selected run, not observed path behavior. "
    "No current convergence, active topology, VLAN-domain equivalence, physical link, "
    "traffic direction, reachability, or frame delivery is established."
)


def stp_query(port, vlan, dataset):
    if not isinstance(port, str) or not _PORT.fullmatch(port):
        raise ValueError("choose one literal saved STP port label")
    if type(vlan) is not int or not 1 <= vlan <= 4094:
        raise ValueError("choose one explicit VLAN from 1 to 4094")
    if dataset != "stp":
        match = _DATASET.fullmatch(dataset) if isinstance(dataset, str) else None
        if not match or int(match["vlan"]) != vlan:
            raise ValueError("choose either stp or the exact stp.N for the selected VLAN")
    return port, vlan, dataset


def explain_saved_stp_port(root, snapshot, device, port, vlan, *, dataset):
    port, vlan, dataset = stp_query(port, vlan, dataset)
    index, record, origin = display_device(snapshot, device)
    result = {"schema": 1, "kind": "saved_stp_port_evidence", **origin, "port": port, "vlan": vlan,
              "dataset": dataset, "status": "inconclusive", "reason": None, "receipt": None,
              "raw_audit": None, "statement_scope": _SCOPE}
    if snapshot.get("schema") != 3 or origin["basis"] == "controller":
        return {**result, "reason": "requires_direct_schema3"}
    profile = origin["platform"]
    if profile not in _PROFILES:
        return {**result, "reason": "unsupported_profile"}
    if dataset == "stp" and profile != "cisco_ios":
        return {**result, "reason": "unscoped_stp_not_supported_for_profile"}
    try:
        stp_port_selector(profile, port, vlan)
    except ValueError:
        return {**result, "reason": "unsupported_port_or_vlan_for_profile"}
    receipt, reason, body, rows = display_payload(root, snapshot, index, record, origin["basis"], dataset)
    result["receipt"] = receipt
    if reason:
        return {**result, "reason": reason}
    audit = audit_stp_port(profile, dataset, body, rows, port=port, vlan=vlan)
    result["raw_audit"] = audit
    if audit["status"] != "qualified":
        return {**result, "reason": audit["reason"] or "raw_audit_unqualified"}
    return {**result, "status": "recorded_stp_port_fields"}
