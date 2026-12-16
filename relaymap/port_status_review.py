"""Show literal saved IOS/NX port fields without inferring current link state."""

import re

from .port_status_audit import audit_port_status, port_status_selector
from .saved_display import display_device, display_payload


_PROFILES = {"cisco_ios", "cisco_nxos"}
_SCOPE = (
    "One exact supported saved status row. Values retain their printed spelling, even disabled, "
    "notconnect, blank, or abbreviated. Current refers only to the saved run. "
    "No current link, cable, remote peer, true speed, reachability, forwarding, port mode, "
    "LLDP relationship or physical attachment is established."
)


def explain_saved_port_status(root, snapshot, device, port):
    if not isinstance(port, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9/-]{0,63}", port, re.ASCII):
        raise ValueError("choose one literal saved port status label")
    index, record, origin = display_device(snapshot, device)
    result = {"schema": 1, "kind": "saved_port_status_evidence", **origin, "port": port,
              "status": "inconclusive", "reason": None, "receipt": None, "raw_audit": None,
              "statement_scope": _SCOPE}
    if snapshot.get("schema") != 3 or origin["basis"] == "controller":
        return {**result, "reason": "requires_direct_schema3"}
    profile = origin["platform"]
    if profile not in _PROFILES:
        return {**result, "reason": "unsupported_profile"}
    try:
        port_status_selector(profile, port)
    except ValueError:
        return {**result, "reason": "unsupported_literal_for_profile"}
    receipt, reason, body, rows = display_payload(root, snapshot, index, record, origin["basis"], "ports")
    result["receipt"] = receipt
    if reason:
        return {**result, "reason": reason}
    audit = audit_port_status(profile, body, rows, port=port)
    result["raw_audit"] = audit
    if audit["status"] != "qualified":
        return {**result, "reason": audit["reason"] or "raw_audit_unqualified"}
    return {**result, "status": "recorded_port_status"}
