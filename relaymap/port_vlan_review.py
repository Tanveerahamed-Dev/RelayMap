"""Present three scoped saved port/VLAN observations without a forwarding claim."""

from .nxos_switchport_audit import nxos_ethernet_pair
from .port_status_review import explain_saved_port_status
from .saved_display import display_device
from .stp_port_review import explain_saved_stp_port, stp_query
from .switchport_review import explain_saved_switchport


_SCOPE = (
    "A local evidence comparison, not a forwarding model. Port status, configured VLAN field, "
    "and spanning-tree role and state remain different saved observations from the same selected "
    "run. A listed VLAN and a printed blocking token can coexist. They do not prove actual packet "
    "drop, forwarding, collection simultaneity, physical link, current state, or service delivery."
)


def explain_saved_port_vlan(root, snapshot, device, port, switchport, vlan, *, dataset):
    """Require explicit labels; never search for a similarly named interface."""
    port, vlan, dataset = stp_query(port, vlan, dataset)
    stp_query(switchport, vlan, dataset)
    _, _, origin = display_device(snapshot, device)
    result = {
        "schema": 1, "kind": "saved_port_vlan_evidence", **origin,
        "port": port, "switchport": switchport, "vlan": vlan, "stp_dataset": dataset,
        "status": "inconclusive", "reason": None, "label_basis": None,
        "port_status_evidence": None, "switchport_evidence": None, "stp_evidence": None,
        "printed_fields": None, "evidence_gaps": [], "statement_scope": _SCOPE,
    }
    profile = origin["platform"]
    if snapshot.get("schema") != 3 or origin["basis"] == "controller":
        return {**result, "reason": "requires_direct_schema3"}
    if profile not in {"cisco_ios", "cisco_nxos"}:
        return {**result, "reason": "unsupported_profile"}
    if profile == "cisco_nxos" and nxos_ethernet_pair(port, switchport):
        result["label_basis"] = "nxos_eth_and_ethernet"
    elif profile == "cisco_ios" and port == switchport:
        result["label_basis"] = "literal_same_ios_label"
    else:
        return {**result, "reason": "exact_local_port_labels_do_not_correspond"}

    status = explain_saved_port_status(root, snapshot, device, port)
    membership = explain_saved_switchport(root, snapshot, device, switchport, vlan)
    stp = explain_saved_stp_port(root, snapshot, device, port, vlan, dataset=dataset)
    for field, observation, positive in (
        ("port_status_evidence", status, "recorded_port_status"),
        ("switchport_evidence", membership, "recorded_switchport_membership"),
        ("stp_evidence", stp, "recorded_stp_port_fields"),
    ):
        result[field] = observation
        if observation["status"] != positive:
            result["evidence_gaps"].append({"input": field, "reason": observation["reason"]})
    if result["evidence_gaps"]:
        return {**result, "reason": "not_all_selected_saved_fields_qualified"}
    first = status["raw_audit"]["witness"]
    second = membership["raw_audit"]["witness"]
    third = stp["raw_audit"]["witness"]
    if (first["port"] != port or second["port"] != switchport or second["vlan"] != vlan
            or third["interface"] != port or third["vlan_id"] != str(vlan)):
        return {**result, "reason": "selected_saved_field_echo_mismatch"}
    result["printed_fields"] = {
        "port_status": first["status"], "port_status_vlan_field": first["vlan_id"],
        "mode": second["mode"], "vlan_membership": membership["raw_audit"]["membership"],
        "stp_role": third["role"], "stp_state": third["status"],
    }
    return {**result, "status": "recorded_local_port_vlan_fields"}
