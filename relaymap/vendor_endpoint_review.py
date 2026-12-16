"""Scope a saved Nexus or EOS ARP/FDB comparison to one recorded device."""

from datetime import datetime
from ipaddress import IPv4Address
import re

from .catalog import command_for
from .endpoint import _mac
from .engine import digest
from .eos_endpoint_audit import audit_eos_arp_mac
from .eos_port_receipt import eos_port_receipt
from .inventory import checked_subdir, read_file
from .nxos_endpoint_audit import audit_nxos_endpoint
from .refresh import previous, prior_origin


_WITNESS_LIMIT = 256
_PROFILES = {"arista_eos", "cisco_nxos"}
_VRF = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}", re.ASCII)
_SHA = re.compile(r"[0-9a-f]{64}")
_KEYS = ("arp", "mac")
_SCOPE = (
    "One device, one IPv4 address and VLAN, with an exact printed ARP label and "
    "a bound local FDB entry. The FDB does not identify a VRF. An eligible learned "
    "label is not a physical attachment, VLAN-to-VRF association, remote owner, "
    "trunk or packet-delivery claim. Current means this saved run, not live state."
)


def endpoint_context(value):
    """Validate only a read-only literal context, never a command selector."""
    if (not isinstance(value, str) or not _VRF.fullmatch(value) or value.casefold() == "all"):
        raise ValueError("choose one literal saved ARP context")
    return value


def _endpoint_address(address):
    try:
        if not isinstance(address, str) or len(address) > 15:
            raise ValueError
        ip = IPv4Address(address)
        if ip.packed[0] == 0 or ip.is_loopback or ip.is_reserved or ip.is_multicast:
            raise ValueError
    except ValueError:
        raise ValueError("choose one unicast endpoint IPv4 address") from None
    return str(ip)


def _capture_bound(value):
    try:
        return type(value) is str and datetime.fromisoformat(value).utcoffset() is not None
    except ValueError:
        return False


def _select_native(rows, key, expected):
    indices, count, item = [], 0, None
    for current, row in enumerate(rows, 1):
        if key(row) == expected:
            count += 1
            if count <= _WITNESS_LIMIT + 1:
                indices.append(current)
            if count == 1:
                item = row
    return indices, count, item if count == 1 else None


def _eos(arp_body, mac_body, arp_rows, mac_rows, *, address, vlan, vrf, allow_port_channel_labels=False):
    # Native values select requested witness ordinals only. Neither a path nor
    # a candidate is accepted until every raw row reconciles and the selected
    # literal witness fields are independently compared below.
    arp_indices, arp_count, arp_row = _select_native(arp_rows, lambda row: row.get("ip_address"), address)
    mac_indices, mac_count = [], 0
    selected_mac = _mac(arp_row.get("mac_address")) if arp_row is not None else None
    if selected_mac:
        scope_key = str(vlan), selected_mac
        mac_indices, mac_count, _ = _select_native(
            mac_rows, lambda row: (row.get("vlan_id"), _mac(row.get("mac_address"))), scope_key,
        )
    report = audit_eos_arp_mac(arp_body, mac_body, arp_rows, mac_rows,
                               arp_indices=arp_indices, mac_indices=mac_indices)
    arp, mac = report["arp"], report["mac"]
    report.update(reason=None, candidate=None)
    if allow_port_channel_labels:
        report["port_label_receipt"] = None
    for table, count in ((arp, arp_count), (mac, mac_count)):
        table.update(match_count=count, truncated=count > _WITNESS_LIMIT)
    if report["status"] != "qualified":
        for name, table in (("arp", arp), ("mac", mac)):
            if table["status"] == report["status"]:
                return {**report, "reason": name + "_" + table["reason"]}
    mac["vrf"] = None
    reason = None
    if arp["vrf"] is None:
        reason = "arp_unlabelled_scope"
    elif arp["vrf"] != vrf:
        reason = "arp_scope_mismatch"
    elif arp_count != 1:
        reason = "arp_multiple_matches" if arp_count else "arp_no_captured_match"
    else:
        arp_hit, = arp["witnesses"]
        if (arp_hit["address"], arp_hit["vlan"], arp_hit["vrf"], arp_hit["mac"]) != (
                address, str(vlan), vrf, selected_mac):
            reason = "arp_witness_scope_mismatch"
        elif not arp_hit["endpoint_eligible"]:
            reason = "arp_" + arp_hit["reason"]
        elif arp_hit["displayed_l2_interface"] is not None and not allow_port_channel_labels:
            # The two displays use different interface families/aliases.
            # Do not drop an explicit additional association or assume it
            # agrees with the FDB. Both witnesses remain available.
            reason = "arp_extra_layer2_label_unreconciled"
        elif mac_count != 1:
            reason = "mac_multiple_matches" if mac_count else "mac_no_captured_match"
        else:
            mac_hit, = mac["witnesses"]
            if (mac_hit["mac"], mac_hit["vlan"]) != (selected_mac, str(vlan)):
                reason = "mac_witness_scope_mismatch"
            elif not mac_hit["endpoint_eligible"]:
                reason = "mac_" + mac_hit["reason"]
            else:
                labelled = arp_hit["displayed_l2_interface"]
                if labelled is not None:
                    checked = eos_port_receipt(labelled, mac_hit["port"])
                    report["port_label_receipt"] = checked
                    if checked["status"] != "qualified":
                        reason = "arp_fdb_" + checked["reason"]
                if reason is None:
                    report["candidate"] = {"mac": mac_hit["mac"], "port": mac_hit["port"]}
    if reason:
        report.update(status="unqualified", reason=reason)
    return report


def explain_saved_vendor_endpoint(root, snapshot, device, address, vlan, *, vrf, allow_port_channel_labels=False):
    """The caller must already verify the local snapshot and any external pin."""
    if type(allow_port_channel_labels) is not bool:
        raise ValueError("allow_port_channel_labels must be boolean")
    address, vrf = _endpoint_address(address), endpoint_context(vrf)
    if type(vlan) is not int or not 1 <= vlan <= 4094:
        raise ValueError("choose one VLAN from 1 to 4094")
    matches = [(idx, d) for idx, d in enumerate(snapshot["devices"]) if d["name"] == device]
    if len(matches) != 1:
        raise ValueError("choose one exact inventory device name")
    index, record = matches[0]
    platform = record.get("platform")
    prior = prior_origin(snapshot, index)
    provider = bool(snapshot.get("provider") or snapshot.get("controller"))
    basis = ("controller" if provider else
             "recovery" if snapshot.get("source") == "recovery" else
             "retained" if str(index) in previous(snapshot) else
             "continued" if prior else "current")
    result = {
        "schema": 1, "kind": "scoped_vendor_endpoint",
        "snapshot": snapshot["id"], "snapshot_source": snapshot.get("source"),
        "device": device, "platform": platform, "query": address, "vlan": vlan,
        "vrf_requested": vrf, "arp_vrf_observed": None, "fdb_vrf_observed": None,
        "basis": basis, "origin_snapshot": prior["id"] if prior else snapshot["id"],
        "origin_snapshot_sha256": prior["sha256"] if prior else None,
        "status": "inconclusive", "candidate": None, "coverage": [],
        "evidence_gaps": [], "raw_audit": None, "scope": _SCOPE,
    }

    def held(code, dataset=None):
        result["evidence_gaps"].append({"reason": code, "dataset": dataset})
        return result

    if provider or snapshot.get("schema") != 3:
        return held("requires_direct_schema3")
    if platform not in _PROFILES:
        return held("unsupported_profile")
    if allow_port_channel_labels and platform != "arista_eos":
        return held("port_channel_labels_eos_only")

    if platform == "cisco_nxos" and not vrf[0].isalnum():
        return held("unsupported_nxos_context_label")
    if platform == "arista_eos" and (":" in vrf or len(vrf) > 63):
        return held("unsupported_eos_context_label")

    tables = {}
    for dataset in _KEYS:
        matching = [(i, row) for i, row in enumerate(record["results"], 1) if row["dataset"] == dataset]
        if len(matching) != 1:
            result["coverage"].append({"dataset": dataset, "status": "missing" if not matching else "ambiguous"})
            held("not_recorded" if not matching else "duplicate_dataset", dataset)
            continue
        number, table = matching[0]
        result["coverage"].append({
            "dataset": dataset, "device_number": index + 1, "result_number": number,
            "status": table["status"], "error": table.get("error"), "sha256": table.get("sha256"),
            "captured": table.get("captured"), "rows": len(table["rows"]) if table["status"] == "ok" else None,
        })
        if table["status"] != "ok":
            held("native_result_not_accepted", dataset)
        elif (table.get("command") != command_for(platform, dataset)
                or not _SHA.fullmatch(table.get("sha256") or "") or not _capture_bound(table.get("captured"))):
            held("native_receipt_unbound", dataset)
        else:
            tables[dataset] = table
    if basis != "current":
        held("earlier_or_recovered")
    if result["evidence_gaps"]:
        return result

    raw = checked_subdir(root, "raw")
    bodies = []
    for dataset in _KEYS:
        reply = read_file(raw / f"{index}-{dataset}.bin", snapshot["max_bytes"])
        if digest(reply) != tables[dataset]["sha256"]:
            raise ValueError("endpoint response changed after verification")
        bodies.append(reply)
    audit = audit_nxos_endpoint if platform == "cisco_nxos" else _eos
    options = {"allow_port_channel_labels": True} if allow_port_channel_labels else {}
    report = audit(*bodies, *(tables[key]["rows"] for key in _KEYS), address=address, vlan=vlan, vrf=vrf, **options)
    result.update(raw_audit=report, arp_vrf_observed=report["arp"].get("vrf"))
    if report["status"] != "qualified" or report["candidate"] is None:
        reason = report.get("reason") or "raw_evidence_unqualified"
        dataset = "arp" if reason.startswith("arp_") else "mac" if reason.startswith("mac_") else None
        return held(reason, dataset)
    return {**result, "status": "scoped_candidate", "candidate": report["candidate"]}
