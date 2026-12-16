"""A bounded local relation over verified IOS ARP and MAC table witnesses.

Never infer a common L2 domain across devices, a VRF from a missing field, or
a physical attachment from a destination label. See also endpoint.locate for
the independent observations across all profiles and tables.
"""

import ipaddress
import re

from .endpoint import _mac
from .refresh import previous, prior_origin
from .switch_tables import vlan_number


# Keep the same per-table ordinal ceiling as the raw-line audit. All rows
# still take part in conflict detection; truncated evidence never qualifies.
WITNESS_LIMIT = 256
_FLAGS = re.ASCII | re.IGNORECASE
_SVI = re.compile(r"(?:Vlan|Vl)([0-9]{1,4})", _FLAGS)
# Exact labels only. In particular, never treat CPU, drop, a list of unparsed
# ports or a VLAN interface as one learned destination. A bundle stays a bundle.
_PORT = re.compile(
    r"(?:(?:Gi|GigabitEthernet|Fa|FastEthernet|Et|Ethernet|Te|TenGigabitEthernet"
    r"|Fi|FiveGigabitEthernet|Twe|TwentyFiveGigE|Fo|FortyGigabitEthernet"
    r"|Hu|HundredGigE)[0-9]{1,5}(?:/[0-9]{1,5}){1,3}"
    r"|(?:Po|Port-channel)[1-9][0-9]{0,4})",
    _FLAGS,
)
_SCOPE = (
    "Parsed observations on one device and VLAN. A missing VRF is unknown. "
    "A learned label does not prove physical attachment, trunk state or reachability. "
    "Capture times can differ; imported file times record processing, not device time."
)


def _basis(snapshot, index, origin):
    if snapshot["source"] == "recovery":
        return "recovery"
    if str(index) in previous(snapshot):
        return "retained"
    return "continued" if origin else "current"


def _table(record, key, gaps, coverage):
    table = next((r for r in record["results"] if r["dataset"] == key), None)
    ref = {
        "device": record["name"],
        "platform": record["platform"],
        "dataset": key,
        "sha256": table["sha256"] if table else None,
        "captured": table["captured"] if table else None,
    }
    state = table["status"] if table else "not_requested"
    rows = table["rows"] if state == "ok" else None
    coverage.append({**ref, "status": state, "rows": len(rows) if rows is not None else None})
    if not rows:
        reason = (table.get("error") or "empty_output") if table else state
    elif not re.fullmatch("[0-9a-f]{64}", ref["sha256"] or "") or not ref["captured"]:
        reason = "missing_provenance"
    else:
        return rows, ref
    gaps.append({**ref, "reason": reason})
    return (), ref


def _arp_reason(row, mac):
    if row["protocol"] != "Internet" or row["type"] != "ARPA":
        return "unsupported_arp_type"
    if not mac or mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
        return "unconfirmed_unicast_mac"
    if not re.fullmatch(r"[0-9]+", row["age"]):
        return "arp_age_unconfirmed"
    if row.get("vrf") or row.get("vpn_instance"):
        return "unbound_vrf"
    return None


def _fdb_reason(row, ports):
    if not vlan_number(row["vlan_id"]):
        return "unconfirmed_mac_vlan"
    if row.get("bridge_domain_id") or row.get("bridge") or row.get("vrf"):
        return "unbound_mac_scope"
    if row.get("address_not_valid") or not re.fullmatch("dynamic", row["type"], _FLAGS):
        return "non_dynamic_mac"
    if not ports or not all(_PORT.fullmatch(port) for port in ports):
        return "unconfirmed_port"
    return None


def _witness(out, table, number, reason, **fields):
    key = table["dataset"]
    out["witness_counts"][key] += 1
    if len(out[key]) >= WITNESS_LIMIT:
        return
    ref = {**table, "row_number": number}
    out[key].append({**ref, **fields, "reason": reason})
    if reason:
        out["coverage_gaps"].append({**ref, "reason": reason})


def scoped_candidate(snapshot, device, address, vlan) -> dict:
    """Query a verified snapshot, not bare CLI text.

    Keep at most the first 256 relevant one-based witnesses per table,
    including rejected observations. Count all such rows in witness_counts.
    A truncated projection is partial or ambiguous, never affirmative.
    """
    if type(vlan) is not int or not 1 <= vlan <= 4094:
        raise ValueError("choose a VLAN ID from 1 to 4094")
    if not isinstance(address, str):
        raise ValueError("choose one IPv4 address")
    try:
        ip = ipaddress.IPv4Address(address.strip())
    except ValueError:
        raise ValueError("choose one IPv4 address") from None
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_reserved:
        raise ValueError("choose one unicast endpoint IPv4 address")
    found = [(i, d) for i, d in enumerate(snapshot["devices"]) if d["name"] == device]
    if len(found) != 1:
        raise ValueError("choose one exact inventory device name")
    index, record = found[0]
    origin = prior_origin(snapshot, index)
    basis = _basis(snapshot, index, origin)
    gaps, coverage = [], []
    out = {
        "snapshot": snapshot["id"],
        "source": snapshot["source"],
        "source_snapshot": origin["id"] if origin else snapshot["id"],
        "source_sha256": origin["sha256"] if origin else None,
        "recovered_from": snapshot.get("recovered_from"),
        "device": device,
        "platform": record["platform"],
        "query": str(ip),
        "kind": "ipv4",
        "vlan": vlan,
        "basis": basis,
        "status": "unknown",
        "candidate": None,
        "arp": [],
        "mac": [],
        "witness_limit": WITNESS_LIMIT,
        "witness_counts": {"arp": 0, "mac": 0},
        "truncated": False,
        "coverage": coverage,
        "coverage_gaps": gaps,
        "scope": _SCOPE,
    }
    if record["platform"] != "cisco_ios":
        out["status"] = "unsupported"
        gaps.append({"reason": "unsupported_profile"})
        return out
    if basis != "current":
        gaps.append({"reason": "earlier_or_recovered"})
        return out

    # Sets decide how many distinct values survived, never which occurrence
    # should be preferred. Do not stop at the projection's display limit.
    addresses = set()
    rows, table = _table(record, "arp", gaps, coverage)
    for number, row in enumerate(rows, 1):
        if row["ip_address"] != out["query"]:
            continue
        svi = _SVI.fullmatch(row["interface"] or "")
        if svi and vlan_number(svi[1]) and int(svi[1]) != vlan:
            continue
        value = _mac(row["mac_address"])
        reason = (
            _arp_reason(row, value)
            if svi and vlan_number(svi[1])
            else "unconfirmed_arp_vlan"
        )
        _witness(
            out, table, number, reason,
            ip=row["ip_address"], interface=row["interface"] or None,
            vrf=row.get("vrf") or row.get("vpn_instance") or None,
            mac=value, age=row["age"], protocol=row["protocol"], type=row["type"],
        )
        if not reason:
            addresses.add(value)

    destinations = set()
    rows, table = _table(record, "mac", gaps, coverage)
    for number, row in enumerate(rows if addresses else (), 1):
        value = _mac(row["destination_address"])
        if value not in addresses:
            continue
        label = row["vlan_id"]
        if vlan_number(label) and int(label) != vlan:
            continue
        ports = list(row["destination_port"])
        reason = _fdb_reason(row, ports)
        _witness(out, table, number, reason, mac=value, vlan=label, type=row["type"], ports=ports)
        if not reason:
            destinations.update(ports)

    for key, count in out["witness_counts"].items():
        if count > WITNESS_LIMIT:
            out["truncated"] = True
            gaps.append({
                "dataset": key, "reason": "witness_limit",
                "matched": count, "kept": WITNESS_LIMIT,
            })
    if len(addresses) > 1:
        gaps.append({"reason": "multiple_macs", "dataset": "arp"})
    if len(destinations) > 1:
        gaps.append({"reason": "multiple_ports", "dataset": "mac"})
    if len(addresses) > 1 or len(destinations) > 1:
        out["status"] = "ambiguous"
    elif gaps:
        out["status"] = "partial" if out["arp"] else "unknown"
    elif not out["arp"]:
        out["status"] = "no_captured_match"
    elif not destinations:
        gaps.append({"reason": "mac_not_observed", "dataset": "mac"})
        out["status"] = "partial"
    else:
        out["status"] = "scoped_candidate"
        out["candidate"] = {"mac": next(iter(addresses)), "port": next(iter(destinations))}
    return out
