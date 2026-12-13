"""Local comparisons of Cisco IPv4 and VRF observations. Never a source of targets."""

import ipaddress
from collections import Counter, defaultdict

from . import IOS_ADDRESS, ios_ip
from .refresh import carried

NX = "cisco_nxos"
LIMIT = 12000
PAIRS = {ios_ip.IP, ios_ip.VRF}


def available(snapshot):
    return snapshot.get("versions", {}).get("relaymap") in IOS_ADDRESS and any(
        item["platform"] in (ios_ip.PROFILE, NX)
        and any(t["dataset"] in PAIRS for t in item["results"])
        for item in snapshot["devices"]
    )


def _nx_ips(row):
    """Account for unnumbered ports without assigning borrowed addresses."""
    if row["unnumbered_parent_intf"]:
        return [], "unnumbered", None
    addresses = []
    subnet = row["subnet"]
    primary = row["ip_address"]
    try:
        if bool(primary) != bool(subnet):
            raise ValueError
        if primary:
            pairs = [
                (primary, subnet),
                *zip(
                    row["secondary_ip_address"], row["secondary_ip_subnet"], strict=True
                ),
            ]
        else:
            if row["secondary_ip_address"] or row["secondary_ip_subnet"]:
                raise ValueError
            return [], "unreported", None
        for address, net in pairs:
            block = ipaddress.IPv4Network(net)
            if "/" not in net or ipaddress.IPv4Address(address) not in block:
                raise ValueError
            addresses.append(address + "/" + str(block.prefixlen))
    except ValueError:
        return [], "unconfirmed", "address_scope_unknown"
    return addresses, "numbered", None


def _one(device, slot, detail, member, earlier):
    system = device["platform"]
    is_ios = system == ios_ip.PROFILE
    evidence = []
    for table in (detail, member):
        for row, _, _, sha, key in table[:4]:
            evidence.append(
                {"device": device["name"], "dataset": key, "row": row, "sha256": sha}
            )
    problems = []
    conflicting = []
    addresses = []
    tunnel = scope = assigned = mode = mtu = link = protocol = member_ip = (
        member_state
    ) = None
    inbound = outbound = None
    helpers = []
    flags = {}
    if len(detail) > 1 or len(member) > 1:
        problems.append("ambiguous_interface")
    if len(detail) == 1:
        _, row, labels, _, _ = detail[0]
        mtu = row["mtu"] or None
        if is_ios:
            mode = labels["address_mode"]
            if labels.get("display_notes"):
                problems.append("additional_display_notes")
            if labels["scope_label"] == "tunnel":
                tunnel = row["vrf"]
            if labels["scope_label"] == "interface":
                scope = row["vrf"]
            link, protocol = row["link_status"], row["protocol_status"]
            addresses = [
                ip + "/" + mask
                for ip, mask in zip(
                    row["ip_address"], row["prefix_length"], strict=True
                )
            ]
            inbound = row["inbound_acl"] or None
            outbound = row["outgoing_acl"] or None
            helpers = row["ip_helper"]
            flags = {
                k: labels[k] for k in ("inbound_acl", "outgoing_acl", "helper_label")
            }
        else:
            scope = row["vrf"] or None
            link, protocol = row["link"], row["proto"]
            addresses, mode, reason = _nx_ips(row)
            if reason:
                problems.append(reason)
            outbound = row["acl_out"] or None
        if not scope:
            problems.append(
                "tunnel_label_only" if tunnel else "interface_vrf_unreported"
            )
    elif not detail:
        problems.append("ip_row_missing")
    if len(member) == 1:
        row = member[0][1]
        assigned = row["vrf"] if is_ios else row["name"]
        if is_ios:
            member_ip = row["ip_address"]
            member_state = row["proto_state"]
    elif not member:
        problems.append("membership_row_missing")
    if scope and assigned and scope != assigned:
        conflicting.append("different_vrfs")
    if member_ip and member_ip != "unassigned":
        if addresses and member_ip != addresses[0].partition("/")[0]:
            conflicting.append("different_primary_addresses")
        elif not addresses:
            problems.append("primary_unconfirmed")
    elif member_ip == "unassigned" and addresses:
        conflicting.append("unassigned_with_address")
    if protocol and member_state:
        if protocol in ("up", "down") and member_state in ("up", "down"):
            if protocol != member_state:
                conflicting.append("different_protocol_states")
        else:
            problems.append("state_not_comparable")
    if earlier:
        problems.append("earlier_evidence")
    if earlier:
        state = "earlier"
    elif conflicting:
        state = "conflict"
    elif len(detail) > 1 or len(member) > 1:
        state = "ambiguous"
    elif problems:
        state = "unconfirmed"
    else:
        state = "agrees"
    return {
        "device": device["name"],
        "platform": system,
        "interface": slot,
        "state": state,
        "reasons": [*conflicting, *problems],
        "interface_vrf": scope,
        "membership_vrf": assigned,
        "tunnel_vrf": tunnel,
        "mode": mode,
        "link": link,
        "protocol": protocol,
        "mtu": mtu,
        "addresses": addresses,
        "membership_address": member_ip,
        "membership_protocol": member_state,
        "helper_addresses": helpers,
        "inbound_acl": inbound,
        "outgoing_acl": outbound,
        "labels": flags,
        "evidence": evidence,
        "more_references": max(0, len(detail) - 4) + max(0, len(member) - 4),
    }


def observations(snapshot):
    if not available(snapshot):
        raise ValueError("choose a supported Cisco IP or VRF interface capture")
    previous = carried(snapshot)
    earlier = snapshot["source"] == "recovery"
    rows = []
    coverage = []
    count = 0
    for idx, device in enumerate(snapshot["devices"]):
        if device["platform"] not in (ios_ip.PROFILE, NX):
            continue
        for t in device["results"]:
            if t["dataset"] not in PAIRS:
                continue
            size = len(t["rows"]) if t["status"] == "ok" else 0
            count += size
            coverage.append(
                {
                    "device": device["name"],
                    "dataset": t["dataset"],
                    "status": t["status"],
                    "error": t.get("error"),
                    "sha256": t["sha256"],
                    "rows": size if t["status"] == "ok" else None,
                    "earlier": earlier or str(idx) in previous,
                }
            )
    if count <= LIMIT:
        for idx, device in enumerate(snapshot["devices"]):
            if device["platform"] not in (ios_ip.PROFILE, NX):
                continue
            slots = defaultdict(lambda: defaultdict(list))
            for t in device["results"]:
                key = t["dataset"]
                if key not in PAIRS or t["status"] != "ok":
                    continue
                for n, item in enumerate(t["rows"], 1):
                    labels = t["ipv4_context"][n - 1] if "ipv4_context" in t else None
                    slots[item["interface"]][key].append(
                        (n, item, labels, t["sha256"], key)
                    )
            for name, pair in slots.items():
                rows.append(
                    _one(
                        device,
                        name,
                        pair[ios_ip.IP],
                        pair[ios_ip.VRF],
                        earlier or str(idx) in previous,
                    )
                )
    totals = Counter(row["state"] for row in rows)
    unavailable = sum(r["status"] != "ok" for r in coverage)
    checked = totals["agrees"] + totals["conflict"]
    return {
        "rows": rows,
        "coverage": coverage,
        "input_rows": count,
        "limit": LIMIT,
        "limited": count > LIMIT,
        "counts": {
            "interfaces": len(rows),
            "observed_addresses": sum(len(r["addresses"]) for r in rows),
            "with_helpers": sum(bool(r["helper_addresses"]) for r in rows),
            "tunnel_labels": sum(bool(r["tunnel_vrf"]) for r in rows),
            "agrees": totals["agrees"],
            "conflicts": totals["conflict"],
            "unavailable": unavailable,
            "unconfirmed": len(rows) - checked,
        },
        "review": bool(
            count > LIMIT or unavailable or not rows or len(rows) != totals["agrees"]
        ),
    }
