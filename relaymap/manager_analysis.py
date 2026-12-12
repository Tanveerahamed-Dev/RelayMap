"""Local Manager evidence joins. Reverse BFD reports are not physical cables."""

import ipaddress
from collections import Counter, defaultdict

from .manager_contract import DEVICES, HISTORY, PROFILE, PROPERTIES

TABLES = (*PROPERTIES, "coverage", "receipts", "review")
MAX_REFS = 10
MAX_DETAIL = 15000


def _ref(d, r, n):
    return {
        "device": d["name"],
        "dataset": r["dataset"],
        "row": n,
        "sha256": r["sha256"],
        "receipt": r["request"],
        "source_row": r["source_rows"][n - 1],
    }


def _attach(item, relation, candidates):
    item[relation] = {
        "total": len(candidates),
        "references": [row["evidence"] for row in candidates[:MAX_REFS]],
    }


def _indexed(record, key):
    d = record["native"]
    if key == "bfd_sessions":
        return (
            record["device"],
            d["system-ip"],
            d["local-color"],
            d["color"],
            d["proto"],
        )
    if key == "wan_interfaces":
        return record["device"], d["color"]
    return record["device"], d["vpn-id"], d["ifname"]


def _endpoint_relation(left, right):
    fields = (
        ("src-ip", "dst-ip"),
        ("dst-ip", "src-ip"),
        ("src-port", "dst-port"),
        ("dst-port", "src-port"),
    )
    if not all(
        a in left and b in right and left[a] != "-" and right[b] != "-"
        for a, b in fields
    ):
        return "unreported"
    for item in (left, right):
        if not item["src-port"] or not item["dst-port"]:
            return "unreported"
        for field in ("src-ip", "dst-ip"):
            address = ipaddress.ip_address(item[field])
            if (
                address.is_unspecified
                or address.is_multicast
                or address.is_loopback
                or str(address) == "255.255.255.255"
            ):
                return "unreported"
    return "mirrored" if all(left[a] == right[b] for a, b in fields) else "different"


def _relations(data):
    devices = {item["device"]: item for item in data[DEVICES]}
    groups = {
        key: defaultdict(list)
        for key in ("interfaces", "wan_interfaces", "bfd_sessions")
    }
    for key, index in groups.items():
        for item in data[key]:
            index[_indexed(item, key)].append(item)

    def issue(row, code):
        data["review"].append({**row["evidence"], "reason": code})
        row["reasons"].append(code)

    for wan in data["wan_interfaces"]:
        raw = wan["native"]
        # Multiple address-family rows can describe one interface.
        ports = groups["interfaces"].get((wan["device"], "0", raw["interface"]), [])
        _attach(wan, "ports", ports)
        if not ports:
            wan["match"] = "unobserved"
            issue(wan, "transport_interface_unobserved")
        elif len(ports) == 1:
            wan["match"] = "single_record"
        elif len(ports) == 2 and {p["native"].get("af-type") for p in ports} == {
            "ipv4",
            "ipv6",
        }:
            wan["match"] = "both_families"
        else:
            wan["match"] = "ambiguous"
            issue(wan, "multiple_interface_records")

    pairs = 0
    mirrored = 0
    for item in data["bfd_sessions"]:
        source, target, local, remote, protocol = _indexed(item, "bfd_sessions")
        directions = groups["bfd_sessions"]
        before = directions[source, target, local, remote, protocol]
        reverse = directions.get((target, source, remote, local, protocol), [])
        _attach(item, "opposite", reverse)
        transports = groups["wan_interfaces"].get((source, local), [])
        _attach(item, "transports", transports)
        if len(transports) != 1:
            issue(
                item,
                "multiple_local_transports"
                if transports
                else "local_transport_unobserved",
            )
        if target not in devices:
            issue(item, "peer_not_in_view")
        elif str(item["native"]["site-id"]) != devices[target]["native"].get("site-id"):
            issue(item, "peer_site_difference")
        if item["native"]["state"] != "up":
            issue(item, "bfd_state_unconfirmed")
        item["endpoints"] = "unverified"
        if source == target:
            item["match"] = "self_reference"
        elif len(before) != 1 or len(reverse) > 1:
            item["match"] = "ambiguous_direction"
        elif not reverse:
            item["match"] = "one_direction"
        else:
            item["match"] = "reciprocal"
            item["endpoints"] = _endpoint_relation(item["native"], reverse[0]["native"])
            if item["endpoints"] != "mirrored":
                issue(item, "transport_endpoints_" + item["endpoints"])
            if source < target:
                pairs += 1
                mirrored += item["endpoints"] == "mirrored"
        if item["match"] != "reciprocal":
            issue(item, item["match"])

    for item in data["control_connections"]:
        raw = item["native"]
        target = devices.get(raw["system-ip"])
        _attach(item, "peer_devices", [target] if target else [])
        if not target:
            issue(item, "peer_not_in_view")
        else:
            if target["native"]["device-type"] != raw["peer-type"]:
                issue(item, "peer_role_difference")
            if "site-id" not in raw or target["native"].get("site-id") is None:
                issue(item, "peer_site_unreported")
            elif str(raw["site-id"]) != target["native"]["site-id"]:
                issue(item, "peer_site_difference")
        if raw["state"] != "up":
            issue(item, "control_state_unconfirmed")
    for item in data[HISTORY]:
        item["historical"] = True
    return pairs, mirrored


def observations(snapshot, *, compact=False):
    if snapshot.get("provider") != "sdwan_manager":
        raise ValueError("choose a verified SD-WAN Manager snapshot")
    meta = snapshot["manager"]
    data = {
        "snapshot": snapshot["id"],
        **{k: [] for k in TABLES},
        "receipts": meta["receipts"],
    }
    total = sum(len(r["rows"]) for d in snapshot["devices"] for r in d["results"])
    trimmed = compact and total > MAX_DETAIL
    for d in snapshot["devices"]:
        if d["platform"] != PROFILE:
            raise ValueError("unexpected Manager profile")
        for result in d["results"]:
            key = result["dataset"]
            row = {
                "device": d["name"],
                "dataset": key,
                "sha256": result["sha256"],
                "receipt": result["request"],
                "captured": result["captured"],
                "status": result["status"],
                "count": len(result["rows"]) if result["status"] == "ok" else None,
                "error": result["error"],
            }
            data["coverage"].append(row)
            if result["status"] != "ok":
                data["review"].append({**row, "reason": result["error"], "row": None})
                continue
            if trimmed and key != DEVICES:
                continue
            for n, native in enumerate(result["rows"], 1):
                data[key].append(
                    {
                        "device": d["name"],
                        "native": native,
                        "evidence": _ref(d, result, n),
                        "reasons": [],
                    }
                )
    if meta["halt"]:
        data["review"].append(
            {
                "reason": meta["halt"],
                "device": None,
                "dataset": None,
                "row": None,
                "receipt": None,
                "sha256": None,
            }
        )
    pairs, mirrored = _relations(data) if not trimmed else (None, None)
    data["total_rows"] = total
    data["limited"] = trimmed
    data["reciprocal_pairs"] = pairs
    data["mirrored_pairs"] = mirrored
    data["counts"] = {k: len(data[k]) for k in TABLES}
    data["reasons"] = dict(Counter(r["reason"] for r in data["review"]))
    data["recovered"] = snapshot["source"] == "recovery"
    return data
