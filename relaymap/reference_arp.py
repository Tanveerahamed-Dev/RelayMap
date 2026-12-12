"""Compare literal ARP observations only after independently pairing a device."""

from collections import Counter, defaultdict

from . import routeros_tables
from .endpoint import _mac
from .facts import observed
from .reference_input import MAX_ARP, VERSION
from .reference_match import available, serial_key


def _seen_rows(device, remaining):
    rows = []
    for item, ref in observed(device, "arp"):
        if len(rows) >= remaining:
            raise ValueError("local ARP comparison limit, select fewer device files")
        interface = (
            item.get("interface")
            or item.get("port_id")
            or item.get("port")
            or (item.get("name") if device["platform"] == "cisco_viptela" else None)
        )
        rows.append(
            {
                **ref,
                "ip": item.get("ip_address") or None,
                "mac": (
                    _mac(item.get("mac_address"))
                    if device["platform"] != routeros_tables.PROFILE
                    or routeros_tables.usable_arp(item)
                    else None
                ),
                "interface": interface,
                "vrf": item.get("vrf") or item.get("vpn_instance") or None,
                "vpn": item.get("vpn")
                if device["platform"] == "cisco_viptela"
                else None,
            }
        )
    return rows


def _outcome(source, local):
    if not source or not local:
        return "reference_only" if source else "local_only"
    if local["vrf"] is not None or local["vpn"] is not None:
        return "scope_unknown"
    if not all(
        map(
            available,
            [source["mac"], local["mac"], source["intL3Name"], local["interface"]],
        )
    ):
        return "unknown"
    if any(
        address in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}
        for address in (source["mac"], local["mac"])
    ):
        return "unknown"
    if source["mac"] != local["mac"]:
        return "mac_different"
    if source["intL3Name"] != local["interface"]:
        return "interface_different"
    return "agree"


def _observations(source, local, device, file):
    # Keep every record, including multiple observations of the same address.
    # Never zip a repeated key or take the first neighbor from different VRFs.
    left = Counter(r["ip"] for r in source)
    right = Counter(r["ip"] for r in local)
    singles = {r["ip"]: r for r in local if right[r["ip"]] == 1}
    base = {"file": file, "device": device}
    for row in source:
        key = row["ip"]
        seen = None
        if not key:
            status = "unknown"
        elif left[key] > 1 or right[key] > 1:
            status = "ambiguous"
        else:
            seen = singles.get(key)
            status = _outcome(row, seen)
        yield {**base, "ip": key, "status": status, "reference": row, "local": seen}
    for row in local:
        key = row["ip"]
        if key and left[key] == 1 and right[key] == 1:
            continue
        status = (
            "unknown"
            if not key
            else "ambiguous"
            if right[key] > 1 or left[key] > 1
            else "local_only"
        )
        yield {**base, "ip": key, "status": status, "reference": None, "local": row}


def _classify(detail, candidates, local, duplicate):
    if not detail["isLoggedIn"]:
        return "login_unconfirmed"
    if duplicate:
        return "duplicate_detail_key"
    if len(candidates) != 1:
        return "inventory_ambiguous" if candidates else "outside_reference"
    entry = candidates[0]
    if entry["status"] != "paired":
        return "pairing_withheld"
    key = serial_key(detail["snHw"])
    if not key:
        return "missing_hardware_serial"
    if key != entry["serial"]:
        return "serial_conflict"
    if detail["ip"] != local[entry["device"]]["host"]:
        return "different_login"
    if any(
        detail["versionDetail"][k]
        and entry["reference"][k]
        and detail["versionDetail"][k] != entry["reference"][k]
        for k in VERSION
    ):
        return "inventory_content_differs"
    if not detail["arp_present"]:
        return "reference_table_missing"
    if not detail["arp"]:
        return "reference_table_empty"
    record = next(
        (r for r in local[entry["device"]]["results"] if r["dataset"] == "arp"), None
    )
    if not record:
        return "local_table_not_selected"
    if record["status"] != "ok" or not record["rows"]:
        return "local_table_unavailable"
    return "compared"


def compare_arp(snapshot, devices, details):
    index = defaultdict(list)
    for entry in devices:
        for address in entry["addresses"]:
            index[address].append(entry)
    local = {d["name"]: d for d in snapshot["devices"]}
    logins = Counter(d["ip"] for d in details)
    serials = Counter(serial_key(d["snHw"]) for d in details)
    files, comparisons = [], []
    remaining = MAX_ARP
    for number, detail in enumerate(details, 1):
        candidates = index[detail["ip"]]
        key = serial_key(detail["snHw"])
        duplicate = logins[detail["ip"]] > 1 or (key is not None and serials[key] > 1)
        status = _classify(detail, candidates, local, duplicate)
        file = {
            **{k: v for k, v in detail.items() if k != "arp"},
            "file": number,
            "source_rows": len(detail["arp"]),
            "local_rows": None,
            "inventory_row": candidates[0]["reference"]["row"]
            if len(candidates) == 1
            else None,
            "status": status,
            "device": None,
        }
        if status == "compared":
            name = candidates[0]["device"]
            rows = _seen_rows(local[name], remaining)
            remaining -= len(rows)
            file.update(device=name, local_rows=len(rows))
            comparisons.extend(_observations(detail["arp"], rows, name, number))
        files.append(file)
    return files, comparisons
