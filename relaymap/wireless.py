"""AireOS observations. All joins stay within one verified controller record."""

from collections import defaultdict

from .endpoint import _mac, _ports
from .facts import observed

PROFILE = "cisco_wlc_ssh"
# Selected fields from the NTC templates pinned in docs/expanded.md.
# Table names, join outcomes and evidence coordinates belong to RelayMap.
FIELDS = {
    "system": "system_name product_version ip_address mac_address number_wlans number_active_clients maximum_aps",
    "inventory": "pid sn bia max_ap_num",
    "redundancy": "redundancy_mode local_state peer_state unit",
    "access_points": "ap_name ap_model mac_address slot location country ip_address clients port",
    "ap_images": "ap_name primary_image backup_image predownload_status predownload_version",
    "wlans": "wlanid profile ssid status interface",
    "interfaces": "name port vlan_id ip_address type ap_mgr guest",
    "port_summary": "port type admin_mode physical_status link_status",
    "port_counters": "port link_status packets_in packets_out broadcast_in errors_in errors_out collisions",
}
TABLES = (
    "controllers",
    "access_points",
    "images",
    "wlans",
    "interfaces",
    "ports",
    "counters",
    "wired",
    "review",
)
WIRED_LIMIT = 5000


def _group(items, key, normal=None):
    grouped = defaultdict(list)
    for item in items:
        value = item[key]
        if normal:
            value = normal(value)
        if value:
            grouped[value].append(item)
    return grouped


def _label(value):
    if not value or value.casefold() in {"n/a", "unknown", "none", "-", "--"}:
        return None
    return value


def _issue(output, check, subject, detail, rows):
    refs = [row["evidence"] for row in rows]
    output["review"].append(
        {
            "check": check,
            "devices": list(dict.fromkeys(ref["device"] for ref in refs)),
            "subject": subject,
            "detail": detail,
            "evidence": refs,
        }
    )


def _unique(output, grouped, check, detail):
    for value, rows in grouped.items():
        if len(rows) > 1:
            _issue(output, check, value, detail, rows)


def _join(item, target, value, index, status, blocked=None):
    """Do not let a partial response, duplicate or conflicting controller assert a link."""
    matches = index.get(_label(value), ())
    if blocked:
        reason = blocked
    elif status != "ok":
        reason = "unavailable" if status != "not_requested" else status
    elif not _label(value):
        reason = "unidentified"
    elif len(matches) > 1:
        reason = "ambiguous"
    elif not matches:
        reason = "unmatched"
    else:
        reason = "exact"
    item[target] = matches[0] if reason == "exact" else None
    item[target + "_match"] = reason
    return item[target]


def _controller(output, device):
    status = dict.fromkeys(FIELDS, "not_requested")
    data = {key: [] for key in FIELDS}
    for result in device["results"]:
        key = result["dataset"]
        if key in status:
            status[key] = result["status"]
    for row, ref in observed(device, *FIELDS):
        key = ref["dataset"]
        data[key].append(
            {"evidence": ref, **{k: row[k] or None for k in FIELDS[key].split()}}
        )

    def single(key):
        rows = data[key]
        return rows[0] if len(rows) == 1 else None

    def count(key):
        return len(data[key]) if status[key] == "ok" else None

    name = device["name"]
    system, chassis = single("system"), single("inventory")
    aps, images, wlans = data["access_points"], data["ap_images"], data["wlans"]
    ports, counters, interfaces = (
        data["port_summary"],
        data["port_counters"],
        data["interfaces"],
    )
    blocked = None
    if system and chassis:
        a, b = _mac(system["mac_address"]), _mac(chassis["bia"])
        if not a or a != b:
            blocked = "identity_conflict"
            _issue(
                output,
                "controller_identity",
                name,
                "Burned-in addresses disagree or are unreadable. Associations withheld.",
                [system, chassis],
            )
    if (
        system
        and status["wlans"] == "ok"
        and system["number_wlans"]
        and system["number_wlans"] != str(len(wlans))
    ):
        _issue(
            output,
            "wlan_count",
            name,
            "The system and WLAN summary counts differ.",
            [system, wlans[0]],
        )
    output["controllers"].append(
        {
            "device": name,
            "system": system,
            "inventory": chassis,
            "redundancy": single("redundancy"),
            "coverage": status,
            "observed_aps": count("access_points"),
            "observed_wlans": count("wlans"),
            "observed_ports": count("port_summary"),
            "associations_withheld": bool(blocked),
        }
    )
    ap_names, image_names = _group(aps, "ap_name"), _group(images, "ap_name")
    ap_macs, wlan_ids = _group(aps, "mac_address", _mac), _group(wlans, "wlanid")
    logical = _group(interfaces, "name")
    port_numbers, counter_numbers = _group(ports, "port"), _group(counters, "port")
    for grouped, check, detail in (
        (ap_names, "ap_name", "Repeated AP name on this controller."),
        (image_names, "image_name", "Multiple image records share this name."),
        (wlan_ids, "wlan_id", "Repeated WLAN ID on this controller."),
        (logical, "controller_interface", "Repeated logical interface name."),
        (port_numbers, "controller_port", "Repeated physical port label."),
        (
            counter_numbers,
            "controller_counters",
            "Multiple statistics rows share this port.",
        ),
    ):
        _unique(output, grouped, check, detail)

    for ap in aps:
        duplicate = (
            len(ap_names[ap["ap_name"]]) != 1
            or len(ap_macs[_mac(ap["mac_address"])]) != 1
        )
        _join(
            ap,
            "image",
            ap["ap_name"],
            image_names,
            status["ap_images"],
            blocked or ("ambiguous" if duplicate else None),
        )
        if ap["image_match"] == "unmatched":
            _issue(
                output,
                "ap_without_image",
                ap["ap_name"],
                "No exact name in the captured image table.",
                [ap],
            )
    if not blocked and status["access_points"] == "ok":
        for image in images:
            if image["ap_name"] not in ap_names:
                _issue(
                    output,
                    "image_without_ap",
                    image["ap_name"],
                    "No exact name in the captured AP table.",
                    [image],
                )
    for wlan in wlans:
        duplicate = len(wlan_ids[wlan["wlanid"]]) != 1
        _join(
            wlan,
            "logical",
            wlan["interface"],
            logical,
            status["interfaces"],
            blocked or ("ambiguous" if duplicate else None),
        )
        if wlan["logical_match"] == "unmatched":
            _issue(
                output,
                "wlan_interface",
                wlan["profile"],
                "No exact name in the logical interfaces. A group or another scope is possible.",
                [wlan],
            )
    for port in ports:
        duplicate = len(port_numbers[port["port"]]) != 1
        counter = _join(
            port,
            "statistics",
            port["port"],
            counter_numbers,
            status["port_counters"],
            blocked or ("ambiguous" if duplicate else None),
        )
        if counter and counter["link_status"] != port["link_status"]:
            _issue(
                output,
                "port_state",
                port["port"],
                "Link states differ between summaries. Collection times may differ.",
                [port, counter],
            )
    for counter in counters:
        if any(int(counter[key]) for key in ("errors_in", "errors_out", "collisions")):
            _issue(
                output,
                "port_error_counters",
                counter["port"],
                "Nonzero error or collision counters. No rate or current fault is implied.",
                [counter],
            )
    for table, rows in (
        ("access_points", aps),
        ("images", images),
        ("wlans", wlans),
        ("interfaces", interfaces),
        ("ports", ports),
        ("counters", counters),
    ):
        output[table].extend(rows)


def _wired(snapshot, output, grouped):
    """Index once by AP Ethernet MAC. A match cannot identify the final switch hop."""
    blocked = {c["device"] for c in output["controllers"] if c["associations_withheld"]}
    eligible = {}
    for mac, aps in grouped.items():
        if len(aps) == 1 and aps[0]["evidence"]["device"] not in blocked:
            eligible[mac] = aps[0]
        for ap in aps:
            ap["wired_matches"] = None
    total, tables = 0, 0
    if eligible:
        for device in snapshot["devices"]:
            for result in device["results"]:
                kind = result["dataset"]
                if kind not in {"arp", "mac"} or result["status"] != "ok":
                    continue
                tables += 1
                for position, row in enumerate(result["rows"], 1):
                    mac = _mac(
                        row.get("mac_address")
                        or row.get("destination_address")
                        or row.get("mac")
                    )
                    if mac not in eligible or row.get("address_not_valid"):
                        continue
                    ap = eligible[mac]
                    total += 1
                    ap["wired_matches"] = (ap["wired_matches"] or 0) + 1
                    if total > WIRED_LIMIT:
                        continue
                    ref = {
                        "device": device["name"],
                        "dataset": kind,
                        "row": position,
                        "sha256": result["sha256"],
                    }
                    address = row.get("ip_address") if kind == "arp" else None
                    relation = "ethernet_mac"
                    if address and ap["ip_address"]:
                        relation = (
                            "ip_and_mac"
                            if ap["ip_address"] == address
                            else "same_mac_other_ip"
                        )
                    ports = (
                        _ports(row)
                        if kind == "mac"
                        else list(
                            filter(
                                None,
                                [
                                    row.get("interface")
                                    or row.get("port_id")
                                    or row.get("port")
                                ],
                            )
                        )
                    )
                    output["wired"].append(
                        {
                            "ap_name": ap["ap_name"],
                            "mac_address": mac,
                            "ap_evidence": ap["evidence"],
                            "evidence": ref,
                            "relation": relation,
                            "ip_address": address or None,
                            "ports": ports,
                            "vlan": row.get("vlan_id") or None,
                            "bridge_domain": row.get("bridge_domain_id") or None,
                            "vrf": row.get("vrf") or row.get("vpn_instance") or None,
                        }
                    )
    if tables:
        for ap in eligible.values():
            ap["wired_matches"] = ap["wired_matches"] or 0
    output["wired_summary"] = {
        "tables_examined": tables,
        "matches": total,
        "display_limit": WIRED_LIMIT,
        "truncated": total > WIRED_LIMIT,
    }


def wireless_facts(snapshot, *, wired=True):
    """Stable observations even if a requested table was rejected or not collected."""
    output = {key: [] for key in TABLES}
    for device in snapshot["devices"]:
        if device["platform"] == PROFILE:
            _controller(output, device)
    grouped = _group(output["access_points"], "mac_address", _mac)
    _unique(
        output,
        grouped,
        "ap_mac",
        "Repeated AP Ethernet address. Observations remain separate.",
    )
    if wired:
        _wired(snapshot, output, grouped)
    return output
