"""Join controller observations only by corroborated native identifiers."""

import ipaddress
from collections import defaultdict

from . import catalyst_contract as api
from .acquire import digest, status
from .engine import encode


def _result(ledger, key, rows, reason=None):
    sources = sorted({n for _, n, _ in rows})
    receipt = ledger.events[sources[0] - 1] if len(sources) == 1 else None
    if not rows and not reason:
        reason = "no_observations"
    evidence = [{"request": n, "row": row} for _, n, row in rows]
    values = [entry for entry, _, _ in rows]
    sha = None
    if receipt:
        sha = receipt["response_sha256"]
    elif rows:
        sha = digest(
            encode(
                {
                    "coordinates": evidence,
                    "values": values,
                    "receipts": [
                        ledger.events[n - 1]["response_sha256"] for n in sources
                    ],
                }
            )
        )
    return {
        "dataset": key,
        "command": "GET " + receipt["path"] if receipt else None,
        "status": "ok" if rows else "skipped",
        "error": reason,
        "sha256": sha,
        "captured": receipt["captured"] if receipt else None,
        "elapsed_ms": receipt["elapsed_ms"] if receipt else None,
        "delivery": ("controller" if ledger.live else "offline")
        if rows
        else "not_sent",
        "phase": "parsed" if rows else "controller_gap",
        "http_status": receipt["http_status"] if receipt else None,
        "api": None,
        "request": receipt["ordinal"] if receipt else None,
        "source_rows": evidence,
        "digest_kind": "response" if receipt else "projection" if rows else None,
        "rows": values,
    }


def _address(text):
    try:
        return (
            str(ipaddress.ip_address(text))
            if isinstance(text, str) and "%" not in text
            else None
        )
    except ValueError:
        return None


def _record(scope, asset, results):
    return {
        "name": asset["id"],
        "host": _address(asset.get("managementIpAddress")),
        "port": None,
        "platform": api.PROFILE,
        "transport": "catalyst",
        "catalyst_origin": [scope.controller, scope.port],
        "started": results[0]["captured"],
        "finished": None,
        "elapsed_ms": None,
        "depth": None,
        "status": status(results),
        "results": results,
        "datasets": [r["dataset"] for r in results],
        "session": {
            "mode": "catalyst",
            "attempted": False,
            "authenticated": False,
            "stage": "controller",
            "error": None,
            "login_ms": None,
            "setup": None,
        },
    }


def _side(entry, start, nodes, devices, ports, interfaces):
    remote = "source" if start else "target"
    port = "startPortID" if start else "endPortID"
    name = "startPortName" if start else "endPortName"
    key = entry.get(remote)
    info = {"device": key, "port": entry.get(port)}
    node = nodes.get(key)
    if node is None:
        return {**info, "state": "no_topology_node"}
    info["node_row"] = node[1]
    if key not in devices:
        return {**info, "state": "no_inventory_id"}
    ip = _address(node[0].get("ip"))
    managed = _address(devices[key][0].get("managementIpAddress"))
    if (node[0].get("ip") and not ip) or (
        devices[key][0].get("managementIpAddress") and not managed
    ):
        return {**info, "state": "invalid_node_address"}
    if ip and managed and ip != managed:
        return {**info, "state": "node_address_differs"}
    if not interfaces:
        return {**info, "state": "interfaces_unavailable"}
    match = ports.get(info["port"])
    if match is None:
        return {**info, "state": "no_interface_id"}
    record, number, request, position = match
    info.update(interface_request=request, interface_source_row=position)
    owner = record.get("deviceId")
    if owner != key:
        return {**info, "state": "different_interface_owner"}
    info["interface_row"] = number
    label = record.get("portName")
    if not label or not entry.get(name):
        return {**info, "state": "port_label_unknown"}
    if label != entry[name]:
        return {**info, "state": "port_label_differs"}
    ip_key = "startPortIpv4Address" if start else "endPortIpv4Address"
    if record.get("ipv4Address") and entry.get(ip_key):
        addr = _address(record["ipv4Address"])
        if not addr or addr != _address(entry[ip_key]):
            return {**info, "state": "port_address_differs"}
    return {**info, "state": "ids_and_port_match"}


def assemble(ledger):
    state = ledger.cursor
    stats = state.stats
    inventory = ledger.pages["devices"] if stats["devices"]["stable"] else []
    devices = {item[0]["id"]: item for item in inventory}
    have_ports = stats.get("interfaces", {}).get("stable", False)
    by_device = defaultdict(list)
    interface_ids = {}
    orphans = []
    if have_ports:
        for entry, receipt, row in ledger.pages["interfaces"]:
            key = entry.get("deviceId")
            if key not in devices:
                orphans.append({"request": receipt, "row": row, "record": entry})
                interface_ids[entry["id"]] = (entry, None, receipt, row)
                continue
            by_device[key].append((entry, receipt, row))
            interface_ids[entry["id"]] = (entry, len(by_device[key]), receipt, row)
    reports = []
    checks = []
    outgoing = defaultdict(list)
    unused = []
    topology = None
    if ledger.topology is not None:
        topology, receipt = ledger.topology
        nodes = {node["id"]: (node, i) for i, node in enumerate(topology["nodes"], 1)}
        unused = [i for key, (_, i) in nodes.items() if key not in devices]
        candidates = []
        peers = defaultdict(set)
        for i, entry in enumerate(topology["links"], 1):
            ends = [
                _side(entry, start, nodes, devices, interface_ids, have_ports)
                for start in (True, False)
            ]
            left, right = ends
            candidates.append((i, entry, ends))
            if (
                all(e["state"] == "ids_and_port_match" for e in ends)
                and left["device"] != right["device"]
            ):
                peers[left["port"]].add(right["port"])
                peers[right["port"]].add(left["port"])
        for i, entry, ends in candidates:
            left, right = ends
            if not all(e["state"] == "ids_and_port_match" for e in ends):
                result = "uncorroborated"
            elif left["device"] == right["device"]:
                result = "same_device"
            elif any(len(peers[e["port"]]) > 1 for e in ends):
                result = "conflicting_port_peers"
            else:
                result = "corroborated"
                src = left["device"]
                outgoing[src].append((entry, receipt, i))
                reports.append(
                    {
                        "source": src,
                        "target": right["device"],
                        "protocol": "CATALYST_LINKS",
                        "local_port": entry["startPortName"],
                        "remote_port": entry["endPortName"],
                        "neighbor": right["device"],
                        "reported_name": "",
                        "address": None,
                        "match": "controller_ids",
                        "local_port_source": "controller",
                        "row": len(outgoing[src]),
                        "support": None,
                        "sha256": ledger.events[receipt - 1]["response_sha256"],
                    }
                )
            checks.append(
                {
                    "state": result,
                    "row": i,
                    "request": receipt,
                    "left": left,
                    "right": right,
                }
            )
    records = []
    count_differences = []
    for asset, n, i in inventory:
        key = asset["id"]
        items = [_result(ledger, "devices", [(asset, n, i)])]
        if state.scope.max_interfaces:
            records_for_device = by_device.get(key, [])
            items.append(
                _result(
                    ledger,
                    "interfaces",
                    records_for_device,
                    reason=None if have_ports else "unverified_interface_pages",
                )
            )
            printed = asset.get("interfaceCount")
            if (
                have_ports
                and printed
                and printed.isascii()
                and printed.isdecimal()
                and len(printed) <= 9
                and int(printed) != len(records_for_device)
            ):
                count_differences.append(
                    {
                        "device": key,
                        "reported": printed,
                        "observed": len(records_for_device),
                    }
                )
        if key in outgoing:
            items.append(_result(ledger, "catalyst_links", outgoing[key]))
        records.append(_record(state.scope, asset, items))
    unresolved = len(checks) - len(reports)
    gaps = sum(t["status"] != "ok" for r in records for t in r["results"])
    problems = unresolved + len(unused) + len(orphans) + len(count_differences)
    meta = {
        "receipts": ledger.events,
        "receipt_sha256": ledger.tail,
        "stored_bytes": ledger.total,
        "tables": stats,
        "halt": state.halt,
        "topology": topology,
        "link_checks": checks,
        "unbound_nodes": unused,
        "orphan_interfaces": orphans,
        "count_differences": count_differences,
        "gaps": gaps,
        "review": problems,
        "incomplete": bool(
            state.halt
            or gaps
            or problems
            or ledger.plan["source"] == "recovery"
            or not records
        ),
    }
    return {**ledger.plan, "devices": records, "links": reports, "catalyst": meta}


def review(snapshot):
    """Supply the same association issues to general review and the controller report."""
    meta = snapshot["catalyst"]
    lookup = {entry["name"]: entry for entry in snapshot["devices"]}

    def item(reason, owner, request, row, label, group):
        return {
            "check": "controller_association",
            "detail": reason,
            "subject": label,
            "devices": [owner] if owner in lookup else [],
            "evidence": [],
            "native_id": owner,
            "source_request": request,
            "source_row": row,
            "group": group,
        }

    for data in meta["orphan_interfaces"]:
        port = data["record"]
        yield item(
            "orphan_interface",
            port.get("deviceId"),
            data["request"],
            data["row"],
            port.get("portName") or port["id"],
            "interfaces",
        )
    for count in meta["count_differences"]:
        device = count["device"]
        source = lookup[device]["results"][0]["source_rows"][0]
        text = f"{count['reported']} reported · {count['observed']} observed"
        yield item(
            "interface_count_differs",
            device,
            source["request"],
            source["row"],
            text,
            "devices",
        )
    for row in meta["unbound_nodes"]:
        node = meta["topology"]["nodes"][row - 1]
        yield item(
            "unbound_node",
            node["id"],
            len(meta["receipts"]),
            row,
            node.get("label") or node.get("ip") or node["id"],
            "nodes",
        )
    for record in meta["link_checks"]:
        if record["state"] == "corroborated":
            continue
        side = next(
            (
                record[k]
                for k in ("left", "right")
                if record[k]["state"] != "ids_and_port_match"
            ),
            None,
        )
        reason = side["state"] if side else record["state"]
        owner = (side or record["left"])["device"]
        yield item(
            reason,
            owner,
            record["request"],
            record["row"],
            "Link " + str(record["row"]),
            "links",
        )


def summary(snapshot):
    """Report local processing separately from physical node reachability."""
    meta = snapshot["catalyst"]
    return {
        "receipts": len(meta["receipts"]),
        "tables": meta["tables"],
        "stored_bytes": meta["stored_bytes"],
        "review_items": meta["review"],
        "link_rows": len(meta["link_checks"]),
        "corroborated": len(snapshot["links"]),
        "incomplete": meta["incomplete"],
        "halt": meta["halt"],
    }
