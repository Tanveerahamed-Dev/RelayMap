"""Relate controller observations without promoting missing data to a health verdict."""

import ipaddress
from collections import defaultdict

from . import meraki_network as additional
from .acquire import status
from .endpoint import _mac
from .meraki_contract import (
    AVAILABILITY,
    DATASETS,
    DEVICES,
    MAX_DEVICES,
    NEIGHBORS,
    PORTS,
    PRODUCTS,
    PROFILE,
    STACKS,
    STATUSES,
    UPLINKS,
)


def _unicast(value):
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    if (
        addr.is_unspecified
        or addr.is_multicast
        or addr.is_link_local
        or addr.is_loopback
    ):
        return None
    return str(addr)


def _issue(code, network, operation, serial=None, ref=None, port=None):
    return {
        "code": code,
        "networkId": network,
        "operation": operation,
        "serial": serial,
        "portId": port,
        "request": ref[0] if ref else None,
        "row": ref[1] if ref else None,
    }


def _result(journal, operation, pairs=(), *, error=None, event=None):
    if pairs:
        event = journal.events[pairs[0][1][0] - 1]
    rows = [row for row, _ in pairs] if not error else []
    return {
        "dataset": DATASETS[operation],
        "command": "GET " + event["path"] if event else None,
        "status": "skipped" if error and not event else "failed" if error else "ok",
        "error": error,
        "sha256": event["response_sha256"] if event else None,
        "captured": event["captured"] if event else None,
        "elapsed_ms": event["elapsed_ms"] if event else None,
        "delivery": ("offline" if journal.mode == "meraki_files" else "controller")
        if event
        else "not_sent",
        "phase": "skipped" if not event else "controller_gap" if error else "parsed",
        "http_status": event["http_status"] if event else None,
        "api": None,
        "operation": operation,
        "request": event["ordinal"] if event else None,
        "source_rows": [ref[1] for _, ref in pairs] if not error else [],
        "rows": rows,
    }


def _by_serial(journal, assigned, group):
    op = group.operation
    if group.error:
        return _result(
            journal,
            op,
            error=group.error,
            event=group.events[-1] if group.events else None,
        )
    pairs = group.select(assigned["serial"])
    if not pairs:
        return _result(journal, op, error="no_matching_record", event=group.events[-1])
    if len(pairs) != 1:
        return _result(journal, op, pairs, error="duplicate_controller_record")
    row = pairs[0][0]
    if (
        row.get("productType")
        and assigned.get("productType")
        and row["productType"] != assigned["productType"]
    ):
        return _result(journal, op, pairs, error="product_conflict")
    if (
        row.get("mac")
        and assigned.get("mac")
        and (not _mac(row["mac"]) or _mac(row["mac"]) != _mac(assigned["mac"]))
    ):
        return _result(journal, op, pairs, error="mac_conflict")
    if op == AVAILABILITY and not row.get("status"):
        return _result(journal, op, pairs, error="availability_unknown")
    if op == UPLINKS and not row.get("uplinks"):
        return _result(journal, op, pairs, error="no_uplink_records")
    return _result(journal, op, pairs)


def _individual(journal, group):
    event = group.events[-1] if group.events else None
    if group.error:
        return _result(journal, group.operation, error=group.error, event=event)
    if not group.pairs:
        if group.operation in additional.DEVICE_GETS and event is not None:
            return _result(journal,group.operation,event=event)
        return _result(
            journal, group.operation, error="no_controller_rows", event=event
        )
    if group.operation == NEIGHBORS and not group.pairs[0][0]["ports"]:
        return _result(journal, NEIGHBORS, group.pairs, error="no_neighbor_records")
    return _result(journal, group.operation, group.pairs)


def _record(device, result, index):
    return {
        "device": device["name"],
        "dataset": result["dataset"],
        "row": index,
        "sha256": result["sha256"],
        "request": result["request"],
    }


def _port_table(device, issues):
    tables = {}
    for result in device["results"]:
        if result["operation"] not in (PORTS, STATUSES):
            continue
        rows = tables[result["operation"]] = defaultdict(list)
        if result["status"] == "ok":
            for pos, row in enumerate(result["rows"], 1):
                rows[row["portId"]].append((row, _record(device, result, pos)))
    keys = sorted({port for values in tables.values() for port in values})
    for port in keys:
        joined = {}
        for op, values in tables.items():
            matches = values.get(port, [])
            if len(matches) != 1:
                code = "port_id_missing" if not matches else "duplicate_port_id"
                issues.append(
                    _issue(code, device["networkId"], op, device["name"], port=port)
                )
                continue
            joined[op] = matches[0]
        config, c_ref = joined.get(PORTS, ({}, None))
        state, s_ref = joined.get(STATUSES, ({}, None))
        if (
            config.get("enabled") is not None
            and state.get("enabled") is not None
            and config["enabled"] != state["enabled"]
        ):
            issues.append(
                _issue(
                    "port_admin_conflict",
                    device["networkId"],
                    STATUSES,
                    device["name"],
                    port=port,
                )
            )
        if s_ref and not state.get("status"):
            issues.append(
                _issue(
                    "port_status_unknown",
                    device["networkId"],
                    STATUSES,
                    device["name"],
                    port=port,
                )
            )
        yield {
            "device": device["name"],
            "networkId": device["networkId"],
            "portId": port,
            "configured_enabled": config.get("enabled"),
            "reported_enabled": state.get("enabled"),
            "status": state.get("status"),
            "type": config.get("type"),
            "vlan": config.get("vlan"),
            "allowedVlans": config.get("allowedVlans"),
            "speed": state.get("speed"),
            "duplex": state.get("duplex"),
            "name": config.get("name"),
            "config": c_ref,
            "telemetry": s_ref,
        }


def _neighbors(devices, issues, ports):
    by_name = defaultdict(set)
    by_ip = defaultdict(set)
    states = {(p["device"], p["portId"]): p["status"] for p in ports}
    for dev in devices:
        row = dev["results"][0]["rows"][0]
        if row.get("name"):
            by_name[dev["networkId"], row["name"].casefold()].add(dev["name"])
        if dev["host"]:
            by_ip[dev["networkId"], dev["host"]].add(dev["name"])
    for dev in devices:
        result = next((r for r in dev["results"] if r["operation"] == NEIGHBORS), None)
        if not result or result["status"] != "ok":
            continue
        network = dev["networkId"]
        serial = dev["name"]
        evidence = (result["request"], 1)
        native = result["rows"][0]
        assigned = dev["results"][0]["rows"][0]
        if native.get("sourceMac") and (
            not _mac(native["sourceMac"])
            or assigned.get("mac")
            and _mac(native["sourceMac"]) != _mac(assigned["mac"])
        ):
            issues.append(
                _issue("source_mac_conflict", network, NEIGHBORS, serial, evidence)
            )
            continue
        for local, data in sorted(native["ports"].items()):
            if not (data.get("lldp") or data.get("cdp")):
                issues.append(
                    _issue(
                        "no_protocol_evidence",
                        network,
                        NEIGHBORS,
                        serial,
                        evidence,
                        local,
                    )
                )
            for protocol in ("lldp", "cdp"):
                neighbor = data.get(protocol)
                if not neighbor:
                    continue
                name = (
                    neighbor.get("systemName")
                    if protocol == "lldp"
                    else neighbor.get("deviceId")
                )
                raw = (
                    neighbor.get("managementAddress")
                    if protocol == "lldp"
                    else neighbor.get("address")
                )
                address = _unicast(raw)
                if raw and not address:
                    issues.append(
                        _issue(
                            "invalid_management_address",
                            network,
                            NEIGHBORS,
                            serial,
                            evidence,
                            local,
                        )
                    )
                source = neighbor.get("sourcePort")
                conflict = bool(source and source != local)
                if conflict:
                    issues.append(
                        _issue(
                            "source_port_conflict",
                            network,
                            NEIGHBORS,
                            serial,
                            evidence,
                            local,
                        )
                    )
                if states.get((serial, local)) in {"Disabled", "Disconnected"}:
                    issues.append(
                        _issue(
                            "neighbor_and_down_port",
                            network,
                            NEIGHBORS,
                            serial,
                            evidence,
                            local,
                        )
                    )
                names = by_name.get((network, (name or "").casefold()), set())
                ips = by_ip.get((network, address), set()) if address else set()
                target = None
                if conflict:
                    reason = "conflict"
                elif len(ips) > 1 or len(names) > 1:
                    reason = "ambiguous"
                elif ips and names and ips != names:
                    reason = "conflict"
                elif ips:
                    reason, target = "management_ip", next(iter(ips))
                elif names and not raw:
                    reason, target = "exact_name", next(iter(names))
                else:
                    reason = "address_conflict" if names else "unresolved"
                if target == serial:
                    reason, target = "self_reference", None
                yield {
                    "source": serial,
                    "local_port": local,
                    "protocol": protocol.upper(),
                    "remote_port": neighbor.get("portId") or "",
                    "address": address,
                    "reported_name": name or "",
                    "neighbor": name or neighbor.get("chassisId") or raw or "",
                    "sha256": result["sha256"],
                    "row": 1,
                    "match": reason,
                    "target": target,
                    "reported_source": source,
                    "support": None,
                    "local_port_source": "disagreement"
                    if conflict
                    else "controller_port",
                }


def assemble(journal, inventory, extras, by_serial):
    scope = journal.scope
    devices = []
    issues = []
    stacks = []
    omitted = 0
    for network, group in inventory.items():
        if group.error:
            issues.append(_issue(group.error, network, DEVICES))
        if not group.pairs and not group.error:
            issues.append(_issue("no_assigned_devices", network, DEVICES))
        members = {
            r["serial"]
            for r, _ in group.pairs
            if by_serial[r["serial"].casefold()] == 1
        }
        stack_ids = set()
        stacked = set()
        for operation in (AVAILABILITY, UPLINKS, STACKS):
            extra = extras.get((network, operation, None))
            if not extra:
                continue
            if extra.error:
                issues.append(_issue(extra.error, network, operation))
                continue
            for row, ref in extra.pairs:
                if operation != STACKS:
                    if row["serial"] not in members:
                        issues.append(
                            _issue(
                                "unmatched_serial",
                                network,
                                operation,
                                row["serial"],
                                ref,
                            )
                        )
                else:
                    listed = set(row.get("serials") or [])
                    detailed = {
                        member.get("serial") for member in row.get("members") or []
                    }
                    if row["id"] in stack_ids:
                        issues.append(
                            _issue("duplicate_stack_id", network, STACKS, ref=ref)
                        )
                    stack_ids.add(row["id"])
                    if (
                        stacked & (listed | detailed)
                        or len(listed) != len(row.get("serials") or [])
                        or len(detailed) != len(row.get("members") or [])
                    ):
                        issues.append(
                            _issue("ambiguous_stack_member", network, STACKS, ref=ref)
                        )
                    stacked.update(listed | detailed)
                    if detailed and listed and detailed != listed:
                        issues.append(
                            _issue("stack_member_conflict", network, STACKS, ref=ref)
                        )
                    if not (listed or detailed) or (listed | detailed) - members:
                        issues.append(
                            _issue("unresolved_stack_members", network, STACKS, ref=ref)
                        )
                    stacks.append(
                        {
                            "networkId": network,
                            "data": row,
                            "request": ref[0],
                            "row": ref[1],
                        }
                    )
        for row, ref in group.pairs:
            serial = row["serial"]
            if len(devices) >= MAX_DEVICES:
                omitted += 1
                continue
            if by_serial[serial.casefold()] != 1:
                issues.append(_issue("ambiguous_serial", network, DEVICES, serial, ref))
                continue
            observed = [_result(journal, DEVICES, [(row, ref)])]
            if "conversion" not in row or "status" not in (row.get("conversion") or {}):
                issues.append(
                    _issue("conversion_field_unobserved", network, DEVICES, serial, ref)
                )
            if row.get("lanIp") and not _unicast(row["lanIp"]):
                issues.append(_issue("invalid_lan_ip", network, DEVICES, serial, ref))
            if row.get("productType") not in PRODUCTS:
                issues.append(
                    _issue("unknown_product_type", network, DEVICES, serial, ref)
                )
            for operation in scope.operations:
                if operation in {DEVICES, STACKS}:
                    continue
                if operation in additional.PATHS:
                    if additional.participates(operation,row.get("productType")):
                        item=extras.get((network,operation,serial))
                        observed.append(_individual(journal,item) if item else
                                        _result(journal,operation,error="inventory_incomplete"))
                    continue
                if operation in {AVAILABILITY, UPLINKS}:
                    item = extras.get((network, operation, None))
                    observed.append(
                        _by_serial(journal, row, item)
                        if item
                        else _result(journal, operation, error="inventory_incomplete")
                    )
                elif row.get("productType") == "switch" or (
                    operation == NEIGHBORS
                    and row.get("productType") in {"appliance", "wireless"}
                ):
                    item = extras.get((network, operation, serial))
                    observed.append(
                        _individual(journal, item)
                        if item
                        else _result(journal, operation, error="inventory_incomplete")
                    )
            dev = {
                "name": serial,
                "platform": PROFILE,
                "host": _unicast(row.get("lanIp")),
                "port": None,
                "transport": "meraki",
                "networkId": network,
                "organizationId": scope.organization,
                "started": observed[0]["captured"],
                "finished": None,
                "elapsed_ms": None,
                "depth": None,
                "status": status(observed),
                "results": observed,
                "datasets": [r["dataset"] for r in observed],
                "session": {
                    "mode": "meraki",
                    "attempted": False,
                    "authenticated": False,
                    "stage": "controller",
                    "error": None,
                    "login_ms": None,
                    "setup": None,
                },
            }
            devices.append(dev)
    ports = [item for d in devices for item in _port_table(d, issues)]
    links = list(_neighbors(devices, issues, ports))
    gaps = any(d["status"] != "complete" for d in devices)
    controller = {
        "requests": journal.events,
        "issues": issues,
        "ports": ports,
        "stacks": stacks,
        "halt": journal.halt,
        "omitted": omitted,
        "incomplete": bool(
            journal.plan["source"] == "recovery"
            or issues
            or omitted
            or gaps
            or journal.halt
        ),
    }
    return {
        **journal.plan,
        "controller": controller,
        "devices": devices,
        "links": links,
    }
