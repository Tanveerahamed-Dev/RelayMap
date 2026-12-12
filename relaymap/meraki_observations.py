"""Read-only local projections of verified Dashboard response records.

Routing observations are scoped configuration, without an inferred forwarding
table. A network, switch and stack are always distinct owners.
"""

from collections import Counter, defaultdict
from ipaddress import ip_address, ip_network

from . import meraki_network as ops

TABLES = (
    "network_coverage",
    "interfaces",
    "static_routes",
    "wireless",
    "aggregations",
    "spanning_tree",
)
VIEW_LIMIT = 10000
INTERFACES = {ops.SWITCH_INTERFACES, ops.STACK_INTERFACES, ops.APPLIANCE_VLANS}
PAIRS = {
    ops.SWITCH_ROUTES: ops.SWITCH_INTERFACES,
    ops.STACK_ROUTES: ops.STACK_INTERFACES,
    ops.APPLIANCE_ROUTES: ops.APPLIANCE_VLANS,
}


def _sources(snapshot):
    for device in snapshot["devices"]:
        for result in device["results"]:
            if result["operation"] in ops.DEVICE_GETS:
                yield device["networkId"], "device", device["name"], result
    for result in snapshot["controller"]["shared"]:
        target = result["switchStackId"]
        kind = "stack" if result["operation"] in ops.STACK_GETS else "network"
        yield (
            result["networkId"],
            kind,
            target if kind == "stack" else result["networkId"],
            result,
        )


def _scope(network, kind, owner, operation):
    return {"networkId": network, "scope": kind, "owner": owner, "operation": operation}


def _evidence(snapshot, source, row, index=None):
    ordinal = source["request"]
    event = snapshot["controller"]["requests"][ordinal - 1]
    return {
        "request": ordinal,
        "row": row,
        "item": index,
        "sha256": event["response_sha256"],
    }


def _prefix(value):
    if not isinstance(value, str) or "/" not in value or "%" in value:
        return None
    try:
        return ip_network(value)
    except ValueError:
        return None


def _address(value):
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        addr = ip_address(value)
    except ValueError:
        return None
    if (
        addr.is_unspecified
        or addr.is_multicast
        or addr.is_loopback
        or addr.is_link_local
    ):
        return None
    return addr


def _vrf(row):
    vrf = row.get("vrf") or {}
    # Compare all supplied identifiers. A missing routing context does not
    # imply membership in a default VRF.
    key = (vrf.get("id"), vrf.get("name"))
    if not any(key) or any(
        v is not None and (not v or v != v.strip() or not v.isprintable()) for v in key
    ):
        return None
    return key


def _interface(operation, row):
    if operation == ops.APPLIANCE_VLANS:
        return row.get("id"), row.get("applianceIp"), row.get("id")
    return row.get("interfaceId"), row.get("interfaceIp"), row.get("vlanId")


class InterfaceIndex:
    """Exact owner, VRF and address family. Retain every covering prefix."""

    def __init__(self, sources):
        self.tables = {}
        self.subnets = defaultdict(list)
        self.masks = defaultdict(set)
        self.info = {}
        for network, kind, owner, source in sources:
            operation = source["operation"]
            if operation not in INTERFACES:
                continue
            key = network, kind, owner, operation
            self.tables[key] = source
            ids = Counter(_interface(operation, row)[0] for row in source["rows"])
            for pos, row in enumerate(source["rows"], 1):
                ident, address, vlan = _interface(operation, row)
                prefix, ip, context = (
                    _prefix(row.get("subnet")),
                    _address(address),
                    _vrf(row),
                )
                if not ident:
                    state = "no_identifier"
                elif ids[ident] != 1:
                    state = "duplicate_identifier"
                elif not context:
                    state = "unknown_vrf"
                elif not prefix or not ip:
                    state = "incomplete_address"
                elif ip not in prefix:
                    state = "outside_subnet"
                else:
                    state = "available"
                self.info[source["request"], pos] = state
                if state == "available":
                    token = (key, context, prefix.version)
                    self.masks[token].add(int(prefix.netmask))
                    self.subnets[
                        token, int(prefix.network_address), int(prefix.netmask)
                    ].append((pos, ip, vlan))

    def match(self, snapshot, scope, row):
        appliance = scope["operation"] == ops.APPLIANCE_ROUTES
        if appliance and row.get("enabled") is False:
            return "disabled", None
        if appliance and row.get("enabled") is not True:
            return "enablement_unknown", None
        prefix = _prefix(row.get("subnet"))
        hop = _address(row.get("gatewayIp" if appliance else "nextHopIp"))
        if not prefix:
            return "invalid_destination", None
        if not hop:
            return "next_hop_unknown", None
        if (
            prefix.version != hop.version
            or appliance
            and row.get("ipVersion") not in (None, prefix.version)
        ):
            return "address_family_conflict", None
        key = (
            scope["networkId"],
            scope["scope"],
            scope["owner"],
            PAIRS[scope["operation"]],
        )
        source = self.tables.get(key)
        if not source:
            return "interfaces_not_requested", None
        if source["status"] not in {"ok", "empty"}:
            return "interfaces_unavailable", None
        if not source["rows"]:
            return "empty_interface_response", None
        context = _vrf(row)
        if context is None:
            return "unknown_vrf", None
        token = (key, context, prefix.version)
        if not self.masks.get(token):
            return "no_usable_vrf_interface", None
        matches = []
        gateway = row.get("gatewayVlanId") if appliance else None
        other_vlan = False
        for mask in self.masks[token]:
            bucket = self.subnets.get((token, int(hop) & mask, mask), ())
            for pos, local, vlan in bucket:
                if gateway is not None and str(gateway) != vlan:
                    other_vlan = True
                    continue
                matches.append((pos, local))
                if len(matches) > 1:
                    return "multiple_interfaces", None
        if not matches:
            return (
                "gateway_vlan_conflict" if other_vlan else "no_covering_subnet"
            ), None
        pos, local = matches[0]
        if local == hop:
            return "local_address", None
        return "subnet_candidate", _evidence(snapshot, source, pos)


def _state(source):
    if source["status"] != "ok":
        return source["status"]
    if not source["rows"]:
        return "empty"
    if source["operation"] == ops.WIRELESS and not source["rows"][0].get(
        "basicServiceSets"
    ):
        return "empty"
    return "ok"


def _counts(source):
    rows = source["rows"]
    if source["operation"] == ops.WIRELESS:
        return len(rows[0]["basicServiceSets"]) if rows else 0
    if source["operation"] == ops.AGGREGATIONS:
        return sum(len(row.get("switchPorts") or []) for row in rows)
    return len(rows)


def _coverage(snapshot, sources):
    seen = set()
    for network, kind, owner, source in sources:
        operation = source["operation"]
        event = source.get("request")
        seen.add((network, operation))
        yield {
            **_scope(network, kind, owner, operation),
            "state": _state(source),
            "error": source["error"],
            "request": event,
            "records": _counts(source) if not source["error"] else None,
            "membership": source.get("membership"),
        }
    for network in snapshot["scope"]["networkIds"]:
        for op in snapshot["scope"]["operations"]:
            if op not in ops.PATHS or (network, op) in seen:
                continue
            kind = (
                "device"
                if op in ops.DEVICE_GETS
                else "stack"
                if op in ops.STACK_GETS
                else "network"
            )
            yield {
                **_scope(network, kind, None, op),
                "state": "no_verified_target",
                "request": None,
                "records": None,
                "error": None,
                "membership": None,
            }


def _observations(snap, sources):
    index = InterfaceIndex(sources)
    ports = {
        (p["networkId"], p["device"], p["portId"]): p
        for p in snap["controller"]["ports"]
    }
    assignments = {
        (d["networkId"], d["name"])
        for d in snap["devices"]
        if d["results"][0]["rows"][0].get("productType") == "switch"
    }
    for meta in _coverage(snap, sources):
        yield "network_coverage", meta
    for network, kind, owner, source in sources:
        op = source["operation"]
        scope = _scope(network, kind, owner, op)
        if op in PAIRS:
            id_name = "id" if op == ops.APPLIANCE_ROUTES else "staticRouteId"
            ids = Counter(row.get(id_name) for row in source["rows"])
        for pos, row in enumerate(source["rows"], 1):
            evidence = _evidence(snap, source, pos)
            meta = {**scope, "evidence": evidence}
            if op in INTERFACES:
                yield (
                    "interfaces",
                    {**meta, "use": index.info[evidence["request"], pos], "data": row},
                )
            elif op in PAIRS:
                ident = row.get(id_name)
                if not ident:
                    reason, match = "no_identifier", None
                elif ids[ident] != 1:
                    reason, match = "duplicate_identifier", None
                else:
                    reason, match = index.match(snap, scope, row)
                yield (
                    "static_routes",
                    {
                        **meta,
                        "relation": reason,
                        "interface_evidence": match,
                        "data": row,
                    },
                )
            elif op == ops.WIRELESS:
                for n, bss in enumerate(row["basicServiceSets"], 1):
                    yield (
                        "wireless",
                        {
                            **scope,
                            "evidence": _evidence(snap, source, pos, n),
                            "data": bss,
                        },
                    )
            elif op == ops.AGGREGATIONS:
                for n, member in enumerate(row.get("switchPorts") or [], 1):
                    serial, port = member.get("serial"), member.get("portId")
                    found = ports.get((network, serial, port))
                    if (network, serial) not in assignments:
                        relation = "unresolved_switch"
                    elif not found:
                        relation = "unobserved_port"
                    elif found["config"] and found["telemetry"]:
                        relation = "config_and_status"
                    elif found["config"]:
                        relation = "config_only"
                    elif found["telemetry"]:
                        relation = "status_only"
                    else:
                        relation = "no_unique_port_record"
                    yield (
                        "aggregations",
                        {
                            **scope,
                            "evidence": _evidence(snap, source, pos, n),
                            "id": row.get("id"),
                            "data": member,
                            "relation": relation,
                            "config": found["config"] if found else None,
                            "telemetry": found["telemetry"] if found else None,
                            "status": found["status"]
                            if found and found["telemetry"]
                            else None,
                        },
                    )
            elif op == ops.STP:
                yield "spanning_tree", {**meta, "data": row}


def observations(snapshot, *, limit=VIEW_LIMIT):
    """All input rows remain available in verified request projections."""
    if "shared" not in snapshot.get("controller", {}):
        raise ValueError("no Dashboard network operations were selected")
    sources = list(_sources(snapshot))
    tables = {k: [] for k in TABLES}
    counts = Counter()
    for table, item in _observations(snapshot, sources):
        counts[table] += 1
        if len(tables[table]) < limit:
            tables[table].append(item)
    return {
        **tables,
        "totals": {k: counts[k] for k in tables},
        "limit": limit,
        "truncated": [k for k in tables if counts[k] > limit],
    }
