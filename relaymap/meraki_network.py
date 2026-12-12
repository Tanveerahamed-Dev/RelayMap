"""Nine additional Dashboard GET contracts. See docs/dashboard-network.md.

Paths, permission scopes, field names and scalar types were checked against
Cisco's pinned 1.77.0 OpenAPI document. Dataset names are local to RelayMap.
"""

from collections import Counter

WIRELESS = "getDeviceWirelessStatus"
SWITCH_INTERFACES = "getDeviceSwitchRoutingInterfaces"
SWITCH_ROUTES = "getDeviceSwitchRoutingStaticRoutes"
STACK_INTERFACES = "getNetworkSwitchStackRoutingInterfaces"
STACK_ROUTES = "getNetworkSwitchStackRoutingStaticRoutes"
APPLIANCE_ROUTES = "getNetworkApplianceStaticRoutes"
APPLIANCE_VLANS = "getNetworkApplianceVlans"
AGGREGATIONS = "getNetworkSwitchLinkAggregations"
STP = "getNetworkSwitchStp"

PATHS = {
    WIRELESS: "/devices/{serial}/wireless/status",
    SWITCH_INTERFACES: "/devices/{serial}/switch/routing/interfaces",
    SWITCH_ROUTES: "/devices/{serial}/switch/routing/staticRoutes",
    STACK_INTERFACES: "/networks/{networkId}/switch/stacks/{switchStackId}/routing/interfaces",
    STACK_ROUTES: "/networks/{networkId}/switch/stacks/{switchStackId}/routing/staticRoutes",
    APPLIANCE_ROUTES: "/networks/{networkId}/appliance/staticRoutes",
    APPLIANCE_VLANS: "/networks/{networkId}/appliance/vlans",
    AGGREGATIONS: "/networks/{networkId}/switch/linkAggregations",
    STP: "/networks/{networkId}/switch/stp",
}

OAUTH_SCOPES = {
    WIRELESS: "wireless:telemetry:read",
    SWITCH_INTERFACES: "switch:config:read",
    SWITCH_ROUTES: "switch:config:read",
    STACK_INTERFACES: "switch:config:read",
    STACK_ROUTES: "switch:config:read",
    APPLIANCE_ROUTES: "sdwan:config:read",
    APPLIANCE_VLANS: "sdwan:config:read",
    AGGREGATIONS: "switch:config:read",
    STP: "switch:config:read",
}

DATASETS = {
    WIRELESS: "wireless_status",
    SWITCH_INTERFACES: "switch_interfaces",
    SWITCH_ROUTES: "switch_static_routes",
    STACK_INTERFACES: "stack_interfaces",
    STACK_ROUTES: "stack_static_routes",
    APPLIANCE_ROUTES: "appliance_static_routes",
    APPLIANCE_VLANS: "appliance_vlans",
    AGGREGATIONS: "link_aggregations",
    STP: "switch_stp",
}

FIELDS = {
    WIRELESS: {
        "basicServiceSets": [
            {
                "ssidName": str,
                "ssidNumber": int,
                "enabled": bool,
                "band": str,
                "bssid": str,
                "channel": int,
                "channelWidth": str,
                "power": str,
                "visible": bool,
                "broadcasting": bool,
            }
        ]
    },
    SWITCH_INTERFACES: {
        "interfaceId": str,
        "name": str,
        "mode": str,
        "subnet": str,
        "interfaceIp": str,
        "mtu": int,
        "serial": str,
        "switchPortId": str,
        "multicastRouting": str,
        "vlanId": int,
        "uplinkV4": bool,
        "uplinkV6": bool,
        "vrf": {"name": str},
        "defaultGateway": str,
    },
    SWITCH_ROUTES: {
        "staticRouteId": str,
        "name": str,
        "subnet": str,
        "nextHopIp": str,
        "managementNextHop": str,
        "vrf": {"name": str, "leakRouteToDefaultVrf": bool},
        "advertiseViaOspfEnabled": bool,
        "preferOverOspfRoutesEnabled": bool,
    },
    STACK_INTERFACES: {
        "interfaceId": str,
        "name": str,
        "mode": str,
        "subnet": str,
        "interfaceIp": str,
        "mtu": int,
        "serial": str,
        "switchPortId": str,
        "multicastRouting": str,
        "vlanId": int,
        "uplinkV4": bool,
        "uplinkV6": bool,
        "vrf": {"name": str},
        "defaultGateway": str,
    },
    STACK_ROUTES: {
        "staticRouteId": str,
        "name": str,
        "subnet": str,
        "nextHopIp": str,
        "managementNextHop": str,
        "vrf": {"name": str, "leakRouteToDefaultVrf": bool},
        "advertiseViaOspfEnabled": bool,
        "preferOverOspfRoutesEnabled": bool,
    },
    APPLIANCE_ROUTES: {
        "id": str,
        "ipVersion": int,
        "networkId": str,
        "enabled": bool,
        "name": str,
        "subnet": str,
        "gatewayIp": str,
        "gatewayVlanId": int,
        "vrf": {"id": str, "name": str},
    },
    APPLIANCE_VLANS: {
        "id": str,
        "interfaceId": str,
        "name": str,
        "subnet": str,
        "applianceIp": str,
        "vrf": {"id": str, "name": str},
    },
    AGGREGATIONS: {"id": str, "switchPorts": [{"serial": str, "portId": str}]},
    STP: {
        "rstpEnabled": bool,
        "stpBridgePriority": [
            {
                "switches": [str],
                "stacks": [str],
                "switchProfiles": [str],
                "stpPriority": int,
            }
        ],
    },
}

DEVICE_GETS = frozenset({WIRELESS, SWITCH_INTERFACES, SWITCH_ROUTES})
STACK_GETS = frozenset({STACK_INTERFACES, STACK_ROUTES})
APPLIANCE_GETS = frozenset({APPLIANCE_VLANS, APPLIANCE_ROUTES})
SWITCH_GETS = frozenset({AGGREGATIONS, STP})
OBJECT_GETS = frozenset({STP, WIRELESS})

# Both sets of interface columns have the same documented mode enumeration.
INTERFACE_MODES = {"loopback", "oob_management", "routed", "vlan"}
PRODUCT = {
    WIRELESS: "wireless",
    SWITCH_INTERFACES: "switch",
    SWITCH_ROUTES: "switch",
    STACK_INTERFACES: "switch",
    STACK_ROUTES: "switch",
    APPLIANCE_ROUTES: "appliance",
    APPLIANCE_VLANS: "appliance",
    AGGREGATIONS: "switch",
    STP: "switch",
}
LABELS = {
    WIRELESS: "AP SSID status",
    SWITCH_INTERFACES: "Switch L3 interfaces",
    SWITCH_ROUTES: "Switch static routes",
    STACK_INTERFACES: "Stack L3 interfaces",
    STACK_ROUTES: "Stack static routes",
    APPLIANCE_ROUTES: "Appliance static routes",
    APPLIANCE_VLANS: "Appliance VLANs",
    AGGREGATIONS: "Link aggregations",
    STP: "Spanning tree settings",
}


def participates(operation, product):
    return operation in DEVICE_GETS and PRODUCT[operation] == product


def stack_targets(valid, group):
    """Check the entire network's membership before any stack-scoped follow-up."""
    if not group or group.error:
        return
    known = {d["serial"] for d in valid if d.get("productType") == "switch"}
    ids = Counter(r["id"].casefold() for r, _ in group.pairs)
    uses = Counter()
    items = []
    for row, ref in group.pairs:
        listed = row.get("serials") or []
        detailed = [m.get("serial") for m in row.get("members") or []]
        members = set(listed).union(detailed)
        uses.update({m.casefold() for m in members if m})
        conflict = (
            len(set(listed)) != len(listed)
            or len(set(detailed)) != len(detailed)
            or bool(listed and detailed and set(listed) != set(detailed))
        )
        items.append((row["id"], members, conflict, ref))
    for identifier, members, conflict, ref in items:
        if ids[identifier.casefold()] != 1:
            error = "duplicate_stack_id"
        elif conflict:
            error = "stack_member_conflict"
        elif not members or not members <= known:
            error = "unresolved_stack_members"
        elif any(uses[s.casefold()] != 1 for s in members):
            error = "ambiguous_stack_member"
        else:
            error = None
        yield identifier, tuple(sorted(members)) if not error else (), ref, error


def _shared(
    network, operation, group=None, *, stack=None, ref=None, error=None, members=()
):
    event = group.events[-1] if group and group.events else None
    if group:
        error = group.error
    rows = [row for row, _ in group.pairs] if group and not error else []
    status = (
        "withheld"
        if error and not event
        else "failed"
        if error
        else "ok"
        if rows
        else "empty"
    )
    return {
        "networkId": network,
        "operation": operation,
        "dataset": DATASETS[operation],
        "switchStackId": stack,
        "request": event["ordinal"] if event else None,
        "status": status,
        "error": error,
        "rows": rows,
        "membership": {
            "request": ref[0],
            "row": ref[1],
            "verified_serials": list(members),
        }
        if ref
        else None,
    }


def collect_shared(journal, network, valid, stacks):
    """One request per eligible network or uniquely verified switch stack."""
    products = {d.get("productType") for d in valid}
    for op in journal.scope.operations:
        if op not in PATHS or op in DEVICE_GETS or PRODUCT[op] not in products:
            continue
        if op in STACK_GETS:
            if stacks is None or stacks.error:
                yield _shared(network, op, error="stack_inventory_unavailable")
                continue
            for stack, members, ref, error in stack_targets(valid, stacks):
                group = (
                    None
                    if error
                    else journal.read(op, network, stack_id=stack, members=members)
                )
                yield _shared(
                    network,
                    op,
                    group,
                    stack=stack,
                    ref=ref,
                    error=error,
                    members=members,
                )
        else:
            yield _shared(network, op, journal.read(op, network))


def attach(snapshot, shared):
    """Store each network response once. Never invent a switch owner for shared data."""
    controller = snapshot["controller"]
    controller["shared"] = shared
    for item in shared:
        if not item["error"]:
            continue
        member = item["membership"] or {}
        controller["incomplete"] = True
        controller["issues"].append(
            {
                "code": item["error"],
                "networkId": item["networkId"],
                "operation": item["operation"],
                "serial": None,
                "portId": None,
                "switchStackId": item["switchStackId"],
                "request": item["request"] or member.get("request"),
                "row": None if item["request"] else member.get("row"),
            }
        )
