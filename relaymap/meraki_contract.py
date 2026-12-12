"""Pinned Meraki Dashboard v1 contract subset. See docs/meraki.md.

The only operations below are GETs. These are not configurable path patterns.
The source of truth is Cisco's spec3.json, pinned in tests/test_meraki_contract.py.
"""

import hashlib
import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from . import meraki_network as network

HOST = "api.meraki.com"
ROOT = "/api/v1"
DEVICES = "getOrganizationDevices"
AVAILABILITY = "getOrganizationDevicesAvailabilities"
UPLINKS = "getOrganizationDevicesUplinksAddressesByDevice"
PORTS = "getDeviceSwitchPorts"
STATUSES = "getDeviceSwitchPortsStatuses"
NEIGHBORS = "getDeviceLldpCdp"
STACKS = "getNetworkSwitchStacks"

PATHS = {
    DEVICES: "/organizations/{organizationId}/devices",
    AVAILABILITY: "/organizations/{organizationId}/devices/availabilities",
    UPLINKS: "/organizations/{organizationId}/devices/uplinks/addresses/byDevice",
    STACKS: "/networks/{networkId}/switch/stacks",
    PORTS: "/devices/{serial}/switch/ports",
    STATUSES: "/devices/{serial}/switch/ports/statuses",
    NEIGHBORS: "/devices/{serial}/lldpCdp",
    **network.PATHS,
}
PAGED = frozenset({DEVICES, AVAILABILITY, UPLINKS})
PER_DEVICE = frozenset({PORTS, STATUSES, NEIGHBORS}) | network.DEVICE_GETS
OBJECT_GETS = frozenset({NEIGHBORS}) | network.OBJECT_GETS
OAUTH_SCOPES = {
    DEVICES: "dashboard:general:config:read",
    AVAILABILITY: "dashboard:general:telemetry:read",
    UPLINKS: "dashboard:general:telemetry:read",
    STACKS: "switch:config:read",
    PORTS: "switch:config:read",
    STATUSES: "switch:telemetry:read",
    NEIGHBORS: "dashboard:general:telemetry:read",
    **network.OAUTH_SCOPES,
}
MAX_PAGES = 20
MAX_DEVICES = 1024
MAX_REQUESTS = 4096

# Native properties only. Additional response fields (including site addresses,
# contact details and free-form notes) are never persisted by this adapter.
FIELDS = {
    DEVICES: {
        "networkId": str,
        "serial": str,
        "model": str,
        "name": str,
        "firmware": str,
        "mac": str,
        "lanIp": str,
        "productType": str,
        "tags": [str],
        "configurationUpdatedAt": str,
        "conversion": {"status": str},
    },
    AVAILABILITY: {
        "network": {"id": str},
        "serial": str,
        "status": str,
        "productType": str,
        "mac": str,
        "name": str,
        "tags": [str],
    },
    UPLINKS: {
        "network": {"id": str},
        "serial": str,
        "productType": str,
        "name": str,
        "mac": str,
        "uplinks": [
            {
                "interface": str,
                "addresses": [
                    {
                        "protocol": str,
                        "assignmentMode": str,
                        "address": str,
                        "gateway": str,
                        "public": {"address": str},
                        "vlan": {"id": str},
                    }
                ],
            }
        ],
    },
    PORTS: {
        "portId": str,
        "name": str,
        "enabled": bool,
        "type": str,
        "vlan": int,
        "voiceVlan": int,
        "allowedVlans": str,
        "poeEnabled": bool,
        "rstpEnabled": bool,
        "tags": [str],
    },
    STATUSES: {
        "portId": str,
        "enabled": bool,
        "status": str,
        "isUplink": bool,
        "speed": str,
        "duplex": str,
        "errors": [str],
        "warnings": [str],
    },
    STACKS: {
        "id": str,
        "name": str,
        "virtualMac": str,
        "isMonitorOnly": bool,
        "serials": [str],
        "members": [
            {"serial": str, "name": str, "model": str, "mac": str, "role": str}
        ],
    },
    NEIGHBORS: {"sourceMac": str, "ports": dict},
    **network.FIELDS,
}
PORT_OBSERVATION = {
    "deviceMac": str,
    "lldp": {
        "systemName": str,
        "portId": str,
        "chassisId": str,
        "managementAddress": str,
        "portDescription": str,
        "systemCapabilities": str,
        "sourcePort": str,
        "managementVlan": int,
        "portVlan": int,
    },
    "cdp": {
        "platform": str,
        "deviceId": str,
        "model": str,
        "portId": str,
        "capabilities": str,
        "address": str,
        "sourcePort": str,
        "nativeVlan": int,
    },
}
PRODUCTS = frozenset(
    {
        "appliance",
        "camera",
        "campusGateway",
        "cellularGateway",
        "secureConnect",
        "sensor",
        "switch",
        "systemsManager",
        "wireless",
        "wirelessController",
    }
)
ENUMS = {
    (AVAILABILITY, "productType"): PRODUCTS,
    (UPLINKS, "productType"): PRODUCTS,
    (AVAILABILITY, "status"): {"online", "offline", "alerting", "dormant"},
    (PORTS, "type"): {"access", "dad", "routed", "stack", "svl", "trunk"},
    (STATUSES, "status"): {"Connected", "Disabled", "Disconnected"},
    (network.SWITCH_INTERFACES, "mode"): network.INTERFACE_MODES,
    (network.STACK_INTERFACES, "mode"): network.INTERFACE_MODES,
}
# These names belong to RelayMap. Their row keys above are the native API keys.
DATASETS = {
    DEVICES: "assigned",
    AVAILABILITY: "availability",
    UPLINKS: "uplinks",
    PORTS: "port_config",
    STATUSES: "port_status",
    NEIGHBORS: "neighbors",
    STACKS: "stacks",
    **network.DATASETS,
}
PROFILE = "meraki_dashboard"


class ContractError(ValueError):
    """Only fixed local codes cross the request boundary."""


def _require(condition, code):
    if not condition:
        raise ContractError(code)


def _identifier(value):
    return (
        isinstance(value, str)
        and value.lower() not in {"null", "undefined"}
        and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_-]{0,126}", value)
        and not re.fullmatch(r"(?i:con|prn|aux|nul|com\d|lpt\d)", value)
    )


@dataclass(frozen=True)
class Scope:
    organization: str
    networks: tuple[str, ...]
    operations: tuple[str, ...]

    def record(self):
        return {
            "organizationId": self.organization,
            "networkIds": list(self.networks),
            "operations": list(self.operations),
        }


def parse_scope(obj):
    _require(
        isinstance(obj, dict)
        and set(obj) == {"organizationId", "networkIds", "operations"},
        "invalid_scope_keys",
    )
    _require(_identifier(obj["organizationId"]), "invalid_organization_id")
    networks, operations = obj["networkIds"], obj["operations"]
    _require(
        isinstance(networks, list)
        and 1 <= len(networks) <= 20
        and all(_identifier(n) for n in networks)
        and len({n.casefold() for n in networks}) == len(networks),
        "invalid_network_ids",
    )
    _require(
        isinstance(operations, list)
        and DEVICES in operations
        and all(isinstance(k, str) and k in PATHS for k in operations)
        and len(operations) == len(set(operations)),
        "invalid_operation_set",
    )
    _require(not network.STACK_GETS.intersection(operations) or STACKS in operations,
             "stack_inventory_required")
    return Scope(
        obj["organizationId"],
        tuple(networks),
        tuple(k for k in PATHS if k in operations),
    )


@dataclass(frozen=True)
class Request:
    scope: Scope
    operation: str
    network: str
    serial: str | None = None
    stack_id: str | None = None
    stack_members: tuple[str,...] = ()

    def __post_init__(self):
        _require(
            _identifier(self.scope.organization)
            and _identifier(self.network)
            and self.operation in PATHS
            and self.operation in self.scope.operations
            and self.network in self.scope.networks,
            "operation_outside_scope",
        )
        _require(
            _identifier(self.serial)
            if self.operation in PER_DEVICE
            else self.serial is None,
            "invalid_device_selection",
        )
        if self.operation in network.STACK_GETS:
            _require(_identifier(self.stack_id) and type(self.stack_members) is tuple
                     and 1<=len(self.stack_members)<=MAX_DEVICES
                     and all(_identifier(s) for s in self.stack_members)
                     and len({s.casefold() for s in self.stack_members})==len(self.stack_members),
                     "invalid_stack_selection")
        else:
            _require(self.stack_id is None and self.stack_members==(),"invalid_stack_selection")

    @property
    def path(self):
        return ROOT + PATHS[self.operation].format(
            organizationId=quote(self.scope.organization, safe=""),
            networkId=quote(self.network, safe=""),
            serial=quote(self.serial or "", safe=""),
            switchStackId=quote(self.stack_id or "", safe=""),
        )

    def relative(self, cursor=None):
        if self.operation not in PAGED:
            _require(cursor is None, "unexpected_continuation")
            return self.path
        # One network per query. Rebuild from the exact original scope on every page.
        params = [("networkIds[]", self.network), ("perPage", "1000")]
        if cursor is not None:
            _require(
                isinstance(cursor, str)
                and 1 <= len(cursor) <= 2048
                and all(31 < ord(c) < 127 for c in cursor),
                "invalid_page_cursor",
            )
            params.append(("startingAfter", cursor))
        return self.path + "?" + urlencode(params)

    def fingerprint(self, cursor=None):
        return hashlib.sha256(self.relative(cursor).encode("ascii")).hexdigest()


def next_cursor(request, link):
    """Never request a URL supplied by a response. Extract only a validated cursor."""
    if not link:
        return None
    _require(
        request.operation in PAGED and isinstance(link, str) and len(link) <= 16384,
        "unexpected_continuation",
    )
    cursor = None
    relations = set()
    for item in re.split(r",\s*(?=<)", link):
        match = re.fullmatch(
            r'\s*<([^<>\s]+)>\s*;\s*rel\s*=\s*(?:"([a-z]+)"|([a-z]+))\s*', item
        )
        _require(match, "invalid_page_link")
        relation = match[2] or match[3]
        _require(
            relation in {"next", "prev", "first", "last"} and relation not in relations,
            "invalid_page_link",
        )
        relations.add(relation)
        if relation != "next":
            continue
        try:
            _require(
                not re.search(r"%(?![0-9A-Fa-f]{2})", match[1]), "invalid_page_link"
            )
            address = urlsplit(match[1])
            _require(
                (address.scheme, address.netloc, address.path, address.fragment)
                == ("https", HOST, request.path, ""),
                "untrusted_page_link",
            )
            pairs = parse_qsl(
                address.query,
                keep_blank_values=True,
                strict_parsing=True,
                max_num_fields=4,
                errors="strict",
            )
        except ContractError:
            raise
        except (UnicodeError, ValueError):
            raise ContractError("invalid_page_link") from None
        params = dict(pairs)
        _require(
            len(params) == len(pairs)
            and set(params) == {"networkIds[]", "perPage", "startingAfter"}
            and params["networkIds[]"] == request.network
            and params["perPage"] == "1000",
            "page_scope_changed",
        )
        cursor = params["startingAfter"]
        request.relative(cursor)
    return cursor


def _unique(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs), "duplicate_json_key")
    return result


def _invalid_number(_):
    raise ContractError("invalid_json_number")


def parse_json(payload):
    try:
        return json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_constant=_invalid_number,
        )
    except ContractError:
        raise
    except (ValueError, UnicodeError, RecursionError, OverflowError):
        raise ContractError("invalid_response_json") from None


def _project(value, rule):
    if value is None:
        return None
    if isinstance(rule, dict):
        _require(isinstance(value, dict), "invalid_record")
        return {
            key: _project(value[key], subrule)
            for key, subrule in rule.items()
            if key in value
        }
    if rule is dict:
        _require(isinstance(value, dict) and len(value) <= 4096, "invalid_port_map")
        ports = {}
        for key, entity in value.items():
            _require(_port_id(key), "invalid_port_id")
            ports[key] = _project(entity, PORT_OBSERVATION)
            _require(ports[key] is not None, "invalid_port_map")
        return ports
    if isinstance(rule, list):
        _require(isinstance(value, list) and len(value) <= 10000, "invalid_array")
        _require(all(item is not None for item in value), "null_array_member")
        return [_project(item, rule[0]) for item in value]
    _require(type(value) is rule, "invalid_field_type")
    if rule is str:
        _require(
            len(value) <= 8192 and not re.search(r"[\ud800-\udfff]", value),
            "invalid_text_value",
        )
    return value


def _port_id(value):
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 160
        and value.strip() == value
        and value.isprintable()
    )


def project(request, data):
    """Retain native names and present values. Never infer a missing network or serial."""
    op = request.operation
    if op in OBJECT_GETS:
        row = _project(data, FIELDS[op])
        if op==NEIGHBORS:
            _require(row and isinstance(row.get("ports"), dict), "missing_port_map")
        elif op==network.WIRELESS:
            _require(row and isinstance(row.get("basicServiceSets"),list)
                     and all(bool(v) for v in row["basicServiceSets"]), "invalid_record")
        elif op==network.STP:
            _require(row and (row.get("rstpEnabled") is not None
                     or isinstance(row.get("stpBridgePriority"),list)), "invalid_record")
        return row
    _require(
        isinstance(data, list) and len(data) <= (1000 if op in PAGED else 4096),
        "invalid_array",
    )
    rows = []
    for item in data:
        row = _project(item, FIELDS[op])
        _require(bool(row), "invalid_record")
        if op in PAGED:
            observed_network = (
                row.get("networkId")
                if op == DEVICES
                else (row.get("network") or {}).get("id")
            )
            _require(observed_network == request.network, "response_outside_network")
            _require(_identifier(row.get("serial")), "missing_or_invalid_serial")
        if op in {PORTS, STATUSES}:
            _require(_port_id(row.get("portId")), "invalid_port_id")
        if op==network.APPLIANCE_ROUTES and row.get("networkId") is not None:
            _require(row["networkId"]==request.network,"response_outside_network")
        if op==network.SWITCH_INTERFACES and row.get("serial") is not None:
            _require(row["serial"]==request.serial,"response_outside_device")
        if op==network.STACK_INTERFACES and row.get("serial") is not None:
            _require(row["serial"] in request.stack_members,"response_outside_stack")
        if op == STACKS:
            _require(_identifier(row.get("id")), "invalid_stack_id")
            _require(
                all(_identifier(n) for n in row.get("serials") or []),
                "invalid_stack_serial",
            )
            _require(
                all(
                    member.get("serial") is None or _identifier(member["serial"])
                    for member in row.get("members") or []
                ),
                "invalid_stack_serial",
            )
        for (operation, field), options in ENUMS.items():
            if op == operation and row.get(field) is not None:
                _require(row[field] in options, "unknown_enum")
        rows.append(row)
    return rows
