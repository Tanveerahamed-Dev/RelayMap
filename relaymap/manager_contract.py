"""Local plan and exact published Cisco SD-WAN Manager rows. See docs/manager.md.

The six table keys below follow the pinned Cisco DevNet export. Only five
have a network binding here. Historical control records are export-only.
"""

import ipaddress
import json
import math
import re
from dataclasses import dataclass

from .inventory import validate_host

PROFILE = "cisco_sdwan_manager"
DEVICES = "devices"
HISTORY = "control_connections_history"
# Cisco DevNet operational paths. No request body, redirect, fallback,
# caller-selected path, or URL from a response is used.
PATHS = {
    DEVICES: "/dataservice/device",
    "interfaces": "/dataservice/device/interface",
    "wan_interfaces": "/dataservice/device/control/waninterface",
    "bfd_sessions": "/dataservice/device/bfd/sessions",
    "control_connections": "/dataservice/device/control/synced/connections",
}
INDIVIDUAL = tuple(k for k in PATHS if k != DEVICES)
PROPERTIES = {
    "devices": [
        "deviceId",
        "system-ip",
        "host-name",
        "site-id",
        "uuid",
        "device-type",
        "device-model",
        "personality",
        "version",
        "device-os",
        "reachability",
        "status",
        "domain-id",
        "site-name",
        "lastupdated",
    ],
    "interfaces": [
        "vdevice-name",
        "vdevice-host-name",
        "vpn-id",
        "ifname",
        "if-admin-status",
        "if-oper-status",
        "af-type",
        "ip-address",
        "ipv6-address",
        "hwaddr",
        "speed-mbps",
        "rx-errors",
        "tx-errors",
        "rx-drops",
        "tx-drops",
        "lastupdated",
    ],
    "wan_interfaces": [
        "vdevice-name",
        "vdevice-host-name",
        "interface",
        "color",
        "carrier",
        "admin-state",
        "operation-state",
        "public-ip",
        "public-port",
        "private-ip",
        "private-port",
        "num-vsmarts",
        "lastupdated",
    ],
    "bfd_sessions": [
        "vdevice-name",
        "vdevice-host-name",
        "system-ip",
        "site-id",
        "local-color",
        "color",
        "state",
        "proto",
        "src-ip",
        "src-port",
        "dst-ip",
        "dst-port",
        "transitions",
        "uptime",
        "lastupdated",
    ],
    "control_connections": [
        "vdevice-name",
        "vdevice-host-name",
        "system-ip",
        "site-id",
        "domain-id",
        "peer-type",
        "protocol",
        "local-color",
        "remote-color",
        "state",
        "private-ip",
        "private-port",
        "public-ip",
        "public-port",
        "lastupdated",
    ],
    "control_connections_history": [
        "vdevice-name",
        "vdevice-host-name",
        "system-ip",
        "site-id",
        "domain-id",
        "peer-type",
        "protocol",
        "local-color",
        "remote-color",
        "state",
        "private-ip",
        "private-port",
        "public-ip",
        "public-port",
        "local_enum-desc",
        "remote_enum-desc",
        "downtime",
        "lastupdated",
    ],
}
REQUIRED = {
    DEVICES: ("system-ip", "deviceId", "host-name", "uuid", "device-type"),
    "interfaces": ("vdevice-name", "vpn-id", "ifname"),
    "wan_interfaces": ("vdevice-name", "interface", "color"),
    "bfd_sessions": (
        "vdevice-name",
        "system-ip",
        "local-color",
        "color",
        "state",
        "proto",
        "site-id",
    ),
    "control_connections": ("vdevice-name", "system-ip", "peer-type", "state"),
    HISTORY: ("vdevice-name", "system-ip", "peer-type", "state"),
}
NUMERIC = {
    "lastupdated",
    "rx-errors",
    "tx-errors",
    "rx-drops",
    "tx-drops",
    "public-port",
    "private-port",
    "num-vsmarts",
    "src-port",
    "dst-port",
    "transitions",
}
MAX_TARGETS = 512
MAX_INVENTORY = 4096
MAX_REQUESTS = 1 + len(INDIVIDUAL) * MAX_TARGETS
MAX_FILE = 16 << 20
MAX_EXPORT = 64 << 20
MAX_TOTAL = 128 << 20
MAX_ROWS = 75000


class ContractError(ValueError):
    """A fixed error code, never raw Manager output."""


def require(test, reason="invalid_manager_response"):
    if not test:
        raise ContractError(reason)


def _ip(raw, *, system=False):
    require(isinstance(raw, str) and "%" not in raw, "invalid_manager_address")
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        raise ContractError("invalid_manager_address") from None
    if system:
        require(
            address.version == 4
            and not (
                address.is_unspecified
                or address.is_multicast
                or address.is_loopback
                or address.is_link_local
                or str(address) == "255.255.255.255"
            ),
            "invalid_system_ip",
        )
    return str(address)


@dataclass(frozen=True)
class Scope:
    manager: str
    port: int
    system_ips: tuple[str, ...]
    tables: tuple[str, ...]

    def record(self):
        return {
            "manager": self.manager,
            "port": self.port,
            "system_ips": list(self.system_ips),
            "tables": list(self.tables),
        }


def parse_scope(data):
    require(
        isinstance(data, dict)
        and set(data) == {"manager", "port", "system_ips", "tables"},
        "invalid_manager_scope",
    )
    manager = validate_host(data["manager"])
    port = data["port"]
    require(type(port) is int and 1 <= port <= 65535, "invalid_manager_port")
    ids = data["system_ips"]
    require(
        isinstance(ids, list) and len(ids) <= MAX_TARGETS, "invalid_system_selection"
    )
    targets = tuple(_ip(number, system=True) for number in ids)
    require(len(set(targets)) == len(targets), "duplicate_system_selection")
    tables = data["tables"]
    require(
        isinstance(tables, list)
        and all(isinstance(k, str) and k in INDIVIDUAL for k in tables)
        and len(set(tables)) == len(tables),
        "invalid_manager_tables",
    )
    require(targets or not tables, "select_system_ips_for_individual_tables")
    return Scope(manager, port, targets, tuple(tables))


def eligible(device, key):
    if device is None:
        return "system_not_observed"
    if device.get("reachability") != "reachable":
        return "manager_reachability_unconfirmed"
    if key == "bfd_sessions" and device["device-type"] != "vedge":
        return "not_an_edge"
    return None


def live_host(scope):
    # Prevent accidental use of a packaged documentation address.
    ip = ipaddress.ip_address(scope.manager)
    blocks = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
    require(
        not any(ip in ipaddress.ip_network(block) for block in blocks),
        "simulation_address",
    )


def path(scope, key, system_ip=None):
    if key == DEVICES and system_ip is None:
        return PATHS[DEVICES]
    require(
        key in scope.tables and key in INDIVIDUAL and system_ip in scope.system_ips,
        "outside_manager_scope",
    )
    return PATHS[key] + "?deviceId=" + _ip(system_ip, system=True)


def file_name(key, system_ip=None):
    if key == DEVICES and system_ip is None:
        return "devices.json"
    require(key in INDIVIDUAL, "invalid_manager_tables")
    return _ip(system_ip, system=True) + "/" + key + ".json"


def proposal(scope):
    checked = parse_scope(scope.record())
    require(scope == checked, "invalid_manager_scope")
    pending = [
        {
            "system_ip": ip,
            "table": key,
            "path": path(scope, key, ip),
            "file": file_name(key, ip),
        }
        for ip in scope.system_ips
        for key in scope.tables
    ]
    return {
        **scope.record(),
        "method": "GET",
        "inventory": path(scope, DEVICES),
        "inventory_file": file_name(DEVICES),
        "conditional": pending,
        "max_requests": 1 + len(pending),
        "note": "The first response may include all visible inventory. Only reviewed IDs with consistent inventory evidence can receive follow-ups. All requests go to the single Manager.",
    }


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out, "duplicate_manager_key")
        out[k] = v
    return out


def _nonfinite(_):
    raise ContractError("invalid_manager_number")


def _private(data, secret, level=0):
    require(level <= 24, "manager_depth_limit")
    if isinstance(data, dict):
        for key, value in data.items():
            require(
                not re.search(
                    r"(?:^|[-_])(?:password|passwd|secret|token|cookie|authorization|api[-_]?key|private[-_]?key|passphrase)(?:$|[-_])",
                    key,
                    re.IGNORECASE,
                ),
                "sensitive_manager_response",
            )
            if secret:
                require(secret not in key, "sensitive_manager_response")
            _private(value, secret, level + 1)
    elif isinstance(data, list):
        for value in data:
            _private(value, secret, level + 1)
    elif isinstance(data, str):
        require(not secret or secret not in data, "sensitive_manager_response")
    elif type(data) is float:
        require(math.isfinite(data), "invalid_manager_number")


def decode(body, secret=None):
    require(isinstance(body, bytes) and body.strip(), "empty_manager_response")
    try:
        data = json.loads(
            body.decode("utf-8-sig"),
            object_pairs_hook=_pairs,
            parse_constant=_nonfinite,
        )
        _private(data, secret)
    except ContractError:
        raise
    except (ValueError, UnicodeError, RecursionError, OverflowError):
        raise ContractError("invalid_manager_json") from None
    require(isinstance(data, dict), "invalid_manager_json")
    return data


def payload(data, key):
    """Only the data list is projected. Validate field metadata when supplied."""
    require(
        isinstance(data, dict) and "data" in data and set(data) <= {"header", "data"},
        "unsupported_manager_envelope",
    )
    rows = data["data"]
    require(isinstance(rows, list) and len(rows) <= MAX_ROWS, "invalid_manager_table")
    header = data.get("header", {})
    require(isinstance(header, dict), "invalid_manager_header")
    if "fields" in header:
        fields = header["fields"]
        require(isinstance(fields, list), "invalid_manager_header")
        names = set()
        aliases = set()
        for field in fields:
            require(
                isinstance(field, dict)
                and isinstance(field.get("property"), str)
                and 0 < len(field["property"]) <= 128,
                "invalid_manager_header",
            )
            name = field["property"]
            alias = re.sub(r"\W", "_", name, flags=re.ASCII)
            require(alias not in aliases, "ambiguous_manager_header")
            aliases.add(alias)
            names.add(name)
        for row in rows:
            require(
                isinstance(row, dict)
                and not ((set(row) & set(PROPERTIES[key])) - names),
                "undeclared_manager_field",
            )
    return rows


def _validate_value(key, field, value):
    if field in NUMERIC or (field in {"site-id", "domain-id"} and key != DEVICES):
        require(type(value) is int and 0 <= value < 2**63, "invalid_manager_number")
        if field.endswith("-port"):
            require(value <= 65535, "invalid_manager_number")
        return
    if field == "speed-mbps" and type(value) in (int, float):
        require(0 <= value < 2**63, "invalid_manager_number")
        return
    require(
        isinstance(value, str)
        and len(value) <= 2048
        and all(c.isprintable() for c in value),
        "invalid_manager_cell",
    )
    if field in REQUIRED[key]:
        require(value and value.strip() == value, "missing_manager_field")
    if field in ("system-ip", "deviceId", "vdevice-name"):
        _ip(value, system=(field != "system-ip" or key == DEVICES))
    if field in ("src-ip", "dst-ip", "private-ip", "public-ip") and value != "-":
        _ip(value)
    if field in ("ip-address", "ipv6-address") and value != "-":
        try:
            require("%" not in value)
            ipaddress.ip_interface(value)
        except ValueError:
            raise ContractError("invalid_manager_address") from None


def project(key, rows, device=None):
    require(
        key in PROPERTIES and isinstance(rows, list) and len(rows) <= MAX_ROWS,
        "invalid_manager_table",
    )
    if key == DEVICES:
        require(0 < len(rows) <= MAX_INVENTORY, "invalid_manager_inventory")
    else:
        require(device is not None, "missing_manager_owner")
    output = []
    seen = set()
    identifiers = set()
    for native in rows:
        require(
            isinstance(native, dict) and all(k in native for k in REQUIRED[key]),
            "missing_manager_field",
        )
        row = {k: native[k] for k in PROPERTIES[key] if k in native}
        for name, value in row.items():
            _validate_value(key, name, value)
        if key == DEVICES:
            require(row["system-ip"] == row["deviceId"], "manager_identity_mismatch")
            require(
                row["system-ip"] not in seen and row["uuid"] not in identifiers,
                "duplicate_manager_identity",
            )
            identifiers.add(row["uuid"])
            seen.add(row["system-ip"])
        else:
            require(
                row["vdevice-name"] == device["system-ip"], "manager_owner_mismatch"
            )
            if "vdevice-host-name" in row:
                require(
                    row["vdevice-host-name"] == device["host-name"],
                    "manager_owner_mismatch",
                )
        output.append(row)
    return output


def export_tables(data):
    """The DevNet converter keeps data arrays keyed by the original system IP."""
    require(isinstance(data,dict) and DEVICES in data,"invalid_manager_export")
    recognized=set(PROPERTIES)|{"_meta","lldp_neighbors","cdp_neighbors","vpn_names"}
    require(not set(data)-recognized,"unsupported_export_table")
    devices=project(DEVICES,data[DEVICES])
    owners={d["system-ip"]:d for d in devices}
    result={DEVICES:devices}
    size=len(devices)
    for key in PROPERTIES:
        if key==DEVICES or key not in data:
            continue
        mapping=data[key]
        require(isinstance(mapping,dict) and set(mapping)<=owners.keys(),"manager_owner_mismatch")
        groups={}
        for address,rows in mapping.items():
            groups[address]=project(key,rows,owners[address])
            size+=len(rows)
            require(size<=MAX_ROWS,"manager_row_limit")
        result[key]=groups
    return result
