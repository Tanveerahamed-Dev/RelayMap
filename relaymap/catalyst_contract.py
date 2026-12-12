"""Verified Catalyst Center 2.3.7.9 GET operations. See docs/catalyst-center.md.

All scope, file, selection, limit and receipt identifiers are RelayMap-local.
"""

import hashlib
import ipaddress
import json
import math
import re
from dataclasses import asdict, dataclass
from urllib.parse import urlencode

from .inventory import _unique, validate_host

PROFILE = "cisco_catalyst_center"
PROVIDER = "catalyst_center"
API_VERSION = "2.3.7.9"
MAX_FILE = 8 << 20
MAX_TOTAL = 64 << 20
MAX_REQUESTS = 512
MAX_TOPOLOGY = 32768
HEADER = "X-Auth-Token"
PATHS = {
    "device_count": "/dna/intent/api/v1/network-device/count",
    "devices": "/dna/intent/api/v1/network-device",
    "interface_count": "/dna/intent/api/v1/interface/count",
    "interfaces": "/dna/intent/api/v1/interface",
    "topology": "/dna/intent/api/v1/topology/physical-topology",
}
FIELDS = {
    "devices": [
        "id",
        "instanceUuid",
        "hostname",
        "managementIpAddress",
        "serialNumber",
        "macAddress",
        "family",
        "series",
        "type",
        "platformId",
        "softwareType",
        "softwareVersion",
        "role",
        "interfaceCount",
        "reachabilityStatus",
        "collectionStatus",
        "managementState",
        "locationName",
        "lastUpdateTime",
        "lastUpdated",
    ],
    "interfaces": [
        "id",
        "deviceId",
        "ifIndex",
        "instanceUuid",
        "portName",
        "name",
        "adminStatus",
        "status",
        "macAddress",
        "interfaceType",
        "ipv4Address",
        "ipv4Mask",
        "mtu",
        "speed",
        "duplex",
        "portMode",
        "vlanId",
        "nativeVlanId",
        "voiceVlan",
        "lastUpdated",
    ],
    "nodes": [
        "id",
        "ip",
        "label",
        "family",
        "deviceType",
        "platformId",
        "nodeType",
        "deviceSeries",
        "softwareVersion",
        "role",
        "connectedDeviceId",
    ],
    "links": [
        "id",
        "source",
        "target",
        "startPortID",
        "endPortID",
        "startPortName",
        "endPortName",
        "startPortIpv4Address",
        "endPortIpv4Address",
        "startPortSpeed",
        "endPortSpeed",
        "linkStatus",
        "tag",
    ],
}
COUNT_KEYS = {"devices": "device_count", "interfaces": "interface_count"}
ERRORS = {
    "invalid_json",
    "invalid_envelope",
    "sensitive_response",
    "invalid_row",
    "invalid_response",
    "invalid_column",
    "invalid_id",
    "invalid_count",
    "response_limit",
    "unsupported_pagination",
    "invalid_number",
    "invalid_topology",
    "invalid_depth",
    "invalid_record_count",
}


class Refusal(ValueError):
    pass


def require(ok, code="invalid_response"):
    if not ok:
        raise Refusal(code)


@dataclass(frozen=True)
class Scope:
    controller: str
    port: int
    page_size: int
    max_devices: int
    max_interfaces: int
    topology: bool

    def record(self):
        return asdict(self)

    def maximum(self):
        return (
            2
            + math.ceil(self.max_devices / self.page_size)
            + (
                2 + math.ceil(self.max_interfaces / self.page_size)
                if self.max_interfaces
                else 0
            )
            + int(self.topology)
        )


def parse_scope(value):
    if (
        not isinstance(value, dict)
        or "controller" not in value
        or set(value)
        - {
            "controller",
            "port",
            "page_size",
            "max_devices",
            "max_interfaces",
            "topology",
        }
    ):
        raise ValueError("invalid Catalyst Center scope")
    settings = Scope(
        validate_host(value["controller"]),
        value.get("port", 443),
        value.get("page_size", 100),
        value.get("max_devices", 500),
        value.get("max_interfaces", 0),
        value.get("topology", False),
    )
    if (
        any(
            type(n) is not int or not low <= n <= high
            for n, low, high in (
                (settings.port, 1, 65535),
                (settings.page_size, 1, 500),
                (settings.max_devices, 1, 4096),
                (settings.max_interfaces, 0, 32768),
            )
        )
        or type(settings.topology) is not bool
    ):
        raise ValueError("invalid Catalyst Center bounds")
    if settings.maximum() > MAX_REQUESTS:
        raise ValueError("more than 512 possible requests, adjust limits or page size")
    return settings


def live_host(scope):
    addr = ipaddress.ip_address(scope.controller)
    if any(
        addr in ipaddress.ip_network(n)
        for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
    ):
        raise ValueError("simulation_address")


@dataclass(frozen=True)
class Request:
    key: str
    step: str
    offset: int | None = None
    limit: int | None = None

    def __post_init__(self):
        require(isinstance(self.key, str) and self.key in PATHS)
        if self.key in COUNT_KEYS:
            require(
                self.step == "page"
                and type(self.offset) is int
                and 1 <= self.offset <= 32768
                and type(self.limit) is int
                and 1 <= self.limit <= 500
            )
        else:
            require(
                self.offset is None
                and self.limit is None
                and (
                    self.step == "snapshot"
                    if self.key == "topology"
                    else self.step in ("before", "after")
                )
            )

    def path(self):
        path = PATHS[self.key]
        if self.key in COUNT_KEYS:
            return path + "?" + urlencode({"offset": self.offset, "limit": self.limit})
        return path

    def filename(self):
        suffix = str(self.offset) if self.offset is not None else self.step
        return self.key + ("-" + suffix if self.key != "topology" else "") + ".json"

    def record(self):
        return {**asdict(self), "path": self.path(), "file": self.filename()}


def plan(scope):
    scope = parse_scope(scope.record())
    groups = []
    for table, cap in (
        ("devices", scope.max_devices),
        ("interfaces", scope.max_interfaces),
    ):
        if not cap:
            continue
        groups.append(
            {
                "table": table,
                "maximum": cap,
                "initial_count": Request(COUNT_KEYS[table], "before").record(),
                "page_path": PATHS[table],
                "query_parameters": ["offset", "limit"],
                "first_offset": 1,
                "page_limit": scope.page_size,
                "maximum_pages": math.ceil(cap / scope.page_size),
                "final_count": Request(COUNT_KEYS[table], "after").record(),
            }
        )
    data = {
        "controller_version": API_VERSION,
        "scope": scope.record(),
        "method": "GET",
        "groups": groups,
        "topology": Request("topology", "snapshot").record()
        if scope.topology
        else None,
        "max_requests": scope.maximum(),
        "max_bytes": MAX_TOTAL,
        "projected": {table: list(columns) for table, columns in FIELDS.items()},
    }
    raw = json.dumps(
        data, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()
    return {**data, "plan_sha256": hashlib.sha256(raw).hexdigest()}


_SECRET = re.compile(
    r"password|passwd|secret|token|cookie|authorization|api[-_]?key|private[-_]?key|passphrase",
    re.IGNORECASE,
)


def _check(data, secret, level=0):
    require(level <= 20, "invalid_depth")
    if isinstance(data, dict):
        for k, v in data.items():
            require(
                not _SECRET.search(k) and (not secret or secret not in k),
                "sensitive_response",
            )
            _check(v, secret, level + 1)
    elif isinstance(data, list):
        for v in data:
            _check(v, secret, level + 1)
    elif isinstance(data, str):
        require(not secret or secret not in data, "sensitive_response")
    elif type(data) is float:
        require(math.isfinite(data), "invalid_number")


def _id(value):
    # Untrusted identifiers are lookup keys only. None are ever joined to a URL.
    return (
        isinstance(value, str)
        and value == value.strip()
        and 1 <= len(value) <= 192
        and value.isprintable()
    )


def _rows(group, data, limit):
    require(isinstance(data, list) and len(data) <= limit, "invalid_record_count")
    result = []
    for row in data:
        require(isinstance(row, dict), "invalid_row")
        require(_id(row.get("id")), "invalid_id")
        fields = {}
        for key in FIELDS[group]:
            if key not in row:
                continue
            raw = row[key]
            if raw is not None:
                if group == "devices" and key == "lastUpdateTime":
                    require(
                        type(raw) in (int, float) and -(2**53) < raw < 2**53,
                        "invalid_column",
                    )
                else:
                    require(
                        isinstance(raw, str) and len(raw) <= 1024 and raw.isprintable(),
                        "invalid_column",
                    )
            fields[key] = raw
        result.append(fields)
    return result


def project(key, body, secret=None):
    require(isinstance(body, bytes) and 1 <= len(body) <= MAX_FILE, "response_limit")
    try:
        wrapper = json.loads(body.decode("utf-8-sig"), object_pairs_hook=_unique)
    except (ValueError, UnicodeError, OverflowError, RecursionError):
        raise Refusal("invalid_json") from None
    _check(wrapper, secret)
    require(
        isinstance(wrapper, dict)
        and "response" in wrapper
        and set(wrapper) <= {"response", "version"},
        "invalid_envelope",
    )
    if "version" in wrapper:
        require(_id(wrapper["version"]), "invalid_envelope")
    response = wrapper["response"]
    if key in COUNT_KEYS.values():
        require(type(response) is int and 0 <= response <= 2**31 - 1, "invalid_count")
        return response
    if key in COUNT_KEYS:
        return _rows(key, response, 500)
    require(
        key == "topology"
        and isinstance(response, dict)
        and {"nodes", "links"} <= response.keys()
        and response.keys() <= {"id", "nodes", "links"},
        "invalid_topology",
    )
    if "id" in response:
        require(_id(response["id"]), "invalid_topology")
    nodes = _rows("nodes", response["nodes"], MAX_TOPOLOGY)
    links = _rows("links", response["links"], MAX_TOPOLOGY)
    return {
        **({"id": response["id"]} if "id" in response else {}),
        "nodes": nodes,
        "links": links,
    }


class Cursor:
    """Drive both acquisition and replay. No response may supply a URL."""

    def __init__(self, scope):
        self.scope = parse_scope(scope.record())
        self.pending = Request("device_count", "before")
        self.halt = None
        self.stats = {
            key: {"before": None, "after": None, "seen": 0, "stable": False, "pages": 0}
            for key in ("devices", "interfaces")
            if key == "devices" or scope.max_interfaces
        }
        self.ids = set()
        self.topology_seen = False

    def stop(self, reason):
        self.pending = None
        self.halt = reason

    def consume(self, action, value):
        require(action == self.pending and self.pending is not None)
        self.pending = None
        if action.key == "topology":
            for key in ("nodes", "links"):
                if len({row["id"] for row in value[key]}) != len(value[key]):
                    return self.stop("duplicate_topology_id")
            self.topology_seen = True
            return
        key = "devices" if action.key in ("device_count", "devices") else "interfaces"
        stats = self.stats[key]
        cap = self.scope.max_devices if key == "devices" else self.scope.max_interfaces
        if action.step == "before":
            stats["before"] = value
            if value > cap:
                return self.stop("count_exceeds_scope")
        elif action.step == "after":
            stats["after"] = value
            if stats["before"] != value or stats["seen"] != value:
                return self.stop(
                    "inventory_count_changed"
                    if key == "devices"
                    else "interface_count_changed"
                )
            stats["stable"] = True
            self.ids.clear()
            if key == "devices" and value == 0:
                return self.stop("no_inventory")
            if key == "devices" and self.scope.max_interfaces:
                self.pending = Request("interface_count", "before")
            elif self.scope.topology:
                self.pending = Request("topology", "snapshot")
            return
        else:
            stats["pages"] += 1
            if len(value) != action.limit:
                return self.stop("unexpected_page_length")
            ids = {r["id"] for r in value}
            if len(ids) != len(value) or self.ids.intersection(ids):
                return self.stop("duplicate_page_id")
            self.ids.update(ids)
            stats["seen"] += len(ids)
        remaining = stats["before"] - stats["seen"]
        if remaining:
            self.pending = Request(
                key, "page", stats["seen"] + 1, min(remaining, self.scope.page_size)
            )
        else:
            self.pending = Request(COUNT_KEYS[key], "after")
