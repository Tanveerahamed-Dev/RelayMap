"""Cisco APIC data projection. Selection keys and receipt metadata belong to RelayMap.

Each accepted class and property has public source evidence in docs/apic.md.
No generic URL, query, request body, login operation or executable input.
"""

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass

from .inventory import _unique, validate_host

PROFILE = "cisco_apic"
PROVIDER = "apic"
EXPORT = "apic_export"
FILES = "apic_files"
LIVE = "apic_https"
DEMO = "7c56a65ad342747881ae63ca071fbcf224dec9268c8c5d12d854fd98ab559927"
DEMO_PROJECTION = "ac693136a5342d94f22e9df6927314d526b3de078703eb00834c6d1e4619104f"
NODES = "fabricNode"
DATASETS = {
    "devices": NODES,
    "systems": "topSystem",
    "membership": "fabricNodeIdentP",
    "lldp": "lldpAdjEp",
}
SESSION_NAME = "APIC-cookie"
CAPTURE_LIMIT = 12 << 20
TOTAL_LIMIT = 64 << 20
MAX_ROWS = 60000
MAX_NODES = 4096
MAX_DEPTH = 9
CONTRACT = 1
SCHEMA = 7
ROOTS = [
    "fabricNode",
    "fabricNodeIdentP",
    "topSystem",
    "lldpAdjEp",
    "fabricExplicitGEp",
    "fabricNodePEp",
    "vpcDom",
    "fvTenant",
    "fvCEp",
    "fvIp",
    "fvRsCEpToPathEp",
]
# Public DevNet class reads use this exact prefix. Tenant inventory is the
# separate plain request from Cisco's pinned Postman collection.
PATHS = {name: "/api/class/" + name + ".json" for name in ROOTS if name != "fvTenant"}
PATHS["fvTenant"] = "/api/node/class/fvTenant.json"
FIELDS = {
    "fabricNode": ["dn", "id", "name", "role", "model", "serial"],
    "fabricNodeIdentP": ["dn", "nodeId", "name", "role", "serial"],
    "topSystem": ["dn", "name", "role", "podId", "version", "oobMgmtAddr", "address"],
    "lldpAdjEp": ["dn", "sysName", "portDesc"],
    "fabricExplicitGEp": ["dn", "name"],
    "fabricNodePEp": ["dn", "id"],
    "vpcDom": ["dn", "id"],
    "fvTenant": ["dn", "name"],
    "fvCtx": ["rn", "name"],
    "fvBD": ["rn", "name"],
    "fvRsCtx": ["rn", "tnFvCtxName"],
    "fvSubnet": ["rn", "ip", "scope"],
    "fvAp": ["rn", "name"],
    "fvAEPg": ["rn", "name"],
    "fvRsBd": ["rn", "tnFvBDName"],
    "fvRsCons": ["rn", "tnVzBrCPName"],
    "fvRsPathAtt": ["rn", "tDn", "encap"],
    "fvRsProv": ["rn", "tnVzBrCPName"],
    "vzFilter": ["rn", "name"],
    "vzEntry": ["rn", "name", "etherType", "prot", "dFromPort", "dToPort"],
    "vzBrCP": ["rn", "name", "scope"],
    "vzSubj": ["rn", "name"],
    "vzRsSubjFiltAtt": ["rn", "tnVzFilterName"],
    "l3extOut": ["rn", "name"],
    "l3extRsEctx": ["rn", "tnFvCtxName"],
    "l3extLNodeP": ["rn", "name"],
    "l3extRsNodeL3OutAtt": ["rn", "tDn", "rtrId"],
    "fvCEp": ["dn", "mac", "encap"],
    "fvIp": ["dn", "addr"],
    "fvRsCEpToPathEp": ["dn", "tDn"],
}
PARENT = {
    "fvCtx": "fvTenant",
    "fvBD": "fvTenant",
    "fvRsCtx": "fvBD",
    "fvSubnet": "fvBD",
    "fvAp": "fvTenant",
    "fvAEPg": "fvAp",
    "fvRsBd": "fvAEPg",
    "fvRsCons": "fvAEPg",
    "fvRsPathAtt": "fvAEPg",
    "fvRsProv": "fvAEPg",
    "vzFilter": "fvTenant",
    "vzEntry": "vzFilter",
    "vzBrCP": "fvTenant",
    "vzSubj": "vzBrCP",
    "vzRsSubjFiltAtt": "vzSubj",
    "l3extOut": "fvTenant",
    "l3extRsEctx": "l3extOut",
    "l3extLNodeP": "l3extOut",
    "l3extRsNodeL3OutAtt": "l3extLNodeP",
}
ERRORS = {
    "invalid_json",
    "unsupported_envelope",
    "sensitive_response",
    "invalid_count",
    "count_mismatch",
    "object_limit",
    "invalid_class",
    "invalid_attributes",
    "invalid_object",
    "unsupported_hierarchy",
    "controller_error",
    "empty_node_inventory",
    "unexpected_class",
    "duplicate_position",
    "invalid_position",
    "memory_limit",
}


class Refusal(ValueError):
    pass


def require(good, reason="invalid_object"):
    if not good:
        raise Refusal(reason)


@dataclass(frozen=True, slots=True)
class Scope:
    controller: str
    port: int
    classes: tuple[str, ...]

    def record(self):
        return {
            "controller": self.controller,
            "port": self.port,
            "classes": list(self.classes),
        }


def parse_scope(value):
    if not isinstance(value, dict) or set(value) != {"controller", "port", "classes"}:
        raise ValueError(
            "choose exactly one APIC controller, port and reviewed object classes"
        )
    host = validate_host(value["controller"])
    port, choices = value["port"], value["classes"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid controller port")
    if (
        not isinstance(choices, list)
        or not choices
        or choices[0] != NODES
        or not all(isinstance(v, str) and v in PATHS for v in choices)
        or len(set(choices)) != len(choices)
    ):
        raise ValueError(
            "start with fabricNode and select distinct supported APIC classes"
        )
    for dependent, required in (
        ("fvIp", "fvCEp"),
        ("fvRsCEpToPathEp", "fvCEp"),
        ("fabricNodePEp", "fabricExplicitGEp"),
    ):
        if dependent in choices and required not in choices[: choices.index(dependent)]:
            raise ValueError(f"select {required} before {dependent}")
    return Scope(host, port, tuple(choices))


def live_host(scope):
    address = ipaddress.ip_address(scope.controller)
    if any(
        address in ipaddress.ip_network(block)
        for block in (
            "192.0.2.0/24",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "2001:db8::/32",
        )
    ):
        raise ValueError("the example APIC address is for local files only")


def review(scope):
    scope = parse_scope(scope.record())
    data = {
        "provider": PROVIDER,
        "scope": scope.record(),
        "method": "GET",
        "requests": [
            {
                "ordinal": n,
                "class": key,
                "path": PATHS[key],
                "file": key + ".json",
                "properties": list(FIELDS[key]),
            }
            for n, key in enumerate(scope.classes, 1)
        ],
        "max_requests": len(scope.classes),
        "scope_note": "One controller. Selected classes can include all visible tenants, devices or endpoints. No automatic paging or fallback.",
    }
    digest = hashlib.sha256(
        json.dumps(
            data, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
    ).hexdigest()
    return {**data, "plan_sha256": digest}


def _invalid(_):
    raise Refusal("invalid_json")


def _string(v, empty=True):
    return (
        type(v) is str
        and len(v) <= 1024
        and v.isprintable()
        and (empty or (v.strip() == v and bool(v)))
    )


def _decoded(raw, secret):
    try:
        require(
            isinstance(raw, bytes) and 1 <= len(raw) <= CAPTURE_LIMIT, "memory_limit"
        )
        if secret:
            require(secret.encode("ascii") not in raw, "sensitive_response")
        return json.loads(
            raw.decode("utf-8-sig"), object_pairs_hook=_unique, parse_constant=_invalid
        )
    except Refusal:
        raise
    except (TypeError, ValueError, RecursionError, ArithmeticError):
        raise Refusal("invalid_json") from None


def _attributes(key, fields):
    require(
        isinstance(fields, dict)
        and fields.keys() <= set(FIELDS[key])
        and all(_string(v) for v in fields.values()),
        "invalid_attributes",
    )
    required = "rn" if key in PARENT else "dn"
    require(_string(fields.get(required), False), "invalid_attributes")
    if key == NODES:
        require(
            all(_string(fields.get(k), False) for k in ("id", "name", "role")),
            "invalid_attributes",
        )


def project(raw, requested=None, *, secret=None):
    """Keep the selected attributes and one-based original positions, never unselected values."""
    body = _decoded(raw, secret)
    is_export = requested is None
    require(is_export or requested in PATHS, "invalid_class")
    sample = is_export and hashlib.sha256(raw).hexdigest() == DEMO
    require(
        isinstance(body, dict)
        and set(body)
        == (
            {"imdata", "totalCount", "_comment"} if sample else {"imdata", "totalCount"}
        ),
        "unsupported_envelope",
    )
    records = body["imdata"]
    require(isinstance(records, list) and len(records) <= MAX_ROWS, "object_limit")
    if any(isinstance(v, dict) and "error" in v for v in records):
        raise Refusal("controller_error")
    count = body["totalCount"]
    if sample:
        require(count == "synthetic-sample", "invalid_count")
    else:
        require(
            type(count) is str and re.fullmatch(r"(?:0|[1-9][0-9]{0,9})", count),
            "invalid_count",
        )
        require(int(count) == len(records), "count_mismatch")
    items = []
    omitted = 0

    def visit(obj, position, parent):
        nonlocal omitted
        require(len(position) <= MAX_DEPTH and isinstance(obj, dict) and len(obj) == 1)
        key, value = next(iter(obj.items()))
        if key == "error":
            raise Refusal("controller_error")
        if not is_export and key != requested:
            raise Refusal("unexpected_class")
        if key not in FIELDS:
            omitted += 1
            return
        require(PARENT.get(key) == parent, "unsupported_hierarchy")
        require(
            isinstance(value, dict)
            and "attributes" in value
            and value.keys() <= {"attributes", "children"}
        )
        native = value["attributes"]
        require(isinstance(native, dict), "invalid_attributes")
        fields = {k: native[k] for k in FIELDS[key] if k in native}
        if secret:
            require(
                all(not isinstance(v, str) or secret not in v for v in fields.values()),
                "sensitive_response",
            )
        _attributes(key, fields)
        require(len(items) < MAX_ROWS, "object_limit")
        items.append({"kind": key, "position": position, "fields": fields})
        children = value.get("children", [])
        require(
            isinstance(children, list) and (is_export or not children),
            "unsupported_hierarchy",
        )
        for i, child in enumerate(children, 1):
            visit(child, [*position, i], key)

    for i, obj in enumerate(records, 1):
        visit(obj, [i], None)
    data = {
        "items": items,
        "input_count": len(records),
        "omitted": omitted,
        "sample": sample,
    }
    validate_projection(data, requested)
    return data


def validate_projection(data, requested):
    require(
        isinstance(data, dict)
        and set(data) == {"items", "input_count", "omitted", "sample"}
    )
    items = data["items"]
    require(
        type(data["input_count"]) is int and 0 <= data["input_count"] <= MAX_ROWS,
        "invalid_count",
    )
    require(
        type(data["omitted"]) is int and 0 <= data["omitted"] <= CAPTURE_LIMIT,
        "invalid_count",
    )
    require(
        type(data["sample"]) is bool
        and (requested is None or not data["sample"] and data["omitted"] == 0)
    )
    require(isinstance(items, list) and len(items) <= MAX_ROWS, "object_limit")
    positions = {}
    roots = nodes = missing = 0
    last = ()
    next_positions = {}
    for item in items:
        require(isinstance(item, dict) and set(item) == {"position", "kind", "fields"})
        pos = item["position"]
        require(
            isinstance(pos, list)
            and 1 <= len(pos) <= MAX_DEPTH
            and all(type(n) is int and 1 <= n <= CAPTURE_LIMIT for n in pos),
            "invalid_position",
        )
        coord = tuple(pos)
        require(coord > last and coord[0] <= data["input_count"], "invalid_position")
        last = coord
        parent = coord[:-1]
        if parent:
            require(parent in positions, "invalid_position")
        key = item["kind"]
        require(isinstance(key, str) and key in FIELDS, "invalid_class")
        require(PARENT.get(key) == positions.get(parent), "unsupported_hierarchy")
        if requested is not None:
            require(key == requested and not parent, "unexpected_class")
        _attributes(key, item["fields"])
        positions[coord] = key
        missing += coord[-1] - next_positions.get(parent, 1)
        next_positions[parent] = coord[-1] + 1
        roots += not parent
        nodes += key == NODES
    missing += data["input_count"] - next_positions.get((), 1) + 1
    require(
        0 <= missing <= data["omitted"]
        and (data["omitted"] > 0 or roots == data["input_count"]),
        "count_mismatch",
    )
    require(nodes <= MAX_NODES, "object_limit")
    if requested in (NODES, None):
        require(nodes > 0, "empty_node_inventory")
    return data
