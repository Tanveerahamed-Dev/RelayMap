"""Validate operator questions about saved evidence, never collection input.

Question selectors are literal labels and addresses, not paths or shell/CLI terms.
Presence in a particular snapshot is the review runner's separate check.
"""

from ipaddress import IPv4Address
import re


_ID = re.compile(r"[a-z][a-z0-9_-]{0,39}", re.ASCII)
# Match the inventory name contract, including Windows reserved basenames.
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", re.ASCII)
_RESERVED = re.compile(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?", re.ASCII | re.IGNORECASE)
# Read-only labels, not the narrower grammar for generating a device command.
_SCOPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", re.ASCII)
_BROADCAST = IPv4Address("255.255.255.255")
_TABLES = ("interfaces", "addresses", "components", "peers")
_MAX_QUESTIONS = 24


def _require(test, message):
    if not test:
        raise ValueError(message)


def _literal(value, pattern, message):
    _require(isinstance(value, str) and pattern.fullmatch(value), message)
    return value


def _device(value):
    message = "invalid review device name"
    _literal(value, _NAME, message)
    _require(not value.endswith(".") and not _RESERVED.fullmatch(value), message)
    return value


def _integer(value, low, high, message):
    _require(type(value) is int and low <= value <= high, message)
    return value


def _boolean(value):
    _require(type(value) is bool, "review one_sided must be boolean")
    return value


def _table(value):
    _require(isinstance(value, str) and value in _TABLES, "unsupported review facts table")
    return value


def _ip(value, *, endpoint=False):
    _require(isinstance(value, str) and len(value) <= 15, "invalid review IPv4 address")
    try:
        ip = IPv4Address(value)
    except ValueError:
        raise ValueError("invalid review IPv4 address") from None
    _require(not (ip.is_unspecified or ip.is_multicast or ip == _BROADCAST),
             "invalid review unicast IPv4 address")
    if endpoint:
        _require(not (ip.is_loopback or ip.is_reserved), "invalid review endpoint IPv4 address")
    return str(ip)


def _endpoint_ip(value):
    return _ip(value, endpoint=True)


def _vrf(value):
    if isinstance(value, str) and value == "@unnamed":
        return value
    return _literal(value, _SCOPE, "invalid review routing scope")


def _vendor_endpoint_ip(value):
    from .vendor_endpoint_review import _endpoint_address
    return _endpoint_address(value)


def _port_channel_labels(value):
    _require(type(value) is bool, "review allow_port_channel_labels must be boolean")
    return value


def _endpoint_context(value):
    from .vendor_endpoint_review import endpoint_context
    return endpoint_context(value)


def _vlan(value):
    return _integer(value, 1, 4094, "review VLAN must be an integer from 1 to 4094")


def _hops(value):
    return _integer(value, 1, 64, "review max_hops must be an integer from 1 to 64")


def _chain_hops(value):
    return _integer(value, 1, 16, "review VLAN chain max_hops must be an integer from 1 to 16")


def _acl_interface(value):
    from .ios_acl_reference_audit import _DIRECTIONAL, _INTERFACE
    _literal(value, _INTERFACE, "invalid exact IOS interface name")
    _require(not _DIRECTIONAL.search(value), "invalid exact IOS interface name")
    return value


def _review_acl(value):
    from .ios_acl_reference_audit import _NAMED
    _literal(value, _NAMED, "invalid exact ACL label")
    _require(value.casefold() not in {"not", "set"}, "invalid exact ACL label")
    return value


def _direction(value):
    _require(isinstance(value, str) and value in {"inbound", "outgoing"}, "invalid ACL direction")
    return value


def _port_status_label(value):
    return _literal(value, re.compile(r"[A-Za-z0-9][A-Za-z0-9/-]{0,63}", re.ASCII), "invalid literal port label")


def _stp_dataset(value):
    if value == "stp":
        return value
    _literal(value, re.compile(r"stp\.[1-9][0-9]{0,3}", re.ASCII), "invalid exact STP dataset")
    _vlan(int(value[4:]))
    return value


def _bundle_label(value):
    return _literal(value, re.compile(r"Po[1-9][0-9]{0,5}", re.ASCII), "invalid literal Po label")


def _offset(value):
    return _integer(value, 0, 2**31 - 1, "review offset must be an integer from 0 to 2147483647")


def _limit(value):
    return _integer(value, 1, 256, "review limit must be an integer from 1 to 256")


def _feature_goal(value):
    _require(isinstance(value, str) and value in {"endpoint", "ipv4-rib"}, "invalid feature plan goal")
    return value


def _optional_vrf(value):
    if value is None:
        return None
    from .scopes import name_of
    scope = _vrf(value)
    if scope == "@unnamed" or scope.casefold() in {"default", "global"}:
        return scope
    return name_of("routes." + scope)


def _selections(value):
    _require(type(value) is dict and 1 <= len(value) <= 64, "review needs 1 to 64 explicit FIB selections")
    output = {}
    for device, dataset in value.items():
        name = _device(device)
        _require(isinstance(dataset, str) and dataset in {"fib", "cef_detail"}, "invalid review FIB selection")
        output[name] = dataset
    return output


def _command_receipt(item, ident):
    required = {"id", "kind", "device", "dataset"}
    _require(required <= item.keys() <= required | {"native_row"},
             "invalid review command receipt fields")
    device, dataset, native_row = _device(item["device"]), item["dataset"], item.get("native_row")
    # Share the standalone exact key and ordinal grammar. This does not look
    # up a catalog entry, select a command or open a saved snapshot.
    from .saved_command_receipt import _selection
    _selection(device, dataset, native_row)
    return {"id": ident, "kind": "command_receipt", "device": device,
            "dataset": dataset, "native_row": native_row}


# View-only selectors and defaults. Unknown fields are refused for every kind.
_REQUIRED = {
    "facts": {"device": _device, "table": _table},
    "endpoint": {"device": _device, "address": _endpoint_ip, "vlan": _vlan},
    "vendor_endpoint": {"device": _device, "address": _vendor_endpoint_ip, "vlan": _vlan, "vrf": _endpoint_context},
    "adjacency": {"source": _device, "target": _device},
    "lldp_pair": {"source": _device, "target": _device},
    "cdp_pair": {"source": _device, "target": _device},
    "vlan_chain": {"source": _device, "target": _device, "vlan": _vlan},
    "acl_reference": {"device": _device, "interface": _acl_interface, "direction": _direction, "acl": _review_acl},
    "bundle_members": {"device": _device, "bundle": _bundle_label},
    "port_status": {"device": _device, "port": _port_status_label},
    "port_vlan": {"device": _device, "port": _port_status_label, "switchport": _port_status_label,
                  "vlan": _vlan, "dataset": _stp_dataset},
    "port_vlan_compare": {"device": _device, "port": _port_status_label, "switchport": _port_status_label,
                          "vlan": _vlan, "dataset": _stp_dataset},
    "rib": {"device": _device, "destination": _ip, "vrf": _vrf},
    "rib_pair": {
        "source_device": _device, "source_ip": _ip, "source_vrf": _vrf,
        "destination_device": _device, "destination_ip": _ip, "destination_vrf": _vrf,
    },
    "fib_path": {"source": _device, "destination": _ip, "vrf": _vrf, "selections": _selections},
    "feature_plan": {"device": _device, "goal": _feature_goal},
    "changes": {},
}
_OPTIONAL = {
    "facts": {"offset": (_offset, 0), "limit": (_limit, 64)},
    "adjacency": {"one_sided": (_boolean, False)},
    "vlan_chain": {"max_hops": (_chain_hops, 16)},
    "rib": {"max_hops": (_hops, 16)},
    "rib_pair": {"max_hops": (_hops, 16)},
    "fib_path": {"max_hops": (_hops, 16)},
    "feature_plan": {"vrf": (_optional_vrf, None)},
    "vendor_endpoint": {"allow_port_channel_labels": (_port_channel_labels, False)},
}


def validate_review_request(value) -> dict:
    """Return a fresh normalized v1 request, with order and label case unchanged."""
    _require(type(value) is dict and value.keys() == {"schema", "questions"}, "invalid review request fields")
    _require(type(value["schema"]) is int and value["schema"] == 1, "unsupported review request schema")
    questions = value["questions"]
    _require(type(questions) is list and 1 <= len(questions) <= _MAX_QUESTIONS,
             "review needs 1 to 24 questions")
    seen, normalized = set(), []
    for item in questions:
        _require(type(item) is dict and {"id", "kind"} <= item.keys(), "invalid review question fields")
        ident = _literal(item["id"], _ID, "invalid review question id")
        _require(ident not in seen, "duplicate review question id")
        seen.add(ident)
        kind = item["kind"]
        if kind == "command_receipt":
            normalized.append(_command_receipt(item, ident))
            continue
        _require(isinstance(kind, str) and kind in _REQUIRED, "unsupported review question kind")
        required, optional = _REQUIRED[kind], _OPTIONAL.get(kind, {})
        _require(required.keys() <= item.keys() <= {"id", "kind", *required, *optional},
                 "invalid review question fields")
        question = {
            "id": ident, "kind": kind,
            **{key: check(item[key]) for key, check in required.items()},
            **{key: check(item.get(key, default)) for key, (check, default) in optional.items()},
        }
        # Preserve the serialized shape of earlier vendor questions unless
        # the reviewer explicitly authored the new opt-in control.
        if kind == "vendor_endpoint" and "allow_port_channel_labels" not in item:
            question.pop("allow_port_channel_labels", None)
        if kind == "rib_pair":
            source = tuple(question[f"source_{field}"] for field in ("device", "ip", "vrf"))
            target = tuple(question[f"destination_{field}"] for field in ("device", "ip", "vrf"))
            _require(source != target, "review routing endpoints must be distinct")
        if kind == "feature_plan" and question["goal"] == "endpoint":
            _require(question["vrf"] is None, "endpoint feature questions do not accept a routing scope")
        if kind in {"port_vlan", "port_vlan_compare"} and question["dataset"] != "stp":
            _require(question["dataset"] == f"stp.{question['vlan']}", "STP dataset must match the selected VLAN")
        normalized.append(question)
    return {"schema": 1, "questions": normalized}
