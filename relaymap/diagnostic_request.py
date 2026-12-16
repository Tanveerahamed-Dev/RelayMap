"""Closed question shape for one explicitly pinned local IPv4 diagnostic."""

import ipaddress
import re

from .inventory import decode_json
from .ipv4_acl_evidence import _reviewed_flow, _reviewed_sequences, _unicast_literal
from .stp_port_review import stp_query


MAX_DIAGNOSTIC_REQUEST = 64 << 10
_DEVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", re.ASCII)
_VRF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", re.ASCII)
_ACL = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}", re.ASCII)
_FLOW = {"source", "destination", "protocol", "source_port", "destination_port"}
_OPTIONAL = {"max_hops", "forward_fib", "adjacency", "port", "acl"}


def _exact(value, keys, reason):
    if type(value) is not dict or set(value) != keys:
        raise ValueError(reason)


def _device(value):
    if not isinstance(value, str) or not _DEVICE.fullmatch(value) or value.endswith("."):
        raise ValueError("select an exact saved inventory device name")
    return value


def _end(value):
    _exact(value, {"device", "ip", "vrf"}, "each reviewed anchor needs a device, IPv4 and explicit VRF")
    label = value["vrf"]
    if not isinstance(label, str) or not (label == "@unnamed" or _VRF.fullmatch(label)):
        raise ValueError("select one explicit literal routing scope or @unnamed")
    return {"device": _device(value["device"]), "ip": str(ipaddress.IPv4Address(_unicast_literal(value["ip"]))),
            "vrf": label}


def model_flow(flow):
    """Only routing anchors enter route readers; ports enter the ACL model."""
    return {"source": flow["source"]["ip"], "destination": flow["destination"]["ip"],
            **{k: flow[k] for k in ("protocol", "source_port", "destination_port")}}


def _selected_fib(value):
    if value is None:
        return None
    if type(value) is not dict or not 1 <= len(value) <= 16:
        raise ValueError("select up to 16 explicit forwarding datasets")
    selections = {_device(device): dataset for device, dataset in value.items()}
    if any(not isinstance(d, str) or d not in {"fib", "cef_detail"} for d in selections.values()):
        raise ValueError("select one exact fib or cef_detail dataset per chosen device")
    return selections


def validate_diagnostic_request(value):
    required = {"schema", "flow"}
    if type(value) is not dict or not required <= value.keys():
        raise ValueError("invalid diagnostic request fields")
    schema = value["schema"]
    if type(schema) is not int or schema not in (1, 2):
        raise ValueError("unsupported diagnostic request schema")
    if schema == 2:
        required.add("return_fib")  # Explicit null means not selected.
    if not required <= value.keys() <= required | _OPTIONAL:
        raise ValueError("invalid diagnostic request fields")
    flow = value["flow"]
    _exact(flow, _FLOW, "select the full declared IPv4 flow")
    if not isinstance(flow["protocol"], str):
        raise ValueError("flow protocol must be tcp, udp or icmp")
    canonical = {**flow, "source": _end(flow["source"]), "destination": _end(flow["destination"])}
    if canonical["source"] == canonical["destination"]:
        raise ValueError("diagnostic source and destination anchors must be distinct")
    _reviewed_flow(model_flow(canonical))
    stop = value.get("max_hops", 16)
    if type(stop) is not int or not 1 <= stop <= 16:
        raise ValueError("diagnostic hop limit must be 1 to 16")

    selections = _selected_fib(value.get("forward_fib"))
    return_choices = _selected_fib(value["return_fib"]) if schema == 2 else None

    edge = value.get("adjacency")
    if edge is not None:
        _exact(edge, {"source", "target"}, "select one exact directed LLDP edge")
        edge = {end: _device(edge[end]) for end in ("source", "target")}
        if edge["source"] == edge["target"]:
            raise ValueError("select different saved LLDP edge endpoints")

    port = value.get("port")
    if port is not None:
        _exact(port, {"device", "port", "switchport", "vlan", "dataset"}, "invalid selected local port fields")
        stp_query(port["port"], port["vlan"], port["dataset"])
        stp_query(port["switchport"], port["vlan"], port["dataset"])
        port = {**port, "device": _device(port["device"])}

    acl = value.get("acl")
    if acl is not None:
        _exact(acl, {"name", "sequences"}, "choose one named ACL and independently reviewed sequences")
        if not isinstance(acl["name"], str) or not _ACL.fullmatch(acl["name"]):
            raise ValueError("choose a literal named IPv4 ACL label")
        sequences = _reviewed_sequences(acl["sequences"])
        if not sequences:
            raise ValueError("select a nonempty ordered ACL sequence set")
        acl = {"name": acl["name"], "sequences": sequences}

    reviewed = {"schema": schema, "flow": canonical, "max_hops": stop, "forward_fib": selections,
                "adjacency": edge, "port": port, "acl": acl}
    if schema == 2:
        reviewed["return_fib"] = return_choices
    return reviewed


def decode_diagnostic_request(body):
    if not isinstance(body, bytes) or not 1 <= len(body) <= MAX_DIAGNOSTIC_REQUEST:
        raise ValueError("diagnostic request file exceeds its size limit or has no content")
    return validate_diagnostic_request(decode_json(body))
