"""Bind one declared workload and service to its saved IPv4 RIB anchors.

Intentionally not an application probe, policy test, or network workflow
driver. The caller verifies its saved snapshot and manifest file separately.
"""

import hashlib
import ipaddress
import json
import re

from .route_pair_evidence import explain_route_pair

MAX_BINDINGS = 64
_MANIFEST_FIELDS = frozenset(("schema", "snapshot", "revision", "bindings"))
_ANCHOR_FIELDS = frozenset(("device", "address", "vrf"))
_SERVICE_FIELDS = frozenset(("workload", "service", "protocol", "port"))
_SELECTION_FIELDS = _SERVICE_FIELDS | {"revision"}
_BINDING_FIELDS = _SERVICE_FIELDS | _ANCHOR_FIELDS
_SNAPSHOT_ID = re.compile(r"[0-9a-f]{32}")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")
_DEVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")
_TRANSPORT = ("tcp", "udp")
_UNESTABLISHED = (
    "workload_address_ownership", "service_deployment", "service_health",
    "physical_attachment", "routing_scope_equivalence", "fib",
    "acl_attachment", "policy_enforcement", "nat", "return_packet",
    "traceroute", "latency", "reachability", "delivery",
)


def _object(value, expected, message):
    if type(value) is not dict or set(value) != expected:
        raise ValueError(message)


def _label(value, message):
    if not isinstance(value, str) or not _LABEL.fullmatch(value):
        raise ValueError(message)
    return value


def _service(value):
    protocol, port = value["protocol"], value["port"]
    if not isinstance(protocol, str) or protocol not in _TRANSPORT:
        raise ValueError("application protocol must be literal tcp or udp")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("application port must be an integer from 1 to 65535")
    return {
        "workload": _label(value["workload"], "choose one exact workload identifier"),
        "service": _label(value["service"], "choose one exact service identifier"),
        "protocol": protocol, "port": port,
    }


def _anchor(value):
    device, address, vrf = (value[key] for key in ("device", "address", "vrf"))
    if not isinstance(device, str) or not _DEVICE.fullmatch(device) or device.endswith("."):
        raise ValueError("an anchor needs one exact inventory device label")
    if not isinstance(address, str) or len(address) > 15:
        raise ValueError("an anchor needs a canonical unicast IPv4 address")
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        raise ValueError("an anchor needs a canonical unicast IPv4 address") from None
    if int(ip) >> 24 == 0 or ip.is_loopback or ip.is_multicast or ip.is_reserved:
        raise ValueError("an anchor needs a canonical unicast IPv4 address")
    if not isinstance(vrf, str) or not (vrf == "@unnamed" or _LABEL.fullmatch(vrf)):
        raise ValueError("an anchor needs one exact routing scope or @unnamed")
    return {"device": device, "address": str(ip), "vrf": vrf}


def _key(row):
    return tuple(row[field] for field in ("workload", "service", "protocol", "port"))


def _manifest(value):
    _object(value, _MANIFEST_FIELDS, "application manifest needs only schema, snapshot, revision and bindings")
    if type(value["schema"]) is not int or value["schema"] != 1:
        raise ValueError("application manifest schema must be 1")
    if not isinstance(value["snapshot"], str) or not _SNAPSHOT_ID.fullmatch(value["snapshot"]):
        raise ValueError("application manifest requires an exact saved snapshot ID")
    revision = _label(value["revision"], "application manifest requires one literal revision identifier")
    declarations = value["bindings"]
    if type(declarations) is not list or not 1 <= len(declarations) <= MAX_BINDINGS:
        raise ValueError("application manifest requires 1 to 64 explicit bindings")
    bindings = []
    seen = {}
    workload_spelling, service_spelling = {}, {}
    problems = set()
    for index, row in enumerate(declarations, 1):
        _object(row, _BINDING_FIELDS,
                "each application binding needs only workload, service, protocol, port, device, address and vrf")
        entry = {**_service(row), **_anchor(row)}
        bindings.append(entry)
        ident = _key(entry)
        if ident in seen:
            first = seen[ident][1]
            problems.add("duplicate_binding" if first == entry else "conflicting_binding")
        else:
            seen[ident] = index, entry
        workload, service = entry["workload"], entry["service"]
        wkey, skey = workload.casefold(), (workload.casefold(), service.casefold())
        if workload_spelling.setdefault(wkey, workload) != workload:
            problems.add("case_conflicting_workload_identifier")
        if service_spelling.setdefault(skey, service) != service:
            problems.add("case_conflicting_service_identifier")
    canonical = {"schema": 1, "snapshot": value["snapshot"], "revision": revision, "bindings": bindings}
    encoded = json.dumps(canonical, ensure_ascii=True, sort_keys=True,
                         allow_nan=False, separators=(",", ":")).encode("ascii")
    return canonical, seen, sorted(problems), hashlib.sha256(encoded).hexdigest()


def _pair_anchor(value):
    return {"device": value["device"], "ip": value["address"], "vrf": value["vrf"]}


def _bound_pair(route_pair, snapshot, source, destination):
    """Guard the independent route model's result against exact query drift."""
    if type(route_pair) is not dict:
        return False
    if (route_pair.get("snapshot") != snapshot["id"] or route_pair.get("snapshot_source") != snapshot.get("source")
            or route_pair.get("source") != source or route_pair.get("destination") != destination):
        return False
    for direction, start, end in (("forward", source, destination), ("return", destination, source)):
        leg = route_pair.get(direction)
        if type(leg) is not dict:
            return False
        scope = "" if start["vrf"] == "@unnamed" else start["vrf"]
        if (leg.get("snapshot") != snapshot["id"] or leg.get("declared_start") != start
                or leg.get("declared_terminal") != end or leg.get("source") != start["device"]
                or leg.get("destination") != end["ip"] or leg.get("vrf_requested") != scope):
            return False
    return True


def explain_application_evidence(snapshot, manifest, selection, source, *, max_hops=16):
    """Select one exact declared service and separately review a recorded RIB pair.

    A distinct service or workload can reuse the same IP. Never select by IP,
    infer service identity from a route, or equate VRFs. The canonical manifest
    digest covers its declaration order because binding ordinals are evidence.
    It is not a digest of the original manifest file or the saved snapshot.
    """
    if type(max_hops) is not int or not 1 <= max_hops <= 64:
        raise ValueError("hop limit must be 1 to 64")
    _object(selection, _SELECTION_FIELDS, "select only revision, workload, service, protocol and port")
    choice = {"revision": _label(selection["revision"], "select one literal revision identifier"),
              **_service(selection)}
    _object(source, _ANCHOR_FIELDS, "source needs only device, address and vrf")
    origin = _anchor(source)
    specification, bindings, issues, sha = _manifest(manifest)
    view = {
        "schema_version": 1, "kind": "application_evidence",
        "snapshot": snapshot["id"], "snapshot_source": snapshot.get("source"),
        "status": "inconclusive", "reason": None, "evidence_gaps": [],
        "manifest": {
            "schema": 1, "snapshot": specification["snapshot"], "revision": specification["revision"],
            "binding_count": len(specification["bindings"]), "canonical_sha256": sha,
        },
        "selection": choice, "source": origin,
        "identity": {"status": "not_attempted", "reason": None, "binding": None, "row_number": None},
        "routing": None, "routing_uses_service_fields": False,
        "unestablished": list(_UNESTABLISHED),
        "receipt_scope": (
            "One operator-declared workload and transport service in one reviewed revision. "
            "The recorded route pair, if present, uses only IPv4 anchors and scope labels. "
            "It does not test the declared protocol or port, attest to the service or "
            "identify a host owner, apply policy, or demonstrate packet delivery."
        ),
    }

    def hold(reason, gaps=(), *, identity_status=None):
        view["reason"] = reason
        view["evidence_gaps"] = sorted({reason, *gaps})
        if identity_status is not None:
            view["identity"].update(status=identity_status, reason=reason)
        return view

    if specification["snapshot"] != snapshot["id"]:
        return hold("manifest_snapshot_mismatch", identity_status="not_attempted")
    if specification["revision"] != choice["revision"]:
        return hold("revision_mismatch", identity_status="not_attempted")
    if issues:
        return hold("manifest_identity_conflict", issues, identity_status="not_attempted")
    if snapshot.get("schema") != 3 or snapshot.get("provider"):
        return hold("not_direct_schema3", identity_status="not_attempted")
    names = [record["name"] for record in snapshot["devices"]]
    if len(names) != len({name.casefold() for name in names}):
        return hold("snapshot_device_identity_conflict", identity_status="not_attempted")
    direct_devices = set(names)
    if any(entry["device"] not in direct_devices for entry in specification["bindings"]):
        return hold("binding_device_not_in_snapshot", identity_status="not_attempted")
    selected = bindings.get(_key(choice))
    if selected is None:
        return hold("service_not_declared", identity_status="inconclusive")

    index, declaration = selected
    view["identity"].update(status="declared_binding_selected", binding=declaration, row_number=index)
    if origin["device"] not in direct_devices:
        return hold("source_device_not_in_snapshot")
    if snapshot.get("source") == "recovery":
        return hold("recovered_snapshot_not_current")
    if origin["vrf"] != declaration["vrf"]:
        return hold("cross_scope_routing_unmodeled")
    if origin["address"] == declaration["address"]:
        return hold("distinct_source_and_service_addresses_required")

    route_pair = explain_route_pair(
        snapshot, origin["device"], origin["address"], declaration["device"], declaration["address"],
        source_vrf=origin["vrf"], destination_vrf=declaration["vrf"], max_hops=max_hops,
    )
    if not _bound_pair(route_pair, snapshot, _pair_anchor(origin), _pair_anchor(declaration)):
        return hold("route_pair_binding_mismatch")
    view["routing"] = route_pair
    directions = ("forward", "return")
    route_gaps = set(route_pair.get("evidence_gaps") or ())
    route_gaps.update(f"{leg}_{gap}" for leg in directions for gap in route_pair[leg].get("pair_gaps", ()))
    if (route_pair.get("status") != "recorded_rib_pair" or route_gaps
            or any(route_pair[leg].get("pair_status") != "recorded_rib_direction" for leg in directions)):
        return hold("route_pair_inconclusive", route_gaps)
    view.update(status="recorded_service_rib_pair", reason="declared_service_anchors_recorded")
    return view
