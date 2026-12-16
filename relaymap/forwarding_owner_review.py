"""Bound raw Nexus interface witnesses for a recorded next-hop hypothesis."""

from .engine import digest
from .inventory import checked_subdir, read_file
from .nxos_owner_audit import audit_nxos_owner_table
from .route_evidence import _origin


_DATASETS = {"interfaces", "ip_interfaces"}
_MAX_TABLES = 64
_MAX_BYTES = 32 << 20
_MAX_WITNESSES = 256
_SCOPE = (
    "Raw reconciliation is limited to current, selected Nexus interface bodies in this saved run. "
    "It does not establish address uniqueness throughout the network, matching table labels across devices, "
    "topology, physical attachment or synchronized device state."
)


def _expected(route_steps):
    """Only already qualified parser hypotheses are eligible for this second gate."""
    needed = []
    for hop, step in enumerate(route_steps, 1):
        if step["terminal"]:
            continue
        owner, = step["owners"]
        needed.append({"hop": hop, "device": owner["device"], "dataset": owner["dataset"],
                       "row_number": owner["row"], "address": owner["address"],
                       "interface": owner["interface"], "vrf": owner["vrf"], "sha256": owner["sha256"]})
    return needed


def audit_saved_next_hop_owners(root, snapshot, route_steps):
    """Audit only saved authorized receipts, with a local work and output cap."""
    required = _expected(route_steps)
    items, reasons, witnesses = [], set(), []
    options = {"status": "qualified", "scope": _SCOPE, "tables": items, "evidence_gaps": [],
               "per_hop": [], "bodies_checked": 0, "bytes_checked": 0, "earlier_tables_not_audited": 0}
    if not required:
        return options
    addresses = tuple(sorted({item["address"] for item in required}))
    raw = checked_subdir(root, "raw")
    size, checked, earlier = 0, 0, 0
    for index, record in enumerate(snapshot["devices"]):
        if record["platform"] != "cisco_nxos":
            continue
        current = _origin(snapshot, index)["basis"] == "current"
        for result in record["results"]:
            key = result["dataset"]
            if key not in _DATASETS:
                continue
            if not current:
                earlier += 1
                continue
            if len(items) >= _MAX_TABLES:
                reasons.add("raw_owner_table_limit")
                break
            sha = result.get("sha256")
            info = {"device": record["name"], "dataset": key, "sha256": sha,
                    "captured": result.get("captured"), "origin_snapshot": snapshot["id"]}
            if result["status"] != "ok" or not sha or not result.get("captured"):
                items.append({**info, "status": "unavailable", "reason": "current_interface_reply_unavailable"})
                reasons.add("raw_owner_reply_unavailable")
                continue
            body = read_file(raw / f"{index}-{key}.bin", snapshot["max_bytes"])
            if digest(body) != sha:
                raise ValueError("interface response changed after verification")
            if size + len(body) > _MAX_BYTES:
                reasons.add("raw_owner_byte_limit")
                break
            size += len(body)
            checked += 1
            accepted = audit_nxos_owner_table(key, body, result["rows"], addresses=addresses)
            detail = {k: v for k, v in accepted.items() if k != "witnesses"}
            items.append({**info, **detail})
            if detail["status"] != "qualified":
                reasons.add("raw_owner_" + detail["status"])
                continue
            native = accepted["witnesses"]
            if len(witnesses) + len(native) > _MAX_WITNESSES:
                reasons.add("raw_owner_witness_limit")
                break
            witnesses.extend({**w, **info} for w in native)
        if reasons.intersection({"raw_owner_table_limit", "raw_owner_byte_limit", "raw_owner_witness_limit"}):
            break

    per_hop = []
    for expected in required:
        evidence = []
        local = set()
        others = 0
        exact = False
        for item in witnesses:
            if item["address"] != expected["address"]:
                continue
            if item["vrf"] != expected["vrf"]:
                others += 1
                if not item["vrf"]:
                    local.add("raw_owner_scope_unconfirmed")
                continue
            evidence.append(item)
            if (item["device"], item["interface"], item["role"]) != (
                expected["device"], expected["interface"], "primary",
            ):
                local.add("raw_owner_conflicting_observation")
            elif all(item[key] == expected[key] for key in ("dataset", "sha256", "row_number")):
                exact = True
        if not exact:
            local.add("raw_owner_source_row_unconfirmed")
        if local:
            reasons.update(local)
        per_hop.append({"hop": expected["hop"], "address": expected["address"], "vrf": expected["vrf"],
                        "status": "inconclusive" if local else "qualified", "witnesses": evidence,
                        "disregarded_other_scopes": others, "evidence_gaps": sorted(local)})
    return {**options, "status": "inconclusive" if reasons else "qualified", "evidence_gaps": sorted(reasons),
            "per_hop": per_hop, "bodies_checked": checked, "bytes_checked": size, "earlier_tables_not_audited": earlier}
