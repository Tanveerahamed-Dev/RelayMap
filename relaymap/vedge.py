"""RelayMap-local vEdge observations. No session or packet delivery inference."""

import ipaddress
from collections import Counter, defaultdict

from .facts import observed
from .refresh import carried
from .vedge_tables import COMMANDS, PROFILE, vpn_id

TABLES = (*COMMANDS, "coverage", "review")
PORT_TABLES = {"interfaces", "arp"}
MAX_REFS = 12
MAX_EMBEDDED_ROWS = 12000
_GOOD = {"matched", "parallel_records", "control_only", "interface_record"}


def _peer(data):
    return (data["type"], data["site_id"], data["domain_id"])


def _entry(row, ref, earlier):
    return {**ref, "native": row, "earlier": earlier}


def _ref(record):
    return {key: record[key] for key in ("device", "dataset", "row", "sha256")}


def _related(entry, rows):
    entry.update(
        related_count=len(rows), related=[_ref(row) for row in rows[:MAX_REFS]]
    )


def _transport(data):
    return tuple(
        data.get(k)
        for k in (
            "protocol",
            "private_ip",
            "private_port",
            "public_ip",
            "public_port",
            "LOCAL COLOR",
            "remote_color",
            "index",
            "organization",
            "CONTROLLER GROUP ID",
        )
    )


def _identity(value):
    if value == "-":
        return False
    address = ipaddress.IPv4Address(value)
    return not (
        address.is_unspecified
        or address.is_multicast
        or address.is_loopback
        or address.is_link_local
        or value == "255.255.255.255"
    )


def _correlate(controls, peers, states):
    control_ips = defaultdict(list)
    peer_ips = defaultdict(list)
    identities = defaultdict(set)
    sessions = defaultdict(set)
    for item in controls:
        data = item["native"]
        ip = data["system_ip"]
        if _identity(ip):
            control_ips[ip].append(item)
            identities[ip].add(_peer(data))
            sessions[ip].add(_transport(data))
    for item in peers:
        data = item["native"]
        if _identity(data["peer"]):
            peer_ips[data["peer"]].append(item)
            identities[data["peer"]].add(_peer(data))

    for item in controls + peers:
        data = item["native"]
        control = item["dataset"] == "control_connections"
        ip = data["system_ip"] if control else data["peer"]
        candidates = peer_ips[ip] if control else control_ips[ip]
        # A disagreement or duplicate remains inspectable. Never silently
        # choose the first row as a peer or assign one connection per overlay.
        _related(item, candidates)
        if not _identity(ip):
            relation = "unreported_system_ip"
        elif len(identities[ip]) > 1:
            relation = "identity_conflict"
        elif len(peer_ips[ip]) > 1:
            relation = "multiple_peer_records"
        elif len(sessions[ip]) != len(control_ips[ip]):
            relation = "duplicate_control"
        elif not candidates:
            if control:
                relation = (
                    "control_only"
                    if states.get("omp_peers") == "ok"
                    else "no_peer_table"
                )
            else:
                relation = (
                    "no_matching_control"
                    if states.get("control_connections") == "ok"
                    else "no_control_table"
                )
        elif len(control_ips[ip]) > 1:
            relation = "parallel_records"
        else:
            relation = "matched"
        item["relation"] = relation


def _port_matches(ports, neighbors, states):
    interfaces = defaultdict(list)
    observed_ips = defaultdict(set)
    matches = defaultdict(list)
    for record in ports:
        raw = record["native"]
        interfaces[raw["vpn"], raw["interface"]].append(record)
    for record in neighbors:
        raw = record["native"]
        observed_ips[raw["ip_address"]].add(raw["vpn"])
        matches[raw["vpn"], raw["name"]].append(record)
    examples = {
        key: sorted(values, key=int)[: MAX_REFS + 1]
        for key, values in observed_ips.items()
    }
    for record in ports:
        raw = record["native"]
        key = (raw["vpn"], raw["interface"])
        _related(record, matches[key])
        record["relation"] = (
            "interface_record" if len(interfaces[key]) == 1 else "multiple_interfaces"
        )
    for record in neighbors:
        raw = record["native"]
        candidates = interfaces[raw["vpn"], raw["name"]]
        _related(record, candidates)
        if len(candidates) == 1:
            relation = "matched"
        elif candidates:
            relation = "multiple_interfaces"
        else:
            relation = (
                "no_matching_interface"
                if states.get("interfaces") == "ok"
                else "no_interface_table"
            )
        record["relation"] = relation
        # Keep every native table row. Bound the examples for a reused IP.
        contexts = observed_ips[raw["ip_address"]]
        record["vpn_count"] = len(contexts)
        record["other_vpns"] = [
            n for n in examples[raw["ip_address"]] if n != raw["vpn"]
        ][:MAX_REFS]


def observations(snapshot, device=None, vpn=None):
    if vpn is not None and not vpn_id(vpn):
        raise ValueError("enter one canonical VPN ID from 0 to 65535")
    scoped = PORT_TABLES if vpn is not None else set(COMMANDS)
    report = {"snapshot": snapshot["id"], "devices": [], **{k: [] for k in TABLES}}
    previous = {snapshot["devices"][int(k)]["name"] for k in carried(snapshot)}
    for d in snapshot["devices"]:
        name = d["name"]
        if d["platform"] != PROFILE or (device is not None and name != device):
            continue
        earlier = name in previous or snapshot["source"] == "recovery"
        report["devices"].append(name)
        selected = {r["dataset"]: r for r in d["results"]}
        states = {k: r["status"] for k, r in selected.items()}
        data = {k: [] for k in COMMANDS}
        for native, ref in observed(d, *COMMANDS):
            data[ref["dataset"]].append(_entry(native, ref, earlier))
        _correlate(data["control_connections"], data["omp_peers"], states)
        _port_matches(data["interfaces"], data["arp"], states)
        for key, records in data.items():
            if key not in scoped:
                continue
            result = selected.get(key)
            rows = (
                records
                if vpn is None
                else [r for r in records if r["native"]["vpn"] == vpn]
            )
            coverage = {
                "device": name,
                "dataset": key,
                "status": states.get(key, "not_requested"),
                "earlier": earlier,
                "count": len(rows) if states.get(key) == "ok" else None,
                "captured": result.get("captured") if result else None,
                "sha256": result.get("sha256") if result else None,
                "error": result.get("error") if result else None,
            }
            report["coverage"].append(coverage)
            report[key].extend(rows)

            def flag(reason, source):
                report["review"].append(
                    {
                        "device": source["device"],
                        "dataset": source["dataset"],
                        "reason": reason,
                        "row": source.get("row"),
                        "sha256": source["sha256"],
                        "earlier": source["earlier"],
                    }
                )

            if coverage["status"] != "ok":
                flag(coverage["error"] or coverage["status"], coverage)
            elif vpn is not None and not rows:
                flag("no_vpn_record", coverage)
            if earlier:
                flag("earlier_transaction", coverage)
            for entry in rows:
                if entry["relation"] not in _GOOD:
                    flag(entry["relation"], entry)
                if (
                    key in ("control_connections", "omp_peers")
                    and entry["native"]["state"] != "up"
                ):
                    flag("state_unconfirmed", entry)
    if device is not None and not report["devices"]:
        raise ValueError("choose a Cisco Viptela inventory device")
    report["counts"] = {key: len(report[key]) for key in TABLES}
    report["reasons"] = dict(Counter(r["reason"] for r in report["review"]))
    return report


def preview(snapshot):
    """Bound the duplicated relationships in the offline HTML projection."""
    devices = [d for d in snapshot["devices"] if d["platform"] == PROFILE]
    if not devices:
        return None
    total = sum(len(r["rows"]) for d in devices for r in d["results"])
    if total <= MAX_EMBEDDED_ROWS:
        return observations(snapshot)
    earlier = {snapshot["devices"][int(k)]["name"] for k in carried(snapshot)}
    entries = []
    for d in devices:
        selected = {r["dataset"]: r for r in d["results"]}
        for key in COMMANDS:
            row = selected.get(key, {})
            entries.append(
                {
                    "device": d["name"],
                    "dataset": key,
                    "status": row.get("status", "not_requested"),
                    "earlier": d["name"] in earlier or snapshot["source"] == "recovery",
                    "count": len(row["rows"]) if row.get("status") == "ok" else None,
                    "captured": row.get("captured"),
                    "error": row.get("error"),
                    "sha256": row.get("sha256"),
                }
            )
    return {
        "snapshot": snapshot["id"],
        "devices": [d["name"] for d in devices],
        **{k: [] for k in TABLES if k != "coverage"},
        "limited": total,
        "coverage": entries,
    }
