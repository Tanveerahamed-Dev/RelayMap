"""Cross-check Cisco AP, DHCP and port observations without creating targets.

The joins, states, reasons and evidence references below are local analysis
fields. Native properties stay on the originating row. A match makes no claim
about a live attachment, the lease's current expiry or traffic delivery.
"""

import ipaddress
from collections import Counter, defaultdict

from .access_tables import APS, BINDINGS, CDP, COMMANDS, DISABLED, IOS, NX
from .endpoint import _mac, _ports
from .facts import observed
from .refresh import previous, prior_origin
from .switching import port_key

TABLES = ("aps", "neighbors", "bindings", "disabled", "coverage")
KEYS = {APS: "aps", CDP: "neighbors", BINDINGS: "bindings", DISABLED: "disabled"}
HTML_LIMIT = 15000
LIMIT = 120000
MAX_SUPPORT = 4
MISSING = frozenset(
    (
        "earlier_or_recovered",
        "ap_address_missing",
        "ap_mac_missing",
        "switch_name_missing",
        "neighbor_missing",
        "neighbor_address_unmatched",
        "position_unobserved",
        "ap_summary_missing",
        "disabled_evidence_missing",
        "port_state_missing",
        "port_vlan_unresolved",
        "mac_port_missing",
        "mac_not_observed",
        "binding_missing",
        "binding_table_unavailable",
        "invalid_binding_address",
        "invalid_binding_mac",
        "binding_type_unconfirmed",
        "dynamic_learning_unconfirmed",
        "registration_unconfirmed",
    )
)
BLOCKERS = frozenset(
    (
        "port_listed_disabled",
        "port_not_connected",
        "port_vlan_differs",
        "peer_port_differs",
        "peer_name_differs",
        "binding_address_differs",
        "binding_mac_differs",
        "learned_port_differs",
        "mac_vlan_differs",
        "conflicting_port_state",
        "neighbor_address_differs",
        "duplicate_ap_name",
        "duplicate_ap_address",
        "duplicate_ap_mac",
        "duplicate_peer",
        "duplicate_binding",
        "duplicate_device_address",
        "multiple_destinations",
        "multiple_port_states",
        "shared_neighbor_port",
        "multiple_table_matches",
        "duplicate_disabled_port",
    )
)


def available(snapshot):
    return not snapshot.get("provider") and any(
        result["dataset"] in COMMANDS.get(device["platform"], {})
        for device in snapshot["devices"]
        for result in device["results"]
    )


def _address(value):
    try:
        ip = ipaddress.ip_address(value)
    except (TypeError, ValueError):
        return None
    if (
        ip.is_unspecified
        or ip.is_loopback
        or ip.is_multicast
        or ip.is_link_local
        or str(ip) == "255.255.255.255"
        or getattr(ip, "ipv4_mapped", None)
        or "%" in str(ip)
    ):
        return None
    return str(ip)


def _unicast(value):
    mac = _mac(value)
    if not mac or mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
        return None
    return mac


def _basis(snapshot, index):
    if snapshot["source"] == "recovery":
        return "recovery"
    if str(index) in previous(snapshot):
        return "retained"
    return "continued" if prior_origin(snapshot, index) else "current"


def _add(record, reason):
    if reason not in record["reasons"]:
        record["reasons"].append(reason)


def _support(item, rows):
    for _, ref in rows[:MAX_SUPPORT]:
        if ref not in item["evidence"]:
            item["evidence"].append(ref)
    if len(rows) > MAX_SUPPORT:
        item["limited_references"] = True


def _merge(item, target):
    for reason in target["reasons"]:
        _add(item, reason)
    for ref in target["evidence"]:
        if ref not in item["evidence"]:
            item["evidence"].append(ref)
    if target.get("limited_references"):
        item["limited_references"] = True


def _result(item, base):
    item["status"] = (
        "conflict"
        if BLOCKERS.intersection(item["reasons"])
        else "review"
        if item["reasons"]
        else base
    )
    return item


def _item(row, ref, basis):
    item = {
        "device": ref["device"],
        "dataset": ref["dataset"],
        "row": ref["row"],
        "native": dict(row),
        "basis": basis,
        "evidence": [ref],
        "reasons": [],
    }
    if basis != "current":
        _add(item, "earlier_or_recovered")
    return item


class Switch:
    def __init__(self, device, basis):
        self.name = device["name"]
        self.profile = device["platform"]
        self.basis = basis
        self.observed = device.get("depth") is not None
        self.keys = {
            r["dataset"] for r in device["results"] if r["status"] == "ok" and r["rows"]
        }
        self.off = defaultdict(list)
        self.status = defaultdict(list)
        self.fdb = defaultdict(list)
        self.leases = defaultdict(list)
        self.ips = defaultdict(list)
        self.names = []
        for row, ref in observed(
            device, DISABLED, "ports", "mac", "version", "hostname", BINDINGS
        ):
            entry = (row, ref)
            key = ref["dataset"]
            if key == DISABLED:
                self.off[self.port(row["interface"])].append(entry)
            if key == "ports":
                self.status[self.port(row["port"])].append(entry)
            if key == "mac":
                value = (
                    row.get("destination_address")
                    if self.profile == IOS
                    else row.get("mac_address")
                )
                if address := _unicast(value):
                    self.fdb[address].append(entry)
            if key in ("version", "hostname") and row.get("hostname"):
                self.names.append(entry)
            if key == BINDINGS:
                if mac := _unicast(row["mac_address"]):
                    self.leases[mac].append(entry)
                if ip := _address(row["ip_address"]):
                    self.ips[ip].append(entry)

    def port(self, label):
        return port_key(self.profile, label)

    def inspect(self, item, interface, vlan=None):
        port = self.port(interface)
        item.update(switch=self.name, interface=interface)
        if not self.observed:
            _add(item, "position_unobserved")
        if self.basis != "current":
            _add(item, "earlier_or_recovered")
        faults = self.off.get(port, [])
        _support(item, faults)
        if len(faults) > 1:
            _add(item, "duplicate_disabled_port")
        if faults:
            _add(item, "port_listed_disabled")
            item["port_error"] = (
                faults[0][0]["port_error"] if len(faults) == 1 else None
            )
        elif DISABLED not in self.keys:
            _add(item, "disabled_evidence_missing")
        states = self.status.get(port, [])
        _support(item, states)
        if len(states) != 1:
            _add(item, "multiple_port_states" if states else "port_state_missing")
        else:
            state = states[0][0]
            item["port_state"] = state["status"]
            if state["status"] != "connected" and item["dataset"] != DISABLED:
                _add(item, "port_not_connected")
            elif faults and state["status"] == "connected":
                _add(item, "conflicting_port_state")
            if vlan and state.get("vlan_id") != vlan:
                _add(
                    item,
                    "port_vlan_differs"
                    if str(state.get("vlan_id", "")).isdigit()
                    else "port_vlan_unresolved",
                )

    def learned(self, item, mac, vlan, interface):
        matches = self.fdb.get(mac, [])
        _support(item, matches)
        if len(matches) != 1:
            _add(item, "multiple_table_matches" if matches else "mac_not_observed")
            return
        row = matches[0][0]
        if row.get("vlan_id") != vlan:
            _add(item, "mac_vlan_differs")
        if row.get("type", "").casefold() != "dynamic":
            _add(item, "dynamic_learning_unconfirmed")
        ports = _ports(row)
        if len(ports) != 1:
            _add(item, "multiple_destinations" if ports else "mac_port_missing")
        elif self.port(ports[0]) != self.port(interface):
            _add(item, "learned_port_differs")
        if len(ports) == 1:
            item["learned_port"] = ports[0]

    def binding(self, row, ref):
        item = _item(row, ref, self.basis)
        mac, ip = _unicast(row["mac_address"]), _address(row["ip_address"])
        item.update(mac=mac, ip=ip, vlan=row["vlan_id"])
        if not ip:
            _add(item, "invalid_binding_address")
        if not mac:
            _add(item, "invalid_binding_mac")
        if int(row["lease"]) == 0:
            _add(item, "zero_lease")
        if row["type"] != "dhcp-snooping":
            _add(item, "binding_type_unconfirmed")
        if (mac and len(self.leases[mac]) != 1) or (ip and len(self.ips[ip]) != 1):
            _add(item, "duplicate_binding")
            _support(item, self.leases.get(mac, []))
            _support(item, self.ips.get(ip, []))
        if mac:
            self.learned(item, mac, row["vlan_id"], row["interface"])
        self.inspect(item, row["interface"], row["vlan_id"])
        return _result(item, "aligned")


def _neighbor(item, peer, switches, port_counts):
    raw = peer["native"]
    peer_ip = _address(raw["neighbor_ip"])
    item.update(
        peer=raw["neighbor_name"], peer_ip=peer_ip, interface=raw["neighbor_port"]
    )
    options = switches.get(peer_ip, [])
    if len(options) != 1:
        _add(
            item,
            "duplicate_device_address" if options else "neighbor_address_unmatched",
        )
        return None
    switch = options[0]
    if switch.name == item["device"]:
        _add(item, "self_reference")
        return None
    item["switch"] = switch.name
    _support(item, switch.names)
    # Match only a literal hostname ignoring case. Do not remove domains or
    # treat an operator's label as a learned name.
    names = {r["hostname"].casefold() for r, _ in switch.names}
    if not names or names & {"unknown", "-", "n/a", "none", "--"}:
        _add(item, "switch_name_missing")
    elif names != {raw["neighbor_name"].casefold()}:
        _add(item, "peer_name_differs")
    if port_counts[peer_ip, switch.port(raw["neighbor_port"])] != 1:
        _add(item, "shared_neighbor_port")
    switch.inspect(item, raw["neighbor_port"])
    return switch


def _attachments(result, switches, bindings):
    ap_names = defaultdict(list)
    peers = defaultdict(list)
    addresses = Counter()
    macs = Counter()
    port_counts = Counter()
    for access in result["aps"]:
        row = access["native"]
        name = row["ap_name"]
        ip = _address(row.get("ip_address"))
        # Only the Ethernet MAC participates in this check.
        mac = _unicast(row["mac_address"])
        access.update(ap=name, ip=ip, mac=mac)
        ap_names[access["device"], name].append(access)
        if ip:
            addresses[ip] += 1
        if mac:
            macs[mac] += 1
    for peer in result["neighbors"]:
        row = peer["native"]
        peer.update(ap=row["ap_name"], ip=_address(row["ap_ip"]))
        peers[peer["device"], row["ap_name"]].append(peer)
        peer_ip = _address(row["neighbor_ip"])
        options = switches.get(peer_ip, [])
        if len(options) == 1:
            port_counts[peer_ip, options[0].port(row["neighbor_port"])] += 1
    for pair, members in peers.items():
        aps = ap_names.get(pair, [])
        for peer in members:
            if len(members) > 1:
                _add(peer, "duplicate_peer")
            if len(aps) != 1:
                _add(peer, "duplicate_ap_name" if aps else "ap_summary_missing")
            elif not aps[0]["ip"] or not peer["ip"]:
                _add(peer, "ap_address_missing")
            elif aps[0]["ip"] != peer["ip"]:
                _add(peer, "neighbor_address_differs")
            else:
                peer["evidence"].append(aps[0]["evidence"][0])
                if aps[0]["basis"] != "current":
                    _add(peer, "earlier_or_recovered")
            _neighbor(peer, peer, switches, port_counts)
            _result(peer, "reported")
    for item in result["aps"]:
        pair = item["device"], item["ap"]
        ip, mac = item["ip"], item["mac"]
        if item["native"]["state"] != "Registered":
            _add(item, "registration_unconfirmed")
        if len(ap_names[pair]) != 1:
            _add(item, "duplicate_ap_name")
        if not ip:
            _add(item, "ap_address_missing")
        elif addresses[ip] > 1:
            _add(item, "duplicate_ap_address")
        if not mac:
            _add(item, "ap_mac_missing")
        elif macs[mac] > 1:
            _add(item, "duplicate_ap_mac")
        links = peers.get(pair, [])
        if len(links) != 1:
            _add(item, "duplicate_peer" if links else "neighbor_missing")
            for link in links[:MAX_SUPPORT]:
                item["evidence"].append(link["evidence"][0])
            if len(links) > MAX_SUPPORT:
                item["limited_references"] = True
        else:
            peer = links[0]
            _merge(item, peer)
            for key in (
                "peer",
                "peer_ip",
                "switch",
                "interface",
                "port_state",
                "port_error",
            ):
                if key in peer:
                    item[key] = peer[key]
            candidates = switches.get(peer["peer_ip"], [])
            if (
                len(candidates) == 1
                and "switch" in peer
                and mac
                and ip
                and peer["ip"] == ip
            ):
                switch = candidates[0]
                leased = switch.leases.get(mac, [])
                owners = switch.ips.get(ip, [])
                if len(leased) > 1 or len(owners) > 1:
                    _add(item, "duplicate_binding")
                    _support(item, leased)
                    _support(item, owners)
                elif not leased:
                    _add(
                        item,
                        "binding_mac_differs"
                        if owners
                        else (
                            "binding_missing"
                            if BINDINGS in switch.keys
                            else "binding_table_unavailable"
                        ),
                    )
                    _support(item, owners)
                else:
                    _, ref = leased[0]
                    match = bindings[switch.name, ref["row"]]
                    _merge(item, match)
                    item["vlan"] = match["vlan"]
                    item["learned_port"] = match.get("learned_port")
                    if ip != match["ip"]:
                        _add(item, "binding_address_differs")
                    if switch.port(peer["interface"]) != switch.port(
                        match["interface"]
                    ):
                        _add(item, "peer_port_differs")
        _result(item, "aligned")


def observations(snapshot, *, compact=False):
    if not available(snapshot):
        raise ValueError("no Cisco access tables selected in this snapshot")
    limit = HTML_LIMIT if compact else LIMIT
    results = {k: [] for k in TABLES}
    sources = {}
    total = 0
    for i, d in enumerate(snapshot["devices"]):
        if d["platform"] not in COMMANDS:
            continue
        basis = _basis(snapshot, i)
        relevant = False
        for r in d["results"]:
            key = r["dataset"]
            if key not in COMMANDS[d["platform"]]:
                continue
            relevant = True
            count = len(r["rows"]) if r["status"] == "ok" else 0
            total += count
            results["coverage"].append(
                {
                    "device": d["name"],
                    "dataset": key,
                    "basis": basis,
                    "status": r["status"],
                    "rows": count,
                    "reason": r["error"],
                    "sha256": r["sha256"],
                }
            )
        if relevant:
            sources[d["name"]] = (d, basis)
    missing = sum(x["status"] != "ok" for x in results["coverage"])
    results["limit"] = limit
    results["source_rows"] = total
    results["unavailable"] = missing
    results["truncated"] = total > limit
    if total <= limit:
        targets = set()
        for d, basis in sources.values():
            for row, ref in observed(d, APS, CDP):
                item = _item(row, ref, basis)
                results[KEYS[ref["dataset"]]].append(item)
                if ref["dataset"] == CDP:
                    targets.add(_address(row["neighbor_ip"]))
        targets.discard(None)
        for i, d in enumerate(snapshot["devices"]):
            if d["platform"] in (IOS, NX) and _address(d["host"]) in targets:
                sources[d["name"]] = (d, _basis(snapshot, i))
        context = sum(
            len(r["rows"])
            for d, _ in sources.values()
            for r in d["results"]
            if r["status"] == "ok"
            and r["dataset"] in {"ports", "mac", "version", "hostname"}
        )
        results["context_rows"] = context
        if total + context > limit:
            results["truncated"] = True
            results["aps"].clear()
            results["neighbors"].clear()
        else:
            switches = defaultdict(list)
            bindings = {}
            for d, basis in sources.values():
                switch = Switch(d, basis)
                if host := _address(d["host"]):
                    switches[host].append(switch)
                for row, ref in observed(d, BINDINGS, DISABLED):
                    if ref["dataset"] == DISABLED:
                        item = _item(row, ref, basis)
                        switch.inspect(item, row["interface"])
                        if not set(item["reasons"]) & {
                            "duplicate_disabled_port",
                            "conflicting_port_state",
                            "multiple_port_states",
                        }:
                            item["status"] = "disabled"
                        else:
                            _result(item, "disabled")
                        results["disabled"].append(item)
                    else:
                        item = switch.binding(row, ref)
                        bindings[d["name"], ref["row"]] = item
                        results["bindings"].append(item)
            _attachments(results, switches, bindings)
    results["counts"] = {k: len(results[k]) for k in TABLES}
    results["aligned"] = sum(a["status"] == "aligned" for a in results["aps"])
    results["review"] = missing + sum(
        bool(row["reasons"]) for table in TABLES[:-1] for row in results[table]
    )
    results["context_gaps"] = sum(
        bool(MISSING.intersection(r["reasons"]))
        for group in TABLES[:-1]
        for r in results[group]
    )
    results["incomplete"] = bool(
        missing
        or results["context_gaps"]
        or results["truncated"]
        or snapshot["source"] == "recovery"
        or any(c["basis"] != "current" for c in results["coverage"])
    )
    return results
