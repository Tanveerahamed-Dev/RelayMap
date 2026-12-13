"""Choose among pre-approved IPs. Observations never introduce new destinations."""

import ipaddress
from collections import Counter

from . import ios_cdp, routeros_tables, vedge_tables, xr_tables
from .endpoint import _mac
from .facts import observed, peers
from .inventory import DEFAULT_VIA
from .routing import selectors, terminal_route
from .scopes import PEER_PREFIXES, ROUTE_PREFIX, VIA_PREFIX, decision, name_of

MAX_REASONS = 8


def _address(value):
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_loopback:
        return None
    return str(ip)


def _values(value):
    return value if isinstance(value, list) else [value]


def _evidence(device, enabled):
    if routeros_tables.VIA in enabled and device.get("platform")==routeros_tables.PROFILE:
        for row,ref in observed(device,"ip_neighbors"):
            address,column=routeros_tables.neighbor_address(row)
            if address:
                yield routeros_tables.VIA,address,ref,row["identity"],column
    if enabled & {"lldp", "cdp"}:
        ios = device.get("platform") == ios_cdp.PROFILE
        tables = [t for t in device["results"] if t["dataset"] == ios_cdp.DATASET] if ios else ()
        for row, ref in observed(device, "lldp", "cdp"):
            name = row.get("neighbor_name") or row.get("neighbor")
            if ios and ref["dataset"] == ios_cdp.DATASET:
                if len(tables) != 1:
                    continue
                address, column = ios_cdp.management(tables[0], ref["row"])
                if address:
                    yield ref["dataset"], address, ref, name, column
                continue
            for column in ("mgmt_address", "management_ip", "management_ipv6"):
                if row.get(column):
                    yield ref["dataset"], row[column], ref, name, column
    wants_scoped = any(rule.startswith(PEER_PREFIXES) for rule in enabled)
    if wants_scoped or enabled & {"bgp", "ospf", "eigrp"}:
        checked = {}
        for peer in peers(device):
            rule = peer["protocol"].lower()
            if peer["dataset"] in ("bgp_vrf_summary","ospf_vrf_neighbors"):
                # Ordinary BGP and OSPF triggers cannot consume other tables.
                if device.get("platform") != xr_tables.PROFILE or not wants_scoped:
                    continue
                scope = peer["vrf"]
                key = rule+"."+scope
                if key not in enabled:
                    continue
                if scope not in checked:
                    checked[scope] = decision(xr_tables.PROFILE, ROUTE_PREFIX+scope, device["results"])
                if checked[scope]["reason"]:
                    continue
                if rule == "bgp" and peer["prefixes"] is None:
                    continue
                if rule == "ospf" and not (peer["state"] or "").startswith("FULL/"):
                    continue
                yield key, peer["peer"], {**peer, "vrf_row":checked[scope]["row"],
                    "vrf_sha256":checked[scope]["sha256"]},None,"bgp_neighbor" if rule=="bgp" else "ip_address"
                continue
            if rule in enabled:
                yield rule, peer["peer"], peer, None, None
    if device.get("platform")==vedge_tables.PROFILE:
        # An address can legitimately appear in many VPNs. An ordinary
        # ARP selector does not establish the desired routing context.
        if any(vedge_tables.via(key) is not None for key in enabled):
            for row, ref in observed(device,"arp"):
                rule=vedge_tables.VIA_PREFIX+row["vpn"]
                mac=_mac(row["mac_address"])
                if (rule in enabled and mac and mac!="00:00:00:00:00:00"
                        and not int(mac[:2],16)&1):
                    yield rule,row["ip_address"],ref,None,"ip_address"
    elif enabled & {"arp", "ipv6_neighbors"}:
        for row, ref in observed(device, "arp", "ipv6_neighbors"):
            if ref["dataset"] not in enabled:
                continue
            if device.get("platform")==routeros_tables.PROFILE and not routeros_tables.usable_arp(row):
                continue
            if (device.get("platform")==xr_tables.PROFILE and ref["dataset"]=="arp"
                    and not xr_tables.dynamic_arp(row)):
                continue
            mac = _mac(row.get("mac_address"))
            if not mac or mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
                continue
            for column in ("ip_address", "ipv6_address", "address"):
                if row.get(column):
                    yield ref["dataset"], row[column], ref, None, column
    backup = {t["dataset"]:set(t["backup_rows"]) for t in device["results"] if t.get("backup_rows")}
    if "route_next_hop" in enabled:
        for row, ref in observed(device, "routes", "route_detail"):
            if ref["row"] in backup.get(ref["dataset"], ()):
                continue
            if terminal_route(device["platform"], row):
                continue
            if device["platform"] == "cisco_asa" and not row["nexthopif"]:
                # A saved BGP next hop may lack an observed outgoing port.
                continue
            hops, _ = selectors(device["platform"], row)
            for via in _values(hops):
                yield "route_next_hop", via, ref, None, None
    for result in device["results"]:
        scope=name_of(result["dataset"])
        if not scope or VIA_PREFIX+scope not in enabled:
            continue
        rule=VIA_PREFIX+scope
        for row,ref in observed(device, ROUTE_PREFIX+scope):
            if ref["row"] in backup.get(ref["dataset"], ()):
                continue
            if (row.get("vrf")!=scope or row.get("nexthop_vrf") not in (None,"",scope)
                    or terminal_route(device["platform"],row)):
                continue
            hops,_=selectors(device["platform"],row)
            for via in _values(hops):
                yield rule,via,ref,None,"next_hop" if device["platform"] in {"arista_eos","cisco_xr"} else "nexthop_ip"


class Eligibility:
    """A target defines its own eligible evidence. No fallbacks or DNS matching."""

    def __init__(self, devices):
        self.by_host = {d.host: d for d in devices if not d.seed}
        self.names = {d.name.casefold(): d.host for d in devices}
        # A name reserved by a filtered device can still contradict a peer
        # claim. It must never authorize an excluded address.
        from .collection_scope import Selection
        if isinstance(devices,Selection):
            self.names.update(devices.reserved())
        self.rules = {d.host: frozenset(d.via or DEFAULT_VIA) for d in self.by_host.values()}
        self.enabled = {key for choices in self.rules.values() for key in choices}

    def decisions(self, record):
        if record["depth"] is None or not self.enabled:
            return
        for rule, value, ref, name, column in _evidence(record, self.enabled):
            address = _address(value)
            if address not in self.rules or rule not in self.rules[address] or record["host"] == address:
                continue
            conflict = bool(name and self.names.get(name.casefold(), address) != address)
            evidence = {key: ref[key] for key in ("device", "dataset", "row", "sha256")}
            if rule.startswith(PEER_PREFIXES):
                evidence.update({k:ref[k] for k in ("vrf","vrf_row","vrf_sha256","process","peer_position") if k in ref})
            evidence.update(via=rule, field=column, depth=record["depth"], conflict=conflict)
            yield address, evidence

    def accepted(self, record):
        return {address for address, evidence in self.decisions(record) if not evidence["conflict"]}


def trail(devices, records, *, recovery=False, refresh=None, starts=None, include_conflicts=False):
    """Recompute the first eligible round and keep bounded provenance for each target."""
    policy = Eligibility(devices)
    causes = {addr: [] for addr in policy.by_host}
    conflicts = Counter()
    blocked = {}
    totals = Counter()
    earliest = {}
    history=(refresh or {}).get("retained",{})
    for index,source in enumerate(records):
        old=str(index) in history
        if old and not refresh["allow_retained_discovery"]:
            continue
        for address, proof in policy.decisions(source):
            if proof["conflict"]:
                conflicts[address] += 1
                if include_conflicts and conflicts[address]<=MAX_REASONS:
                    if old:
                        proof.update(basis="retained",origin=refresh["origins"][str(index)]["id"],
                                     original_depth=proof["depth"],depth=None)
                    blocked.setdefault(address,[]).append(proof)
                continue
            level = 1 if old else proof["depth"] + 1
            if old:
                proof.update(basis="retained",origin=refresh["origins"][str(index)]["id"],
                             original_depth=proof["depth"],depth=None)
            if address not in earliest or level < earliest[address]:
                earliest[address] = level
                causes[address].clear()
                totals[address] = 0
            if earliest[address] == level:
                totals[address] += 1
                if len(causes[address]) < MAX_REASONS:
                    causes[address].append(proof)
    result = []
    for index,(device, record) in enumerate(zip(devices, records, strict=True)):
        if str(index) in history:
            result.append({"device":device.name,"host":device.host,"round":None,"reason":"retained",
                           "eligible_via":[],"conflicts":0,"eligible_rows":0,"evidence":[],
                           "origin":refresh["origins"][str(index)]["id"],
                           "original_round":record["depth"]+1 if record["depth"] is not None else None})
            continue
        prior=(starts or {}).get(device.name)
        expected = 0 if device.seed or prior else earliest.get(device.host)
        actual = record["depth"]
        if actual != expected and not recovery:
            raise ValueError("recorded discovery round lacks matching eligibility evidence")
        if prior:
            result.append({"device":device.name,"host":device.host,
                           "round":actual+1 if actual is not None else None,
                           "reason":"history_seed" if actual==0 else "interrupted",
                           "eligible_via":[],"conflicts":conflicts[device.host],
                           **({"blocked":blocked[device.host]} if device.host in blocked else {}),
                           "eligible_rows":0,"evidence":[],"history":prior})
            continue
        if device.seed:
            reason = "seed"
        elif actual is None:
            reason = "not_observed" if expected is None else "interrupted"
        elif actual != expected:
            reason = "unverified_origin"
        else:
            reason = "observed"
        result.append({"device":device.name, "host":device.host, "round":actual+1 if actual is not None else None,
                       "reason":reason, "eligible_via":[] if device.seed else list(device.via or DEFAULT_VIA),
                       **({"blocked":blocked[device.host]} if device.host in blocked else {}),
                       "conflicts":conflicts[device.host], "eligible_rows":totals[device.host],
                       "evidence":causes.get(device.host,[])})
    return result
