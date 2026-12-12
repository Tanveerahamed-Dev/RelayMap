"""VLAN-specific evidence over scoped, reciprocal neighbor observations.

A supported chain is a conjunction of recorded observations. This is not
a live test, a MAC learning simulation, or a forwarding guarantee.
"""

import re
from collections import Counter, defaultdict, deque

from . import tree_scopes
from .endpoint import _mac
from .facts import observed
from .refresh import carried
from .switch_tables import vlan_number
from .topology import circuits

SUPPORTED = {"cisco_ios", "cisco_nxos", "cisco_s300"}
MAX_EMBEDDED = 14000
MAX_VIEWS = 48
_CONFLICT = {
    "mode_conflict",
    "native_mismatch",
    "root_disagreement",
    "access_mismatch",
    "shared_endpoint",
    "port_disagreement",
    "conflicting_membership",
    "self_reference",
    "tree_header_disagreement",
    "root_port_disagreement",
    "role_disagreement",
    "cost_disagreement",
    "root_detail_disagreement",
    "neighbor_conflict",
}
_STOP = {
    "not_allowed",
    "different_access_vlan",
    "disabled_switchport",
    "down",
    "stp_blocked",
    "forbidden_vlan",
    "no_vlans_allowed",
}


def policy_vlan(number):
    if type(number) is int and 1 <= number <= 4094:
        return str(number)
    if isinstance(number, str) and vlan_number(number):
        return str(int(number))
    raise ValueError("choose a VLAN ID from 1 to 4094")


def _vlan(label):
    return str(int(label)) if vlan_number(label) else None


def port_key(platform, name):
    """Only the two documented abbreviation pairs, preserving every slot number."""
    if not name:
        return ""
    if platform == "cisco_ios":
        match = re.fullmatch(
            r"(?:GigabitEthernet|Gi) ?([0-9]+(?:/[0-9]+){1,3})",
            name,
            re.ASCII | re.IGNORECASE,
        )
        if match:
            return "Gi" + match[1]
    if platform == "cisco_nxos":
        match = re.fullmatch(
            r"(?:Ethernet|Eth) ?([0-9]+(?:/[0-9]+){1,3})",
            name,
            re.ASCII | re.IGNORECASE,
        )
        if match:
            return "Eth" + match[1]
    return name


def trunk_membership(raw, vlan):
    """Test a single VLAN without expanding unbounded ranges or accepting partial lists."""
    key = int(policy_vlan(vlan))
    tokens = (
        raw
        if isinstance(raw, list)
        else raw.split(",")
        if isinstance(raw, str)
        else None
    )
    if not tokens or not all(isinstance(s, str) for s in tokens):
        return "unknown"
    if len(tokens) == 1:
        if tokens[0].strip().casefold() == "all":
            return "allowed"
        if tokens[0].strip().casefold() == "none":
            return "no_vlans_allowed"
    match = False
    for part in tokens:
        values = part.strip().split("-")
        if len(values) > 2 or not all(vlan_number(v) for v in values):
            return "unknown"
        start, end = int(values[0]), int(values[-1])
        if end < start:
            return "unknown"
        match = match or start <= key <= end
    return "allowed" if match else "not_allowed"


def _verdict(notes):
    if "earlier_transaction" in notes:
        return "earlier"
    if _CONFLICT.intersection(notes):
        return "conflict"
    if _STOP.intersection(notes):
        return "blocked"
    return "unknown" if notes else "supported"


def _ordered(notes):
    """Lead with the reason for the displayed verdict, keeping secondary gaps."""
    order = {"earlier": 0, "conflict": 1, "blocked": 2, "unknown": 3}
    return sorted(dict.fromkeys(notes), key=lambda reason: order[_verdict([reason])])


def available(snapshot):
    return any(
        device["platform"] in SUPPORTED
        and any(
            r["dataset"] in ("switchports", "stp_roots")
            or tree_scopes.tag(r["dataset"])
            for r in device["results"]
        )
        for device in snapshot["devices"]
    )


def _ref(ref):
    return {k: ref[k] for k in ("device", "dataset", "row", "sha256")}


def _read(bucket, category, reasons, proof):
    if len(bucket) != 1:
        reasons.append(("ambiguous_" if bucket else "missing_") + category)
        proof.extend(_ref(ref) for _, ref in bucket[:3])
        return {}
    row, ref = bucket[0]
    proof.append(_ref(ref))
    return row


def _switch(row, platform, vlan, notes):
    data = {
        "mode": None,
        "admin_mode": None,
        "access": None,
        "native": None,
        "voice": None,
        "allowed": None,
        "membership": "unknown",
        "egress": None,
    }
    if not row:
        return data
    if platform == "cisco_s300":
        members = list(zip(row["vlan_id"], row["egress_rule"], strict=True))
        found = [tag for vid, tag in members if _vlan(vid) == vlan]
        forbidden = any(_vlan(n) == vlan for n in row["forbidden_vlan"])
        data.update(mode=row["interface_mode"], native=_vlan(row["native_vlan"]))
        if len(found) > 1 or (found and forbidden):
            notes.append("conflicting_membership")
        elif forbidden:
            notes.append("forbidden_vlan")
            data["membership"] = "forbidden"
        elif found:
            data.update(membership="listed", egress=found[0])
        else:
            notes.append("membership_unknown")
        # This selection provides an egress rule, not live operational state.
        notes.append("operational_mode_unconfirmed")
        return data
    raw = row["trunking_vlans"]
    data.update(
        mode=row["mode"] or None,
        admin_mode=(row["admin_mode"] or None) if platform == "cisco_ios" else None,
        access=_vlan(row["access_vlan"]),
        native=_vlan(row["native_vlan"]),
        voice=_vlan(row["voice_vlan"]),
        allowed=",".join(raw) if isinstance(raw, list) else raw or None,
    )
    mode = (row["mode"] or "").casefold()
    if row["switchport"].casefold() != "enabled":
        notes.append(
            "disabled_switchport"
            if row["switchport"].casefold() == "disabled"
            else "unknown_switchport"
        )
    if (row.get("switchport_monitor") or "").casefold() == "enabled":
        notes.append("monitor_port")
    elif (row.get("switchport_monitor") or "").casefold() not in {"", "not enabled"}:
        notes.append("monitor_unknown")
    if mode == "trunk":
        relation = trunk_membership(raw, vlan)
        data["membership"] = relation
        if relation != "allowed":
            notes.append("membership_unknown" if relation == "unknown" else relation)
        if not data["native"]:
            notes.append("native_unknown")
    elif mode in {"access", "static access"}:
        if data["access"] == vlan:
            data["membership"] = "access"
        elif data["voice"] == vlan:
            data["membership"] = "voice"
            notes.append("voice_only")
        elif data["access"]:
            data["membership"] = "different_access_vlan"
            notes.append("different_access_vlan")
        else:
            notes.append("membership_unknown")
    elif mode == "down" or mode.startswith("down ("):
        notes.append("down")
    else:
        notes.append("operational_mode_unconfirmed")
    return data


class Switching:
    """Build one set of evidence indexes per verified inventory."""

    def __init__(self, snapshot):
        self.snapshot = snapshot["id"]
        self.profiles = {d["name"]: d["platform"] for d in snapshot["devices"]}
        self.earlier = {snapshot["devices"][int(i)]["name"] for i in carried(snapshot)}
        self.recovery = snapshot["source"] == "recovery"
        self.rows = defaultdict(list)
        self.ports = {}
        self.vlans = set()
        self.important = set()
        self.coverage = []
        self.queries = []
        self.selected_trees = set()
        self.scoped = set()
        self.virtual = defaultdict(list)
        self.conflicts = defaultdict(set)
        self.root_ports = defaultdict(list)
        self.tree_headers = {
            (name, item["vlan"]): item
            for name, state in snapshot.get("tree_headers", {}).items()
            if state["state"] == "matched"
            for item in state["observed"]
        }
        for d in snapshot["devices"]:
            name = d["name"]
            p = d["platform"]
            if p not in SUPPORTED:
                continue
            selected = {r["dataset"]: r for r in d["results"]}
            keys = [
                "switchports",
                "interfaces" if p == "cisco_s300" else "ports",
                "vlans",
            ]
            if p != "cisco_s300":
                keys.append("stp_roots")
            requested = tree_scopes.selections(selected)
            if requested:
                self.scoped.add(name)
                keys.extend(requested)
                for key in requested:
                    query = selected[key]
                    basis = tree_scopes.decision(p, key, d["results"])
                    self.selected_trees.add((name, basis["vlan"]))
                    self.queries.append(
                        {
                            "device": name,
                            "platform": p,
                            "dataset": key,
                            "vlan": basis["vlan"],
                            "command": query["command"],
                            "basis": basis,
                            "status": query["status"],
                            "phase": query["phase"],
                            "error": query["error"],
                            "delivery": query["delivery"],
                            "sha256": query["sha256"],
                            "captured": query["captured"],
                            "count": len(query["rows"])
                            if query["status"] == "ok"
                            else None,
                            "earlier": name in self.earlier or self.recovery,
                        }
                    )
            elif p == "cisco_ios":
                keys.append("stp")
            neighbors = [k for k in ("lldp", "lldp_summary", "cdp") if k in selected]
            for dataset in keys + (neighbors or ["lldp"]):
                result = selected.get(dataset)
                self.coverage.append(
                    {
                        "device": name,
                        "dataset": dataset,
                        "status": result["status"] if result else "not_requested",
                        "error": result.get("error") if result else None,
                        "sha256": result.get("sha256") if result else None,
                        "count": len(result["rows"])
                        if result and result["status"] == "ok"
                        else None,
                        "earlier": name in self.earlier or self.recovery,
                        "captured": result.get("captured") if result else None,
                    }
                )
            for row, ref in observed(d, *keys):
                key = "stp" if tree_scopes.tag(ref["dataset"]) else ref["dataset"]
                if key in {"switchports", "ports", "interfaces", "stp"}:
                    label = (
                        row["interface"]
                        if key in ("switchports", "stp")
                        else row["port"]
                    )
                    local = port_key(p, label)
                    self.ports.setdefault((name, local), set()).add(label)
                else:
                    local = None
                if key == "switchports":
                    hints = (
                        row["vlan_id"]
                        if p == "cisco_s300"
                        else [row["access_vlan"], row["native_vlan"], row["voice_vlan"]]
                    )
                    for value in hints:
                        if valid := _vlan(value):
                            self.vlans.add(valid)
                vlan = None
                if key in ("vlans", "stp", "stp_roots"):
                    raw = row["vlan_id"]
                    vlan = _vlan(
                        raw.removeprefix("VLAN") if key == "stp_roots" else raw
                    )
                    if not vlan:
                        continue
                    self.vlans.add(vlan)
                    if key in ("stp_roots", "stp"):
                        self.important.add(vlan)
                    if key == "stp" and row["role"] == "Root":
                        self.root_ports[name, vlan].append((local, row["status"], ref))
                    if (
                        key == "stp"
                        and p == "cisco_nxos"
                        and "vpc" in row["type"].casefold()
                    ):
                        self.virtual[name, vlan].append(ref)
                self.rows[name, key, local, vlan].append((row, ref))
        self.observations = []
        for link in snapshot["links"]:
            start = link["source"]
            end = link["target"]
            if (
                self.profiles.get(start) not in SUPPORTED
                and self.profiles.get(end) not in SUPPORTED
            ):
                continue
            source = port_key(self.profiles.get(start), link["local_port"])
            target = port_key(self.profiles.get(end), link["remote_port"])
            if source:
                self.conflicts[start, source].add((end or link["neighbor"], target))
                if self.profiles.get(start) in SUPPORTED:
                    self.ports.setdefault((start, source), set()).add(
                        link["local_port"]
                    )
            if end and target:
                self.conflicts[end, target].add((start, source))
                if self.profiles.get(end) in SUPPORTED:
                    self.ports.setdefault((end, target), set()).add(link["remote_port"])
            self.observations.append(
                {**link, "local_port": source, "remote_port": target}
            )
        self.links = circuits(self.observations)

    def _port(self, device, key, vlan):
        p = self.profiles[device]
        notes, proof = [], []
        if device in self.earlier or self.recovery:
            notes.append("earlier_transaction")

        def one(dataset, port=None, vid=None):
            return _read(
                self.rows.get((device, dataset, port, vid), ()), dataset, notes, proof
            )

        switch = one("switchports", key)
        data = _switch(switch, p, vlan, notes)
        status = one("interfaces" if p == "cisco_s300" else "ports", key)
        state = status.get("linkstate" if p == "cisco_s300" else "status") or None
        kind = (data["mode"] or "").casefold()
        if status:
            up = (state or "").casefold()
            if up in ("notconnect", "disabled", "err-disabled", "down"):
                notes.append("down")
            elif up not in {"connected", "up"}:
                notes.append("link_unknown")
            reported = (status["vlan_id"] or "").casefold() if p != "cisco_s300" else ""
            if p != "cisco_s300" and (not reported or up == "up"):
                notes.append("port_mode_unconfirmed")
            if (
                kind == "trunk"
                and reported
                and reported != "trunk"
                and up == "connected"
            ):
                notes.append("mode_conflict")
            if kind in {"access", "static access"} and reported:
                if reported == "trunk":
                    notes.append("mode_conflict")
                elif _vlan(reported) and _vlan(reported) != data["access"]:
                    notes.append("access_mismatch")
                elif not _vlan(reported):
                    notes.append("port_mode_unconfirmed")
        membership = one("vlans", vid=vlan)
        active = (membership.get("status") or None) if p != "cisco_s300" else None
        if membership and (active or "").casefold() != "active":
            notes.append("vlan_status_unknown")
        bound = (p == "cisco_ios" and device not in self.scoped) or (
            device,
            vlan,
        ) in self.selected_trees
        tree = one("stp", key, vlan) if bound else {}
        stp = tree.get("status") or None
        if not bound:
            notes.append(
                "vlan_not_selected"
                if device in self.scoped
                else "per_port_stp_unavailable"
            )
        if tree and stp != "FWD":
            notes.append(
                "stp_blocked" if stp in {"BLK", "DWN"} else "stp_not_forwarding"
            )
        root = one("stp_roots", vid=vlan) if p != "cisco_s300" else {}
        if p == "cisco_s300":
            notes.append("root_unavailable")
        header = self.tree_headers.get((device, vlan))
        virtual = self.virtual.get((device, vlan), ())
        if virtual:
            notes.append("virtual_topology_unresolved")
            if virtual[0] not in proof:
                proof.append(_ref(virtual[0]))
        if tree:
            if stp == "FWD" and tree["role"] not in ("Desg", "Root"):
                notes.append(
                    "role_disagreement"
                    if tree["role"] == "Altn"
                    else "role_unconfirmed"
                )
            if not header:
                notes.append("tree_header_unconfirmed")
            if root:
                if header and (
                    _mac(header["address"]) != _mac(root["root_id"])
                    or header["priority"] != root["priority"]
                ):
                    notes.append("tree_header_disagreement")
                roots = self.root_ports.get((device, vlan), ())
                for _, _, ref in roots[:2]:
                    if ref not in proof:
                        proof.append(_ref(ref))
                advertised = port_key(p, root["root_port"])
                if p == "cisco_nxos" and advertised == "This bridge is root":
                    advertised = ""
                # Published NX-OS vPC output can have two root roles. Only
                # apply the single-root model outside such a virtual tree.
                if not virtual:
                    if not advertised:
                        if roots or int(root["root_cost"]):
                            notes.append("root_port_disagreement")
                    elif not roots:
                        notes.append("root_port_unconfirmed")
                    elif (
                        len(roots) != 1
                        or roots[0][:2] != (advertised, "FWD")
                        or not int(root["root_cost"])
                    ):
                        notes.append("root_port_disagreement")
                    if device in self.scoped and header:
                        if header.get("root_port"):
                            origin = self.rows.get(
                                (device, "stp", advertised, vlan), ()
                            )
                            if (
                                port_key(p, header["root_port"]) != advertised
                                or header["root_cost"] != root["root_cost"]
                                or len(origin) != 1
                                or origin[0][0]["port_id"] != header["port_id"]
                            ):
                                notes.append("root_detail_disagreement")
                        elif advertised:
                            notes.append("root_detail_unconfirmed")
        notes = _ordered(notes)
        return {
            "device": device,
            "port": key,
            "labels": sorted(self.ports[device, key]),
            "link": state,
            "vlan_state": active,
            "stp": stp,
            "role": tree.get("role"),
            "root_id": root.get("root_id"),
            "root_priority": root.get("priority"),
            "root_cost": root.get("root_cost"),
            "port_cost": tree.get("cost"),
            "header": header,
            "root_port": root.get("root_port") or None,
            **data,
            "assessment": _verdict(notes),
            "reasons": notes,
            "evidence": proof,
        }

    def _connection(self, pair, index):
        left = (pair["source"], pair["local_port"])
        right = (pair["target"], pair["remote_port"])
        source = index.get(left)
        target = index.get(right)
        notes = []
        evidence = []
        if not pair["both_ends"]:
            notes.append("one_sided")
        if not pair["target"]:
            notes.append("unresolved_neighbor")
        if len(self.conflicts[left]) > 1 or len(self.conflicts[right]) > 1:
            notes.append("shared_endpoint")
        for number in pair["observations"]:
            obs = self.observations[number - 1]
            evidence.append(
                {
                    "device": obs["source"],
                    "dataset": obs["protocol"].lower(),
                    "row": obs.get("row"),
                    "sha256": obs["sha256"],
                }
            )
            if obs.get("support"):
                evidence.append({**obs["support"], "device": obs["source"]})
            if obs.get("local_port_source") == "disagreement":
                notes.append("port_disagreement")
            if obs["match"] == "self_reference":
                notes.append("self_reference")
            elif obs["match"] in ("conflict", "address_conflict"):
                notes.append("neighbor_conflict")
        for item in (source, target):
            if not item:
                notes.append("endpoint_unavailable")
            else:
                notes.extend(item["reasons"])
        if source and target:
            a, b = [(item.get("mode") or "").casefold() for item in (source, target)]
            if (
                a == b == "trunk"
                and source["native"]
                and target["native"]
                and source["native"] != target["native"]
            ):
                notes.append("native_mismatch")
            if (a == "trunk" and b in {"access", "static access"}) or (
                b == "trunk" and a in {"access", "static access"}
            ):
                notes.append("mode_conflict")
            if (
                a in {"access", "static access"}
                and b in {"access", "static access"}
                and source["access"]
                and target["access"]
                and source["access"] != target["access"]
            ):
                notes.append("access_mismatch")
            if (
                source["root_id"]
                and target["root_id"]
                and (
                    _mac(source["root_id"]) != _mac(target["root_id"])
                    or source["root_priority"] != target["root_priority"]
                )
            ):
                notes.append("root_disagreement")
            if (
                source["stp"] == target["stp"] == "FWD"
                and "virtual_topology_unresolved" not in notes
            ):
                if {source["role"], target["role"]} != {"Root", "Desg"}:
                    if all(s["role"] in ("Root", "Desg") for s in (source, target)):
                        notes.append("role_disagreement")
                else:
                    lower, upper = (
                        (source, target)
                        if source["role"] == "Root"
                        else (target, source)
                    )
                    costs = [lower["root_cost"], upper["root_cost"], lower["port_cost"]]
                    if not all(
                        isinstance(v, str) and re.fullmatch("[0-9]{1,12}", v)
                        for v in costs
                    ):
                        notes.append("cost_unconfirmed")
                    elif int(costs[2]) <= 0 or int(costs[0]) != int(costs[1]) + int(
                        costs[2]
                    ):
                        notes.append("cost_disagreement")
        notes = _ordered(notes)
        return {
            **{
                k: pair[k]
                for k in (
                    "source",
                    "local_port",
                    "target",
                    "remote_port",
                    "both_ends",
                    "protocols",
                )
            },
            "assessment": _verdict(notes),
            "reasons": notes,
            "evidence": evidence,
            "reported": self.observations[pair["observations"][0] - 1]["neighbor"],
        }

    def view(self, vlan, source=None, target=None):
        vlan = policy_vlan(vlan)
        index = {
            (name, key): self._port(name, key, vlan) for name, key in sorted(self.ports)
        }
        ports = list(index.values())
        edges = [self._connection(pair, index) for pair in self.links]
        roots = []
        for name, p in self.profiles.items():
            if p not in {"cisco_ios", "cisco_nxos"}:
                continue
            for row, ref in self.rows.get((name, "stp_roots", None, vlan), ()):
                roots.append(
                    {**row, **ref, "earlier": name in self.earlier or self.recovery}
                )
        result = {
            "snapshot": self.snapshot,
            "vlan": vlan,
            "ports": ports,
            "links": edges,
            "roots": roots,
            "counts": dict(Counter(e["assessment"] for e in edges)),
            "earlier": sorted(self.profiles if self.recovery else self.earlier),
        }
        if source is not None or target is not None:
            if (
                source not in self.profiles
                or target not in self.profiles
                or source == target
            ):
                raise ValueError("choose two different inventory devices")
            result["path"] = path(edges, source, target)
        return result

    def preview(self):
        """Bounded offline tabs. The CLI accepts any individual VLAN on replay."""
        known = sorted(self.vlans, key=lambda v: (v not in self.important, int(v)))
        size = max(1, len(self.ports) + len(self.links) + len(self.profiles))
        count = min(MAX_VIEWS, MAX_EMBEDDED // size)
        return {
            "snapshot": self.snapshot,
            "coverage": self.coverage,
            **({"queries": self.queries} if self.queries else {}),
            "known": len(known),
            "omitted": max(0, len(known) - count),
            "pages": [self.view(tag) for tag in known[:count]],
        }


def path(links, source, target):
    """One shortest chain of supported observations. No inferred cables or packet tests."""
    usable = defaultdict(list)
    for i, row in enumerate(links, 1):
        if row["assessment"] != "supported":
            continue
        a, b = row["source"], row["target"]
        usable[a].append((b, i))
        usable[b].append((a, i))
    seen = {source: None}
    queue = deque([source])
    while queue and target not in seen:
        current = queue.popleft()
        for next_device, number in sorted(usable[current]):
            if next_device not in seen:
                seen[next_device] = (current, number)
                queue.append(next_device)
    result = {
        "source": source,
        "target": target,
        "status": "insufficient_evidence",
        "devices": [],
        "links": [],
    }
    if target not in seen:
        return result
    node = target
    result["devices"] = [node]
    while node != source:
        node, number = seen[node]
        result["devices"].append(node)
        result["links"].append(number)
    result["devices"].reverse()
    result["links"].reverse()
    result["status"] = "supported_chain"
    return result
