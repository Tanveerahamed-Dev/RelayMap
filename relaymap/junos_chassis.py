"""Within-device Junos chassis correlations. A controller or peer cannot expand a run."""

from collections import Counter, defaultdict
from itertools import zip_longest

from . import junos_tables as vc
from .facts import observed
from .refresh import retained_names

TABLES = ("members", "ports", "pairs", "observers", "versions", "review", "coverage")
MAX_PROOF = 12


def available(snapshot):
    return any(
        d["platform"] == vc.PROFILE
        and any(r["dataset"] in vc.COMMANDS for r in d["results"])
        for d in snapshot["devices"]
    )


def _trust(value):
    return (
        bool(value.strip(".-0"))
        and value.casefold() not in {"none", "na", "unknown", "n/a", "unspecified"}
        and "..." not in value
    )


class Chassis:
    def __init__(self, device, basis, output, compact):
        self.device = device["name"]
        self.basis = basis
        self.data = output
        self.tables = {
            row["dataset"]: row
            for row in device["results"]
            if row["dataset"] in vc.COMMANDS
        }
        self.raw = defaultdict(list)
        for key, table in self.tables.items():
            self.add(
                "coverage",
                {
                    "selection": key,
                    "state": table["status"],
                    "rows": len(table["rows"]) if table["status"] == "ok" else None,
                    "error": table["error"],
                },
                [],
            )
        for row, ref in observed(device, *vc.COMMANDS):
            if compact:
                ref = {k: v for k, v in ref.items() if k != "sha256"}
            self.raw[ref["dataset"]].append((row, ref))
        self.roster = {}
        self.slots = defaultdict(list)
        self.valid = set()
        self.consensus = {}
        self.identities = {}
        self.views = set()

    def add(self, key, data, refs):
        out = {
            "device": self.device,
            "basis": self.basis,
            **data,
            "proof": refs[:MAX_PROOF],
            "additional": max(0, len(refs) - MAX_PROOF),
        }
        self.data[key].append(out)
        return out

    def warn(self, reason, subject, refs):
        self.add("review", {"reason": reason, "subject": subject}, refs)

    def collect(self):
        self.members()
        self.versions()
        self.topology()
        self.ports()

    def members(self):
        rows = self.raw[vc.MEMBERS]
        serials = Counter(row["serial_no"].casefold() for row, _ in rows)
        ranges = [
            list(map(int, r["fpc"].split("-"))) for r, _ in rows if "-" in r["fpc"]
        ]
        for row, ref in rows:
            key = row["member_id"]
            self.roster[key] = (row, ref)
            if row["fpc"].isdecimal():
                self.slots[row["fpc"]].append(key)
        for row, ref in rows:
            key = row["member_id"]
            if not row["fpc"].isdecimal():
                state = "slot_range"
            elif len(self.slots[row["fpc"]]) != 1 or any(
                a <= int(row["fpc"]) <= b for a, b in ranges
            ):
                state = "ambiguous_fpc"
            elif row["status"] != "Prsnt":
                state = "not_present"
            elif not _trust(row["serial_no"]):
                state = "serial_unconfirmed"
            elif serials[row["serial_no"].casefold()] != 1:
                state = "duplicate_serial"
            else:
                state = "identified"
                self.valid.add(key)
            if state != "identified":
                self.warn(state, key, [ref])
            if len(set(row["interface"])) != len(row["interface"]):
                self.warn("repeated_member_interface", key, [ref])
            missing = set(row["neighbor_id"]) - self.roster.keys()
            if missing:
                self.warn("unlisted_neighbor", key, [ref])
            if key in row["neighbor_id"]:
                self.warn("self_neighbor", key, [ref])
            self.add("members", {**row, "state": state}, [ref])

    def versions(self):
        for record, ref in self.raw[vc.VERSIONS]:
            label = record["section"]
            state = "separate_node" if label.startswith("node") else "version_only"
            match = None
            proof = [ref]
            if label.startswith("fpc") and vc.MEMBERS in self.tables:
                candidates = self.slots.get(label[3:], [])
                state = "unresolved_fpc"
                if len(candidates) == 1:
                    member = candidates[0]
                    row, source = self.roster[member]
                    proof.append(source)
                    if member in self.valid:
                        if row["model"] == record["model"]:
                            state = "same_fpc_model"
                            match = member
                        else:
                            state = "model_differs"
                if not match:
                    self.warn(state, label, proof)
            self.add("versions", {**record, "member": match, "state": state}, proof)

    def topology(self):
        """Preserve repeated observer blocks. Consensus requires the same scoped IDs and neighbors."""
        shapes = defaultdict(list)
        devices = defaultdict(set)
        systems = defaultdict(set)
        for row, ref in self.raw[vc.TOPOLOGY]:
            member, unit = row["member"], row["device"]
            self.views.add(row["observer"])
            signatures = tuple(
                sorted(
                    zip(
                        row["neighbor_member"],
                        row["neighbor_device"],
                        row["interface"],
                        strict=True,
                    )
                )
            )
            key = (member, unit)
            shapes[key].append((row, ref, signatures))
            devices[member].add(unit)
            systems[row["system_id"].casefold()].add(key)
        for key, values in shapes.items():
            member, unit = key
            row, _, sample = values[0]
            identity = (row["system_id"], row["status"], sample)
            systems_agree = all(
                (r["system_id"], r["status"], shape) == identity
                for r, _, shape in values
            )
            labels = [r["observer"] for r, _, _ in values]
            if not systems_agree:
                state = "views_disagree"
            elif len(systems[row["system_id"].casefold()]) != 1:
                state = "system_id_conflict"
            elif len(set(labels)) != len(self.views):
                state = "missing_view"
            elif len({i[2] for i in sample}) != len(sample):
                state = "interface_conflict"
            elif any((mid, uid) not in shapes for mid, uid, _ in sample):
                state = "unresolved_device"
            elif len(devices[member]) != 1:
                state = "multiple_device_ids"
            elif not _trust(row["system_id"]):
                state = "system_id_unknown"
            else:
                state = "consistent_views" if len(labels) > 1 else "single_view"
                self.consensus[member] = (
                    key,
                    set(sample),
                )
                self.identities[member] = [r[1] for r in values]
            refs = [v[1] for v in values]
            if state not in ("consistent_views", "single_view"):
                self.warn(state, member + " / " + unit, refs)
            self.add(
                "observers",
                {
                    "member": member,
                    "unit": unit,
                    "system_id": row["system_id"] if systems_agree else None,
                    "views": labels,
                    "state": state,
                    "neighbor_reports": len(sample) if systems_agree else None,
                },
                refs,
            )

    def owner(self, fpc):
        candidates = self.slots.get(fpc, [])
        return (
            candidates[0]
            if len(candidates) == 1 and candidates[0] in self.valid
            else None
        )

    def confirm(self, owner, row, ports, incoming, proof):
        peer = row["neighbor_id"]
        local = row["interface"]
        remote = row["neighbor_interface"]
        if not owner:
            return "unbound_local_member"
        if peer not in self.valid:
            return "unbound_remote_member"
        if owner == peer:
            return "self_report"
        (left, lr), (right, rr) = self.roster[owner], self.roster[peer]
        proof.extend((lr, rr))
        if len(ports[owner, local]) != 1:
            return "ambiguous_local_port"
        matches = ports.get((peer, remote), [])
        if len(matches) != 1:
            proof.extend(p[1] for p in matches[:3])
            return "ambiguous_remote_port" if matches else "remote_port_unconfirmed"
        other, source = matches[0]
        proof.append(source)
        if other["status"] != "Up":
            return "peer_port_not_up"
        if other["neighbor_id"] != owner or other["neighbor_interface"] != local:
            return "reverse_mismatch"
        if incoming[owner, local] != 1 or incoming[peer, remote] != 1:
            return "competing_neighbor"
        if row["speed_mbps"] != other["speed_mbps"]:
            return "speed_mismatch"
        for record, remote_owner, local_name in (
            (left, peer, local),
            (right, owner, remote),
        ):
            if record["interface"].count(local_name) != 1:
                return "member_port_unconfirmed"
            if (
                record["neighbor_id"][record["interface"].index(local_name)]
                != remote_owner
            ):
                return "member_pair_missing"
        if vc.TOPOLOGY in self.tables:
            if owner not in self.consensus or peer not in self.consensus:
                return "topology_unconfirmed"
            (a, neighbors), (b, others) = self.consensus[owner], self.consensus[peer]
            for first, second in zip_longest(
                self.identities[owner], self.identities[peer]
            ):
                proof.extend(source for source in (first, second) if source)
            if (*b, local) not in neighbors or (*a, remote) not in others:
                return "topology_pair_missing"
        return "reciprocal"

    def ports(self):
        ports = defaultdict(list)
        incoming = Counter()
        linked = set()
        for row, ref in self.raw[vc.PORTS]:
            owner = self.owner(row["fpc"])
            if owner:
                ports[owner, row["interface"]].append((row, ref))
            if row["status"] == "Up":
                incoming[row["neighbor_id"], row["neighbor_interface"]] += 1
        for row, ref in self.raw[vc.PORTS]:
            owner = self.owner(row["fpc"])
            proof = [ref]
            state = (
                "not_up"
                if row["status"] != "Up"
                else self.confirm(owner, row, ports, incoming, proof)
            )
            if state == "reciprocal":
                left = (owner, row["interface"])
                right = (row["neighbor_id"], row["neighbor_interface"])
                pair = tuple(sorted((left, right)))
                if pair not in linked:
                    self.add(
                        "pairs",
                        {
                            "left": left[0],
                            "left_port": left[1],
                            "right": right[0],
                            "right_port": right[1],
                            "speed_mbps": row["speed_mbps"],
                            "topology_checked": vc.TOPOLOGY in self.tables,
                        },
                        proof,
                    )
                    linked.add(pair)
            elif state != "not_up":
                self.warn(state, "FPC " + row["fpc"] + " / " + row["interface"], proof)
            self.add("ports", {**row, "member": owner, "state": state}, proof)


def observations(snapshot, *, compact=False):
    if not available(snapshot):
        raise ValueError("select a Junos chassis or numbered version table")
    retained = retained_names(snapshot)
    tables = {k: [] for k in TABLES}
    for device in snapshot["devices"]:
        if device["platform"] != vc.PROFILE:
            continue
        basis = (
            "retained"
            if device["name"] in retained
            else "recovery"
            if snapshot["source"] == "recovery"
            else "current"
        )
        Chassis(device, basis, tables, compact).collect()
    counts = {k: len(v) for k, v in tables.items()}
    limited = any(
        v["state"] != "ok" or v["basis"] != "current" for v in tables["coverage"]
    )
    return {
        "snapshot": snapshot["id"],
        "counts": counts,
        "incomplete": limited,
        "review_needed": limited or bool(counts["review"]),
        **tables,
    }
