"""Read-only APIC joins. Never use observed addresses as transport targets."""

import ipaddress
import re
from collections import defaultdict

from . import apic_contract as api
from .acquire import status
from .endpoint import _mac
from .inventory import validate_host

NODE = re.compile(r"topology/pod-([0-9]+)/node-([0-9]+)")
ADJACENCY = re.compile(
    r"(topology/pod-[0-9]+/node-[0-9]+)/sys/lldp/inst/if-\[([A-Za-z0-9./_-]+)\]/adj-[0-9]+"
)
EP_PATH = re.compile(r"(uni/tn-[^/]+/ap-[^/]+/epg-[^/]+)/cep-([0-9a-fA-F:]+)")
PAIR_PATH = re.compile(
    r"topology/pod-([0-9]+)/protpaths-([0-9]+)-([0-9]+)/pathep-\[([A-Za-z0-9./_-]+)\]"
)
TABLES = (
    "nodes",
    "neighbors",
    "groups",
    "endpoints",
    "contracts",
    "filters",
    "review",
    "receipts",
    "coverage",
    "objects",
)


def observed_ip(value):
    try:
        ip = ipaddress.ip_address(validate_host(value))
        if ip.is_loopback:
            return None
        return str(ip)
    except (ValueError, TypeError):
        return None


def _result(ledger, selection, items):
    kind = api.DATASETS[selection]
    requested = next((r for r in ledger.events if r["class"] in (kind, None)), None)
    projected = requested["projection_sha256"] if requested else None
    return {
        "dataset": selection,
        "command": "GET " + requested["path"]
        if requested and requested["path"]
        else None,
        "status": "ok" if items else "skipped",
        "error": None if items else "unbound_controller_object",
        "sha256": projected,
        "captured": requested["captured"] if requested else None,
        "elapsed_ms": requested["elapsed_ms"] if requested else None,
        "delivery": ("controller" if ledger.live else "offline")
        if requested
        else "not_sent",
        "phase": "parsed" if items else "controller_gap",
        "http_status": requested["http_status"] if requested else None,
        "api": None,
        "request": requested["ordinal"] if requested else None,
        "source_rows": [
            {
                "request": row["request"],
                "position": row["position"],
                "object": row["number"],
            }
            for row in items
        ],
        "digest_kind": "projection" if projected else None,
        "rows": [item["fields"] for item in items],
    }


def _device(ledger, row, system, member, neighbors):
    fields = row["fields"]
    changes = system["fields"] if system else {}
    tables = [_result(ledger, "devices", [row])]
    if system or "topSystem" in ledger.steps:
        tables.append(_result(ledger, "systems", [system] if system else []))
    if member:
        tables.append(_result(ledger, "membership", [member]))
    if neighbors:
        tables.append(_result(ledger, "lldp", neighbors))
    origin = (
        [ledger.scope.controller, ledger.scope.port]
        if ledger.scope
        else [ledger.events[0]["input_sha256"]]
    )
    return {
        "name": fields["dn"],
        "platform": api.PROFILE,
        "transport": "apic",
        "apic_origin": origin,
        "host": observed_ip(changes.get("oobMgmtAddr")),
        "port": None,
        "started": tables[0]["captured"],
        "finished": None,
        "elapsed_ms": None,
        "depth": None,
        "status": status(tables),
        "results": tables,
        "datasets": [r["dataset"] for r in tables],
        "session": {
            "mode": "apic",
            "attempted": False,
            "authenticated": False,
            "stage": "controller",
            "error": None,
            "login_ms": None,
            "setup": None,
        },
    }


class Model:
    def __init__(self, ledger):
        self.ledger = ledger
        self.by_kind = defaultdict(list)
        self.children = defaultdict(list)
        self.review = []
        self.by_dn = defaultdict(list)
        self.nodes = {}
        self.by_name = defaultdict(list)
        self.ll = defaultdict(list)
        self.records = []
        self.groups = {}
        self.catalog = defaultdict(list)
        for n, entry in enumerate(ledger.items, 1):
            item = {**entry, "number": n}
            self.records.append(item)
            self.by_kind[entry["kind"]].append(item)
            pos = (entry["request"], *entry["position"])
            if len(pos) > 2:
                self.children[pos[:-1]].append(item)
            if dn := entry["fields"].get("dn"):
                self.by_dn[entry["kind"], dn].append(item)

    def flag(self, code, *items):
        self.review.append(
            {
                "reason": code,
                "evidence": [i["number"] for i in items if i is not None][:8],
            }
        )

    def kids(self, item, kind):
        return [
            r
            for r in self.children[item["request"], *item["position"]]
            if r["kind"] == kind
        ]

    def one(self, kind, dn):
        matches = self.by_dn.get((kind, dn), [])
        return matches[0] if len(matches) == 1 else None

    def devices(self):
        ledger = self.ledger
        nodes = []
        memberships = defaultdict(list)
        systems = defaultdict(list)
        by_identity = defaultdict(list)
        for row in self.by_kind[api.NODES]:
            attrs = row["fields"]
            dn = attrs["dn"]
            m = NODE.fullmatch(dn)
            if not m or m[2] != attrs["id"] or not self.one(api.NODES, dn):
                self.flag("ambiguous_node_identity", row)
                continue
            self.nodes[dn] = row
            self.by_name[attrs["name"]].append(row)
            if attrs.get("serial"):
                by_identity[attrs["id"], attrs["serial"]].append(row)
        for row in self.by_kind["topSystem"]:
            attrs = row["fields"]
            dn, sep, _ = attrs["dn"].rpartition("/sys")
            match = NODE.fullmatch(dn)
            node = self.nodes.get(dn)
            if not node or not sep or not attrs["dn"].endswith("/sys") or not match:
                self.flag("unbound_system", row)
                continue
            systems[dn].append(row)
        for row in self.by_kind["fabricNodeIdentP"]:
            attrs = row["fields"]
            found = by_identity[attrs.get("nodeId"), attrs.get("serial")]
            if len(found) != 1:
                self.flag("unbound_membership", row)
                continue
            memberships[found[0]["fields"]["dn"]].append(row)
        reports = []
        for dn, node in self.nodes.items():
            attrs = node["fields"]
            pod = NODE.fullmatch(dn)[1]
            group = systems.get(dn, [])
            accepted = None
            if len(group) == 1 and self.one("topSystem", group[0]["fields"]["dn"]):
                f = group[0]["fields"]
                if (f.get("name"), f.get("role"), f.get("podId")) == (
                    attrs["name"],
                    attrs["role"],
                    pod,
                ):
                    accepted = group[0]
            if group and not accepted:
                self.flag("system_identity_conflict", node, *group[:4])
            if not group and ("topSystem" in ledger.steps or self.by_kind["topSystem"]):
                self.flag("missing_system", node)
            identities = memberships.get(dn, [])
            member = None
            if len(identities) == 1:
                f = identities[0]["fields"]
                if (
                    f.get("name") == attrs["name"]
                    and f.get("role") == attrs["role"]
                    and f["dn"] == "uni/controller/nodeidentpol/nodep-" + f["serial"]
                    and self.one("fabricNodeIdentP", f["dn"])
                ):
                    member = identities[0]
            if identities and not member:
                self.flag("membership_conflict", node, *identities[:4])
            if len(self.by_name[attrs["name"]]) > 1:
                self.flag("ambiguous_node_name", node)
            meta = accepted["fields"] if accepted else {}
            nodes.append(
                {
                    "node": dn,
                    "name": attrs["name"],
                    "role": attrs["role"],
                    "pod": pod,
                    "model": attrs.get("model"),
                    "serial": attrs.get("serial"),
                    "version": meta.get("version"),
                    "management": observed_ip(meta.get("oobMgmtAddr")),
                    "evidence": [r["number"] for r in (node, accepted, member) if r],
                }
            )
            reports.append((node, accepted, member))
        neighbors = self.adjacencies()
        records = [
            _device(ledger, n, s, m, self.ll[n["fields"]["dn"]]) for n, s, m in reports
        ]
        return nodes, neighbors, records

    def adjacencies(self):
        rows = []
        for row in self.by_kind["lldpAdjEp"]:
            attrs = row["fields"]
            match = ADJACENCY.fullmatch(attrs["dn"])
            if (
                not match
                or match[1] not in self.nodes
                or not self.one("lldpAdjEp", attrs["dn"])
            ):
                self.flag("unbound_neighbor", row)
                continue
            origin = match[1]
            self.ll[origin].append(row)
            targets = self.by_name.get(attrs.get("sysName"), [])
            target = (
                targets[0]
                if len(targets) == 1 and targets[0]["fields"]["dn"] != origin
                else None
            )
            desc = attrs.get("portDesc")
            if not target:
                self.flag("unresolved_system_name", row)
            rows.append(
                {
                    "node": origin,
                    "interface": match[2],
                    "reported": attrs.get("sysName"),
                    "peer": target["fields"]["dn"] if target else None,
                    "description": desc,
                    "evidence": [
                        r["number"] for r in (row, self.nodes[origin], target) if r
                    ],
                }
            )
        return rows

    def named(self, tenant, kind, name, *evidence):
        entries = self.catalog.get((tenant["number"], kind, name), ())
        if name and len(entries) == 1:
            return entries[0]
        self.flag("unresolved_" + kind, *evidence, *entries[:3])
        return None

    def register(self, parent, kind, prefix):
        """Only join unique complete identifiers within this parent."""
        by_name = defaultdict(list)
        by_rn = defaultdict(list)
        for row in self.kids(parent, kind):
            by_name[row["fields"].get("name")].append(row)
            by_rn[row["fields"]["rn"]].append(row)
        for name, rows in by_name.items():
            source = rows[0]
            rn = source["fields"]["rn"]
            if (
                not name
                or name.strip() != name
                or "/" in name
                or rn != prefix + name
                or len(rows) != 1
                or len(by_rn[rn]) != 1
            ):
                self.flag("ambiguous_" + kind, parent, *rows[:4])
            else:
                self.catalog[parent["number"], kind, name].append(source)
                yield source

    def references(self, owner, kind, field, prefix):
        """A child reference needs a matching relative name and a single owner-local occurrence."""
        rows = self.kids(owner, kind)
        names = defaultdict(list)
        relative = defaultdict(list)
        for r in rows:
            names[r["fields"].get(field)].append(r)
            relative[r["fields"]["rn"]].append(r)
        for name, group in names.items():
            first = group[0]["fields"]
            if (
                not name
                or name.strip() != name
                or "/" in name
                or len(group) != 1
                or first["rn"] != prefix + name
                or len(relative[first["rn"]]) != 1
            ):
                self.flag("inconsistent_" + kind, owner, *group[:4])
                continue
            yield group[0], name

    def tenants(self):
        groups = []
        contracts = []
        self.bindings = defaultdict(list)
        self.consumers = defaultdict(list)
        self.providers = defaultdict(list)
        self.filters = []
        for tenant in self.by_kind["fvTenant"]:
            t = tenant["fields"]
            dn = t["dn"]
            if (
                not t.get("name")
                or "/" in t["name"]
                or dn != "uni/tn-" + t["name"]
                or not self.one("fvTenant", dn)
            ):
                self.flag("ambiguous_tenant", tenant)
                continue
            if not self.children[tenant["request"], *tenant["position"]]:
                # A plain live tenant read has no policy descendants by design.
                continue
            for kind, prefix in (
                ("fvCtx", "ctx-"),
                ("fvBD", "BD-"),
                ("vzFilter", "flt-"),
            ):
                for row in self.register(tenant, kind, prefix):
                    if kind == "vzFilter":
                        for entry in self.register(row, "vzEntry", "e-"):
                            self.filters.append(
                                {
                                    "tenant": dn,
                                    "filter": row["fields"]["name"],
                                    "entry": entry["fields"],
                                    "evidence": [
                                        tenant["number"],
                                        row["number"],
                                        entry["number"],
                                    ],
                                }
                            )
            defined = list(self.register(tenant, "vzBrCP", "brc-"))
            bridges = {}
            for bridge in self.kids(tenant, "fvBD"):
                rels = self.kids(bridge, "fvRsCtx")
                if len(rels) != 1 or rels[0]["fields"]["rn"] != "rsctx":
                    self.flag("ambiguous_bridge_context", bridge, *rels[:3])
                    continue
                context = self.named(
                    tenant,
                    "fvCtx",
                    rels[0]["fields"].get("tnFvCtxName"),
                    bridge,
                    rels[0],
                )
                if context:
                    bridges[bridge["number"]] = (rels[0], context)
            for app in self.register(tenant, "fvAp", "ap-"):
                for epg in self.register(app, "fvAEPg", "epg-"):
                    group_dn = "/".join((dn, app["fields"]["rn"], epg["fields"]["rn"]))
                    row = {
                        "group": group_dn,
                        "tenant": t["name"],
                        "application": app["fields"]["name"],
                        "label": epg["fields"]["name"],
                        "bridge": None,
                        "context": None,
                        "bindings": 0,
                        "consumes": [],
                        "provides": [],
                        "evidence": [tenant["number"], app["number"], epg["number"]],
                    }
                    rels = self.kids(epg, "fvRsBd")
                    if len(rels) != 1 or rels[0]["fields"]["rn"] != "rsbd":
                        self.flag("ambiguous_group_bridge", epg, *rels[:3])
                    else:
                        bridge = self.named(
                            tenant,
                            "fvBD",
                            rels[0]["fields"].get("tnFvBDName"),
                            epg,
                            rels[0],
                        )
                        if bridge:
                            row["bridge"] = bridge["fields"]["name"]
                            row["evidence"].extend(
                                (rels[0]["number"], bridge["number"])
                            )
                            if bridge["number"] in bridges:
                                link, context = bridges[bridge["number"]]
                                row["context"] = context["fields"]["name"]
                                row["evidence"].extend(
                                    (link["number"], context["number"])
                                )
                    for rel in self.kids(epg, "fvRsPathAtt"):
                        f = rel["fields"]
                        if (
                            not f.get("tDn")
                            or not f.get("encap")
                            or f["rn"] != "rspathAtt-[" + f["tDn"] + "]"
                        ):
                            self.flag("invalid_group_binding", epg, rel)
                            continue
                        self.bindings[group_dn, f["tDn"]].append(rel)
                        row["bindings"] += 1
                        row["evidence"].append(rel["number"])
                    for kind, direction, refs, prefix in (
                        ("fvRsCons", "consumes", self.consumers, "rscons-"),
                        ("fvRsProv", "provides", self.providers, "rsprov-"),
                    ):
                        for rel, name in self.references(
                            epg, kind, "tnVzBrCPName", prefix
                        ):
                            contract = self.named(tenant, "vzBrCP", name, epg, rel)
                            if contract:
                                row[direction].append(name)
                                refs[contract["number"]].append(
                                    (group_dn, rel["number"])
                                )
                                row["evidence"].extend(
                                    (rel["number"], contract["number"])
                                )
                    groups.append(row)
                    self.groups[group_dn] = epg
            for contract in defined:
                number = contract["number"]
                referenced = []
                evidence = [tenant["number"], number]
                for subject in self.register(contract, "vzSubj", "subj-"):
                    evidence.append(subject["number"])
                    for rel, name in self.references(
                        subject, "vzRsSubjFiltAtt", "tnVzFilterName", "rssubjFiltAtt-"
                    ):
                        target = self.named(tenant, "vzFilter", name, contract, rel)
                        if target:
                            referenced.append(name)
                            evidence.extend((rel["number"], target["number"]))
                consumers = self.consumers[number]
                providers = self.providers[number]
                contracts.append(
                    {
                        "tenant": dn,
                        "contract": contract["fields"]["name"],
                        "scope": contract["fields"].get("scope"),
                        "consumed_by": [v[0] for v in consumers],
                        "provided_by": [v[0] for v in providers],
                        "filters": referenced,
                        "evidence": evidence + [v[1] for v in consumers + providers],
                    }
                )
        return groups, contracts

    def pair_index(self):
        pairs = defaultdict(list)
        members = defaultdict(list)
        for row in self.by_kind["fabricNodePEp"]:
            f = row["fields"]
            owner, sep, number = f["dn"].rpartition("/nodepep-")
            if (
                not sep
                or number != f.get("id")
                or not self.one("fabricExplicitGEp", owner)
            ):
                self.flag("unbound_pair_member", row)
                continue
            members[owner].append(row)
        for row in self.by_kind["fabricExplicitGEp"]:
            f = row["fields"]
            name = f.get("name")
            rows = members[f["dn"]]
            if (
                not name
                or f["dn"] != "uni/fabric/protpol/expgep-" + name
                or not self.one("fabricExplicitGEp", f["dn"])
                or len(rows) != 2
                or len({m["fields"]["id"] for m in rows}) != 2
            ):
                self.flag("unresolved_pair", row, *rows[:4])
                continue
            pairs[name].append((row, rows))
        return pairs

    def matched_binding(self, target, group, encap, pairs):
        # A matching configured path and explicit pair do not establish use or forwarding.
        match = PAIR_PATH.fullmatch(target)
        if not match:
            return None
        pod, left, right, name = match.groups()
        bindings = self.bindings.get((group, target), [])
        pairs = pairs.get(name, [])
        if (
            len(bindings) != 1
            or len(pairs) != 1
            or not encap
            or bindings[0]["fields"]["encap"] != encap
        ):
            return None
        pair, members = pairs[0]
        if {left, right} != {m["fields"]["id"] for m in members}:
            return None
        nodes = [
            self.nodes.get("topology/pod-" + pod + "/node-" + n) for n in (left, right)
        ]
        if any(not n or n["fields"]["role"] != "leaf" for n in nodes):
            return None
        return [n["number"] for n in (bindings[0], pair, *members, *nodes)]

    def endpoints(self):
        pairs = self.pair_index()
        observed = {}
        for row in self.by_kind["fvCEp"]:
            f = row["fields"]
            dn = f["dn"]
            match = EP_PATH.fullmatch(dn)
            mac = _mac(f.get("mac"))
            if (
                not match
                or not mac
                or _mac(match[2]) != mac
                or not self.one("fvCEp", dn)
            ):
                self.flag("ambiguous_endpoint", row)
                continue
            observed[dn] = (row, match[1], mac)
        addresses = defaultdict(list)
        paths = defaultdict(list)
        path_conflicts = set()
        path_reply = next(
            (r for r in self.ledger.events if r["class"] == "fvRsCEpToPathEp"), None
        )
        for kind, field, prefix, index in (
            ("fvIp", "addr", "/ip-[", addresses),
            ("fvRsCEpToPathEp", "tDn", "/rscEpToPathEp-[", paths),
        ):
            for row in self.by_kind[kind]:
                f = row["fields"]
                target = f.get(field)
                dn, sep, value = f["dn"].partition(prefix)
                if (
                    not target
                    or not sep
                    or value != target + "]"
                    or dn not in observed
                    or not self.one(kind, f["dn"])
                    or kind == "fvIp"
                    and not observed_ip(target)
                ):
                    if index is paths and dn in observed:
                        path_conflicts.add(dn)
                    self.flag("unbound_" + kind, row)
                    continue
                index[dn].append(row)
        rows = []
        for dn, (item, group, mac) in observed.items():
            attrs = item["fields"]
            epg = self.groups.get(group)
            if not epg:
                self.flag("endpoint_policy_unknown", item)
            evidence = [item["number"]]
            if epg:
                evidence.append(epg["number"])
            state = "not_selected"
            reported = None
            links = paths[dn]
            if dn in path_conflicts:
                state = "ambiguous_path"
                self.flag("conflicting_endpoint_path", item, *links[:4])
            elif len(links) > 1:
                state = "multiple_observed"
                self.flag("multiple_endpoint_paths", item, *links[:4])
            elif not links:
                if (
                    self.ledger.mode == api.EXPORT
                    or path_reply
                    and not path_reply["error"]
                ):
                    state = "no_observation"
                    self.flag("missing_endpoint_path", item)
                elif "fvRsCEpToPathEp" in self.ledger.steps:
                    state = "unavailable"
                    self.flag("endpoint_path_unavailable", item)
            else:
                reported = links[0]["fields"]["tDn"]
                proof = self.matched_binding(reported, group, attrs.get("encap"), pairs)
                if proof:
                    evidence.extend(proof)
                    state = "matches_configuration"
                else:
                    state = "observed_only"
                    self.flag("path_binding_unknown", item, links[0])
            evidence.extend(p["number"] for p in addresses[dn] + links)
            rows.append(
                {
                    "endpoint": dn,
                    "mac": mac,
                    "group": group,
                    "bound": bool(epg),
                    "encap": attrs.get("encap"),
                    "addresses": [p["fields"]["addr"] for p in addresses[dn]],
                    "path": reported,
                    "assessment": state,
                    "evidence": evidence,
                }
            )
        return rows


def coverage(ledger, counts):
    """Expose zero only when a selected class returned a verified empty list."""
    export = ledger.mode == api.EXPORT
    receipt = {r["class"]: r for r in ledger.events}
    slots = {name: i for i, name in enumerate(ledger.steps, 1)}
    rows = []
    for kind in api.FIELDS:
        key = None if export else kind
        event = receipt.get(key)
        count = counts.get(kind)
        reason = None
        if count is not None:
            state = "observed"
        elif event:
            if event["error"]:
                state = "rejected"
                reason = event["error"]
            elif export:
                state = "not_observed_in_export"
            else:
                state = "verified_empty"
                count = 0
        elif kind in api.PARENT:
            state = "export_only"
        elif key in slots:
            state = "not_reached"
            reason = ledger.halt
        else:
            state = "not_selected"
        rows.append(
            {
                "class": kind,
                "parent": api.PARENT.get(kind),
                "state": state,
                "objects": count,
                "step": slots.get(key),
                "receipt": event["ordinal"] if event else None,
                "reason": reason,
            }
        )
    return rows


def assemble(ledger, finished):
    model = Model(ledger)
    nodes, neighbors, devices = model.devices()
    groups, contracts = model.tenants()
    endpoints = model.endpoints()
    counts = {
        key: len(model.by_kind[key]) for key in api.FIELDS if model.by_kind.get(key)
    }
    meta = {
        "nodes": nodes,
        "neighbors": neighbors,
        "objects": model.records,
        "endpoints": endpoints,
        "groups": groups,
        "contracts": contracts,
        "filters": model.filters,
        "review": model.review,
        "counts": counts,
        "coverage": coverage(ledger, counts),
        "halt": ledger.halt,
        "omitted": ledger.omitted,
        "sample": ledger.sample,
        "receipts": ledger.events,
        "receipt_sha256": ledger.tail,
        "stored_bytes": ledger.size,
        "incomplete": bool(
            ledger.halt
            or ledger.omitted
            or model.review
            or not devices
            or ledger.plan["source"] == "recovery"
        ),
    }
    return {
        **ledger.plan,
        "finished": finished,
        "devices": devices,
        "links": [],
        "apic": meta,
    }


def summary(snapshot):
    meta = snapshot["apic"]
    return {
        "receipts": len(meta["receipts"]),
        "stored_bytes": meta["stored_bytes"],
        "sample": meta["sample"],
        "incomplete": meta["incomplete"],
        "halt": meta["halt"],
        "omitted": meta["omitted"],
        "counts": meta["counts"],
        "class_status": {row["class"]: row["state"] for row in meta["coverage"]},
        "review_items": len(meta["review"]),
        "matched_bindings": sum(
            e["assessment"] == "matches_configuration" for e in meta["endpoints"]
        ),
        **{
            k: len(meta[k])
            for k in TABLES
            if k not in ("review", "receipts", "coverage")
        },
    }


def review(snapshot):
    meta = snapshot["apic"]
    for item in meta["review"]:
        first = meta["objects"][item["evidence"][0] - 1] if item["evidence"] else None
        yield {
            "check": "controller_association",
            "detail": item["reason"],
            "subject": (first["kind"] + " #" + str(first["number"]))
            if first
            else "APIC",
            "devices": [],
            "evidence": [],
            "native_id": None,
            "source_request": first["request"] if first else None,
            "source_row": first["position"][0] if first else None,
            "group": "apic",
            "objects": item["evidence"],
        }


def origin(snapshot):
    if "apic" not in snapshot:
        return None
    mode = snapshot.get("original_source", snapshot["source"])
    if snapshot["scope"]:
        return (mode, snapshot["scope"]["controller"], snapshot["scope"]["port"])
    return (mode, snapshot["apic"]["receipts"][0]["input_sha256"] or snapshot["id"])
