"""Plan a smaller, independent direct capture for unresolved table positions.

Previous observations choose which approved prerequisites to request again.
They never make a non-seed eligible for the new collector.
"""

from collections import defaultdict
from dataclasses import dataclass, replace
from pathlib import Path

from . import collection_scope, scheduling, site_jobs, tree_scopes
from .batch_plan import _sha
from .editor import read_inventory
from .engine import verify
from .inventory import inventory, version_branches
from .refresh import carried
from .scopes import name_of
from .site_jobs import checksum, encode
from .storage import local_folder


@dataclass(frozen=True, slots=True)
class Selection:
    review: bytes
    job: site_jobs.Job | None

    def document(self):
        import json

        return json.loads(self.review)

    @property
    def digest(self):
        return checksum(self.review)


def require(condition, reason="inconsistent follow-up selection"):
    if not condition:
        raise ValueError(reason)


def load_run(path, expected):
    require(_sha(expected), "use the separately retained snapshot SHA-256")
    base = local_folder(path)
    snap = verify(base, expected=expected)
    require(
        not snap.get("provider") and snap["schema"] == 3,
        "select a current direct device collection",
    )
    require(
        snap["source"] in ("ssh", "network", "files", "toolkit"),
        "continue a recovered collection before planning a fresh capture",
    )
    return snap


def authorize(path, snapshot, job_sha256):
    """The operator supplies the local inventory again. An archive alone cannot issue work."""
    if snapshot.get("site_job") is not None:
        require(
            _sha(job_sha256) and Path(path).name.lower().endswith(".site.json"),
            "use the original site job and its separately retained job digest",
        )
        issued = site_jobs.read_job(path, job_sha256)
        require(
            issued.receipt() == snapshot["site_job"], "previous site assignment differs"
        )
        supplied = issued.devices
    else:
        require(job_sha256 is None, "the earlier collection had no site assignment")
        supplied = read_inventory(path)
    require(
        collection_scope.same_receipt(snapshot, supplied)
        and encode([d.record() for d in supplied]) == encode(snapshot["inventory"]),
        "the selected inventory or scope differs from the earlier run",
    )
    return supplied


def _select(values, allowed, label):
    if values is None:
        return set()
    require(
        isinstance(values, (tuple, list))
        and values
        and all(isinstance(v, str) and v in allowed for v in values)
        and len(values) == len(set(values)),
        "select distinct " + label + " with recorded gaps",
    )
    return set(values)


def _reason(record, key, retained, prior, live):
    if retained:
        return "retained_result"
    if prior["reason"] not in ("observed", "seed"):
        return prior["reason"]
    if live and record["session"]["authenticated"] is not True:
        return "login_unconfirmed"
    if (
        key != "version"
        and (record["declared_platform"] == "auto" or record["confirm_platform"])
        and (
            record["platform"] == "auto"
            or not record["results"]
            or record["results"][0]["status"] != "ok"
        )
    ):
        return "identity_unconfirmed"
    return None


def _controlled(device, keys):
    """Revalidate a strict subset. Preserve each guard, even when it was successful."""
    selected = set(keys)
    require(
        selected
        <= set(device.datasets) | {k for _, values in device.branches for k in values}
    )
    reasons = defaultdict(list)

    def keep(k, why):
        require(
            k in device.datasets, "a prerequisite is absent from the original inventory"
        )
        selected.add(k)
        if why not in reasons[k]:
            reasons[k].append(why)

    if device.platform == "auto" or device.confirm_platform:
        keep("version", "platform_check")
    for limit in device.route_limits:
        if limit.target in selected or limit.summary in selected:
            keep(limit.summary, "route_limit")
            keep(limit.target, "guarded_route")
    for key in tuple(selected):
        if name_of(key):
            keep("vrfs", "routing_scope")
        if tree_scopes.tag(key):
            keep("vlans", "vlan_state")
    return selected, reasons


def _device(device, observed, keys):
    """Only the already observed auto branch may have work after identification."""
    if device.platform == "auto":
        profile = observed["platform"]
        active = device.active_datasets(profile)
        followups = tuple(key for key in active if key in keys and key != "version")
        if profile == "auto":
            require(not followups)
        branches = version_branches(
            {p: list(followups) if p == profile else [] for p in device.candidates}
        )
        new = replace(device, datasets=("version",), branches=branches)
        require(
            set(new.candidates) == set(device.candidates)
            and new.commands["version"] == device.commands["version"]
        )
        for p, branch in new.branches:
            require(all(k in device.active_datasets(p) for k in branch))
    else:
        new = replace(
            device,
            datasets=tuple(k for k in device.datasets if k in keys),
            # Dropping the final per-VLAN request must not relax validation
            # of surviving VLAN lists or NX-OS switchport responses.
            require_vlan_layout=bool(
                (device.require_vlan_layout or tree_scopes.selections(device.datasets))
                and tree_scopes.layout_applies(device.platform, keys)
            ),
            route_limits=tuple(
                rule for rule in device.route_limits if rule.target in keys
            ),
        )
        require(
            all(device.commands.get(key) == cmd for key, cmd in new.commands.items())
        )
    require(set(new.active_datasets(observed["platform"])) == keys)
    return new


def _preserve_names(previous, chosen):
    """Retain excluded aliases for conflict detection, with no additional eligible targets."""
    original = (
        inventory({"devices": previous.receipt()["source"]})
        if isinstance(previous, collection_scope.Selection)
        else previous
    )
    active = {d.name: d for d in chosen}
    omitted = [d.name for d in original if d.name not in active]
    if not omitted:
        result = tuple(chosen)
    else:
        original = [active.get(d.name, d) for d in original]
        result = collection_scope.prepare(
            original,
            {
                "rules": [
                    {
                        "name": "Outside follow-up",
                        "devices": omitted,
                        "omit_device": True,
                    }
                ]
            },
        )
    require(
        tuple(result) == tuple(chosen), "the reduced list changed during validation"
    )
    return result


def _limits(snapshot, previous, active):
    settings = snapshot["settings"]
    limit = None
    if "limits" in settings:
        original = scheduling.parse_limits(settings["limits"], previous)
        enabled = {d.name for d in active}
        groups = []
        for group in original.sites:
            keep = tuple(n for n in group.devices if n in enabled)
            if keep:
                groups.append(replace(group, devices=keep))
        limit = scheduling.Limits(original.per_account, tuple(groups))
    return settings["workers"], limit


def _assemble(snapshot, prior_pin, inventory_rows, keys_by_name, selectors):
    records = {r["name"]: r for r in snapshot["devices"]}
    method = "live" if snapshot["source"] in ("network", "ssh") else snapshot["source"]
    chosen = []
    for device in inventory_rows:
        if device.name not in keys_by_name:
            continue
        reduced = _device(device, records[device.name], keys_by_name[device.name])
        chosen.append(reduced)
    if not chosen:
        return None
    active = _preserve_names(inventory_rows, chosen)
    workers, limits = _limits(snapshot, inventory_rows, active)
    # The local grouping identifier includes the earlier receipt and selected keys.
    token = checksum(encode(["gaps", 1, prior_pin, selectors]))[:32]
    name = snapshot.get("site_job", {}).get("site", "FollowUp")
    return site_jobs.issue(name, token, method, active, workers=workers, limits=limits)


def _routes(snap, prior, carried_positions, live):
    """Find one deterministic, earlier observation chain for each reachable device."""
    links = {}
    available = {}
    records = snap["devices"]
    positions = {r["name"]: i for i, r in enumerate(records)}
    for i in sorted(
        range(len(records)),
        key=lambda idx: (
            records[idx]["depth"]
            if records[idx]["depth"] is not None
            else len(records) + 1
        ),
    ):
        item = records[i]
        name = item["name"]
        event = prior[i]
        require(event["device"] == name and event["host"] == item["host"])
        if _reason(item, "version", str(i) in carried_positions, event, live):
            continue
        if event["reason"] == "seed":
            if item["seed"]:
                available[name] = None
            continue
        for proof in event["evidence"]:
            source = proof["device"]
            if (
                source not in available
                or proof.get("basis") == "retained"
                or proof["conflict"]
            ):
                continue
            sender = records[positions[source]]
            if sender["depth"] + 1 != item["depth"]:
                continue
            task = next(
                (r for r in sender["results"] if r["dataset"] == proof["dataset"]), None
            )
            require(
                task and task["status"] == "ok" and task["sha256"] == proof["sha256"]
            )
            available[name] = source
            links[name] = proof
            break
    return links, available


def _choose(snap, devices, datasets, tables):
    records = snap["devices"]
    missing = [
        (d["name"], r["dataset"])
        for d in records
        for r in d["results"]
        if r["status"] != "ok"
    ]
    if tables is not None:
        require(
            devices is None and datasets is None,
            "choose table pairs or device and dataset filters",
        )
        identities = {n + "/" + k: (n, k) for n, k in missing}
        exact = _select(tables, set(identities), "device/table pairs")
        return (
            missing,
            {identities[pair] for pair in exact},
            {"devices": [], "datasets": [], "tables": sorted(exact)},
        )
    names = _select(devices, {n for n, _ in missing}, "device names")
    keys = _select(datasets, {k for _, k in missing}, "datasets")
    wanted = {
        (n, k)
        for n, k in missing
        if (not names or n in names) and (not keys or k in keys)
    }
    require(
        names <= {n for n, k in wanted} and keys <= {k for n, k in wanted},
        "selected filters do not match a recorded gap",
    )
    return (
        missing,
        wanted,
        {"devices": sorted(names), "datasets": sorted(keys), "tables": []},
    )


def compile_selection(snap, prior_pin, *, devices=None, datasets=None, tables=None):
    """Only used on a replayed snapshot. Never infer targets, commands or aliases."""
    previous = collection_scope.bind(snap)
    discovered = snap["discovery"]
    retained = carried(snap)
    live = snap["source"] in ("ssh", "network")
    links, reachable = _routes(snap, discovered, retained, live)
    missing, wanted, selectors = _choose(snap, devices, datasets, tables)
    planned = defaultdict(set)
    held = {}
    reasons = defaultdict(set)
    selected_paths = {}
    approved = {d.name: d for d in previous}
    for i, (device, row, trail) in enumerate(
        zip(previous, snap["devices"], discovered, strict=True)
    ):
        name = device.name
        for item in row["results"]:
            key = item["dataset"]
            if (name, key) not in wanted:
                continue
            blocked = _reason(row, key, str(i) in retained, trail, live)
            if not blocked and name not in reachable:
                blocked = "no_fresh_path"
            if not blocked and any(
                bound.summary == key and (name, bound.target) not in wanted
                for bound in device.route_limits
            ):
                blocked = "select_guarded_route"
            if blocked:
                held[name, key] = blocked
                continue
            planned[name].add(key)
            reasons[name, key].add("gap")
            # Earlier observations only determine a small list of witnesses to ask again.
            current = name
            while current in links and current not in selected_paths:
                observation = links[current]
                previous_name = observation["device"]
                evidence = observation["dataset"]
                planned[previous_name].add(evidence)
                reasons[previous_name, evidence].add("discovery")
                if "vrf_row" in observation:
                    require("vrfs" in approved[previous_name].datasets)
                    planned[previous_name].add("vrfs")
                    reasons[previous_name, "vrfs"].add("routing_scope")
                selected_paths[current] = observation
                current = previous_name
    for name, start in list(planned.items()):
        planned[name], support = _controlled(approved[name], start)
        for key, why in support.items():
            reasons[name, key].update(why)
    job = _assemble(snap, prior_pin, previous, planned, selectors)
    reduced = {d.name: d for d in job.devices} if job else {}
    positions = {name: i for i, name in enumerate(reduced, 1)}
    rows = []
    prerequisites = 0
    for position, record in enumerate(snap["devices"], 1):
        name = record["name"]
        for task in record["results"]:
            key = task["dataset"]
            if (name, key) in held:
                role = "held"
            elif (name, key) in wanted:
                role = "gap"
            elif key in planned.get(name, ()):
                role = "support"
                prerequisites += 1
            else:
                continue
            if role != "held":
                require(
                    key in planned[name] and name in reduced and (name, key) in reasons
                )
            rows.append(
                {
                    "original_position": position,
                    "position": positions.get(name) if role != "held" else None,
                    "name": name,
                    "profile": record["platform"],
                    "dataset": key,
                    "role": role,
                    "reasons": sorted(reasons[name, key])
                    if role != "held"
                    else [held[name, key]],
                    "prior_command": task["command"],
                    "prior_status": task["status"],
                    "prior_error": task["error"],
                    "prior_sha256": task["sha256"],
                }
            )
    goals = len(wanted) - len(held)
    requested = sum(map(len, planned.values()))
    require(requested == goals + prerequisites and len(rows) == requested + len(held))
    summary = {
        "previous_devices": len(previous),
        "previous_tables": sum(len(row["results"]) for row in snap["devices"]),
        "previous_gaps": len(missing),
        "outside_selection": len(missing) - len(wanted),
        "held": len(held),
        "target_gaps": goals,
        "prerequisites": prerequisites,
        "planned_tables": requested,
        "planned_devices": len(reduced),
        "conditional_devices": sum(not d.seed for d in reduced.values()),
        "session_setup": sum(d.disable_paging for d in reduced.values()),
    }
    doc = {
        "format": 1,
        "prior_id": snap["id"],
        "prior_sha256": prior_pin,
        "prior_source": snap["source"],
        "prior_collector": snap["versions"]["relaymap"],
        "prior_assignment": snap.get("site_job"),
        "selectors": selectors,
        "summary": summary,
        "job": job.summary() if job else None,
        "controls": scheduling.describe(job.devices, job.workers, job.limits)
        if job
        else None,
        "targets": [d.preview() for d in reduced.values()],
        "discovery": [
            {"target": name, "previous": selected_paths[name]}
            for name in reduced
            if name in selected_paths
        ],
        "tables": rows,
    }
    require(summary["conditional_devices"] == len(doc["discovery"]))
    raw = encode(doc)
    require(
        len(raw) <= 32 << 20,
        "follow-up review too large, select fewer devices or datasets",
    )
    return Selection(raw, job)


def plan(
    config,
    previous,
    *,
    expected,
    job_sha256=None,
    devices=None,
    datasets=None,
    tables=None,
):
    snap = load_run(previous, expected)
    authorize(config, snap, job_sha256)
    return compile_selection(
        snap, expected, devices=devices, datasets=datasets, tables=tables
    )
