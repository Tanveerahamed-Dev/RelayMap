"""Per-run transaction limits. Operates only on already eligible device indices."""

import re
import time
from collections import Counter, defaultdict, deque
from concurrent.futures import FIRST_COMPLETED, wait
from dataclasses import dataclass

from .refresh import carried


@dataclass(frozen=True)
class Site:
    name: str
    limit: int
    devices: tuple[str, ...]


@dataclass(frozen=True)
class Limits:
    per_account: int | None
    sites: tuple[Site, ...]

    def record(self):
        return {
            **(
                {"per_account": self.per_account}
                if self.per_account is not None
                else {}
            ),
            **(
                {
                    "sites": [
                        {"name": s.name, "limit": s.limit, "devices": list(s.devices)}
                        for s in self.sites
                    ]
                }
                if self.sites
                else {}
            ),
        }


def _cap(value):
    if type(value) is not int or not 1 <= value <= 32:
        raise ValueError("each session limit must be an integer from 1 to 32")
    return value


def parse_limits(document, devices):
    """RelayMap-local input. Exact inventory labels only. Never accept credentials or hosts here."""
    from .collection_scope import Selection
    from .inventory import inventory

    if isinstance(devices, Selection):
        try:
            return parse_limits(document, devices.effective)
        except ValueError as problem:
            # An operator may already have complete assignments for the
            # source inventory. Validate every member before projecting it.
            try:
                original=inventory({"devices":devices.receipt()["source"]})
                full=parse_limits(document,original)
            except ValueError:
                raise problem from None
            names={d.name for d in devices}
            groups=[]
            for site in full.sites:
                members=tuple(name for name in site.devices if name in names)
                if members:
                    groups.append(Site(site.name,site.limit,members))
            reduced=Limits(full.per_account,tuple(groups))
            return parse_limits(reduced.record(),devices.effective)
    if (
        not isinstance(document, dict)
        or not document
        or set(document) - {"per_account", "sites"}
    ):
        raise ValueError("use per_account, sites or both for session limits")
    per_account = _cap(document["per_account"]) if "per_account" in document else None
    catalog = {d.name for d in devices}
    if not catalog or len(catalog) != len(devices):
        raise ValueError("session limits need a unique inventory")
    configured = document.get("sites", [])
    if "sites" in document and (
        not isinstance(configured, list) or not 1 <= len(configured) <= len(catalog)
    ):
        raise ValueError("provide a nonempty site list")
    used = set()
    sites = []
    names = set()
    for item in configured:
        if not isinstance(item, dict) or set(item) != {"name", "limit", "devices"}:
            raise ValueError("each site needs a name, a limit and a device list")
        name, members = item["name"], item["devices"]
        if (
            not isinstance(name, str)
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,47}", name)
            or name.casefold() in names
        ):
            raise ValueError("use unique non-secret site labels")
        names.add(name.casefold())
        if not isinstance(members, list) or not 1 <= len(members) <= len(catalog):
            raise ValueError("each site needs at least one listed device")
        for member in members:
            if not isinstance(member, str) or member not in catalog or member in used:
                raise ValueError(
                    "each device must appear in exactly one site using its inventory name"
                )
            used.add(member)
        sites.append(Site(name, _cap(item["limit"]), tuple(members)))
    if sites and used != catalog:
        raise ValueError(
            "site selection must cover the entire inventory including conditional devices"
        )
    return Limits(per_account, tuple(sites))


def positions(devices, limits):
    site_for = {d: s.name for s in limits.sites for d in s.devices}
    return tuple(
        (site_for.get(d.name), d.account if limits.per_account else None)
        for d in devices
    )


class Ready:
    """FIFO within a (site, account) pair. Rotate pairs, skipping saturated groups."""

    def __init__(self, indices, positions, limits):
        self.slots = positions
        self.caps = {site.name: site.limit for site in limits.sites}
        self.per_account = limits.per_account
        self.queues = defaultdict(deque)
        for index in indices:
            self.queues[positions[index]].append(index)
        self.order = deque(self.queues)
        # An upper bound avoids scanning every pending site while all the
        # slots for a shared account are occupied (and vice versa).
        self.capacity = sum(map(len, self.queues.values()))
        if self.per_account:
            self.capacity = min(
                self.capacity,
                self.per_account * len({account for _, account in self.order}),
            )
        if self.caps:
            self.capacity = min(
                self.capacity,
                sum(self.caps[s] for s in {site for site, _ in self.order}),
            )
        self.sites = Counter()
        self.accounts = Counter()
        self.busy = set()

    def take(self):
        if len(self.busy) >= self.capacity:
            return None
        for _ in range(len(self.order)):
            site, account = self.order.popleft()
            if (site is not None and self.sites[site] >= self.caps[site]) or (
                account is not None and self.accounts[account] >= self.per_account
            ):
                self.order.append((site, account))
                continue
            queue = self.queues[site, account]
            index = queue.popleft()
            if queue:
                self.order.append((site, account))
            self.busy.add(index)
            self.sites[site] += 1
            self.accounts[account] += 1
            return index
        return None

    def release(self, index):
        if index not in self.busy:
            raise ValueError("unmatched transaction release")
        site, account = self.slots[index]
        self.busy.remove(index)
        self.sites[site] -= 1
        self.accounts[account] -= 1


class Dispatcher:
    """A slot covers submit through completion, including final journal work."""

    def __init__(self, devices, limits, workers):
        self.slots = positions(devices, limits)
        self.workers = workers
        self.limits = limits
        self.events = []
        self.epoch = time.perf_counter_ns()

    def event(self, action, index):
        self.events.append([action, index, (time.perf_counter_ns() - self.epoch) // 1000])

    def batch(self, pool, indices, submit, stop):
        ready = Ready(indices, self.slots, self.limits)
        active = {}
        while True:
            while len(active) < self.workers and not stop.is_set():
                index = ready.take()
                if index is None:
                    break
                self.event("start", index)
                active[submit(pool, index)] = index
            if not active:
                if ready.order and not stop.is_set():
                    raise RuntimeError("no eligible session slot")
                return
            completed, _ = wait(active, return_when=FIRST_COMPLETED)
            for task in sorted(completed, key=active.__getitem__):
                index = active.pop(task)
                record = task.result()
                self.event("finish", index)
                ready.release(index)
                yield index, record


def _valid(condition):
    if not condition:
        raise ValueError("invalid transaction schedule")


def audit(devices, plan, records, events):
    """Check the ordered reservations, releases and observed peaks against the plan."""
    cfg = plan["settings"]
    workers = cfg["workers"]
    limits = parse_limits(cfg["limits"], devices)
    slots = positions(devices, limits)
    skip = carried(plan)
    batches = defaultdict(list)
    positions_by_index = {}
    for i, record in enumerate(records):
        if str(i) not in skip and record["depth"] is not None:
            batches[record["depth"]].append(i)
    _valid(type(events) is list and len(events) == 2 * sum(map(len, batches.values())))
    active = set()
    starts = {}
    counts = Counter()
    peaks = Counter()
    elapsed = cursor = 0
    for depth, indices in sorted(batches.items()):
        ready = Ready(indices, slots, limits)
        for _ in range(2 * len(indices)):
            event = events[cursor]
            cursor += 1
            _valid(type(event) is list and len(event) == 3)
            action, index, offset = event
            _valid(
                type(index) is int
                and 0 <= index < len(devices)
                and type(offset) is int
                and elapsed <= offset < 2**53
            )
            _valid(records[index]["depth"] == depth and str(index) not in skip)
            elapsed = offset
            site, _ = slots[index]
            keys = [("all", None)]
            if site is not None:
                keys.append(("site", site))
            keys.append(("account", devices[index].account))
            if action == "start":
                _valid(
                    len(active) < workers
                    and index not in starts
                    and index == ready.take()
                )
                active.add(index)
                for key in keys:
                    counts[key] += 1
                    peaks[key] = max(peaks[key], counts[key])
                starts[index] = (
                    cursor,
                    offset,
                    len(active),
                    counts["account", devices[index].account],
                    counts["site", site] if site else None,
                )
            else:
                _valid(action == "finish" and index in active)
                active.remove(index)
                ready.release(index)
                for key in keys:
                    counts[key] -= 1
                order, start, occupied, account_use, site_use = starts[index]
                # The recorded slot starts before submission and ends after
                # the transaction journal, using one process monotonic clock.
                _valid(offset - start >= records[index]["elapsed_ms"] * 1000)
                positions_by_index[index] = {
                    "admission": order,
                    "release": cursor,
                    "start_us": start,
                    "finish_us": offset,
                    "held_us": offset - start,
                    "active_at_start": occupied,
                    "account_at_start": account_use,
                    "site_at_start": site_use,
                }
        _valid(not active and not ready.order)
    _valid(peaks["all", None] <= workers and not any(counts.values()))
    for group in limits.sites:
        _valid(peaks["site", group.name] <= group.limit)
    if limits.per_account is not None:
        _valid(all(peaks["account", d.account] <= limits.per_account for d in devices))
    return peaks, positions_by_index


def effective(devices, workers=None, limits=None, parent=None):
    """A continuation or refresh inherits explicit parent limits unless replaced."""
    parent = parent or {}
    if limits is None and "limits" in parent:
        limits = parent["limits"]
    if workers is None:
        workers = parent["workers"] if "limits" in parent else 4
    if type(workers) is not int or not 1 <= workers <= 32:
        raise ValueError("workers must be 1..32")
    if isinstance(limits, Limits):
        limits = limits.record()
    return workers, (None if limits is None else parse_limits(limits, devices))


def describe(devices, workers, limits):
    return {
        "workers": workers,
        "limits": limits.record() if limits else None,
        "scope": "Per run. A slot includes the whole device transaction, including local evidence writes.",
        "devices": [
            {"device": d.name, "account": d.account, "site": site}
            for d, (site, _) in zip(devices, positions(devices, limits), strict=True)
        ]
        if limits
        else [],
    }


def summary(snapshot):
    from .inventory import inventory

    settings = snapshot.get("settings", {})
    data = {
        "snapshot": snapshot["id"],
        "source": snapshot["source"],
        "workers": settings.get("workers"),
    }
    if "limits" not in settings:
        return {
            **data,
            "state": "unrecorded",
            "scope": "No session limit receipt in this snapshot.",
        }
    devices = inventory({"devices": snapshot["inventory"]})
    limits = parse_limits(settings["limits"], devices)
    data.update(describe(devices, settings["workers"], limits))
    if snapshot["source"] == "recovery":
        return {
            **data,
            "state": "unsealed",
            "scope": "Recovery retains requested limits. Actual admissions are unverified.",
        }
    records = snapshot["devices"]
    peaks, rows = audit(devices, snapshot, records, snapshot["schedule"])
    retained = carried(snapshot)
    per_site = {s.name: s.limit for s in limits.sites}
    groups = {}
    for i, (device, record) in enumerate(zip(data["devices"], records, strict=True)):
        state = (
            "retained"
            if str(i) in retained
            else "not_observed"
            if record["depth"] is None
            else "processed"
        )
        device.update(
            state=state,
            depth=record["depth"] if state == "processed" else None,
            round=record["depth"] + 1 if state == "processed" else None,
            status=record["status"],
            **rows.get(i, {}),
        )
        for kind, limit in (
            ("site", per_site.get(device["site"])),
            ("account", limits.per_account),
        ):
            name = device[kind]
            if name is None:
                continue
            key = (kind, name)
            group = groups.setdefault(
                key,
                {
                    "kind": kind,
                    "name": name,
                    "limit": limit,
                    "peak": peaks[key],
                    "listed": 0,
                    "processed": 0,
                    "retained": 0,
                    "not_observed": 0,
                },
            )
            group["listed"] += 1
            group[state] += 1
    data.update(
        state="verified",
        groups=list(groups.values()),
        peak=peaks["all", None],
        processed=len(rows),
        duration_us=snapshot["schedule"][-1][2] if snapshot["schedule"] else 0,
    )
    return data
