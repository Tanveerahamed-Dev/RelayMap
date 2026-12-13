"""Map already validated local plans to the source catalog. No transport calls.

All grouping, identifiers and eligibility notes here are RelayMap display data.
No output of this module is a command source or an approval for acquisition.
"""

import hashlib
import os
from pathlib import Path

from . import apic_contract as apic
from . import catalyst_contract as catalyst
from . import (
    collection_scope,
    ios_health,
    junos_tables,
    route_limits,
    scopes,
    site_jobs,
    tree_scopes,
)
from . import manager_contract as manager
from . import meraki_contract as dashboard
from .catalog import command_for
from .editor import read_inventory
from .engine import encode
from .inventory import DEFAULT_VIA, inventory, read_json
from .storage import local_folder, local_output


def entry_id(section, profile, dataset):
    # Refer to the reviewed grammar, never to a different plan's example value.
    if section == "selection" and "." in dataset:
        dataset = dataset.partition(".")[0] + ".selector"
    return f"{section}/{profile}/{dataset}"


def _step(targets, label, value, when=(), branch=None):
    return {
        "sources": targets,
        "dataset": label,
        "request": value,
        "conditions": list(when),
        "branch": branch,
    }


def selection(profile, key, *, guard=False):
    """Connect a concrete validated selection with a worked example or a fixed table."""
    if profile == ios_health.PROFILE and key in ios_health.COMMANDS:
        return entry_id("native", profile, key)
    if profile == junos_tables.PROFILE and key in junos_tables.COMMANDS:
        return entry_id("native", profile, key)
    if tree_scopes.tag(key):
        return entry_id("selection", profile, key)
    if scopes.name_of(key):
        return entry_id("selection", profile, key)
    if route_limits.special(profile, key) or guard:
        return entry_id("selection", profile, key)
    return entry_id("fixed", profile, key)


def _device(device):
    preview = device.preview()
    p = device.platform
    steps = []
    start = (
        "Initial device"
        if device.seed
        else "Conditional device via " + ", ".join(device.via or DEFAULT_VIA)
    )
    if "session_setup" in preview:
        steps.append(
            _step(
                [entry_id("transport", p, "disable_paging")],
                "disable_paging",
                preview["session_setup"],
                ["SSH session setup"],
            )
        )
    if p == "auto":
        ids = [
            entry_id("fixed", candidate, "version") for candidate in device.candidates
        ]
        steps.append(
            _step(
                ids,
                "version",
                preview["commands"]["version"],
                ["One shared identification command"],
            )
        )
        for candidate, followups in preview["after_identification"].items():
            for key, command in followups.items():
                steps.append(
                    _step(
                        [selection(candidate, key)],
                        key,
                        command,
                        ["Only after matching " + candidate],
                        candidate,
                    )
                )
    else:
        rules = {r.target: r for r in device.route_limits}
        summaries = {r.summary: r for r in device.route_limits}
        for key, literal in preview["commands"].items():
            checks = []
            if device.require_vlan_layout and tree_scopes.layout_applies(p, [key]):
                checks.append("Require the original VLAN display checks")
            if device.confirm_platform and key != "version":
                checks.append("Confirm " + p)
            if name := preview.get("requires_observed_vrf", {}).get(key):
                checks.append("Observed VRF " + name)
            if vlan := preview.get("requires_active_vlan", {}).get(key):
                checks.append("Active VLAN " + vlan)
            if key in summaries:
                checks.append("Check counters for " + summaries[key].target)
            if key in rules:
                limit = rules[key]
                checks.append(limit.summary + " required")
                checks.extend(
                    f"{measure} ≤ {amount:,}"
                    for measure, amount in limit.settings().items()
                )
                checks.append(route_limits.UNITS[p].replace("_", " "))
            record = selection(p, key, guard=key in summaries)
            steps.append(_step([record], key, literal, checks))
    return {
        "platform": p,
        "via": device.transport,
        "start": start,
        "steps": steps,
        "adapter": entry_id("transport", p, device.transport)
        if "https_post" in preview
        else None,
    }


def _devices(devices, *, job=None):
    # Compact repeated schedules without exposing names, target addresses, paths or accounts.
    profiles = {}
    total = 0
    for n, d in enumerate(devices, 1):
        plan = _device(d)
        code = encode(plan)
        if code not in profiles:
            total += len(code)
            if total > 12 << 20:
                raise ValueError("source plan too large, split the inventory")
            profiles[code] = {"rows": [], **plan}
        profiles[code]["rows"].append(n)
    if job:
        identity = job.digest
    else:
        value = (
            devices.receipt()
            if isinstance(devices, collection_scope.Selection)
            else [d.record() for d in devices]
        )
        identity = hashlib.sha256(encode(value)).hexdigest()
    return {
        "type": "site" if job else "inventory",
        "method": job.method if job else None,
        "sha256": identity,
        "devices": len(devices),
        "groups": list(profiles.values()),
    }


def _controller(document):
    steps = []

    def add(profile, key, path, note):
        steps.append(
            _step([entry_id("controller", profile, key)], key, "GET " + path, [note])
        )

    if "organizationId" in document:
        scope = dashboard.parse_scope(document)
        profile = dashboard.PROFILE
        for op in scope.operations:
            note = (
                "Assignment inventory for each selected network"
                if op == dashboard.DEVICES
                else "Subject to assignment, owner and product checks"
            )
            if op in dashboard.PAGED:
                note += ". Continuation requires a valid page link"
            add(
                profile,
                dashboard.DATASETS[op],
                dashboard.ROOT + dashboard.PATHS[op],
                note,
            )
        start = f"{len(scope.networks)} selected networks"
    elif "manager" in document:
        scope = manager.parse_scope(document)
        profile = manager.PROFILE
        for key in (manager.DEVICES, *scope.tables):
            note = (
                "Controller inventory"
                if key == manager.DEVICES
                else "Observed, selected and reachable system"
            )
            if key == "bfd_sessions":
                note += " of type vedge"
            add(profile, key, manager.PATHS[key], note)
        start = f"{len(scope.system_ips)} selected system IDs"
    elif "controller" in document and "classes" in document:
        scope = apic.parse_scope(document)
        profile = apic.PROFILE
        for key in scope.classes:
            note = (
                "Tenant list without child policies"
                if key == "fvTenant"
                else "One selected class, no automatic paging"
            )
            add(profile, key, apic.PATHS[key], note)
        start = f"At most {len(scope.classes)} requests"
    elif "controller" in document:
        scope = catalyst.parse_scope(document)
        plan = catalyst.plan(scope)
        profile = catalyst.PROFILE
        for group in plan["groups"]:
            key = group["table"]
            count = catalyst.COUNT_KEYS[key]
            add(
                profile,
                count,
                catalyst.PATHS[count],
                f"Before {key}. Maximum {group['maximum']:,}",
            )
            add(
                profile,
                key,
                group["page_path"],
                f"Up to {group['maximum_pages']:,} pages of {group['page_limit']:,}",
            )
            add(profile, count, catalyst.PATHS[count], "Recheck count after pages")
        if plan["topology"]:
            add(
                profile,
                "topology",
                catalyst.PATHS["topology"],
                "Only after the selected lists reconcile",
            )
        start = f"At most {plan['max_requests']:,} requests"
    else:
        raise ValueError("unrecognized plan")
    return {
        "type": "controller",
        "method": None,
        "sha256": hashlib.sha256(encode(scope.record())).hexdigest(),
        "devices": None,
        "groups": [
            {
                "rows": [],
                "platform": profile,
                "via": "HTTPS",
                "start": start,
                "steps": steps,
                "adapter": None,
            }
        ],
    }


def _batch(record, digest=None):
    from . import batch, batch_plan

    approved, pin = batch.review_document(record, digest)
    grouped = []
    devices = 0
    for number, job in enumerate(approved["jobs"], 1):
        if job["type"] in batch_plan.DIRECT:
            targets = batch_plan.reviewed_devices(job)
            devices += len(targets)
            rows = _devices(targets)["groups"]
        elif job["type"] in batch_plan.EXPORTS:
            profile, fields = (
                (apic.PROFILE, apic.FIELDS)
                if job["type"] == "apic_export"
                else (manager.PROFILE, manager.PROPERTIES)
            )
            steps = [
                _step(
                    [entry_id("controller", profile, key)],
                    key,
                    "Saved export · " + key,
                    ["Table definition only. Its presence depends on the export."],
                )
                for key in fields
            ]
            rows = [
                {
                    "platform": profile,
                    "start": "Local export · no GET",
                    "via": "File",
                    "adapter": None,
                    "rows": [],
                    "steps": steps,
                }
            ]
        else:
            rows = _controller(job["scope"])["groups"]
        for group in rows:
            grouped.append(
                {
                    **group,
                    "source_position": number,
                    "adapter_kind": job["type"],
                    "live": job["live"],
                }
            )
    scope = {
        "type": "batch",
        "method": None,
        "sha256": pin,
        "devices": devices,
        "groups": grouped,
    }
    if len(encode(scope)) > 12 << 20:
        raise ValueError("batch selection index too large")
    return scope


def read_plan(path):
    if path is None:
        return None
    from . import batch, batch_plan

    if type(path) is batch_plan.Plan:
        return _batch(batch_plan.decode(path.raw), path.digest)
    path = Path(path)
    path = local_output(Path(os.path.normpath(local_folder(path.parent))) / path.name)
    try:
        if path.name.casefold().endswith(".site.json"):
            job = site_jobs.read_job(path)
            return _devices(job.devices, job=job)
        if path.suffix.casefold() == ".csv":
            return _devices(read_inventory(path))
        receipt = path.name.casefold() == batch.PLAN
        data = read_json(path, batch_plan.MAX_BYTES if receipt else 8 << 20)
        if not isinstance(data, dict):
            raise TypeError
        if set(data) == {"jobs", "parallel"}:
            return read_plan(batch_plan.load(path))
        if receipt and "manifest_sha256" in data:
            return _batch(batch._stored(path, batch_plan.MAX_BYTES))
        if "scope_format" in data:
            return _devices(collection_scope.verify_document(data))
        if "devices" in data:
            return _devices(inventory(data))
        return _controller(data)
    except (LookupError, ValueError, TypeError, OverflowError, RecursionError):
        raise ValueError(
            "check the inventory, site job, batch or controller scope and its size"
        ) from None


def check(plan, records):
    if not plan:
        return
    for group in plan["groups"]:
        p = group["platform"]
        if group["adapter"]:
            adapter = records.get(group["adapter"])
            if (
                not adapter
                or adapter["profile"] != p
                or adapter.get("method") != "POST"
            ):
                raise ValueError("source adapter mismatch")
        for s in group["steps"]:
            if not s["sources"]:
                raise ValueError("missing operation source")
            for target in s["sources"]:
                record = records.get(target)
                if not record:
                    raise ValueError("source selection unavailable")
                if (
                    p != "auto"
                    and p != record["profile"]
                    or s["branch"]
                    and s["branch"] != record["profile"]
                ):
                    raise ValueError("source platform mismatch")
                if target.startswith("selection/"):
                    expected = command_for(p, s["dataset"])
                    if (
                        selection(p, s["dataset"], guard=record["kind"] == "summary")
                        != target
                    ):
                        raise ValueError("source selector mismatch")
                elif target.startswith("controller/"):
                    export_kinds = {
                        "manager_export": (manager.PROFILE, manager.PROPERTIES),
                        "apic_export": (apic.PROFILE, apic.FIELDS),
                    }
                    if group.get("adapter_kind") in export_kinds:
                        profile, properties = export_kinds[group["adapter_kind"]]
                        if (
                            p != profile
                            or group["live"] is not False
                            or s["dataset"] not in properties
                        ):
                            raise ValueError("invalid export-only selection")
                        expected = "Saved export · " + s["dataset"]
                    elif record["method"] != "GET":
                        raise ValueError("unavailable controller method")
                    else:
                        expected = "GET " + record["path"]
                else:
                    expected = record.get("command")
                if record["dataset"] != s["dataset"] and not target.startswith(
                    "selection/"
                ):
                    raise ValueError("source dataset mismatch")
                if expected != s["request"]:
                    raise ValueError("source request mismatch")
