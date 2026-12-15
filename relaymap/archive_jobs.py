"""Prepare reviewed jobs from an independent inventory. This module never connects."""

import re
from collections import defaultdict
from dataclasses import replace
from pathlib import Path

from . import archive_bundle as bundle
from . import (
    archive_cisco,
    collection_scope,
    ios_health,
    scheduling,
    site_jobs,
    tree_scopes,
)
from .archive_match import PRIVATE_REQUESTS
from .archive_reader import decode, encoded, ensure, read_file, sha
from .catalog import COMMANDS
from .gap_plan import _preserve_names
from .inventory import inventory
from .storage import local_folder

JOB = "archive.site.json"
MANIFEST = "assignment.json"
PIN = "assignment.sha256"
LIMIT = 128 << 20


def _reason(device, matches, approved, labels):
    if not device.seed:
        return "conditional_device"
    if device.platform == "auto" or device.branches:
        return "needs_profile_review"
    if not matches:
        return "not_in_export"
    if len(matches) != 1:
        return "ambiguous_address"
    target = sha(encoded(device.host))
    other = approved.get(matches[0]["label_key"])
    owners = labels.get(sha(encoded(device.name.casefold())), set())
    if other not in (None, target) or owners - {target}:
        return "name_conflict"
    if matches[0]["profile"] != device.platform:
        return "different_profile"
    if matches[0]["state"] not in ("tracked", "no_readers"):
        return "unverified_log"
    if matches[0]["format"] != "structured":
        return "legacy_log"
    return None


def _decision(device, key, events):
    if key not in COMMANDS.get(device.platform, {}) and not (
        device.platform == ios_health.PROFILE and key in ios_health.COMMANDS
    ):
        return "special_selection"
    if not events:
        return "no_request"
    if len(events) != 1:
        return "multiple_attempts"
    event = events[0]
    if event["match"] != "exact":
        return "different_request"
    if (
        event["status"] != "parsed"
        or "archive_recovery" in event
        or "detail_correction" in event
    ):
        return "withheld"
    return "available"


def _reduce(devices, items, mode):
    grouped = defaultdict(list)
    labels = defaultdict(set)
    names = {d.name.casefold(): d.host for d in devices}
    if isinstance(devices, collection_scope.Selection):
        names.update(devices.reserved())
    approved = {sha(encoded(n)): sha(encoded(ip)) for n, ip in names.items()}
    for item in items:
        if item["label_key"]:
            labels[item["label_key"]].add(item["address_key"])
        if item["address_key"]:
            grouped[item["address_key"]].append(item)
    result = []
    chosen = []
    for device in devices:
        matches = grouped[sha(encoded(device.host))]
        problem = _reason(device, matches, approved, labels)
        source = matches[0] if not problem else None
        by_key = defaultdict(list)
        if source:
            for event in source["events"]:
                if event["match"] not in (*PRIVATE_REQUESTS, archive_cisco.FORM):
                    by_key[event["dataset"]].append(event)
        decisions = []
        for key in device.datasets:
            events = by_key[key]
            reason = problem or _decision(device, key, events)
            accepted = (
                reason == "available"
                if mode == "restore"
                else reason
                in ("no_request", "multiple_attempts", "different_request", "withheld")
            )
            decisions.append(
                {
                    "dataset": key,
                    "reason": reason,
                    "selected": accepted,
                    "events": [event["event"] for event in events],
                }
            )
        selected = {r["dataset"] for r in decisions if r["selected"]}
        # Retain the operator's platform confirmation and paired count gates.
        # Only already authorized prerequisites may return to this reduced plan.
        if selected and device.confirm_platform:
            selected.add("version")
        for rule in device.route_limits:
            if selected.intersection((rule.target, rule.summary)):
                if mode == "restore" and not {rule.target, rule.summary} <= selected:
                    selected.discard(rule.target)
                    selected.discard(rule.summary)
                elif rule.target in selected:
                    selected.add(rule.summary)
                elif rule.summary in selected:
                    selected.discard(rule.summary)
        if (
            selected
            and device.confirm_platform
            and mode == "restore"
            and not any(
                r["dataset"] == "version" and r["reason"] == "available"
                for r in decisions
            )
        ):
            selected.clear()
        if selected:
            ensure(selected <= set(device.datasets), "unexpected prerequisite")
            candidate = replace(
                device,
                datasets=tuple(k for k in device.datasets if k in selected),
                require_vlan_layout=bool(
                    (
                        device.require_vlan_layout
                        or tree_scopes.selections(device.datasets)
                    )
                    and tree_scopes.layout_applies(device.platform, selected)
                ),
                route_limits=tuple(
                    rule for rule in device.route_limits if rule.target in selected
                ),
            )
            ensure(
                all(device.commands.get(k) == v for k, v in candidate.commands.items()),
                "request outside the supplied inventory",
            )
            chosen.append(candidate)
        for r in decisions:
            picked = r["dataset"] in selected
            if picked and not r["selected"]:
                r["dependency"] = True
            if not picked and r["selected"]:
                r["dependency_missing"] = True
            r["selected"] = picked
        result.append(
            {
                "name": device.name,
                "profile": device.platform,
                "match": source["id"] if source else None,
                "tables": decisions,
            }
        )
    return chosen, result


def _package(
    review,
    source,
    config,
    mode,
    *,
    expected,
    before=None,
    workers=None,
    limits=None,
    stop=None,
    progress=None,
):
    ensure(mode in ("restore", "plan"), "choose restore or plan")
    ensure(
        isinstance(expected, str) and re.fullmatch("[a-f0-9]{64}", expected),
        "use a separately retained archive review digest",
    )
    raw = read_file(config, 8 << 20)
    document = decode(raw)
    devices = (
        collection_scope.verify_document(document)
        if isinstance(document, dict) and "scope_format" in document
        else inventory(document)
    )
    requested = {sha(encoded(d.host)): d for d in devices}
    saved = {}
    size = 0

    def keep(role, item, r, capture, rows, _):
        nonlocal size
        d = requested.get(item["address_key"])
        if (
            role == "current"
            and mode == "restore"
            and d
            and d.platform == item["profile"]
            and r["dataset"] in d.datasets
            and r["match"] == "exact"
            and "archive_recovery" not in r
            and "detail_correction" not in r
            and rows is not None
            and item["format"] == "structured"
        ):
            size += len(capture.body)
            ensure(size <= LIMIT, "split the restore inventory into smaller groups")
            saved[item["id"], r["event"]] = capture.body

    model, receipt = bundle.reconstruct(
        review,
        source,
        before=before,
        expected=expected,
        handler=keep,
        stop=stop,
        progress=progress,
    )
    latest = model["sources"][-1]
    chosen, positions = _reduce(devices, latest["devices"], mode)
    limits_raw = read_file(limits, 1 << 20) if limits is not None else None
    settings = decode(limits_raw) if limits_raw is not None else None
    if limits_raw is not None:
        ensure(isinstance(settings, dict) and settings, "expected session limits")
    workers, groups = scheduling.effective(devices, workers, settings)
    selected = sum(len(d.datasets) for d in chosen)
    metadata = {
        "mode": mode,
        "inventory_sha256": sha(raw),
        "review_sha256": receipt["sha256"],
        "source_sha256": latest["source"]["sha256"],
        "workers": workers,
        "limits_sha256": sha(limits_raw) if limits_raw is not None else None,
        "summary": {
            "devices": len(devices),
            "selected_devices": len(chosen),
            "tables": sum(len(p["tables"]) for p in positions),
            "selected": selected,
        },
        "decisions": positions,
    }
    files = {}
    if chosen:
        scoped = _preserve_names(devices, chosen)
        if groups is not None:
            active = {d.name for d in chosen}
            sites = []
            for site in groups.sites:
                members = tuple(name for name in site.devices if name in active)
                if members:
                    sites.append(replace(site, devices=members))
            groups = scheduling.Limits(groups.per_account, tuple(sites))
        job = site_jobs.issue(
            "Archive",
            sha(encoded(metadata))[:32],
            "files" if mode == "restore" else "live",
            scoped,
            workers=workers,
            limits=groups,
        )
        files[JOB] = job.raw
        metadata["job_sha256"] = job.digest
        if mode == "restore":
            for position in positions:
                for row in position["tables"]:
                    if row["selected"]:
                        ensure(
                            row["reason"] == "available" and len(row["events"]) == 1,
                            "ambiguous restore",
                        )
                        key = (position["match"], row["events"][0])
                        destination = (
                            "responses/"
                            + position["name"]
                            + "/"
                            + row["dataset"]
                            + ".txt"
                        )
                        ensure(
                            key in saved and destination not in files,
                            "response evidence missing",
                        )
                        files[destination] = saved[key]
    else:
        metadata["job_sha256"] = None
    metadata["hashes"] = {k: sha(v) for k, v in files.items()}
    files[MANIFEST] = encoded(metadata)
    files[PIN] = (sha(files[MANIFEST]) + "\n").encode()
    return files, {
        **metadata["summary"],
        "mode": mode,
        "job_sha256": metadata["job_sha256"],
        "sha256": sha(files[MANIFEST]),
    }


def _confirm(folder, files, summary, stop):
    path = local_folder(Path(folder))
    folders = {key.rpartition("/")[0] for key in files if "/" in key}
    if folders:
        folders.add("responses")
    expected = {key: True for key in files}
    expected.update({key: False for key in folders})
    # Visit only derived, validated file and directory names. No recursive walk
    # over unknown files or shortcuts in a supplied output.
    for name in ("", *sorted(folders)):
        if stop:
            stop()
        location = local_folder(path / name)
        allowed = {
            k.rpartition("/")[2] for k in expected if k.rpartition("/")[0] == name
        }
        ensure(
            {p.name for p in location.iterdir()} == allowed,
            "assignment file list differs",
        )
    for name, content in files.items():
        ensure(read_file(path / name, LIMIT) == content, "archive assignment changed")
    if JOB in files:
        site_jobs.read_job(path / JOB, summary["job_sha256"])


def prepare(
    review, source, config, destination, mode, *, assignment_sha256=None, **options
):
    stop = options.get("stop")
    if assignment_sha256 is None and Path(destination).exists():
        raise FileExistsError
    files, stats = _package(review, source, config, mode, **options)
    if assignment_sha256 is not None:
        ensure(
            stats["sha256"] == assignment_sha256, "archive assignment digest mismatch"
        )
    else:
        from .storage import create_local_folder

        target = create_local_folder(destination)
        for name, content in files.items():
            if stop:
                stop()
            path = target / name
            if path.parent != target:
                for folder in (target / "responses", path.parent):
                    if not folder.exists():
                        create_local_folder(folder)
            local_folder(path.parent)
            with path.open("xb") as stream:
                stream.write(content)
            ensure(read_file(path, LIMIT) == content, "assignment write failed")
    _confirm(destination, files, stats, stop)
    return stats
