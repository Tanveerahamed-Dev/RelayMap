"""Repeat only named source jobs. Stored batch records alone never authorize a run."""

import dataclasses
import os
import re
from pathlib import Path

from . import BATCH, SELECTED_BATCHES, batch, batch_tables
from . import batch_plan as plans
from .batch_plan import encoded, sha
from .inventory import read_file
from .storage import local_folder

ACCEPTED = {"complete", "partial", "review"}
UNAVAILABLE = {
    "missing",
    "unreadable",
    "unsealed",
    "scope_mismatch",
    "verification_failed",
    "unbound_snapshot",
    "not_started",
    "duplicate_snapshot",
}
TOTALS = ("devices", "parsed", "table_records", "receipts", "findings")
REFERENCES = ("snapshot", "snapshot_sha256")


@dataclasses.dataclass(frozen=True, slots=True)
class Origin:
    folder: Path
    expected: str
    names: tuple[str, ...]
    source: Path | None = None


def require(test, reason="invalid source history"):
    if not test:
        raise ValueError(reason)


def canonical_folder(value):
    checked = local_folder(value)
    return local_folder(Path(os.path.normpath(checked)), strict=True)


def _load(folder, expected, source):
    require(
        plans._sha(expected),
        "use the independently retained previous batch result digest",
    )
    safe = canonical_folder(folder)
    original = canonical_folder(source) if source is not None else None
    tables = {}
    verified = batch.verify_batch(
        safe, expected=expected, source=original, _retained=tables
    )
    approved, code = batch._review(safe, verified["plan_sha256"])
    require(
        code == verified["plan_sha256"]
        and len(approved["jobs"]) == len(verified["jobs"])
    )
    return safe, original, approved, verified, tables


def choices(folder, *, expected, source=None):
    """Show the verified source names and states without opening a new configuration."""
    _safe, _original, _approved, verified, _ = _load(folder, expected, source)
    return {
        "batch": verified["batch"],
        "sha256": verified["sha256"],
        "recovered": verified["recovered"],
        "jobs": [
            {
                k: row.get(k)
                for k in ("name", "position", "state", "type", "live", *TOTALS)
            }
            for row in verified["jobs"]
        ],
    }


def _selected(verified, names):
    require(
        isinstance(names, (list, tuple))
        and names
        and all(isinstance(n, str) and n for n in names)
        and len(names) == len(set(names)),
        "select distinct source names from the previous batch",
    )
    wanted = set(names)
    positions = [i for i, job in enumerate(verified["jobs"]) if job["name"] in wanted]
    require(
        len(positions) == len(wanted),
        "select exact source names from the previous batch",
    )
    return positions


def _old_position(approved, local_index):
    if "repeat" in approved:
        return approved["repeat"]["jobs"][local_index]["original_position"]
    return local_index + 1


def _original_size(approved):
    return (
        approved["repeat"]["original_jobs"]
        if "repeat" in approved
        else len(approved["jobs"])
    )


def _row(record, previous, old_job, original_position, tables):
    fixed = old_job.copy()
    # An explicitly reviewed local export can contain newly supplied evidence.
    # Its location, provider, controller selection and trust must remain fixed.
    if old_job["type"] in plans.EXPORTS:
        fixed["export_sha256"] = record.get("export_sha256")
    require(
        encoded(fixed) == encoded(record),
        "the selected job, trust or input location changed. Review a new batch instead",
    )
    require(previous["type"] == record["type"] and previous["name"] == record["name"])
    old = old_job.get("export_sha256")
    return {
        "previous_position": previous["position"],
        "original_position": original_position,
        "name": previous["name"],
        "tables": tables,
        "state": previous["state"],
        "prior_export_sha256": old,
        "export_changed": old != record.get("export_sha256"),
        **{key: previous.get(key) for key in (*TOTALS, *REFERENCES)},
    }


def _link(approved, verified, positions, current, tables):
    require(approved["manifest_sha256"] == current["manifest_sha256"])
    require(current["parallel"] == min(approved["parallel"], len(positions)))
    jobs = [
        _row(
            record,
            verified["jobs"][old],
            approved["jobs"][old],
            _old_position(approved, old),
            tables.get(old + 1),
        )
        for record, old in zip(current["jobs"], positions, strict=True)
    ]
    return {
        "batch": verified["batch"],
        "collector": verified["collector"],
        "recovered": verified["recovered"],
        "result_sha256": verified["sha256"],
        "plan_sha256": verified["plan_sha256"],
        "previous_jobs": len(verified["jobs"]),
        "original_jobs": _original_size(approved),
        "jobs": jobs,
    }


def review(config, folder, *, expected, names, source=None):
    """Reopen the source receipt, then compile only the selected original job entries."""
    safe, original, approved, verified, tables = _load(folder, expected, source)
    positions = _selected(verified, names)
    path = plans._local(Path.cwd(), os.fspath(config))
    manifest = plans.decode(read_file(path, 1 << 20))
    require(
        sha(encoded(manifest)) == approved["manifest_sha256"],
        "use the original batch JSON, with the original job definitions and order",
    )
    require(
        set(manifest) == {"parallel", "jobs"}
        and isinstance(manifest["jobs"], list)
        and len(manifest["jobs"]) == _original_size(approved)
    )
    reduced = {
        "parallel": min(approved["parallel"], len(positions)),
        "jobs": [manifest["jobs"][_old_position(approved, i) - 1] for i in positions],
    }
    current = plans.compile_plan(reduced, path.parent, config=path)
    doc = plans.decode(current.raw)
    doc["manifest_sha256"] = approved["manifest_sha256"]
    doc["repeat"] = _link(approved, verified, positions, doc, tables)
    plans.validate_record(doc)
    raw = encoded(doc)
    require(len(raw) <= plans.MAX_BYTES, "repeat review is too large")
    link = Origin(
        safe, verified["sha256"], tuple(j.name for j in current.items), original
    )
    return dataclasses.replace(current, raw=raw, digest=sha(raw), repeat=link)


def reload(plan):
    info = plan.repeat
    require(
        type(info) is Origin and isinstance(plan.config, Path),
        "repeat the original selection review",
    )
    return review(
        plan.config,
        info.folder,
        expected=info.expected,
        names=info.names,
        source=info.source,
    )


def protect(plan, out):
    if plan.repeat is None:
        return
    require(type(plan.repeat) is Origin)
    dest = Path(os.path.normpath(out))
    for path in (plan.repeat.folder, plan.repeat.source):
        if path is None:
            continue
        old = canonical_folder(path)
        require(
            not dest.is_relative_to(old),
            "choose a new destination outside the earlier collection",
        )


def validate(doc):
    link = doc["repeat"]
    require(
        doc["collector"] in SELECTED_BATCHES
        and type(link) is dict
        and set(link)
        == {
            "batch",
            "collector",
            "recovered",
            "result_sha256",
            "plan_sha256",
            "previous_jobs",
            "original_jobs",
            "jobs",
        }
    )
    require(type(link["batch"]) is str and re.fullmatch("[0-9a-f]{32}", link["batch"]))
    require(link["collector"] in BATCH and type(link["recovered"]) is bool)
    require(plans._sha(link["result_sha256"]) and plans._sha(link["plan_sha256"]))
    require(isinstance(link["jobs"], list) and len(link["jobs"]) == len(doc["jobs"]))
    require(
        type(link["previous_jobs"]) is int
        and type(link["original_jobs"]) is int
        and 1
        <= len(link["jobs"])
        <= link["previous_jobs"]
        <= link["original_jobs"]
        <= plans.MAX_JOBS
    )
    require(doc["parallel"] <= len(doc["jobs"]))
    last = initial = 0
    ids = set()
    for previous, record in zip(link["jobs"], doc["jobs"], strict=True):
        require(
            type(previous) is dict
            and set(previous)
            == {
                "previous_position",
                "original_position",
                "tables",
                "name",
                "state",
                "prior_export_sha256",
                "export_changed",
                *TOTALS,
                *REFERENCES,
            }
        )
        local = previous["previous_position"]
        root = previous["original_position"]
        require(
            type(local) is int
            and type(root) is int
            and last < local <= link["previous_jobs"]
            and initial < root <= link["original_jobs"]
            and root - initial >= local - last
            and local <= root
            and root - local <= link["original_jobs"] - link["previous_jobs"]
        )
        last, initial = local, root
        require(
            previous["name"] == record["name"]
            and type(previous["export_changed"]) is bool
        )
        pin = previous["prior_export_sha256"]
        require(
            (plans._sha(pin) if record["type"] in plans.EXPORTS else pin is None)
            and previous["export_changed"] is (pin != record.get("export_sha256"))
        )
        if record["type"] not in plans.DIRECT or previous["state"] not in ACCEPTED:
            require(previous["tables"] is None)
        if previous["state"] in ACCEPTED:
            require(
                plans._sha(previous["snapshot_sha256"])
                and type(previous["snapshot"]) is str
                and re.fullmatch("[0-9a-f]{32}", previous["snapshot"])
                and previous["snapshot"] not in ids
            )
            ids.add(previous["snapshot"])
            require(all(type(previous[k]) is int and 0 <= previous[k] for k in TOTALS))
            require(previous["parsed"] <= previous["table_records"])
            if record["type"] in plans.DIRECT:
                require(
                    batch_tables.valid(
                        previous["tables"],
                        previous["table_records"],
                        previous["parsed"],
                    )
                )
        else:
            require(
                previous["state"] in UNAVAILABLE
                and all(previous[k] is None for k in (*TOTALS, *REFERENCES))
            )


def check_parent(current, folder, source=None):
    require("repeat" in current, "choose a repeated batch to verify against a parent")
    ref = current["repeat"]
    _, _, approved, verified, tables = _load(folder, ref["result_sha256"], source)
    positions = _selected(verified, [item["name"] for item in current["jobs"]])
    require(
        encoded(ref) == encoded(_link(approved, verified, positions, current, tables)),
        "repeat history differs from the verified original source",
    )
    return verified["sha256"]


def fresh(launch, plan, rows):
    if "repeat" not in plan:
        return
    link = plan["repeat"]
    require(launch["id"] != link["batch"], "repeat reused an old launch")
    old = {item[k] for item in link["jobs"] for k in REFERENCES if item[k]}
    require(
        not any(row.get(k) in old for row in rows for k in REFERENCES),
        "repeat reused a previous return",
    )
