"""Offline follow-up assignments and paired evidence. No credentials or device I/O."""

import os
from pathlib import Path

from . import batch_plan, collection_scope, gap_plan, site_jobs
from .gap_plan import require
from .inventory import read_file
from .site_jobs import checksum, encode
from .storage import create_local_folder, local_folder

PLAN = "selection.json"
JOB = "followup.site.json"
RESULT = "results.json"
RECEIPT = "followup.json"
PIN = "followup.sha256"


def fresh(selection, current, digest):
    """Reject unrelated, carried or recovered results before considering any table."""
    source = selection.document()
    job = selection.job
    require(job is not None, "there is no runnable job for this selection")
    require(
        digest != source["prior_sha256"]
        and current["id"] != source["prior_id"]
        and not set(current).intersection(
            ("continuation", "refresh", "seed_history", "provider")
        )
        and current["source"] == job.source
        and current.get("site_job") == job.receipt()
        and collection_scope.frozen(collection_scope.bind(current)) == job.devices,
        "use a fresh direct result from this exact follow-up assignment",
    )
    # Validate the same workers and projected site and account limits.
    settings = current["settings"]
    require(
        settings["workers"] == job.workers
        and settings.get("limits") == (job.limits.record() if job.limits else None)
    )
    by_name = {d["name"]: d for d in current["devices"]}
    totals = {
        "now_accepted": 0,
        "still_unavailable": 0,
        "accepted_support": 0,
        "support_gaps": 0,
        "profile_changes": 0,
        "recorded_tables": sum(len(d["results"]) for d in current["devices"]),
    }
    now = {
        (d["name"], t["dataset"]): t for d in current["devices"] for t in d["results"]
    }
    rows = []
    changed_devices = set()
    for old in source["tables"]:
        if old["role"] == "held":
            rows.append({"outcome": "held"})
            continue
        name = old["name"]
        device = by_name[name]
        table = now.get((name, old["dataset"]))
        # The original auto selection can confirm another version without sending
        # any follow-up table from the earlier profile.
        changed = (
            old["profile"] != "auto"
            and old["profile"] != device["platform"]
            and device["platform"] != "auto"
        )
        usable = bool(table and table["status"] == "ok" and not changed)
        if old["role"] == "gap":
            outcome = "now_accepted" if usable else "still_unavailable"
        else:
            outcome = "accepted_support" if usable else "support_gaps"
        totals[outcome] += 1
        if changed:
            changed_devices.add(name)
        if table and old["prior_command"] is not None:
            require(
                old["prior_command"] == table["command"]
                or table["delivery"] == "not_sent"
            )
        rows.append(
            {
                "outcome": outcome,
                "current_profile": device["platform"],
                "profile_changed": changed,
                "current_status": table["status"] if table else None,
                "current_error": table["error"] if table else "no_matching_selection",
                "delivery": table["delivery"] if table else None,
                "current_sha256": table["sha256"] if table else None,
                "rows": len(table["rows"]) if usable else None,
            }
        )
    totals["profile_changes"] = len(changed_devices)
    require(len(rows) == len(source["tables"]))
    return {
        "current_id": current["id"],
        "current_sha256": digest,
        "current_source": current["source"],
        "current_collector": current["versions"]["relaymap"],
        "summary": totals,
        "tables": rows,
        "discovery": current["discovery"],
    }


def _items(selection, result=None):
    from .gap_view import export, render

    doc = selection.document()
    output = {
        PLAN: selection.review,
        "report.html": render(doc, result),
        "tables.csv": export(doc, result),
    }
    if result is None and selection.job is not None:
        output[JOB] = selection.job.raw
    if result is not None:
        output[RESULT] = encode(result)
    counts = result["summary"] if result else {}
    review = bool(
        doc["summary"]["held"]
        or counts.get("still_unavailable")
        or counts.get("support_gaps")
    )
    info = {
        "format": 1,
        "kind": "comparison" if result else "review",
        "selection_sha256": selection.digest,
        "prior_sha256": doc["prior_sha256"],
        "current_sha256": result["current_sha256"] if result else None,
        "job_sha256": selection.job.digest if selection.job else None,
        "summary": {**doc["summary"], **counts},
        "review": review,
        "files": {
            k: {"sha256": checksum(v), "bytes": len(v)} for k, v in output.items()
        },
    }
    output[RECEIPT] = encode(info)
    pin = checksum(output[RECEIPT])
    output[PIN] = (pin + "\n").encode("ascii")
    return output, {**info, "sha256": pin}


def _check(folder, items):
    require(
        {f.name for f in folder.iterdir()} == set(items),
        "missing or unexpected follow-up files",
    )
    for name, body in items.items():
        require(
            read_file(folder / name, len(body)) == body,
            "follow-up records differ from replay",
        )


def _new(out, *protected):
    dest = Path(os.path.normpath(batch_plan.destination(out)))
    for folder in protected:
        prior = Path(os.path.normpath(local_folder(folder)))
        require(
            not dest.is_relative_to(prior), "save the review outside the source folders"
        )
    return dest


def _save(out, selection, result, stop):
    items, info = _items(selection, result)
    if stop and stop.is_set():
        raise InterruptedError
    folder = create_local_folder(out)
    for name, body in items.items():
        site_jobs._write(folder / name, body)
    _check(folder, items)
    if JOB in items:
        require(
            site_jobs.read_job(folder / JOB, expected=info["job_sha256"])
            == selection.job
        )
    return info


def prepare(
    config,
    previous,
    out,
    *,
    expected,
    job_sha256=None,
    devices=None,
    datasets=None,
    tables=None,
    stop=None,
):
    target = _new(out, previous)
    selection = gap_plan.plan(
        config,
        previous,
        expected=expected,
        job_sha256=job_sha256,
        devices=devices,
        datasets=datasets,
        tables=tables,
    )
    return _save(target, selection, None, stop)


def _replay(review, previous, *, expected, current=None):
    require(batch_plan._sha(expected), "provide the separate follow-up receipt SHA-256")
    folder = local_folder(review)
    receipt = read_file(folder / RECEIPT, 64 << 10)
    require(checksum(receipt) == expected, "follow-up receipt digest mismatch")
    info = batch_plan.decode(receipt)
    require(
        (info["kind"] == "comparison") == (current is not None),
        "supply a current capture only when verifying a comparison",
    )
    raw = read_file(folder / PLAN, 32 << 20)
    require(checksum(raw) == info["selection_sha256"], "follow-up selection changed")
    requested = batch_plan.decode(raw)["selectors"]
    prior = gap_plan.load_run(previous, info["prior_sha256"])
    selected = gap_plan.compile_selection(
        prior,
        info["prior_sha256"],
        devices=requested["devices"] or None,
        datasets=requested["datasets"] or None,
        tables=requested["tables"] or None,
    )
    require(selected.review == raw, "source no longer supports this selection")
    result = None
    if current is not None:
        child = gap_plan.load_run(current, info["current_sha256"])
        result = fresh(selected, child, info["current_sha256"])
    items, proof = _items(selected, result)
    require(proof["sha256"] == expected, "follow-up verification failed")
    _check(folder, items)
    return selected, proof


def _validate(*args, **kwargs):
    try:
        return _replay(*args, **kwargs)
    except (LookupError, AttributeError, TypeError, ArithmeticError, RecursionError):
        raise ValueError("invalid follow-up record") from None


def verify(review, previous, *, expected, current=None):
    return _validate(review, previous, expected=expected, current=current)[1]


def compare(review, previous, current, out, *, expected, current_sha256, stop=None):
    target = _new(out, review, previous, current)
    plan, _ = _validate(review, previous, expected=expected)
    now = gap_plan.load_run(current, current_sha256)
    result = fresh(plan, now, current_sha256)
    return _save(target, plan, result, stop)
