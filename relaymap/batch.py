"""Manually launched mixed collections. No remote scheduler or additional discovery path."""

import os
import re
import threading
import time
import uuid
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import ExitStack
from pathlib import Path

from . import (
    activity,
    apic_capture,
    catalyst_capture,
    collection_scope,
    manager_capture,
    meraki_capture,
    site_jobs,
    sites,
    ssh_response,
)
from . import batch_plan as plans
from .acquire import timestamp
from .batch_plan import encoded, sha
from .connections import connections
from .engine import encode, run, verify
from .inventory import read_file
from .storage import create_local_folder, local_folder

FAILURES = (
    OSError,
    TypeError,
    ValueError,
    LookupError,
    RuntimeError,
    ArithmeticError,
    AttributeError,
)
PLAN = "batch-plan.json"
LAUNCH = "batch-launch.json"
RETURNS = "returns"
RESULT = "batch-result.json"
SEAL = "batch.sha256"
SEAL_PENDING = "batch.pending"
ALLOWED = ("returned", "failed", "stopped")
MAX_RESULT = 4 << 20


def _capture(entry, source, path, stop):
    if stop.is_set():
        raise InterruptedError
    if entry.kind in plans.DIRECT:
        return run(
            entry.devices,
            source,
            path,
            workers=entry.workers,
            limits=entry.limits,
            stop=stop,
            site_job=entry.assignment,
        )
    code = entry.kind
    if code in ("apic", "apic_export"):
        expected = (
            entry.record["operations"]["plan_sha256"]
            if code == "apic"
            else apic_capture.EXPORT_PLAN
        )
        return apic_capture.collect(
            entry.scope, source, path, stop=stop, expected=expected
        )
    if code == "catalyst":
        expected = entry.record["operations"]["plan_sha256"]
        return catalyst_capture.collect(
            entry.scope, source, path, stop=stop, expected=expected
        )
    if code in ("manager", "manager_export"):
        return manager_capture.collect(entry.scope, source, path, stop=stop)
    if code == "dashboard":
        return meraki_capture.collect(entry.scope, source, path, stop=stop)
    raise ValueError("unsupported batch source")


def _marker(launch, position, digest):
    return encoded(
        {
            "batch": launch["id"],
            "plan_sha256": launch["plan_sha256"],
            "position": position,
            "snapshot_sha256": digest,
        }
    )


def _task(entry, client, path, stop, board, launch):
    """A failing adapter may stop its own workers, never its siblings."""
    try:
        with activity.observe(board):
            snapshot = _capture(entry, client, path, stop)
        stamp = sha(encode(snapshot))
        returns = local_folder(path.parent.parent / RETURNS)
        # A seal from another position or an earlier run of this plan is insufficient.
        site_jobs._write(
            returns / (path.name + ".json"), _marker(launch, int(path.name), stamp)
        )
        return "returned", stamp
    except InterruptedError:
        return "stopped", None
    except FAILURES:
        return "failed", None


def _dispatch(plan, clients, folder, stop, progress, launch):
    start = time.perf_counter_ns()
    waiting = iter(enumerate(plan.items, 1))
    events = []
    active = {}
    exhausted = False

    def report(index, stage, board):
        if progress is not None:
            progress(index, stage, board.frame())

    def event(index, stage, board, receipt=None):
        events.append(
            {
                "position": index,
                "stage": stage,
                "receipt": receipt,
                "elapsed_ms": (time.perf_counter_ns() - start) // 1_000_000,
            }
        )
        report(index, stage, board)

    with ThreadPoolExecutor(
        max_workers=plan.parallel, thread_name_prefix="relaymap-source"
    ) as pool:
        try:
            while active or not exhausted:
                while (
                    not stop.is_set() and len(active) < plan.parallel and not exhausted
                ):
                    pair = next(waiting, None)
                    if pair is None:
                        exhausted = True
                        break
                    n, item = pair
                    board = activity.Board()
                    cancel = threading.Event()
                    event(n, "started", board)
                    if stop.is_set():
                        event(n, "stopped", board)
                        break
                    future = pool.submit(
                        _task,
                        item,
                        clients[n - 1],
                        folder / str(n),
                        cancel,
                        board,
                        launch,
                    )
                    active[future] = n, cancel, board
                if stop.is_set():
                    exhausted = True
                    for _, cancel, _ in active.values():
                        cancel.set()
                if not active:
                    break
                done, _ = wait(active, timeout=0.15, return_when=FIRST_COMPLETED)
                for future in sorted(done, key=lambda f: active[f][0]):
                    index, _, board = active.pop(future)
                    stage, receipt = future.result()
                    event(index, stage, board, receipt)
                if progress:
                    for n, _, board in active.values():
                        report(n, "working", board)
        finally:
            for _, cancel, _ in active.values():
                cancel.set()
    return events


def _audit(review, events, stopped):
    jobs = review["jobs"]
    if (
        type(events) is not list
        or len(events) > len(jobs) * 2
        or type(stopped) is not bool
    ):
        raise ValueError("invalid mixed collection history")
    open_jobs = set()
    states = {}
    last = peak = 0
    for item in events:
        if not isinstance(item, dict) or set(item) != {
            "position",
            "stage",
            "receipt",
            "elapsed_ms",
        }:
            raise ValueError("invalid mixed collection event")
        i, stage, at = item["position"], item["stage"], item["elapsed_ms"]
        receipt = item["receipt"]
        if stage == "returned":
            if not isinstance(receipt, str) or not re.fullmatch(
                "[a-f0-9]{64}", receipt
            ):
                raise ValueError("missing committed capture digest")
        elif receipt is not None:
            raise ValueError("uncommitted capture cannot have a digest")
        if (
            type(i) is not int
            or not 1 <= i <= len(jobs)
            or type(at) is not int
            or at < last
        ):
            raise ValueError("invalid batch position or time")
        if stage == "started":
            if i != len(states) + 1 or len(open_jobs) >= review["parallel"]:
                raise ValueError("invalid batch start order or capacity")
            open_jobs.add(i)
            peak = max(peak, len(open_jobs))
        elif stage in ALLOWED and i in open_jobs:
            open_jobs.remove(i)
        else:
            raise ValueError("invalid batch completion order")
        states[i] = stage
        last = at
    if open_jobs or (len(states) < len(jobs) and not stopped):
        raise ValueError("incomplete batch history")
    return states, peak


def _scope(job, snap):
    """Replay evidence against the approved source, with no dependencies on current trust files."""
    kind = job["type"]
    if snap["source"] != job["mode"] or any(
        k in snap for k in ("refresh", "continuation", "seed_history")
    ):
        return False
    if kind in plans.DIRECT:
        if snap.get("provider") or snap.get("site_job") != job["assignment"]:
            return False
        devices = collection_scope.bind(snap)
        if encoded([d.preview() for d in devices]) != encoded(job["targets"]):
            return False
        scope = (
            sha(encoded(devices.receipt()))
            if isinstance(devices, collection_scope.Selection)
            else None
        )
        controls = job["controls"]
        expected = {"workers": controls["workers"]}
        if controls["limits"] is not None:
            expected["limits"] = controls["limits"]
        if job["live"]:
            expected.update(ssh_login_seconds=20, exchange_seconds=20)
            if any(d.transport == "ssh" for d in devices):
                expected["ssh_response"] = ssh_response.limits(20).record()
        return (
            scope == job["scope_sha256"]
            and snap["settings"] == expected
            and snap["max_bytes"] == 4 << 20
        )
    provider = {
        "dashboard": "meraki",
        "manager": "sdwan_manager",
        "manager_export": "sdwan_manager",
        "catalyst": "catalyst_center",
        "apic": "apic",
        "apic_export": "apic",
    }[kind]
    if snap.get("provider") != provider or encoded(snap["scope"]) != encoded(
        job["scope"]
    ):
        return False
    if kind == "apic_export":
        receipts = snap["apic"]["receipts"]
        if len(receipts) != 1 or receipts[0]["input_sha256"] not in (
            None,
            job["export_sha256"],
        ):
            return False
    if kind == "manager_export":
        receipts = snap["manager"]["receipts"]
        if len(receipts) != 1:
            return False
        reply = receipts[0]
        if (
            reply["response_sha256"] is not None
            and reply["response_sha256"] != job["export_sha256"]
        ):
            return False
    if (
        kind in ("apic", "catalyst")
        and snap["plan_sha256"] != job["operations"]["plan_sha256"]
    ):
        return False
    if kind != "dashboard":
        controls = {"ca_sha256": job["ca_sha256"], "timeout": 20} if job["live"] else {}
        if snap["settings"] != controls:
            return False
    return True


def _facts(snap):
    from .checks import assurance

    provider = snap.get("provider")
    direct = not provider
    sessions = connections(snap)
    tasks = [t for d in snap["devices"] for t in d["results"]]
    receipts = []
    incomplete = sessions["incomplete"]
    # Count rows in the named review views. Catalyst link findings are
    # already in the general assurance view and must not be counted twice.
    finding_groups = {"evidence": len(assurance(snap)["review"])}
    if provider == "meraki":
        from .meraki_shared import shared_tables

        tasks.extend(row for _, row in shared_tables(snap))
        receipts = snap["controller"]["requests"]
        finding_groups["dashboard"] = len(snap["controller"]["issues"])
    elif provider == "sdwan_manager":
        from .manager_analysis import observations

        receipts = snap["manager"]["receipts"]
        reviewed = observations(snap, compact=True)
        finding_groups["manager"] = reviewed["counts"]["review"]
        incomplete = incomplete or reviewed["limited"]
    elif provider == "apic":
        receipts = snap["apic"]["receipts"]
    elif provider == "catalyst_center":
        receipts = snap["catalyst"]["receipts"]
    if direct:
        from . import campus_access

        if campus_access.available(snap):
            evidence = campus_access.observations(snap, compact=True)
            finding_groups["access"] = evidence["review"]
            incomplete = incomplete or evidence["incomplete"]
    issues = sum(finding_groups.values())
    usable = sum(t["status"] == "ok" for t in tasks)
    missing = any(e.get("error") for e in receipts)
    partial = bool(incomplete or usable != len(tasks) or not snap["devices"] or missing)
    return {
        "snapshot": snap["id"],
        "snapshot_sha256": sha(encode(snap)),
        "devices": len(snap["devices"]),
        "table_records": len(tasks),
        "parsed": usable,
        "receipts": len(receipts),
        "stored_replies": sum(
            bool(
                r.get("projection_sha256" if provider == "apic" else "response_sha256")
            )
            for r in receipts
        ),
        "attempts": sessions["attempted"] if direct else None,
        "authenticated": sessions["authenticated"] if direct else None,
        "findings": issues,
        "finding_groups": finding_groups,
        "started": snap["started"],
        "finished": snap["finished"],
        "state": "partial" if partial else "review" if issues else "complete",
    }


def _inspect(directory, job, collector, *, earlier=None, retain=False):
    try:
        root = local_folder(directory)
    except FileNotFoundError:
        return {"state": "missing"}
    except (ValueError, OSError):
        return {"state": "unreadable"}
    try:
        if not (root / "snapshot.sha256").exists(follow_symlinks=False):
            return {"state": "unsealed"}
        snap = verify(root)
        version = (
            snap.get("collector")
            if snap.get("provider")
            else snap["versions"]["relaymap"]
        )
        if version != collector or not _scope(job, snap):
            return {"state": "scope_mismatch"}
        facts = _facts(snap)
    except FAILURES:
        return {"state": "verification_failed"}
    if job["type"] in plans.DIRECT and (retain or earlier):
        from . import batch_tables

        marks = batch_tables.stamp(snap, facts["table_records"])
        if retain:
            facts["_tables"] = marks
        if earlier and earlier["snapshot"] is not None:
            facts["table_comparison"] = batch_tables.compare(snap, earlier, marks)
    return facts


def _stored(path, limit):
    raw = read_file(path, limit)
    data = plans.decode(raw)
    if encoded(data) != raw:
        raise ValueError("batch record is not canonical")
    return data


def _review(folder, expected=None):
    doc = _stored(folder / PLAN, plans.MAX_BYTES)
    return review_document(doc, expected)


def review_document(doc, expected=None):
    """Validate an offline review record. This grants no collection permission."""
    code = sha(encoded(doc))
    if expected is not None and code != expected:
        raise ValueError("batch plan digest mismatch")
    from . import BATCH

    if (
        doc.get("collector") not in BATCH
        or doc.get("format") != plans.FORMAT
        or type(doc.get("parallel")) is not int
        or not 1 <= doc["parallel"] <= 4
        or not isinstance(doc.get("jobs"), list)
        or not 1 <= len(doc["jobs"]) <= plans.MAX_JOBS
    ):
        raise ValueError("invalid batch plan")
    names = set()
    for item in doc["jobs"]:
        if (
            not isinstance(item, dict)
            or item.get("type") not in plans.KINDS
            or type(item.get("live")) is not bool
            or not isinstance(item.get("mode"), str)
        ):
            raise ValueError("invalid batch job")
        label = site_jobs.label(item.get("name"))
        if label.casefold() in names:
            raise ValueError("conflicting job labels")
        names.add(label.casefold())
    plans.validate_record(doc)
    return doc, code


def _save(out, name, payload, write):
    if write:
        site_jobs._write(out / name, payload)
    elif read_file(out / name, len(payload)) != payload:
        raise ValueError("batch artifact differs from verified sources")


def _save_seal(out, key, write):
    """Publish the final commit marker only after its bytes have been checked."""
    payload = (key + "\n").encode("ascii")
    if not write:
        _save(out, SEAL, payload, False)
        return
    seal = out / SEAL
    if seal.exists(follow_symlinks=False):
        raise FileExistsError
    pending = out / SEAL_PENDING
    site_jobs._write(pending, payload)
    # The collector/recovery owns a new local directory. Leave an interrupted
    # pending marker unsealed, like the direct snapshot commit marker.
    pending.rename(seal)


def _gather(
    root, out, *, dispatch, write, expected=None, plan_digest=None, retained=None
):
    from .batch_view import export, render

    plan, plan_hash = _review(root, plan_digest)
    source = local_folder(root / "runs")
    launch = _launch(root, plan_hash)
    returns = local_folder(root / RETURNS)
    if not {p.name for p in returns.iterdir()} <= {
        f"{i + 1}.json" for i in range(len(plan["jobs"]))
    }:
        raise ValueError("unexpected batch return ledger")
    if not {p.name for p in source.iterdir()} <= {
        str(i + 1) for i in range(len(plan["jobs"]))
    }:
        raise ValueError("unexpected batch source position")
    recovered = dispatch is None
    if recovered:
        states, peak = {}, None
    else:
        states, peak = _audit(plan, dispatch["events"], dispatch["stopped"])
    commitments = (
        {}
        if recovered
        else {
            e["position"]: e["receipt"]
            for e in dispatch["events"]
            if e["stage"] == "returned"
        }
    )
    result = []
    positions = []
    anchors = []
    ids = set()
    for i, job in enumerate(plan["jobs"], 1):
        directory = source / str(i)
        state = states.get(i, "unobserved" if recovered else "not_started")
        earlier = plan["repeat"]["jobs"][i - 1] if "repeat" in plan else None
        facts = _inspect(
            directory,
            job,
            plan["collector"],
            earlier=earlier,
            retain=retained is not None,
        )
        if "snapshot" in facts:
            try:
                bound = read_file(returns / f"{i}.json", 1024) == _marker(
                    launch, i, facts["snapshot_sha256"]
                )
            except (OSError, ValueError):
                bound = False
            if not bound:
                facts = {"state": "unbound_snapshot"}
        if (
            not recovered
            and "snapshot" in facts
            and commitments.get(i) != facts["snapshot_sha256"]
        ):
            facts = {"state": "unbound_snapshot"}
        if state == "not_started":
            if facts["state"] != "missing":
                raise ValueError("unexpected return for an unstarted job")
            facts = {"state": "not_started"}
        record = {
            "position": i,
            "name": job["name"],
            "type": job["type"],
            "mode": job["mode"],
            "live": job["live"],
            "dispatch": state,
        }
        if "snapshot" in facts:
            if facts["snapshot"] in ids:
                facts = {"state": "duplicate_snapshot"}
            else:
                if retained is not None and "_tables" in facts:
                    retained[i] = facts.pop("_tables")
                ids.add(facts["snapshot"])
                positions.append((job["name"], directory))
                anchors.append((job["name"], facts["snapshot_sha256"]))
                record["report"] = len(positions)
        result.append({**record, **facts})
    if "repeat" in plan:
        from . import batch_repeat

        batch_repeat.fresh(launch, plan, result)
    if positions:
        if write:
            bundle = sites.build(out / "inventory", named=positions, pins=anchors)
        else:
            bundle = sites.verify_sites(
                out / "inventory", named=positions, pins=anchors
            )
        if bundle["summary"]["reports"] != len(positions):
            raise ValueError("incomplete batch inventory")
    else:
        if (out / "inventory").exists(follow_symlinks=False):
            raise ValueError("unexpected batch inventory")
        bundle = None
    counts = Counter(r["state"] for r in result)
    summary = {
        "jobs": len(result),
        "reports": len(positions),
        "states": dict(counts),
        "live_jobs": sum(r["live"] for r in result),
        "peak_sources": peak,
        "review": bool(
            recovered
            or counts["complete"] != len(result)
            or any(r["dispatch"] != "returned" for r in result)
            or (bundle and bundle["summary"]["review"])
            or (dispatch and dispatch["stopped"])
        ),
        **{
            k: sum(r.get(k, 0) for r in result)
            for k in (
                "devices",
                "table_records",
                "parsed",
                "receipts",
                "stored_replies",
                "findings",
            )
        },
    }
    data = {
        "format": plans.FORMAT,
        "collector": plan["collector"],
        "plan_sha256": plan_hash,
        "batch": launch["id"],
        "parallel": plan["parallel"],
        "maximum_slots": plan["maximum_slots"],
        "recovered": recovered,
        "dispatch": dispatch,
        "jobs": result,
        "inventory": bundle,
        "summary": summary,
        **({"repeat": plan["repeat"]} if "repeat" in plan else {}),
    }
    artifacts = {}
    for name, body in (("report.html", render(data)), ("jobs.csv", export(data))):
        _save(out, name, body, write)
        artifacts[name] = sha(body)
    data["artifacts"] = artifacts
    final = encoded(data)
    if len(final) > MAX_RESULT:
        raise ValueError("batch result exceeds size limit")
    _save(out, RESULT, final, write)
    key = sha(final)
    if expected is not None and key != expected:
        raise ValueError("batch result digest mismatch")
    _save_seal(out, key, write)
    return {**data, "sha256": key}


def _launch(folder, plan_hash):
    launch = _stored(folder / LAUNCH, 1024)
    if (
        set(launch) != {"id", "plan_sha256"}
        or launch["plan_sha256"] != plan_hash
        or not (
            isinstance(launch["id"], str) and re.fullmatch("[0-9a-f]{32}", launch["id"])
        )
    ):
        raise ValueError("invalid batch launch record")
    return launch


def collect(
    plan,
    out,
    *,
    expected=None,
    allow_live=False,
    credential=None,
    stop=None,
    progress=None,
):
    """One local destination. Each child writes its own independent receipt chain."""
    stop = stop if stop is not None else threading.Event()
    if stop.is_set():
        raise InterruptedError
    out = plans.destination(out)
    if isinstance(plan, plans.Plan) and plan.repeat is not None:
        from . import batch_repeat

        batch_repeat.protect(plan, out)
    with plans.clients(
        plan, expected=expected, allow_live=allow_live, credential=credential, stop=stop
    ) as (approved, clients):
        folder = create_local_folder(out)
        runs = create_local_folder(folder / "runs")
        create_local_folder(folder / RETURNS)
        launch = {"id": uuid.uuid4().hex, "plan_sha256": approved.digest}
        site_jobs._write(folder / LAUNCH, encoded(launch))
        site_jobs._write(folder / PLAN, approved.raw)
        started = timestamp()
        events = _dispatch(approved, clients, runs, stop, progress, launch)
        dispatch = {
            "events": events,
            "stopped": stop.is_set(),
            "started": started,
            "finished": timestamp(),
        }
    if progress:
        progress(0, "checking", None)
    return _gather(
        folder, folder, dispatch=dispatch, write=True, plan_digest=approved.digest
    )


def verify_batch(
    folder,
    *,
    expected=None,
    source=None,
    plan_digest=None,
    parent=None,
    parent_source=None,
    _retained=None,
):
    try:
        out = local_folder(folder)
        saved = _stored(out / RESULT, MAX_RESULT)
        if bool(saved["recovered"]) != (source is not None):
            raise ValueError(
                "use the original source directory only for a recovered batch view"
            )
        if source is None:
            root = out
            if saved["dispatch"] is None:
                raise ValueError("missing batch history")
        else:
            root = local_folder(source)
            if saved["dispatch"] is not None:
                raise ValueError("recovery cannot establish dispatch order")
            if read_file(root / PLAN, plans.MAX_BYTES) != read_file(
                out / PLAN, plans.MAX_BYTES
            ):
                raise ValueError("changed source plan")
        result = _gather(
            root,
            out,
            dispatch=saved["dispatch"],
            write=False,
            expected=expected,
            plan_digest=plan_digest,
            retained=_retained,
        )
        if parent is not None:
            from . import batch_repeat

            approved, _ = _review(root, result["plan_sha256"])
            batch_repeat.check_parent(approved, parent, parent_source)
        elif parent_source is not None:
            raise ValueError(
                "choose the previous report as well as its recovery source"
            )
        return result
    except (LookupError, AttributeError, TypeError, OverflowError, RecursionError):
        raise ValueError("invalid batch evidence") from None


def recover(folder, out, *, plan_digest):
    root = local_folder(folder)
    if (root / SEAL).exists(follow_symlinks=False):
        raise ValueError(
            "the batch has a receipt, verify it before deciding on any recovery"
        )
    if not plan_digest:
        raise ValueError("a reviewed batch plan digest is required for recovery")
    plan, _ = _review(root, plan_digest)
    target = plans.destination(out)
    if Path(os.path.normpath(target)).is_relative_to(Path(os.path.normpath(root))):
        raise ValueError("choose a recovery folder outside the original batch")
    _launch(root, plan_digest)
    new = create_local_folder(target)
    site_jobs._write(new / PLAN, encoded(plan))
    return _gather(root, new, dispatch=None, write=True, plan_digest=plan_digest)


def status(folder):
    root = local_folder(folder)
    if (root / SEAL).exists(follow_symlinks=False):
        return brief(verify_batch(root))
    plan, digest = _review(root)
    source = local_folder(root / "runs")
    rows = []
    for i, job in enumerate(plan["jobs"], 1):
        path = source / str(i)
        try:
            local_folder(path)
        except FileNotFoundError:
            state = "no_folder"
        except (OSError, ValueError):
            state = "unreadable"
        else:
            state = (
                "seal_present"
                if (path / "snapshot.sha256").exists(follow_symlinks=False)
                else "no_seal"
            )
        rows.append({"name": job["name"], "type": job["type"], "presence": state})
    return {
        "state": "unsealed",
        "plan_sha256": digest,
        "jobs": rows,
        "review": True,
        "scope": "File presence only. Process state and received evidence are unknown.",
    }


def brief(result):
    return {
        "state": "recovered" if result["recovered"] else "verified",
        "sha256": result["sha256"],
        "plan_sha256": result["plan_sha256"],
        "summary": result["summary"],
        "jobs": result["jobs"],
        "review": result["summary"]["review"],
        **(
            {"repeat": result["repeat"], "parent_checked": False}
            if "repeat" in result
            else {}
        ),
    }


def demo(out, *, stop=None, progress=None):
    from . import workspace

    with ExitStack() as stack:
        access = stack.enter_context(workspace.access_assets())
        dash = stack.enter_context(workspace.dashboard_assets())
        wan = stack.enter_context(workspace.manager_assets())
        fabric = stack.enter_context(workspace.catalyst_assets())
        inputs = {
            "parallel": 2,
            "jobs": [
                {
                    "name": "Access",
                    "type": "devices",
                    "plan": str(access / "inventory.json"),
                    "files": str(access / "responses"),
                    "workers": 3,
                },
                {
                    "name": "Wireless",
                    "type": "dashboard",
                    "plan": str(dash / "scope.json"),
                    "files": str(dash / "responses"),
                },
                {
                    "name": "WAN",
                    "type": "manager_export",
                    "files": str(wan / "export.json"),
                },
                {
                    "name": "Fabric",
                    "type": "catalyst",
                    "plan": str(fabric / "scope.json"),
                    "files": str(fabric),
                },
            ],
        }
        plan = plans.compile_plan(inputs, Path.cwd())
        return collect(plan, out, expected=plan.digest, stop=stop, progress=progress)
