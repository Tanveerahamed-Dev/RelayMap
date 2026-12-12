"""Review independent collection sites without creating a shared network graph."""

import csv
import io
import json
import re
import uuid
from collections import Counter, defaultdict
from importlib.resources import files
from pathlib import Path

from . import legacy_report, site_jobs
from .connections import connections
from .engine import Files, digest, encode, run, verify
from .facts import identity
from .inventory import inventory, read_file, read_json
from .reference import _excel
from .reference_match import serial_key
from .refresh import freshness
from .report import render
from .storage import create_local_folder, local_folder

MAX_REPORTS = 512 << 20
MAX_SUMMARY = 96 << 20
FORMAT = 1


def _page(data):
    script = (files("relaymap") / "ui" / "sites.js").read_text("utf-8")
    css = (files("relaymap") / "ui" / "sites.css").read_text("utf-8")
    html = (files("relaymap") / "ui" / "sites.html").read_text("utf-8")
    policy = (
        "default-src 'none'; base-uri 'none'; form-action 'none'; "
        f"script-src 'sha256-{legacy_report._hash(script)}'; style-src 'sha256-{legacy_report._hash(css)}'"
    )
    payload = json.dumps(
        data, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    )
    payload = (
        payload.replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026")
    )
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{policy}">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>Site collections · RelayMap</title><style>{css}</style></head>"
        f'<body>{html}<script id="records" type="application/json">{payload}</script>'
        f"<script>{script}</script></body></html>\n"
    ).encode()


def _csv(rows):
    f = io.StringIO(newline="")
    writer = csv.writer(f, quoting=csv.QUOTE_ALL)
    for row in rows:
        writer.writerow([_excel(v) for v in row])
    return f.getvalue().encode("utf-8-sig")


def _devices(data):
    yield [
        "Site",
        "Device",
        "Login IP",
        "Platform",
        "Observed names",
        "Serials",
        "Models",
        "Software",
        "Outcome",
        "Transaction",
        "Parsed",
        "Requested",
        "Snapshot SHA-256",
    ]
    for item in data["devices"]:
        yield [
            item[k]
            for k in (
                "site",
                "device",
                "login_ip",
                "platform",
                "reported_names",
                "serials",
                "models",
                "software",
                "outcome",
                "transaction",
                "parsed",
                "requested",
                "snapshot_sha256",
            )
        ]


def _sites(data):
    yield [
        "Site",
        "Receipt state",
        "Planned devices",
        "Returned devices",
        "Source",
        "Fresh devices with parsed data",
        "Earlier transactions",
        "Parsed",
        "Requested",
        "Start",
        "Finish",
        "Job SHA-256",
        "Snapshot SHA-256",
    ]
    for item in data["sites"]:
        yield [
            item.get(k)
            for k in (
                "site",
                "state",
                "planned",
                "devices",
                "source",
                "fresh",
                "earlier",
                "parsed",
                "requested",
                "started",
                "finished",
                "job_sha256",
                "snapshot_sha256",
            )
        ]


def _overlaps(data):
    yield ["Kind", "Value", "Site", "Device", "Source", "Transaction"]
    for row in data["overlaps"]:
        for position in row["members"]:
            member = data["devices"][position]
            yield [
                row["kind"],
                row["value"],
                member["site"],
                member["device"],
                member["source"],
                member["transaction"],
            ]


def _conflicts(devices):
    grouped = defaultdict(list)
    for index, item in enumerate(devices):
        if item["login_ip"]:
            grouped["login_ip", item["login_ip"]].append(index)
        grouped["device_label", item["device"].casefold()].append(index)
        for serial in item["serials"]:
            if key := serial_key(serial):
                grouped["reported_serial", key].append(index)
    for (kind, value), members in sorted(grouped.items()):
        sites = {devices[i]["site"] for i in members}
        if len(sites) > 1:
            yield {
                "kind": kind,
                "value": value,
                "members": members,
                "sites": sorted(sites),
            }


def _record(result):
    return {
        "device": result["device"],
        "dataset": result["dataset"],
        "row": result["row"],
        "sha256": result["sha256"],
    }


def _inventory(snap, site, sha):
    for device, age in zip(snap["devices"], freshness(snap), strict=True):
        fields = identity(device)
        source = age["basis"]
        if snap["source"] == "recovery" and source == "selected":
            source = "recovery"
        yield {
            **fields,
            "evidence": [_record(ref) for ref in fields["evidence"][:8]],
            "evidence_total": len(fields["evidence"]),
            "site": site,
            "source": snap["source"],
            "snapshot_sha256": sha,
            "outcome": device["status"],
            "transaction": source,
            "origin": age["snapshot"],
            "requested": age["requested"],
            "parsed": age["parsed"],
            "finished": device.get("finished"),
        }


def _open(folder):
    try:
        root = local_folder(folder)
    except FileNotFoundError:
        return "missing", None
    except (OSError, ValueError):
        return "unsafe_or_unreadable", None
    try:
        snap = verify(root)
    except FileNotFoundError:
        return "missing_evidence", None
    except (OSError, ValueError, TypeError, LookupError, OverflowError, RecursionError):
        return "verification_failed", None
    return "verified", snap


def _bounded(path, data, write):
    if write:
        site_jobs._write(path, data)
        return
    try:
        actual = read_file(path, len(data))
    except FileNotFoundError:
        raise ValueError(
            "site report set changed or incomplete, rebuild from the source returns"
        ) from None
    if actual != data:
        raise ValueError("site review differs from its source records")


def _gather(
    sources, manifest, out, *, write, expected=None, stop=None, progress=None, pins=None
):
    jobs = manifest is not None
    auth = manifest["manifest_sha256"] if jobs else None
    if not 1 <= len(sources) <= site_jobs.MAX_SITES:
        raise ValueError("provide between 1 and 128 site sources")
    labels = {site_jobs.label(site) for site, _, _ in sources}
    if len({s.casefold() for s in labels}) != len(sources):
        raise ValueError("site labels must be distinct")
    pins = pins or ()
    anchors = dict(pins)
    if (
        len(anchors) != len(pins)
        or not anchors.keys() <= labels
        or not all(
            isinstance(v, str) and re.fullmatch("[a-f0-9]{64}", v)
            for v in anchors.values()
        )
    ):
        raise ValueError("choose one snapshot digest per declared site")
    data = {
        "format": FORMAT,
        "mode": "issued" if jobs else "named",
        "batch": manifest["batch"] if jobs else None,
        "manifest_sha256": auth,
        "sites": [],
        "devices": [],
        "overlaps": [],
    }
    report_dir = (
        create_local_folder(out / "reports") if write else local_folder(out / "reports")
    )
    used = set()
    size = 0
    summary_bytes = 0
    for position, (site, folder, job) in enumerate(sources, 1):
        if stop is not None and stop.is_set():
            raise InterruptedError
        state, snap = _open(folder)
        summary = {
            "index": position,
            "site": site,
            "planned": len(job.devices) if job else None,
            "expected_method": job.method if job else None,
            "job_sha256": job.digest if job else None,
        }
        if snap is not None:
            sha = digest(encode(snap))
            if site in anchors and anchors[site] != sha:
                raise ValueError("site snapshot digest mismatch")
            if job and snap.get("site_job") != job.receipt():
                state = "wrong_assignment"
            elif snap["id"] in used:
                state = "duplicate_snapshot"
            elif not jobs and snap.get("site_job", {}).get("site", site) != site:
                state = "wrong_site_label"
            else:
                used.add(snap["id"])
                if len(data["devices"]) + len(snap["devices"]) > site_jobs.MAX_DEVICES:
                    raise ValueError("too many returned devices for one review")
                records = list(_inventory(snap, site, sha))
                summary_bytes += sum(len(encode(r)) for r in records)
                if summary_bytes > MAX_SUMMARY:
                    raise ValueError("site summary too large")
                connection = connections(snap)
                earlier = sum(
                    item["transaction"] in {"retained", "continued"} for item in records
                )
                fresh = sum(
                    item["transaction"] == "selected" and item["parsed"] > 0
                    for item in records
                )
                parsed = sum(item["parsed"] for item in records)
                requested = sum(item["requested"] for item in records)
                if snap["source"] == "recovery":
                    state = "recovery"
                elif (
                    not records
                    or parsed != requested
                    or connection["incomplete"]
                    or snap.get("manager", {}).get("incomplete")
                    or snap.get("controller", {}).get("incomplete")
                ):
                    state = "partial"
                elif earlier:
                    state = "mixed_times"
                # The complete per-site HTML is regenerated from verified
                # records. No user-supplied link or source path is included.
                page = render(snap).encode()
                size += len(page)
                if size > MAX_REPORTS:
                    raise ValueError("combined site reports exceed 512 MiB")
                _bounded(report_dir / f"{position}.html", page, write)
                data["devices"].extend(records)
                summary.update(
                    snapshot=snap["id"],
                    snapshot_sha256=sha,
                    report_sha256=digest(page),
                    source=snap["source"],
                    started=snap["started"],
                    finished=snap["finished"],
                    devices=len(records),
                    earlier=earlier,
                    fresh=fresh,
                    parsed=parsed,
                    requested=requested,
                    links=len(snap["links"]),
                    job_sha256=snap.get("site_job", {}).get("sha256"),
                )
        elif site in anchors:
            raise ValueError("pinned site could not be verified")
        data["sites"].append({**summary, "state": state})
        if progress:
            progress(position, len(sources))
    expected_reports = {
        str(s["index"]) + ".html" for s in data["sites"] if "snapshot" in s
    }
    if {
        file.name for file in report_dir.iterdir() if file.suffix.casefold() == ".html"
    } != expected_reports:
        raise ValueError("site report set differs from the verified returns")
    data["overlaps"] = list(_conflicts(data["devices"]))
    counts = Counter(r["state"] for r in data["sites"])
    data["summary"] = {
        "sites": len(sources),
        "reports": len(used),
        "states": dict(counts),
        "devices": len(data["devices"]),
        "planned": manifest["devices"] if jobs else None,
        "overlaps": len(data["overlaps"]),
        "addresses": sum(r["kind"] == "login_ip" for r in data["overlaps"]),
        **{
            key: sum(r.get(key, 0) for r in data["sites"])
            for key in ("parsed", "requested", "earlier", "fresh")
        },
        "review": counts["verified"] != len(sources) or bool(data["overlaps"]),
    }
    if stop is not None and stop.is_set():
        raise InterruptedError
    hashes = {}
    for name, body in (
        ("sites.json", encode(data)),
        ("sites.csv", _csv(_sites(data))),
        ("devices.csv", _csv(_devices(data))),
        ("overlaps.csv", _csv(_overlaps(data))),
        ("report.html", _page(data)),
    ):
        if len(body) > MAX_SUMMARY * 2:
            raise ValueError("review file too large")
        _bounded(out / name, body, write)
        hashes[name] = digest(body)
    receipt = {
        "format": FORMAT,
        "manifest_sha256": auth,
        "summary": data["summary"],
        "artifacts": hashes,
    }
    raw = encode(receipt)
    checksum = digest(raw)
    if expected is not None and checksum != expected:
        raise ValueError("site review digest mismatch")
    _bounded(out / "sites-receipt.json", raw, write)
    _bounded(out / "sites.sha256", (checksum + "\n").encode("ascii"), write)
    return {**receipt, "sha256": checksum}


def _sources(plan_root, returns, named, plan_sha256):
    if named:
        if plan_root is not None or returns is not None or plan_sha256 is not None:
            raise ValueError(
                "choose issued jobs or an explicit list of named snapshots"
            )
        return [
            (site_jobs.label(label), Path(folder), None) for label, folder in named
        ], None
    if plan_root is None or returns is None:
        raise ValueError("provide both the site manifest folder and the returns folder")
    jobs = site_jobs.load(plan_root, expected=plan_sha256)
    base = local_folder(returns)
    return [(job.site, base / job.site, job) for job in jobs], site_jobs.summarize(jobs)


def build(out, plan_root=None, returns=None, *, named=(), plan_sha256=None, **options):
    sources, manifest = _sources(plan_root, returns, named, plan_sha256)
    return _gather(sources, manifest, create_local_folder(out), write=True, **options)


def verify_sites(
    out, plan_root=None, returns=None, *, named=(), plan_sha256=None, **options
):
    out = local_folder(out)
    if not named and plan_root is None and returns is None:
        plan_root = out / "plan"
        returns = out / "returns"
    sources, manifest = _sources(plan_root, returns, named, plan_sha256)
    return _gather(sources, manifest, out, write=False, **options)


def demo(out, *, stop=None, progress=None):
    """Two independent local imports share an address. One planned site is absent."""
    from .workspace import lab_assets, routeros_assets, routing_assets

    out = create_local_folder(out)
    returns = create_local_folder(out / "returns")
    with lab_assets() as lab, routeros_assets() as quay, routing_assets() as routing:
        group = uuid.uuid4().hex
        jobs = (
            site_jobs.issue(
                "Market",
                group,
                "files",
                inventory(read_json(lab / "inventory.json")),
                workers=3,
                limits=read_json(lab / "session-limits.json"),
            ),
            site_jobs.issue(
                "Quay",
                group,
                "files",
                inventory(read_json(quay / "inventory.json")),
                workers=2,
            ),
            site_jobs.issue(
                "Depot",
                group,
                "files",
                inventory(read_json(routing / "inventory.json")),
                workers=2,
            ),
        )
        plan = site_jobs.save(out / "plan", jobs)
        for job, folder in zip(
            jobs[:2], (lab / "before", quay / "responses"), strict=True
        ):
            run(
                job.devices,
                Files(folder),
                returns / job.site,
                workers=job.workers,
                limits=job.limits,
                stop=stop,
                site_job=job,
            )
    sources, manifest = _sources(out / "plan", returns, (), plan["manifest_sha256"])
    return _gather(sources, manifest, out, write=True, stop=stop, progress=progress)
