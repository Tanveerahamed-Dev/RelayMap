"""Portable, single-site direct-device plans. There are no connection credentials here."""

import hashlib
import json
import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

from . import collection_scope, scheduling
from .inventory import _unique, inventory, read_file
from .storage import create_local_folder, local_folder, local_output

FORMAT = 1
MAX_SITES = 128
MAX_DEVICES = 32768
JOB_BYTES = 8 << 20
TOTAL_BYTES = 64 << 20
MANIFEST_BYTES = 512 << 10
METHODS = ("files", "toolkit", "live")


def encode(value):
    return (
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode()


def checksum(raw):
    return hashlib.sha256(raw).hexdigest()


def _read(path, limit):
    parent = local_folder(path.parent)
    return read_file(local_output(Path(os.path.normpath(parent)) / path.name), limit)


def _load(raw):
    try:
        doc = json.loads(raw.decode("utf8"), object_pairs_hook=_unique)
        if not isinstance(doc, dict) or encode(doc) != raw:
            raise ValueError
        return doc
    except (UnicodeError, ValueError, RecursionError, OverflowError):
        raise ValueError("invalid or modified site document") from None


def _write(target, raw):
    with target.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    if _read(target, len(raw)) != raw:
        raise ValueError("site write verification failed")


def label(value):
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}", value)
        or re.fullmatch(r"(?i:con|prn|aux|nul|com\d|lpt\d)", value)
    ):
        raise ValueError(
            "use a site name of 1 to 48 letters, digits, underscores or hyphens"
        )
    return value


def _batch(value):
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{32}", value):
        raise ValueError("invalid site batch identifier")
    return value


def source_for(method, devices):
    if method not in METHODS:
        raise ValueError("choose files, toolkit or live for each site")
    if method == "toolkit" and any(
        d.platform not in {"cisco_ios", "cisco_nxos"}
        or d.route_limits
        or any("." in key for key in d.datasets)
        for d in devices
    ):
        raise ValueError("toolkit site needs supported fixed IOS or NX-OS selections")
    if method == "live":
        return "network" if any(d.transport != "ssh" for d in devices) else "ssh"
    return method


def _record(devices):
    if isinstance(devices, collection_scope.Selection):
        return devices.receipt()
    return {"devices": [d.record() for d in devices]}


def _devices(document):
    if isinstance(document, dict) and "scope_format" in document:
        return collection_scope.verify_document(document)
    return inventory(document)


@dataclass(frozen=True)
class Job:
    site: str
    batch: str
    method: str
    devices: tuple | collection_scope.Selection
    workers: int
    limits: scheduling.Limits | None
    raw: bytes

    @property
    def digest(self):
        return checksum(self.raw)

    @property
    def source(self):
        return source_for(self.method, self.devices)

    def receipt(self):
        return {
            "format": FORMAT,
            "site": self.site,
            "batch": self.batch,
            "method": self.method,
            "sha256": self.digest,
        }

    def summary(self):
        return {
            **self.receipt(),
            "source": self.source,
            "devices": len(self.devices),
            "seeds": sum(d.seed for d in self.devices),
            "workers": self.workers,
            "limits": bool(self.limits),
            "filtered": isinstance(self.devices, collection_scope.Selection),
        }

    def bind(self, devices, source, *, workers=None, limits=None, starts=None):
        if starts is not None:
            raise ValueError("an issued site job fixes its initial seeds")
        if source is not None and source != self.source:
            raise ValueError("source method differs from the approved site job")
        # Recompile from the effective caller inputs, so an edited list, expanded
        # command catalog or changed limit cannot inherit an old approval.
        current = issue(
            self.site,
            self.batch,
            self.method,
            devices,
            workers=self.workers if workers is None else workers,
            limits=self.limits if limits is None else limits,
        )
        if current != self:
            raise ValueError(
                "site assignment differs from the approved inventory or limits"
            )
        return current.workers, current.limits


def issue(site, batch, method, devices, *, workers=None, limits=None):
    label(site)
    _batch(batch)
    devices = collection_scope.frozen(collection_scope.validated(devices))
    source = source_for(method, devices)
    workers, limits = scheduling.effective(devices, workers, limits)
    approved = [d.preview() for d in devices]
    payload = {
        "site_format": FORMAT,
        "batch": batch,
        "site": site,
        "method": method,
        "source": source,
        "inventory": _record(devices),
        "workers": workers,
        "limits": limits.record() if limits else None,
        "commands_sha256": checksum(encode(approved)),
    }
    raw = encode(payload)
    if len(raw) > JOB_BYTES - (128 << 10):
        raise ValueError("site job exceeds the local plan limit")
    return Job(site, batch, method, devices, workers, limits, raw)


def read_job(path, expected=None):
    raw = _read(Path(path), JOB_BYTES)
    if expected is not None and checksum(raw) != expected:
        raise ValueError("site job digest mismatch")
    data = _load(raw)
    try:
        value = issue(
            data["site"],
            data["batch"],
            data["method"],
            _devices(data["inventory"]),
            workers=data["workers"],
            limits=data["limits"],
        )
        if value.raw != raw:
            raise ValueError("site job or command catalog changed")
    except (KeyError, TypeError, AttributeError, IndexError, RecursionError):
        raise ValueError("invalid site job") from None
    return value


def validate(plan, devices):
    if "site_job" not in plan:
        return
    try:
        saved = plan["site_job"]
        settings = plan["settings"]
        job = issue(
            saved["site"],
            saved["batch"],
            saved["method"],
            devices,
            workers=settings["workers"],
            limits=settings.get("limits"),
        )
        if (
            job.source != plan.get("original_source", plan["source"])
            or "seed_history" in plan
            or encode(saved) != encode(job.receipt())
        ):
            raise ValueError("site job does not match the collection plan")
    except (KeyError, TypeError, AttributeError, RecursionError):
        raise ValueError("invalid site job receipt") from None


def same(parent, receipt):
    if parent.get("site_job") != receipt:
        raise ValueError("supply the same site assignment used by the verified parent")


def _manifest(jobs):
    if not 1 <= len(jobs) <= MAX_SITES:
        raise ValueError("choose 1 to 128 site jobs")
    if (
        sum(len(j.raw) for j in jobs) > TOTAL_BYTES
        or sum(len(j.devices) for j in jobs) > MAX_DEVICES
    ):
        raise ValueError("site plan exceeds the combined job or device budget")
    batch = jobs[0].batch
    if len({j.site.casefold() for j in jobs}) != len(jobs) or any(
        j.batch != batch for j in jobs
    ):
        raise ValueError("choose unique site labels from one batch")
    return {"format": FORMAT, "batch": batch, "jobs": [j.summary() for j in jobs]}


def save(out, jobs):
    manifest = _manifest(jobs)
    for job in jobs:
        job.bind(job.devices, job.source)
    target = create_local_folder(out)
    folder = create_local_folder(target / "jobs")
    for job in jobs:
        _write(folder / (job.site + ".site.json"), job.raw)
    body = encode(manifest)
    _write(target / "manifest.json", body)
    _write(target / "manifest.sha256", (checksum(body) + "\n").encode("ascii"))
    return summarize(load(target, expected=checksum(body)))


def load(path, expected=None):
    root = local_folder(path)
    raw = _read(root / "manifest.json", MANIFEST_BYTES)
    if (
        _read(root / "manifest.sha256", 65) != (checksum(raw) + "\n").encode("ascii")
        or expected is not None
        and checksum(raw) != expected
    ):
        raise ValueError("site manifest digest mismatch")
    data = _load(raw)
    items = data.get("jobs")
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_SITES:
        raise ValueError("invalid site manifest")
    jobs = []
    remaining = TOTAL_BYTES
    folder = local_folder(root / "jobs")
    count = 0
    for item in items:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("sha256"), str)
            or len(item["sha256"]) != 64
        ):
            raise ValueError("invalid site manifest entry")
        name = label(item.get("site"))
        job = read_job(folder / (name + ".site.json"), item["sha256"])
        remaining -= len(job.raw)
        count += len(job.devices)
        if remaining < 0 or count > MAX_DEVICES:
            raise ValueError("site manifest exceeds the aggregate limit")
        jobs.append(job)
    if encode(_manifest(jobs)) != raw:
        raise ValueError("site manifest and jobs differ")
    return tuple(jobs)


def summarize(jobs):
    data = _manifest(jobs)
    return {
        **data,
        "manifest_sha256": checksum(encode(data)),
        "sites": len(jobs),
        "devices": sum(len(j.devices) for j in jobs),
    }


def prepare(out, sites, *, limits=(), workers=None):
    from .editor import read_inventory

    if not 1 <= len(sites) <= MAX_SITES or len(limits) > len(sites):
        raise ValueError("choose up to 128 distinct site jobs and optional limits")
    names = {label(item[0]) for item in sites}
    if len({n.casefold() for n in names}) != len(sites):
        raise ValueError("duplicate site label")
    policies = dict(limits)
    if len(policies) != len(limits) or not policies.keys() <= names:
        raise ValueError("choose at most one limits file per named site")
    from .inventory import read_json

    batch = uuid.uuid4().hex
    jobs = []
    for name, method, config in sites:
        rule = read_json(Path(policies[name])) if name in policies else None
        jobs.append(
            issue(
                name,
                batch,
                method,
                read_inventory(Path(config)),
                workers=workers,
                limits=rule,
            )
        )
        _manifest(jobs)
    return save(out, jobs)
