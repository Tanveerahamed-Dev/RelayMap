"""Reviewed RelayMap-local plans for mixed collections.

A manifest selects existing adapters and local files. It can never supply
credential values, CLI text, HTTP bodies or network locations directly.
"""

import hashlib
import json
import os
import re
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from . import (
    IOS_ADDRESS,
    LAYOUT_CHECKS,
    __version__,
    apic_input,
    catalyst_input,
    collection_scope,
    ios_ip,
    manager_input,
    meraki_capture,
    meraki_input,
    scheduling,
    site_jobs,
)
from . import apic_contract as apic
from . import catalyst_contract as center
from . import manager_contract as manager
from . import meraki_contract as dashboard
from .editor import read_inventory
from .engine import BoundNetwork, Files
from .inventory import _unique, inventory, read_file
from .preflight import inspect_local
from .storage import _folder_path, local_folder, local_output
from .transport import PINS_LIMIT
from .vendor_api import tls_context

if TYPE_CHECKING:
    from .batch_repeat import Origin

MAX_JOBS = 32
MAX_BYTES = 64 << 20
KINDS = (
    "devices",
    "toolkit",
    "dashboard",
    "manager",
    "manager_export",
    "catalyst",
    "apic",
    "apic_export",
)
DIRECT = ("devices", "toolkit")
EXPORTS = ("manager_export", "apic_export")
OFFLINE_ONLY = ("toolkit", *EXPORTS)
FORMAT = 1
LABELS = {
    "devices": "Devices",
    "toolkit": "Cisco toolkit",
    "dashboard": "Dashboard",
    "manager": "SD-WAN Manager",
    "manager_export": "Manager export",
    "catalyst": "Catalyst Center",
    "apic": "Cisco APIC",
    "apic_export": "APIC export",
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return site_jobs.encode(value)


def _fail_constant(_):
    raise ValueError("nonfinite value")


def decode(raw):
    try:
        value = json.loads(
            raw.decode("utf-8-sig"),
            object_pairs_hook=_unique,
            parse_constant=_fail_constant,
        )
        if not isinstance(value, dict):
            raise TypeError
        return value
    except (UnicodeError, TypeError, ValueError, RecursionError, OverflowError):
        raise ValueError(
            "expected an ordinary JSON object without duplicate keys"
        ) from None


def _local(base, value, *, folder=False):
    if (
        not isinstance(value, str)
        or not value
        or value.strip() != value
        or "://" in value
    ):
        raise ValueError("choose a local file or directory")
    selected = Path(value)
    if selected.drive and not selected.is_absolute():
        raise ValueError("invalid local path")
    path = base / selected
    parent = local_folder(path if folder else path.parent)
    final = Path(os.path.normpath(parent))
    return (
        local_folder(final, strict=True) if folder else local_output(final / path.name)
    )


def _digest_path(path):
    # A plan records local input identity without exposing a filesystem path.
    return (
        sha(os.path.normcase(str(path)).encode("utf-8")) if path is not None else None
    )


def _check(test, reason):
    if not test:
        raise ValueError(reason)


@dataclass(frozen=True, slots=True)
class Source:
    name: str
    kind: str
    live: bool
    plan: Path | None
    files: Path | None
    pins: Path | None
    ca: Path | None
    workers: int
    limits: object
    assignment: site_jobs.Job | None
    devices: object
    scope: object
    approved: bytes

    @property
    def record(self):
        return json.loads(self.approved)

    @property
    def slots(self):
        if self.kind in DIRECT:
            return min(len(self.devices), self.workers)
        return 1

    def endpoints(self):
        if not self.live:
            return ()
        if self.kind == "devices":
            return tuple((d.host, d.port) for d in self.devices)
        if self.kind == "dashboard":
            return ((dashboard.HOST, 443),)
        host = self.scope.manager if self.kind == "manager" else self.scope.controller
        return ((host, self.scope.port),)


@dataclass(frozen=True, slots=True)
class Plan:
    parallel: int
    items: tuple[Source, ...]
    config: Path | None
    digest: str
    raw: bytes
    repeat: "Origin | None" = None

    @property
    def live(self):
        return any(s.live for s in self.items)

    def preview(self):
        return {**json.loads(self.raw), "plan_sha256": self.digest}


def _direct(data, kind, name, plan, mode, live, pins, ca, base):
    issued = None
    if plan.name.lower().endswith(".site.json"):
        _check(
            "job_sha256" in data and isinstance(data["job_sha256"], str),
            "supply the issued job digest",
        )
        _check(
            not {"workers", "limits"}.intersection(data),
            "the issued job supplies workers and limits",
        )
        issued = site_jobs.read_job(plan, data["job_sha256"])
        _check(
            issued.site == name and issued.method == mode, "site assignment mismatch"
        )
        devices = issued.devices
        workers, limits = issued.workers, issued.limits
    else:
        _check("job_sha256" not in data, "job digest requires an issued job")
        devices = collection_scope.frozen(read_inventory(plan))
        controls = (
            decode(read_file(_local(base, data["limits"]), 8 << 20))
            if "limits" in data
            else None
        )
        workers, limits = scheduling.effective(devices, data.get("workers"), controls)
    mode = site_jobs.source_for(mode, devices)
    pins_data = read_file(pins, PINS_LIMIT) if pins else None
    ca_data = read_file(ca, 4 << 20) if ca else None
    if live:
        _check(
            any(d.transport == "ssh" for d in devices) == bool(pins),
            "select known_hosts only for SSH devices",
        )
        _check(
            ca is None or any(d.transport != "ssh" for d in devices),
            "CA requires device HTTPS",
        )
        trust = inspect_local(devices, known_hosts=pins_data, ca_file=ca_data)
        _check(not trust["attention"], "local trust material incomplete")
    else:
        trust = None
    details = {
        "mode": mode,
        "targets": [d.preview() for d in devices],
        "controls": scheduling.describe(devices, workers, limits),
        "scope_sha256": sha(encoded(devices.receipt()))
        if isinstance(devices, collection_scope.Selection)
        else None,
        "assignment": issued.receipt() if issued else None,
        "trust": trust,
        "known_hosts_sha256": sha(pins_data) if pins_data is not None else None,
        "ca_sha256": sha(ca_data) if ca_data is not None else None,
    }
    return devices, workers, limits, issued, details


def _controller(kind, raw, live, ca):
    authority = read_file(ca, 4 << 20) if ca else None
    if authority is not None:
        tls_context(authority)
    if kind == "apic":
        scope = apic.parse_scope(raw)
        if live:
            apic.live_host(scope)
        info = apic.review(scope)
        mode = apic.LIVE if live else apic.FILES
    elif kind == "apic_export":
        scope = info = None
        mode = apic.EXPORT
    elif kind == "manager_export":
        scope = None
        info = None
        mode = manager_input.Export.mode
    elif kind == "dashboard":
        scope = dashboard.parse_scope(raw)
        if live:
            meraki_capture.check_live(scope)
        info = meraki_capture.proposal(scope)
        mode = meraki_input.Dashboard.mode if live else meraki_input.Responses.mode
    elif kind == "manager":
        scope = manager.parse_scope(raw)
        if live:
            manager.live_host(scope)
        info = manager.proposal(scope)
        mode = manager_input.Manager.mode if live else manager_input.Responses.mode
    else:
        scope = center.parse_scope(raw)
        if live:
            center.live_host(scope)
        info = center.plan(scope)
        mode = catalyst_input.Center.mode if live else catalyst_input.Responses.mode
    return scope, {
        "mode": mode,
        "operations": info,
        "scope": scope.record() if scope else None,
        "ca_sha256": sha(authority) if authority is not None else None,
    }


def _source(base, data):
    if not isinstance(data, dict):
        raise TypeError
    kind = data.get("type")
    live = data.get("live", False)
    _check(
        kind in KINDS and type(live) is bool,
        "choose a supported source and a boolean live flag",
    )
    name = site_jobs.label(data.get("name"))
    _check(not live or kind not in OFFLINE_ONLY, "this source is offline only")
    permitted = {"type", "name", "live"}
    if kind not in EXPORTS:
        permitted.add("plan")
    if not live:
        permitted.add("files")
    if kind in DIRECT:
        permitted.update(("workers", "limits", "job_sha256"))
    if live and kind == "devices":
        permitted.add("known_hosts")
    if live and kind != "dashboard":
        permitted.add("ca_file")
    _check(
        data.keys() <= permitted and None not in data.values(),
        "unsupported or empty source setting",
    )
    spec = None if kind in EXPORTS else _local(base, data.get("plan"))
    origin = (
        None if live else _local(base, data.get("files"), folder=kind not in EXPORTS)
    )
    pins = _local(base, data["known_hosts"]) if "known_hosts" in data else None
    ca = _local(base, data["ca_file"]) if "ca_file" in data else None
    plan_bytes = read_file(spec, 8 << 20) if spec else None
    if kind in DIRECT:
        scope = None
        selected, workers, limits, assignment, details = _direct(
            data,
            kind,
            name,
            spec,
            "live" if live else "toolkit" if kind == "toolkit" else "files",
            live,
            pins,
            ca,
            base,
        )
        _check(plan_bytes == read_file(spec, 8 << 20), "source inventory changed")
    else:
        selected, workers, limits, assignment = (), 1, None, None
        scope, details = _controller(
            kind, decode(plan_bytes) if plan_bytes else None, live, ca
        )
    record = {
        "name": name,
        "type": kind,
        "live": live,
        "configuration_sha256": sha(plan_bytes) if plan_bytes else None,
        "input_reference": _digest_path(origin),
        **details,
    }
    if kind == "apic_export":
        record["export_sha256"] = sha(read_file(origin, apic.CAPTURE_LIMIT))
    if kind == "manager_export":
        record["export_sha256"] = sha(read_file(origin, manager.MAX_EXPORT))
    return Source(
        name,
        kind,
        live,
        spec,
        origin,
        pins,
        ca,
        workers,
        limits,
        assignment,
        selected,
        scope,
        encoded(record),
    )


def compile_plan(data, base, *, config=None):
    """Read approved files and known contracts. Never open a device during review."""
    if not isinstance(data, dict) or set(data) != {"jobs", "parallel"}:
        raise ValueError("provide only jobs and parallel")
    raw = data["jobs"]
    parallel = data["parallel"]
    _check(
        type(raw) is list and 1 <= len(raw) <= MAX_JOBS, "select between 1 and 32 jobs"
    )
    _check(
        type(parallel) is int and 1 <= parallel <= 4, "choose 1 to 4 parallel sources"
    )
    jobs = []
    names = set()
    live_targets = set()
    size = 0
    for i, row in enumerate(raw, 1):
        try:
            item = _source(base, row)
        except (
            OSError,
            TypeError,
            ValueError,
            OverflowError,
            LookupError,
            AttributeError,
            RecursionError,
        ):
            raise ValueError(
                f"check job {i}, its source type, selection, trust material and local files"
            ) from None
        _check(item.name.casefold() not in names, "choose distinct job names")
        names.add(item.name.casefold())
        endpoints = item.endpoints()
        _check(
            not live_targets.intersection(endpoints),
            "an origin is selected by multiple live jobs",
        )
        live_targets.update(endpoints)
        size += len(item.approved)
        _check(size <= MAX_BYTES, "batch review exceeds 64 MiB, split the jobs")
        jobs.append(item)
    max_slots = sum(sorted((j.slots for j in jobs), reverse=True)[:parallel])
    _check(
        max_slots <= 32,
        "reduce parallel jobs or workers to stay within 32 simultaneous slots",
    )
    _check(
        sum(len(j.devices) for j in jobs) <= site_jobs.MAX_DEVICES,
        "too many listed devices",
    )
    review = {
        "format": FORMAT,
        "collector": __version__,
        "parallel": parallel,
        "maximum_slots": max_slots,
        "jobs": [j.record for j in jobs],
        "manifest_sha256": sha(encoded(data)),
    }
    payload = encoded(review)
    _check(len(payload) <= MAX_BYTES, "batch review too large")
    return Plan(parallel, tuple(jobs), config, sha(payload), payload)


def load(path):
    p = _local(Path.cwd(), os.fspath(path))
    return compile_plan(decode(read_file(p, 1 << 20)), p.parent, config=p)


def destination(path):
    target = _folder_path(path)
    for ancestor in reversed(target.parents):
        try:
            local_folder(ancestor)
        except FileNotFoundError:
            if ".." in target.relative_to(ancestor).parts:
                raise ValueError("choose an unambiguous local destination") from None
            break
    if target.exists(follow_symlinks=False):
        raise FileExistsError
    return target


def recheck(plan, expected):
    if type(plan) is not Plan:
        raise TypeError("use a reviewed batch plan")
    if plan.repeat is not None or "repeat" in decode(plan.raw):
        from . import batch_repeat

        _check(_sha(expected), "supply the reviewed repeat plan digest")
        current = batch_repeat.reload(plan)
    else:
        current = load(plan.config) if plan.config else plan
    _check(
        current.raw == plan.raw and current.digest == plan.digest == sha(current.raw),
        "batch plan or trust material changed",
    )
    _check(expected is None or expected == current.digest, "batch plan digest mismatch")
    return current


def checked(plan, expected, allow_live):
    current = recheck(plan, expected)
    if current.live:
        _check(
            current.config is not None
            and allow_live is True
            and expected == current.digest,
            "live batches require an explicit live choice and the reviewed plan SHA-256",
        )
    elif allow_live:
        raise ValueError("the reviewed batch contains no live inputs")
    return current


def _sha(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def reviewed_devices(item):
    """Reconstruct selections without loading any operation strings as input."""
    derived = {
        "commands",
        "requires_route_summary",
        "requires_observed_vrf",
        "requires_active_vlan",
        "session_setup",
        "after_identification",
        "https_post",
    }
    targets = item["targets"]
    _check(
        isinstance(targets, list) and all(isinstance(row, dict) for row in targets),
        "invalid reviewed targets",
    )
    devices = inventory(
        {"devices": [{k: v for k, v in r.items() if k not in derived} for r in targets]}
    )
    _check(
        encoded([d.preview() for d in devices]) == encoded(targets),
        "command review changed",
    )
    return devices


def _review_device(item):
    """Regenerate the visible commands and limits. Never read trust files during replay."""
    direct = {
        "targets",
        "controls",
        "scope_sha256",
        "assignment",
        "known_hosts_sha256",
        "trust",
    }
    devices = reviewed_devices(item)
    controls = item["controls"]
    workers, limits = scheduling.effective(
        devices, controls["workers"], controls["limits"]
    )
    _check(
        encoded(scheduling.describe(devices, workers, limits)) == encoded(controls),
        "invalid original worker controls",
    )
    method = (
        "live" if item["live"] else "toolkit" if item["type"] == "toolkit" else "files"
    )
    _check(
        item["mode"] == site_jobs.source_for(method, devices),
        "invalid collection method",
    )
    scope = item["scope_sha256"]
    _check(scope is None or _sha(scope), "invalid scope reference")
    assigned = item["assignment"]
    if assigned is not None:
        _check(
            set(assigned) == {"format", "site", "batch", "method", "sha256"}
            and type(assigned["format"]) is int
            and assigned["format"] == site_jobs.FORMAT
            and assigned["method"] == method
            and assigned["site"] == item["name"]
            and isinstance(assigned["batch"], str)
            and re.fullmatch("[0-9a-f]{32}", assigned["batch"])
            and _sha(assigned["sha256"]),
            "invalid site assignment",
        )
    trust = item["trust"]
    if item["live"]:
        need_pins = any(d.transport == "ssh" for d in devices)
        pin = item["known_hosts_sha256"]
        _check(_sha(pin) if need_pins else pin is None, "invalid host key reference")
        _check(
            item["ca_sha256"] is None or any(d.transport != "ssh" for d in devices),
            "invalid CA reference",
        )
        _check(
            isinstance(trust, dict)
            and type(trust.get("devices")) is list
            and len(trust["devices"]) == len(devices)
            and trust.get("attention") == 0,
            "invalid preflight record",
        )
        # Compare the nonsecret metadata to the reviewed account bindings.
        # The trust hashes describe the original review. No remote trust is inferred.
        reference = inspect_local(devices)
        for d, original, base in zip(
            devices, trust["devices"], reference["devices"], strict=True
        ):
            status = original["local_trust"]
            _check(
                status
                == (
                    "trust_entry_present"
                    if d.transport == "ssh"
                    else "ca_file_loaded"
                    if item["ca_sha256"]
                    else "system_trust_selected"
                ),
                "unexpected trust status",
            )
            _check(
                encoded(original)
                == encoded({**base, "attention": False, "local_trust": status}),
                "changed preflight binding",
            )
        _check(
            encoded(
                {k: v for k, v in trust.items() if k not in {"attention", "devices"}}
            )
            == encoded(
                {
                    k: v
                    for k, v in reference.items()
                    if k not in {"attention", "devices"}
                }
            ),
            "changed account scope",
        )
    else:
        _check(
            trust is None and item["known_hosts_sha256"] is None,
            "unexpected trust material",
        )
    return (
        direct,
        min(workers, len(devices)),
        [(d.host, d.port) for d in devices],
        len(devices),
    )


def validate_record(doc):
    """Check a saved approval record against the installed contracts, without connectors."""
    try:
        _check(
            set(doc)
            == {
                "collector",
                "format",
                "parallel",
                "maximum_slots",
                "manifest_sha256",
                "jobs",
            }
            | ({"repeat"} if "repeat" in doc else set())
            and type(doc["format"]) is int
            and _sha(doc["manifest_sha256"]),
            "invalid reviewed settings",
        )
        if "repeat" in doc:
            from . import batch_repeat

            batch_repeat.validate(doc)
        slots = []
        count = 0
        origins = set()
        for job in doc["jobs"]:
            keys = {
                "name",
                "type",
                "mode",
                "live",
                "input_reference",
                "configuration_sha256",
                "ca_sha256",
            }
            kind = job["type"]
            live = job["live"]
            if kind in ("apic", "apic_export"):
                from . import APIC

                _check(doc["collector"] in APIC, "APIC was unavailable in this version")
            _check(not live or kind not in OFFLINE_ONLY, "invalid live assignment")
            _check(
                (
                    job["input_reference"] is None
                    if live
                    else _sha(job["input_reference"])
                ),
                "unexpected input reference",
            )
            _check(
                (
                    _sha(job["configuration_sha256"])
                    if kind not in EXPORTS
                    else job["configuration_sha256"] is None
                ),
                "invalid selection digest",
            )
            _check(
                job["ca_sha256"] is None
                or live
                and kind != "dashboard"
                and _sha(job["ca_sha256"]),
                "unexpected trust record",
            )
            if kind in DIRECT:
                extra, size, endpoints, listed = _review_device(job)
                if any(ios_ip.requested(d) for d in job["targets"]):
                    _check(doc["collector"] in IOS_ADDRESS,"unsupported IP interface selection")
                if any("require_vlan_layout" in d for d in job["targets"]):
                    _check(
                        doc["collector"] in LAYOUT_CHECKS,
                        "unsupported explicit layout checks",
                    )
                count += listed
                slots.append(size)
                keys.update(extra)
            else:
                keys.update(("scope", "operations"))
                scope, contract = _controller(kind, job["scope"], live, None)
                _check(
                    all(
                        encoded(job[k]) == encoded(contract[k])
                        for k in ("mode", "operations", "scope")
                    ),
                    "controller review changed",
                )
                if kind in EXPORTS:
                    keys.add("export_sha256")
                    _check(_sha(job["export_sha256"]), "invalid export reference")
                slots.append(1)
                endpoints = []
                if live:
                    if kind == "dashboard":
                        endpoints = [(dashboard.HOST, 443)]
                    else:
                        host = scope.manager if kind == "manager" else scope.controller
                        endpoints = [(host, scope.port)]
            _check(set(job) == keys, "unknown reviewed fields")
            if live:
                _check(not origins.intersection(endpoints), "repeated live origin")
                origins.update(endpoints)
        maximum = sum(sorted(slots, reverse=True)[: doc["parallel"]])
        _check(
            count <= site_jobs.MAX_DEVICES
            and type(doc["maximum_slots"]) is int
            and doc["maximum_slots"] == maximum <= 32,
            "invalid batch capacity",
        )
    except (
        KeyError,
        TypeError,
        AttributeError,
        ArithmeticError,
        RecursionError,
        ValueError,
    ):
        raise ValueError("saved batch selections or operations are invalid") from None


def _client(item, answer):
    if item.kind == "devices" and item.live:
        return BoundNetwork(item.devices, answer, item.pins, 20, ca_file=item.ca)
    if item.kind in DIRECT:
        return Files(item.files, toolkit=item.kind == "toolkit")
    if item.kind == "apic_export":
        return apic_input.Export(item.files)
    if item.kind == "apic":
        return (
            apic_input.Controller(item.scope, answer, ca_file=item.ca)
            if item.live
            else apic_input.Responses(item.files)
        )
    if item.kind == "manager_export":
        return manager_input.Export(item.files)
    if item.kind == "dashboard":
        return (
            meraki_input.Dashboard(answer)
            if item.live
            else meraki_input.Responses(item.files)
        )
    if item.kind == "manager":
        return (
            manager_input.Manager(item.scope, answer, ca_file=item.ca)
            if item.live
            else manager_input.Responses(item.files)
        )
    if item.kind == "catalyst":
        return (
            catalyst_input.Center(item.scope, answer, ca_file=item.ca)
            if item.live
            else catalyst_input.Responses(item.files)
        )
    raise ValueError("unknown adapter")


@contextmanager
def clients(plan, *, expected=None, allow_live=False, credential=None, stop=None):
    """Bind trust and per-source credentials before dispatch. No worker prompts."""
    prepared = checked(plan, expected, allow_live)
    if prepared.live and not callable(credential):
        raise ValueError("provide credentials at the live review")
    with ExitStack() as stack:
        resources = []
        for item in prepared.items:
            if stop is not None and stop.is_set():
                raise InterruptedError
            answer = credential(item) if item.live else None
            try:
                client = _client(item, answer)
            finally:
                answer = None
            if item.live:
                stack.callback(client.close)
                record = item.record
                if item.kind == "devices":
                    _check(
                        client.pins_digest == (record["known_hosts_sha256"] or ""),
                        "device host key file changed",
                    )
                if item.kind != "dashboard":
                    _check(
                        (client.ca_digest or None) == record["ca_sha256"],
                        "CA material changed",
                    )
            resources.append(client)
        checked(prepared, expected, allow_live)
        if stop is not None and stop.is_set():
            raise InterruptedError
        yield prepared, resources
