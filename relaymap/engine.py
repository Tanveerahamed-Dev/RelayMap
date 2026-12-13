"""Collect only the declared plan. Keep observation and interpretation separate."""

import json
import os
import re
import threading
import uuid
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path

from . import (
    BRANCHED,
    CAMPUS_ACCESS,
    CDP_ADDRESS,
    EXACT_RECEIPTS,
    FILTERED,
    FORWARDING,
    HISTORY_SEEDS,
    IOS_ADDRESS,
    IOS_HEALTH,
    JUNOS_CHASSIS,
    LAYOUT_CHECKS,
    ROUTE_LIMITS,
    ROUTEROS,
    SITE_JOBS,
    SSH_READS,
    SWITCHING,
    TIMED,
    TREE_QUERIES,
    VEDGE,
    XR_TABLES,
    __version__,
    access_tables,
    activity,
    collection_scope,
    forwarding_tables,
    ios_cdp,
    ios_health,
    ios_ip,
    junos_tables,
    routeros_tables,
    scheduling,
    seed_history,
    site_jobs,
    ssh_response,
    switch_tables,
    tree_scopes,
    vedge_tables,
    xr_tables,
)
from .accounts import Bindings, close_logins, uses_accounts
from .acquire import acquire, digest, status, timestamp, uncollected
from .catalog import parse
from .discovery import Eligibility, trail
from .expanded import COMMANDS as ADDITIONAL
from .inventory import (
    DETECTABLE,
    Device,
    checked_subdir,
    decode_json,
    inventory,
    read_file,
)
from .journal import OFFLINE, reconstruct
from .pages import compact, manifest_value
from .refresh import carried, previous
from .refresh import prepare as refresh_selection
from .refresh import validate as validate_refresh
from .report import render
from .scopes import VIA_PREFIX, name_of
from .storage import local_folder
from .topology import links
from .transport import PINS_LIMIT, HostPins, SSHSession
from .vendor_api import APISession, tls_context

MAX_BODY = 16 << 20
MAX_MANIFEST = 128 << 20


def encode(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=True, allow_nan=False,
                       separators=(",", ":"), default=manifest_value) + "\n").encode()


def exact_receipts(plan):
    if not isinstance(plan,dict):
        raise TypeError("invalid recording plan")
    versions=plan.get("versions")
    release=plan.get("collector") if plan.get("provider") else (
        versions.get("relaymap") if isinstance(versions,dict) else None)
    return release in EXACT_RECEIPTS


def read_receipt(path, limit=1 << 20, *, exact=None):
    """Read RelayMap output once. Caller-supplied JSON can still use flexible formatting."""
    raw=read_file(path,limit)
    data=decode_json(raw)
    if exact is None:
        exact=exact_receipts(data)
    if exact and encode(data)!=raw:
        raise ValueError("recorded JSON bytes differ from the collector format")
    return data


def write(path, payload):
    """Create a file once. The parent is a newly created private run directory."""
    with path.open("xb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())


def _interpret(device, dataset, body):
    try:
        rows = parse(device.platform, dataset, body)
    except ValueError as exc:
        code = str(exc)
        return [], code if re.fullmatch("[a-z_]{1,60}", code) else "parse_error"
    return rows, None


@dataclass(frozen=True)
class Files:
    root: Path
    toolkit: bool = False

    @property
    def mode(self):
        return "toolkit" if self.toolkit else "files"

    def collect(self, device, limit, stop):
        try:
            if self.toolkit:
                from .toolkit import load_toolkit
                captures = load_toolkit(self.root / device.name, device.platform, device.commands, limit)
                for key in device.datasets:
                    yield key, captures[key]
                return
            folder = checked_subdir(self.root, device.name)
        except (OSError, ValueError) as exc:
            code = str(exc) if self.toolkit and re.fullmatch("[a-z_]{1,60}", str(exc)) else None
            for key in device.datasets:
                yield key, code or ("invalid_toolkit" if self.toolkit else "missing_folder")
            return
        for key in device.datasets:
            path = folder / f"{key}.txt"
            try:
                data = read_file(path, limit)
            except FileNotFoundError:
                data = "missing_capture"
            except (OSError, ValueError):
                data = "unsafe_or_oversize"
            yield key, data


class SSH:
    mode = "ssh"

    def __init__(self, username, password, pins, timeout, *, login_timeout=None,ssh_policy=None):
        self.username = username
        self._password = password
        self.pins = pins
        # Freeze trust material across all rounds, including non-seed devices.
        self.pin_bytes = None
        if pins:
            try:
                self.pin_bytes = read_file(Path(pins), PINS_LIMIT)
            except (OSError, ValueError):
                self.pin_bytes = None
        self.pins_digest = digest(self.pin_bytes) if self.pin_bytes is not None else ""
        self._trusted = HostPins(self.pin_bytes)
        self.ca_digest = ""
        self.timeout = timeout
        self.ssh_policy=ssh_policy
        self.login_timeout = timeout if login_timeout is None else login_timeout

    def session(self, device, limit):
        return self._ssh_session(device,limit,self.username,self._password)

    def _ssh_session(self,device,limit,username,password,identity=None):
        if device.transport != "ssh":
            raise ValueError("HTTPS device requires a verified HTTPS source")
        return SSHSession(device.host, device.port, username, password,
                          self._trusted, self.timeout, limit, login_timeout=self.login_timeout,
                          ssh_policy=self.ssh_policy,
                          identity=identity,
                          routing_profile=device.platform,
                          reviewed=device,
                          branches=device.branches,
                          vlan_keys=tree_scopes.selections(device.datasets),
                          route_keys=tuple(k for k in device.datasets if name_of(k)))


class Network(SSH):
    """Use only the transport reviewed for each device. Never fall back across protocols."""

    def __init__(self, username, password, pins, timeout, *, ca_file=None, login_timeout=None,ssh_policy=None):
        super().__init__(username, password, pins, timeout, login_timeout=login_timeout,ssh_policy=ssh_policy)
        self._load_ca(ca_file)

    def _load_ca(self,ca_file):
        self.mode = "network"
        authorities = read_file(Path(ca_file), 4 << 20) if ca_file else None
        self.ca_digest = digest(authorities) if authorities is not None else ""
        self.context = tls_context(authorities)

    def session(self, device, limit):
        if device.transport == "ssh":
            return super().session(device, limit)
        return APISession(device, self.username, self._password, self.context, self.timeout, limit)


class BoundNetwork(Network):
    """One reviewed login per group with a single frozen trust configuration."""

    def __init__(self,devices,logins,pins,timeout,*,ca_file=None,login_timeout=None,retained=(),ssh_policy=None):
        try:
            self.bindings=Bindings(devices,logins,retained)
            SSH.__init__(self,None,None,pins,timeout,login_timeout=login_timeout,ssh_policy=ssh_policy)
            if any(d.transport!="ssh" for d in self.bindings.devices):
                self._load_ca(ca_file)
            elif ca_file is not None:
                raise ValueError("CA bundle requires an HTTPS device")
        except BaseException:
            if isinstance(logins,dict):
                close_logins(logins)
            raise

    def session(self,device,limit):
        username,password,identity=self.bindings.resolve(device)
        if device.transport=="ssh":
            return self._ssh_session(device,limit,username,password,identity)
        return APISession(device,username,password,self.context,self.timeout,limit)

    def close(self):
        self.bindings.close()


def _acquire(out, index, device, source, limit, depth, stop, plan_hash, guard=None, *, board=None):
    def save(key, body, extension):
        write(out / "raw" / f"{index}-{key}.{extension}", body)

    def checkpoint(record):
        envelope = {"index": index, "plan_sha256": plan_hash, "record": _entry(record)}
        temp = out / "journal" / f"{index}.next"
        write(temp, encode({**envelope, "sha256": digest(encode(envelope))}))
        temp.replace(temp.with_suffix(".progress"))

    def store_rows(platform, result):
        compact(out / "tables", index, {"platform": platform, "results": [result]}, create=True)

    if board is not None and depth is not None:
        board.phase_at(index,"starting")
    record = acquire(device, source, depth, limit, stop, save, checkpoint, store_rows,guard=guard,
                     board=board,index=index)
    _journal(out, index, record)
    if board is not None:
        board.device_done(index,record)
    # Only this task writes these names under a freshly created run directory.
    (out / "journal" / f"{index}.progress").unlink(missing_ok=True)
    return record


def _entry(record):
    # Store the acquisition journal independently of parser output for recovery.
    results = record["results"]
    return {**record, "results": [{k: v for k, v in r.items() if k != "rows"} for r in results]}


def _journal(out, index, record):
    temp = out / "journal" / f"{index}.pending"
    write(temp, encode(_entry(record)))
    temp.rename(temp.with_suffix(".json"))


def _versions():
    return {"relaymap": __version__, "ntc_templates": version("ntc_templates"),
            "textfsm": version("textfsm"), "paramiko": version("paramiko")}


def _build(plan, records, finished, *, schedule=None, folder=None):
    selected=collection_scope.bind(plan) if "collection_scope" in plan else None
    data = {**plan, "finished": finished, "devices": records,
            "links": links(records,reserved=selected.reserved()) if selected else links(records)}
    if plan["versions"]["relaymap"] not in CDP_ADDRESS:
        ios_cdp.historical_labels(records, data["links"], selected.reserved() if selected else {})
    if plan["schema"] == 3:
        if plan["versions"]["relaymap"] in SWITCHING:
            headers = {}
            for index, device in enumerate(records):
                if device["platform"] not in tree_scopes.PROFILES:
                    continue
                for result in device["results"]:
                    key = result["dataset"]
                    if result["status"] != "ok" or (key != "stp" and not tree_scopes.tag(key)):
                        continue
                    body = read_file(folder / "raw" / f"{index}-{key}.bin", plan["max_bytes"])
                    if digest(body) != result["sha256"]:
                        raise ValueError("spanning tree response digest mismatch")
                    section = switch_tables.tree_headers(body, result["rows"])
                    if key=="stp":
                        headers[device["name"]] = section
                    else:
                        if section["state"]!="matched":
                            raise ValueError("VLAN response header mismatch")
                        section["observed"][0].update(tree_scopes.root_details(body))
                        header = headers.setdefault(device["name"], {"state":"matched","observed":[]})
                        header["observed"].extend(section["observed"])
            if headers:
                data["tree_headers"] = headers
        devices = selected or inventory({"devices": plan["inventory"]})
        if "limits" in plan["settings"] and plan["source"] != "recovery":
            scheduling.audit(devices,plan,records,schedule)
            data["schedule"]=schedule
        data["discovery"] = trail(devices, records, recovery=plan["source"] == "recovery",
                                  refresh=plan.get("refresh"), starts=seed_history.entries(plan),
                                  include_conflicts=plan["versions"]["relaymap"] in HISTORY_SEEDS)
    return data


def _seal(out, snapshot):
    data = encode(snapshot)
    if len(data) > MAX_MANIFEST:
        raise ValueError("snapshot exceeds manifest limit")
    write(out / "snapshot.json", data)
    write(out / "report.html", render(snapshot).encode())
    temp = out / "snapshot.pending"
    write(temp, (digest(data) + "\n").encode())
    temp.rename(out / "snapshot.sha256")
    return snapshot


def _copy_record(root, out, index, record, limit, *, paged=True):
    copies = {}
    setup = record.get("session", {}).get("setup")
    if setup and setup["sha256"]:
        copies[f"{index}-paging.bin"] = setup["sha256"]
    for result in record["results"]:
        if result["sha256"]:
            copies[f"{index}-{result['dataset']}.bin"] = result["sha256"]
        if result.get("api"):
            copies[f"{index}-{result['dataset']}.json"] = result["api"]["response_sha256"]
    for name, expected in copies.items():
        body = read_file(root / "raw" / name, limit)
        if digest(body) != expected:
            raise ValueError("response digest mismatch")
        write(out / "raw" / name, body)
    if paged:
        compact(out / "tables", index, record, create=True)
    _journal(out, index, record)


def continuation(root, devices, *, expected=None, source=None, limit=None, parent_settings=None, starts=None, assignment=None):
    """Bind a verified recovery to an independent, operator-supplied inventory."""
    prior = verify(root, expected=expected)
    if prior["schema"] != 3 or prior["source"] != "recovery":
        raise ValueError("continuation requires a verified version 3 recovery")
    seed_history.compatible(prior,starts)
    site_jobs.same(prior,assignment)
    if prior["inventory"] != [d.record() for d in devices] or not collection_scope.same_receipt(prior,devices):
        raise ValueError("inventory differs from the recovered plan")
    if source is not None and prior["original_source"] != source:
        raise ValueError("collection source differs from the recovered plan")
    if limit is not None and limit < prior["max_bytes"]:
        raise ValueError("byte limit smaller than the recovered plan")
    history={int(key):prior["devices"][int(key)] for key in previous(prior)}
    if not any(d["session"]["error"] == "interrupted" for i,d in enumerate(prior["devices"]) if i not in history):
        raise ValueError("recovery has no interrupted devices")
    kept = {i: r for i, r in enumerate(prior["devices"])
            if i not in history and r["depth"] is not None and r["session"]["stage"] != "interrupted"}
    # Every inherited non-seed must be justified by a prior complete device
    # transaction. Never allow an unsealed partial response to create scope.
    permitted = {d.host for d in devices if d.seed or d.name in seed_history.entries(prior)}
    policy = Eligibility(devices)
    if prior.get("refresh",{}).get("allow_retained_discovery"):
        for old in history.values():
            permitted.update(policy.accepted(old))
    for level in sorted({r["depth"] for r in kept.values()}):
        batch = [r for r in kept.values() if r["depth"] == level]
        if any(r["host"] not in permitted for r in batch):
            raise ValueError("inherited discovery chain cannot be verified")
        for record in batch:
            permitted.update(policy.accepted(record))
    info = {"parent_id": prior["id"], "parent_sha256": digest(encode(prior)),
            "original_source": prior["original_source"],
            "retained": {str(i): digest(encode(r)) for i, r in kept.items()}}
    if "refresh" in prior:
        info["refresh"]=prior["refresh"]
    if parent_settings is not None:
        parent_settings.update(prior["settings"])
    return info, {**history,**kept}


def _bounded_batch(pool, indices, workers, submit, stop):
    """Submit at most one index per worker. A stop never drains an entire queued fleet."""
    pending = iter(indices)
    active = {}
    while True:
        while len(active) < workers and not stop.is_set():
            index = next(pending, None)
            if index is None:
                break
            active[submit(pool, index)] = index
        if not active:
            return
        done, _ = wait(active, return_when=FIRST_COMPLETED)
        for future in done:
            yield active.pop(future), future.result()


@activity.monitored
def run(devices: list[Device], source, out: Path, *, workers=None, limit=4 << 20, progress=None, stop=None,
        resume=None, expected=None, refresh=None, selected=(), allow_retained=False, limits=None, seed_choice=None,
        site_job=None):
    """Process seeds first. Evidence sources can select only listed non-seeds."""
    try:
        return _run(devices,source,out,workers,limit,progress,stop,resume,expected,refresh,selected,allow_retained,
                    limits,seed_choice,site_job)
    finally:
        if isinstance(source,BoundNetwork):
            source.close()


def _run(devices,source,out,workers,limit,progress,stop,resume,expected,refresh,selected,allow_retained,
         limits,seed_choice,site_job):
    devices = collection_scope.validated(devices)
    assignment=None
    if site_job is not None:
        if not isinstance(site_job,site_jobs.Job):
            raise TypeError("expected a validated site job")
        workers,limits=site_job.bind(devices,source.mode,workers=workers,limits=limits,starts=seed_choice)
        assignment=site_job.receipt()
    if (workers is not None and (type(workers) is not int or not 1 <= workers <= 32)
            or type(limit) is not int or not 1 <= limit <= MAX_BODY):
        raise ValueError("workers must be 1..32 and bytes must be 1..16777216")
    if source.mode == "ssh" and any(d.transport != "ssh" for d in devices):
        raise ValueError("HTTPS devices require the network source")
    if source.mode == "toolkit" and any(d.platform not in {"cisco_ios", "cisco_nxos"} for d in devices):
        raise ValueError("toolkit import requires Cisco profiles")
    if source.mode == "toolkit" and any(d.route_limits for d in devices):
        raise ValueError("route count limits require individual files or reviewed sessions")
    plan = {"schema": 3, "id": uuid.uuid4().hex, "started": timestamp(),
            "source": source.mode, "versions": _versions(), "max_bytes": limit,
            "inventory": [d.record() for d in devices]}
    if isinstance(devices,collection_scope.Selection):
        plan["collection_scope"]=devices.receipt()
    if assignment is not None:
        plan["site_job"]=assignment
    starts=seed_history.authorize(devices,seed_choice,source.mode,plan["started"])
    if starts:
        plan["seed_history"]=starts
    initial=seed_history.entries(plan)
    plan["settings"] = {}
    if source.mode not in OFFLINE:
        plan["settings"].update(exchange_seconds=source.timeout, ssh_login_seconds=source.login_timeout)
        policy=getattr(source,"ssh_policy",None)
        if any(d.transport=="ssh" for d in devices):
            if policy is None:
                policy=ssh_response.limits(source.timeout)
            if not isinstance(policy,ssh_response.Policy):
                raise TypeError("expected reviewed SSH response settings")
            plan["settings"]["ssh_response"]=policy.record()
        elif policy is not None:
            raise ValueError("SSH timing requires an SSH selection")
    kept = {}
    parent_settings = {}
    if refresh is not None and resume is not None:
        raise ValueError("choose either refresh or continuation")
    if refresh is None and (selected or allow_retained):
        raise ValueError("a selection or prior evidence permission requires a refresh parent")
    if resume is not None:
        plan["continuation"], kept = continuation(
            resume, devices, expected=expected, source=source.mode, limit=limit, parent_settings=parent_settings,
            starts=starts,assignment=assignment)
        if "refresh" in plan["continuation"]:
            plan["refresh"]=plan["continuation"].pop("refresh")
    elif refresh is not None:
        plan["refresh"],kept=refresh_selection(refresh,devices,selected,expected=expected,
                                               source=source.mode,limit=limit,allow_retained=allow_retained,
                                               parent_settings=parent_settings,starts=starts,assignment=assignment)
    elif expected is not None:
        raise ValueError("an expected parent digest requires a continuation")
    workers,limits=scheduling.effective(devices,workers,limits,parent_settings)
    plan["settings"]["workers"]=workers
    if limits is not None:
        plan["settings"]["limits"]=limits.record()
    if (source.mode not in OFFLINE and any(d.transport=="ssh" and i not in kept
                                            for i,d in enumerate(devices)) and not source.pins):
        raise ValueError("a known-hosts file is required for SSH")
    if isinstance(source,BoundNetwork):
        source.bindings.check(devices,kept)
    elif source.mode not in OFFLINE and uses_accounts(devices):
        raise ValueError("this inventory requires explicit account bindings")
    _validate_plan(plan)
    if len(encode(plan))>8<<20:
        raise ValueError("collection plan exceeds 8 MiB. Split the inventory")
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    (out / "raw").mkdir()
    (out / "journal").mkdir()
    (out / "tables").mkdir()
    metadata = encode(plan)
    if len(metadata)>8<<20:
        raise ValueError("plan exceeds the replay limit, split the inventory")
    # A refresh cannot start until its retained responses have been copied
    # and checked. A partially prepared copy cannot be resumed as a full run.
    refreshing="refresh" in plan
    marker=out/("preparing.json" if refreshing else "plan.json")
    write(marker, metadata)
    estimated = len(metadata)
    plan_hash = digest(metadata)
    history={int(i) for i in previous(plan)}
    pending = set(range(len(devices)))-history
    records = [None] * len(devices)
    allowed = {d.host for d in devices if d.seed or d.name in initial}
    policy = Eligibility(devices)
    if stop is None:
        stop = threading.Event()
    depth = 0
    earlier=set()
    board=activity.current()
    if board is not None:
        board.devices(devices,source.mode,initial,kept)
    for i, prior in kept.items():
        if stop.is_set():
            raise InterruptedError
        _copy_record(resume if resume is not None else refresh, out, i, prior, limit)
        if i in history:
            if digest(encode(prior))!=previous(plan)[str(i)]:
                raise ValueError("copied evidence differs from refresh parent")
            records[i]=prior
            if board is not None:
                board.device_done(i,prior,previous="retained")
            estimated+=len(encode(prior))
            if plan["refresh"]["allow_retained_discovery"]:
                earlier.update(policy.accepted(prior))
    if refreshing:
        if estimated>MAX_MANIFEST:
            raise ValueError("retained evidence exceeds the manifest limit")
        marker.rename(out/"plan.json")
        if progress:
            for i in sorted(history):
                progress(i,records[i])
        if not any(devices[i].seed or devices[i].name in initial for i in pending):
            allowed.update(earlier)
            depth=1

    def submit(executor, index):
        args=(out,index,devices[index],source,limit,depth,stop,plan_hash)
        if devices[index].name in initial:
            return executor.submit(_acquire,*args,initial[devices[index].name],board=board)
        return executor.submit(_acquire,*args,board=board)

    dispatcher=scheduling.Dispatcher(devices,limits,workers) if limits is not None else None
    with ThreadPoolExecutor(max_workers=workers) as pool:
        try:
            while pending:
                if stop.is_set():
                    raise InterruptedError
                batch = [i for i in sorted(pending) if devices[i].host in allowed]
                if not batch:
                    batch = sorted(pending)
                    depth = None
                pending.difference_update(batch)
                for index in batch:
                    if index in kept:
                        record = records[index] = kept[index]
                        if board is not None:
                            board.device_done(index,record,previous="continued")
                        estimated += len(encode(record))
                        if progress:
                            progress(index, record)
                        allowed.update(policy.accepted(record))
                    elif board is not None:
                        board.ready(index,depth)
                remaining = (i for i in batch if i not in kept)
                # Skipped devices write a journal only. They use no device slot.
                completed=(dispatcher.batch(pool,remaining,submit,stop)
                           if dispatcher and depth is not None
                           else _bounded_batch(pool,remaining,workers,submit,stop))
                for index, record in completed:
                    records[index] = record
                    estimated += len(encode(record))
                    if estimated > MAX_MANIFEST:
                        raise ValueError("snapshot exceeds manifest limit, split the inventory")
                    if progress:
                        progress(index, record)
                    allowed.update(policy.accepted(record))
                if depth==0:
                    allowed.update(earlier)
                if depth is not None:
                    depth += 1
        except BaseException:
            stop.set()
            pool.shutdown(wait=True, cancel_futures=True)
            raise
    if stop.is_set():
        raise InterruptedError
    if dispatcher:
        receipt={"plan_sha256":plan_hash,"events":dispatcher.events}
        write(out/"schedule.json",encode(receipt))
        return _seal(out, _build(plan, records, timestamp(),schedule=dispatcher.events,folder=out))
    return _seal(out, _build(plan, records, timestamp(),folder=out))


def _legacy_record(device):
    return {key: value for key, value in device.record().items()
            if key not in {"transport", "confirm_platform", "disable_paging"}}


def _check_settings(plan):
    cfg = plan["settings"]
    live = plan.get("original_source", plan["source"]) not in OFFLINE
    keys = {"workers", "exchange_seconds", "ssh_login_seconds"} if live else {"workers"}
    if "limits" in cfg:
        if plan["schema"]!=3 or plan["versions"].get("relaymap") not in TIMED:
            raise ValueError("session limits require a compatible collector")
        scheduling.parse_limits(cfg["limits"],inventory({"devices":plan["inventory"]}))
    additional={"limits"} if "limits" in cfg else set()
    if (live and plan["schema"]==3 and plan["versions"]["relaymap"] in SSH_READS and
            any(d.get("transport")=="ssh" for d in plan["inventory"])):
        ssh_response.load(cfg.get("ssh_response"))
        additional.add("ssh_response")
    if (set(cfg) != keys.union(additional)
            or type(cfg["workers"]) is not int or not 1 <= cfg["workers"] <= 32
            or any(type(cfg[k]) not in {int, float} or not 0 < cfg[k] <= 86400 for k in keys - {"workers"})):
        raise ValueError("invalid collection settings")


def _progress(path, plan_hash, index, *, exact=False):
    data = read_receipt(path,exact=exact)
    if not isinstance(data, dict) or set(data) != {"index", "plan_sha256", "sha256", "record"}:
        raise ValueError("invalid checkpoint envelope")
    expected = data.pop("sha256")
    if (expected != digest(encode(data)) or data["plan_sha256"] != plan_hash or data["index"] != index
            or data["record"]["session"]["stage"] != "interrupted"):
        raise ValueError("checkpoint does not match this plan or index")
    return data["record"]


def _validate_plan(plan):
    fields = {"schema", "versions", "inventory", "max_bytes", "source", "started", "id"}
    if plan["source"] == "recovery":
        fields.update(("original_source", "recovered_from"))
        if (plan["original_source"] not in {"files", "toolkit", "ssh", "network"}
                or not re.fullmatch("[0-9a-f]{32}", plan["recovered_from"])):
            raise ValueError("invalid recovery origin")
    schema = plan["schema"]
    if schema==3 and "site_job" in plan:
        if plan["versions"].get("relaymap") not in SITE_JOBS:
            raise ValueError("site jobs require a compatible collector")
        fields.add("site_job")
    if schema==3 and "seed_history" in plan:
        if plan["versions"].get("relaymap") not in HISTORY_SEEDS:
            raise ValueError("historical seeds require a compatible collector")
        fields.add("seed_history")
    if schema==3 and "collection_scope" in plan:
        if plan["versions"].get("relaymap") not in FILTERED:
            raise ValueError("collection filters require a compatible collector")
        fields.add("collection_scope")
    if schema==3 and "refresh" in plan:
        fields.add("refresh")
    if schema == 3 and "continuation" in plan:
        fields.add("continuation")
        origin = plan["continuation"]
        if (not isinstance(origin, dict)
                or set(origin) != {"parent_id", "parent_sha256", "original_source", "retained"}
                or not re.fullmatch("[0-9a-f]{32}", origin["parent_id"])
                or not re.fullmatch("[0-9a-f]{64}", origin["parent_sha256"])
                or origin["original_source"] != plan.get("original_source", plan["source"])
                or not isinstance(origin["retained"], dict)
                or any(not i.isdecimal() or not 0 <= int(i) < len(plan["inventory"]) or str(int(i)) != i
                       or not re.fullmatch("[0-9a-f]{64}", sha) for i, sha in origin["retained"].items())):
            raise ValueError("invalid continuation receipt")
    versions = _versions()
    if schema in (2, 3):
        fields.add("settings")
        _check_settings(plan)
        if schema == 2:
            versions["relaymap"] = "0.2.0"
        elif plan["versions"].get("relaymap") in ("0.3.0","0.4.0","0.5.0","0.6.0","0.7.0","0.8.0","0.9.0",*TIMED):
            versions["relaymap"] = plan["versions"]["relaymap"]
    elif schema == 1:
        versions["relaymap"] = "0.1.0"
    if (set(plan) != fields or plan["source"] not in {"recovery", "files", "toolkit", "ssh", "network"}
            or not re.fullmatch("[0-9a-f]{32}", plan["id"])):
        raise ValueError("invalid snapshot plan")
    devices = collection_scope.bind(plan)
    seed_history.validate(plan,devices)
    site_jobs.validate(plan,devices)
    original_devices = plan.get("collection_scope", {}).get("source", plan["inventory"])
    if (any(ios_health.requested(row) for row in original_devices) or
            any(ios_health.requested(d.record()) for d in devices)):
        if schema != 3 or versions["relaymap"] not in IOS_HEALTH:
            raise ValueError("IOS health selections require a compatible collector")
        if plan.get("original_source", plan["source"]) == "toolkit":
            raise ValueError("IOS health selections require individual files or reviewed SSH")
    if (any(ios_ip.requested(row) for row in original_devices) or
            any(ios_ip.requested(d.record()) for d in devices)) and (
            schema!=3 or versions["relaymap"] not in IOS_ADDRESS):
        raise ValueError("IOS IP interface selections require a compatible collector")
    if (any("require_vlan_layout" in row for row in original_devices) or
            any(d.require_vlan_layout for d in devices)) and (
            schema!=3 or versions["relaymap"] not in LAYOUT_CHECKS):
        raise ValueError("explicit layout checks require a compatible collector")
    if (any(forwarding_tables.requested(row) for row in original_devices) or
            any(forwarding_tables.requested(d.record()) for d in devices)):
        if schema!=3 or versions["relaymap"] not in FORWARDING:
            raise ValueError("forwarding selections require a compatible collector")
        if plan.get("original_source",plan["source"])=="toolkit":
            raise ValueError("forwarding tables require individual files or reviewed sessions")
    if (any(junos_tables.requested(row) for row in original_devices) or
            any(junos_tables.requested(d.record()) for d in devices)):
        if schema!=3 or versions["relaymap"] not in JUNOS_CHASSIS:
            raise ValueError("Junos chassis selections require a compatible collector")
        if plan.get("original_source",plan["source"])=="toolkit":
            raise ValueError("Junos chassis selections require individual files or reviewed SSH")
    if (schema!=3 or versions["relaymap"] not in CAMPUS_ACCESS) and (
            any(access_tables.requested(item) for item in original_devices) or
            any(access_tables.requested(device.record()) for device in devices)):
        raise ValueError("Cisco access selections require a compatible collector")
    if any(d.get("route_limits") for d in original_devices) or any(d.route_limits for d in devices):
        if schema != 3 or versions["relaymap"] not in ROUTE_LIMITS:
            raise ValueError("route count limits require a compatible collector")
        if plan.get("original_source",plan["source"]) == "toolkit":
            raise ValueError("route count limits require individual files or reviewed sessions")
    if schema != 3 or versions["relaymap"] not in XR_TABLES:
        original = plan.get("collection_scope", {}).get("source", plan["inventory"])
        if any(xr_tables.requested(item) for item in original) or any(
                xr_tables.requested(device.record()) for device in devices):
            raise ValueError("IOS XR tables require a compatible collector")
    if schema!=3 or versions["relaymap"] not in ROUTEROS:
        source=plan.get("collection_scope",{}).get("source",plan["inventory"])
        if any(d["platform"]==routeros_tables.PROFILE or routeros_tables.VIA in d.get("via",[]) for d in source):
            raise ValueError("RouterOS evidence requires a compatible collector")
    if schema!=3 or versions["relaymap"] not in VEDGE:
        source=plan.get("collection_scope",{}).get("source",plan["inventory"])
        if any(d["platform"]==vedge_tables.PROFILE or
               any(vedge_tables.via(key) is not None for key in d.get("via",())) for d in source):
            raise ValueError("vEdge observations require a compatible collector")
    if any(tree_scopes.selections(d.datasets) for d in devices):
        if schema!=3 or versions["relaymap"] not in TREE_QUERIES:
            raise ValueError("per-VLAN selections require a compatible collector")
        if plan.get("original_source",plan["source"])=="toolkit":
            raise ValueError("per-VLAN selections require individual responses or a reviewed session")
    adaptive=any(d.branches or (d.confirm_platform and d.platform not in DETECTABLE) for d in devices)
    if any(switch_tables.new_selection(d) for d in devices) and (
            schema!=3 or versions["relaymap"] not in SWITCHING):
        raise ValueError("switching tables require a compatible collector")
    if adaptive and (schema!=3 or versions["relaymap"] not in BRANCHED):
        raise ValueError("profile branches require a compatible collector")
    if adaptive and plan.get("original_source",plan["source"])=="toolkit":
        raise ValueError("profile branches require plain responses or reviewed SSH")
    if any(d.platform in ADDITIONAL for d in devices) and (schema!=3 or versions["relaymap"] not in ("0.9.0",*TIMED)):
        raise ValueError("additional device profile requires the current collector")
    if "refresh" in plan:
        if versions["relaymap"] not in ("0.7.0","0.8.0","0.9.0",*TIMED):
            raise ValueError("selective collection requires a compatible collector")
        validate_refresh(plan,devices)
    if uses_accounts(devices) and (schema!=3 or versions["relaymap"] not in ("0.6.0","0.7.0","0.8.0","0.9.0",*TIMED)):
        raise ValueError("account selection requires the current collector")
    scoped = any(any(name_of(k) for k in d.datasets) or
                 any(name_of(v, VIA_PREFIX) for v in d.via) or
                 d.platform=="cisco_nxos" and "vrfs" in d.datasets for d in devices)
    if scoped and (schema!=3 or versions["relaymap"] in ("0.3.0","0.4.0")):
        raise ValueError("routing scope requires the current collector")
    if plan.get("original_source",plan["source"])=="toolkit" and any(
            name_of(k) for d in devices for k in d.datasets):
        raise ValueError("named routing tables require plain responses or a reviewed device session")
    if (type(schema) is not int or schema not in {1, 2, 3} or plan["versions"] != versions
            or type(plan["max_bytes"]) is not int or not 1 <= plan["max_bytes"] <= MAX_BODY):
        raise ValueError("snapshot requires its original engine and parser versions")
    return devices


def _reconstruct(root, plan, require_all):
    devices = _validate_plan(plan)
    schema = plan["schema"]
    plan_hash = digest(encode(plan))
    raw = checked_subdir(root, "raw")
    journal = checked_subdir(root, "journal")
    records = []
    retained=carried(plan)
    for i, device in enumerate(devices):
        path = journal / f"{i}.json"
        if not require_all and not path.exists(follow_symlinks=False):
            if str(i) in previous(plan):
                raise ValueError("a retained refresh journal is missing")
            progress = path.with_suffix(".progress")
            if schema == 3 and progress.exists(follow_symlinks=False):
                partial = _progress(progress, plan_hash, i, exact=exact_receipts(plan))
                recovery = {**plan, "source": "recovery", "original_source": plan["source"]}
                records.append(reconstruct(raw, i, device, recovery, partial))
            else:
                records.append(None)
            continue
        d = read_receipt(path,exact=exact_receipts(plan))
        if schema in (2, 3):
            record = reconstruct(raw, i, device, plan, d)
            if schema == 3:
                compact(root / "tables", i, record, create=False)
            retained_hash = retained.get(str(i))
            if retained_hash is not None and digest(encode(record)) != retained_hash:
                raise ValueError("inherited device differs from its original receipt")
            records.append(record)
            continue
        legacy = _legacy_record(device)
        if (set(d) != set(legacy) | {"started", "finished", "depth", "status", "results"}
                or any(d[k] != v for k, v in legacy.items())
                or [r["dataset"] for r in d["results"]] != list(device.datasets)):
            raise ValueError("journal does not match plan")
        for result in d["results"]:
            key = result["dataset"]
            if (set(result) != {"dataset", "command", "sha256", "status", "error", "captured"}
                    or result["command"] != device.commands[key]):
                raise ValueError("command does not match catalog")
            if result["sha256"] is not None:
                body = read_file(raw / f"{i}-{key}.bin", plan["max_bytes"])
                if digest(body) != result["sha256"]:
                    raise ValueError("response digest mismatch")
                rows, error = _interpret(device, key, body)
                if not error and ios_cdp.covered(device.platform, key):
                    rows = ios_cdp.legacy(body, rows, platform=device.platform)
                if result["error"] != error or result["status"] != ("failed" if error else "ok"):
                    raise ValueError("parse status changed")
            else:
                rows = []
                code = result["error"]
                expected = "skipped" if code in {"session_aborted", "interrupted", "not_observed"} else "failed"
                if (not isinstance(code, str) or not re.fullmatch("[a-z_]{1,60}", code)
                        or code == "ok" or result["status"] != expected):
                    raise ValueError("missing command evidence")
            result["rows"] = rows
        if status(d["results"]) != d["status"]:
            raise ValueError("device status mismatch")
        records.append(d)
    return records


def recover(root: Path, out: Path):
    """Create a separate offline snapshot. Never retry authentication or trust a partial body."""
    local_folder(root)
    if not (root/"plan.json").exists(follow_symlinks=False) and (root/"preparing.json").exists(follow_symlinks=False):
        raise ValueError("retained copy did not finish, start a new refresh from the verified parent")
    if (root / "snapshot.sha256").exists(follow_symlinks=False):
        raise ValueError("snapshot was sealed, use replay")
    try:
        original = read_receipt(root / "plan.json", 8 << 20)
        if original["source"] == "recovery":
            raise ValueError("restart recovery from the original run")
        if original.get("provider")=="meraki":
            from .meraki_capture import recover_controller
            return recover_controller(root,original,out)
        if original.get("provider")=="sdwan_manager":
            from .manager_capture import recover as recover_manager
            return recover_manager(root,original,out)
        if original.get("provider") == "apic":
            from .apic_capture import recover as recover_apic
            return recover_apic(root, original, out)
        if original.get("provider") == "catalyst_center":
            from .catalyst_capture import recover as recover_catalyst
            return recover_catalyst(root, original, out)
        records = _reconstruct(root, original, False)
        devices = collection_scope.bind(original)
        if not any(records):
            raise ValueError("no completed device journals or command checkpoints")
        plan = {**original, "id": uuid.uuid4().hex, "recovered_from": original["id"],
                "source": "recovery", "original_source": original["source"]}
        if "continuation" in plan:
            # An interruption can happen while copying inherited device files.
            prior = plan["continuation"]
            retained = {k: v for k, v in prior["retained"].items() if records[int(k)] is not None}
            plan["continuation"] = {**prior, "retained": retained}
    except (KeyError, IndexError, TypeError, AttributeError, RecursionError):
        raise ValueError("invalid journal structure") from None
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    (out / "raw").mkdir()
    (out / "journal").mkdir()
    if plan["schema"] == 3:
        (out / "tables").mkdir()
    write(out / "plan.json", encode(plan))
    for i, (record, device) in enumerate(zip(records, devices, strict=True)):
        if record is None and plan["schema"] in (2, 3):
            mode = original["source"] if original["source"] in OFFLINE else device.transport
            record = records[i] = uncollected(device, mode, "interrupted")
        if record is None:
            record = records[i] = {
                **_legacy_record(device), "started": None, "finished": None, "depth": None, "status": "failed",
                "results": [{"dataset": k, "command": v, "captured": None, "status": "skipped",
                             "sha256": None, "rows": [], "error": "interrupted"}
                            for k, v in device.commands.items()]}
        _copy_record(root, out, i, record, original["max_bytes"], paged=plan["schema"] == 3)
    return _seal(out, _build(plan, records, timestamp(),folder=out))


def verify(root: Path, *, expected=None, check_report=True):
    """Rebuild all derived rows and links, without any network transport."""
    try:
        data = read_file(root / "snapshot.json", MAX_MANIFEST)
        seal = read_file(root / "snapshot.sha256", 128)
        saved = seal.decode().strip()
        if digest(data) != saved or expected is not None and saved != expected:
            raise ValueError("snapshot digest mismatch")
        snapshot = json.loads(data)
        plan = read_receipt(root / "plan.json", 8 << 20)
        if plan.get("provider") == "meraki":
            from .meraki_capture import replay as replay_controller
            replay = replay_controller(root, plan, snapshot["finished"])
        elif plan.get("provider")=="sdwan_manager":
            from .manager_capture import replay as replay_manager
            replay = replay_manager(root,plan,snapshot["finished"])
        elif plan.get("provider") == "apic":
            from .apic_capture import replay as replay_apic
            replay = replay_apic(root, plan, snapshot["finished"])
        elif plan.get("provider") == "catalyst_center":
            from .catalyst_capture import replay as replay_catalyst
            replay = replay_catalyst(root, plan, snapshot["finished"])
        else:
            records = _reconstruct(root, plan, True)
            events=None
            if "limits" in plan.get("settings",{}) and plan["source"]!="recovery":
                receipt=read_receipt(root/"schedule.json",2 << 20,exact=exact_receipts(plan))
                if (not isinstance(receipt,dict) or set(receipt)!={"plan_sha256","events"}
                        or receipt["plan_sha256"]!=digest(encode(plan))):
                    raise ValueError("schedule does not match collection plan")
                events=receipt["events"]
            replay = _build(plan, records, snapshot["finished"],schedule=events,folder=root)
        if encode(replay) != data:
            raise ValueError("replay differs from snapshot")
        if exact_receipts(plan) and seal!=(saved+"\n").encode("ascii"):
            raise ValueError("invalid snapshot checksum bytes")
        if check_report and read_file(root / "report.html", MAX_MANIFEST * 3) != render(replay).encode():
            raise ValueError("report differs from replay")
        return replay
    except (KeyError, IndexError, TypeError, AttributeError, RecursionError, UnicodeError, json.JSONDecodeError):
        raise ValueError("invalid snapshot structure") from None
