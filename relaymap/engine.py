"""Collect only the declared plan. Keep observation and interpretation separate."""

import hashlib
import json
import os
import re
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path

from . import __version__
from .catalog import parse
from .inventory import Device, checked_subdir, inventory, read_file, read_json
from .report import render
from .storage import local_folder
from .topology import links, neighbors
from .transport import SSHSession, TransportError

MAX_BODY = 16 << 20
MAX_MANIFEST = 128 << 20


def timestamp():
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=True, allow_nan=False,
                       separators=(",", ":")) + "\n").encode()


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

    def __init__(self, username, password, pins, timeout):
        self.username = username
        self._password = password
        self.pins = pins
        self.timeout = timeout

    def collect(self, device, limit, stop):
        keys = iter(device.datasets)
        current = next(keys)
        try:
            with SSHSession(device.host, device.port, self.username, self._password,
                            self.pins, self.timeout, limit) as session:
                while current:
                    if stop.is_set():
                        raise InterruptedError
                    yield current, session.run(device.commands[current])
                    current = next(keys, None)
        except TransportError as exc:
            yield current, exc.code
            for key in keys:
                yield key, "session_aborted"


def _acquire(out, index, device, source, limit, depth, stop):
    if stop.is_set():
        raise InterruptedError
    started = timestamp()
    results = []
    if depth is None:
        observations = ((key, "not_observed") for key in device.datasets)
    else:
        observations = source.collect(device, limit, stop)
    for key, value in observations:
        sha = None
        rows = []
        if isinstance(value, bytes):
            sha = digest(value)
            write(out / "raw" / f"{index}-{key}.bin", value)
            rows, error = _interpret(device, key, value)
        else:
            error = value
        skipped = error in {"not_observed", "session_aborted"}
        results.append({"dataset": key, "command": device.commands[key], "sha256": sha,
                        "status": "skipped" if skipped else "failed" if error else "ok",
                        "error": error, "captured": timestamp(), "rows": rows})
    if [r["dataset"] for r in results] != list(device.datasets):
        raise ValueError("source did not account for entire plan")
    record = {**device.record(), "started": started, "finished": timestamp(),
              "depth": depth, "status": _status(results), "results": results}
    _journal(out, index, record)
    return record


def _journal(out, index, record):
    # Store the acquisition journal independently of parser output for recovery.
    results = record["results"]
    entry = {**record, "results": [{k: v for k, v in r.items() if k != "rows"} for r in results]}
    temp = out / "journal" / f"{index}.pending"
    write(temp, encode(entry))
    temp.rename(temp.with_suffix(".json"))


def _status(results):
    ok = sum(r["status"] == "ok" for r in results)
    return "complete" if ok == len(results) else "partial" if ok else "failed"


def _versions():
    return {"relaymap": __version__, "ntc_templates": version("ntc_templates"),
            "textfsm": version("textfsm"), "paramiko": version("paramiko")}


def _build(plan, records, finished):
    return {**plan, "finished": finished, "devices": records, "links": links(records)}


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


def run(devices: list[Device], source, out: Path, *, workers=4, limit=4 << 20, progress=None, stop=None):
    """Process seeds first. Only a validated management IP may enable a non-seed."""
    devices = inventory({"devices": [d.record() for d in devices]})
    if not 1 <= workers <= 32 or not 1 <= limit <= MAX_BODY:
        raise ValueError("workers must be 1..32 and bytes must be 1..16777216")
    plan = {"schema": 1, "id": uuid.uuid4().hex, "started": timestamp(),
            "source": source.mode, "versions": _versions(), "max_bytes": limit,
            "inventory": [d.record() for d in devices]}
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    (out / "raw").mkdir()
    (out / "journal").mkdir()
    write(out / "plan.json", encode(plan))
    estimated = len(encode(plan))
    pending = set(range(len(devices)))
    records = [None] * len(devices)
    allowed = {d.host for d in devices if d.seed}
    if stop is None:
        stop = threading.Event()
    depth = 0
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
                jobs = {pool.submit(_acquire, out, i, devices[i], source, limit, depth, stop): i
                        for i in batch}
                for future in as_completed(jobs):
                    index = jobs[future]
                    record = records[index] = future.result()
                    estimated += len(encode(record))
                    if estimated > MAX_MANIFEST:
                        raise ValueError("snapshot exceeds manifest limit, split the inventory")
                    if progress:
                        progress(index, record)
                    allowed.update(n["address"] for n in neighbors(record) if n["address"])
                if depth is not None:
                    depth += 1
        except BaseException:
            stop.set()
            pool.shutdown(wait=True, cancel_futures=True)
            raise
    if stop.is_set():
        raise InterruptedError
    return _seal(out, _build(plan, records, timestamp()))


def _reconstruct(root, plan, require_all):
    fields = {"schema", "versions", "inventory", "max_bytes", "source", "started", "id"}
    if plan["source"] == "recovery":
        fields.update(("original_source", "recovered_from"))
    if (set(plan) != fields or plan["source"] not in {"recovery", "files", "toolkit", "ssh"}
            or not re.fullmatch("[0-9a-f]{32}", plan["id"])):
        raise ValueError("invalid snapshot plan")
    devices = inventory({"devices": plan["inventory"]})
    if (plan["schema"] != 1 or plan["versions"] != _versions()
            or type(plan["max_bytes"]) is not int or not 1 <= plan["max_bytes"] <= MAX_BODY):
        raise ValueError("snapshot requires its original engine and parser versions")
    raw = checked_subdir(root, "raw")
    journal = checked_subdir(root, "journal")
    records = []
    for i, device in enumerate(devices):
        path = journal / f"{i}.json"
        if not require_all and not path.exists(follow_symlinks=False):
            records.append(None)
            continue
        d = read_json(path)
        if (set(d) != set(device.record()) | {"started", "finished", "depth", "status", "results"}
                or any(d[k] != v for k, v in device.record().items())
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
        if _status(d["results"]) != d["status"]:
            raise ValueError("device status mismatch")
        records.append(d)
    return records


def recover(root: Path, out: Path):
    """Create a separate offline snapshot. Never retry authentication or trust a partial body."""
    local_folder(root)
    if (root / "snapshot.sha256").exists(follow_symlinks=False):
        raise ValueError("snapshot was sealed, use replay")
    try:
        original = read_json(root / "plan.json", 8 << 20)
        records = _reconstruct(root, original, False)
        devices = inventory({"devices": original["inventory"]})
        if not any(records):
            raise ValueError("no completed device journals")
        plan = {**original, "id": uuid.uuid4().hex, "recovered_from": original["id"],
                "source": "recovery", "original_source": original["source"]}
    except (KeyError, IndexError, TypeError, AttributeError, RecursionError):
        raise ValueError("invalid journal structure") from None
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    (out / "raw").mkdir()
    (out / "journal").mkdir()
    write(out / "plan.json", encode(plan))
    for i, (record, device) in enumerate(zip(records, devices, strict=True)):
        if record is None:
            record = records[i] = {
                **device.record(), "started": None, "finished": None, "depth": None, "status": "failed",
                "results": [{"dataset": k, "command": v, "captured": None, "status": "skipped",
                             "sha256": None, "rows": [], "error": "interrupted"}
                            for k, v in device.commands.items()]}
        for result in record["results"]:
            if result["sha256"]:
                name = f"{i}-{result['dataset']}.bin"
                body = read_file(root / "raw" / name, original["max_bytes"])
                if digest(body) != result["sha256"]:
                    raise ValueError("response digest mismatch")
                write(out / "raw" / name, body)
        _journal(out, i, record)
    return _seal(out, _build(plan, records, timestamp()))


def verify(root: Path, *, expected=None, check_report=True):
    """Rebuild all derived rows and links, without any network transport."""
    try:
        data = read_file(root / "snapshot.json", MAX_MANIFEST)
        saved = read_file(root / "snapshot.sha256", 128).decode().strip()
        if digest(data) != saved or expected is not None and saved != expected:
            raise ValueError("snapshot digest mismatch")
        snapshot = json.loads(data)
        plan = read_json(root / "plan.json", 8 << 20)
        records = _reconstruct(root, plan, True)
        replay = _build(plan, records, snapshot["finished"])
        if encode(replay) != data:
            raise ValueError("replay differs from snapshot")
        if check_report and read_file(root / "report.html", MAX_MANIFEST * 3) != render(replay).encode():
            raise ValueError("report differs from replay")
        return replay
    except (KeyError, IndexError, TypeError, AttributeError, RecursionError, UnicodeError, json.JSONDecodeError):
        raise ValueError("invalid snapshot structure") from None
