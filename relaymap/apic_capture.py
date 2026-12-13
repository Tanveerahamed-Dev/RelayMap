"""Ordered APIC journal with selected native evidence and an offline replay."""

import json
import re
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path

from . import APIC, __version__, activity
from . import apic_contract as api
from .acquire import digest, elapsed, timestamp
from .apic_input import (
    LOCAL_ERRORS,
    NETWORK_ERRORS,
    Controller,
    Export,
    Failure,
    Responses,
)
from .engine import _seal, encode, write
from .inventory import _unique, checked_subdir, read_file
from .storage import create_local_folder, local_folder

PROJECTION_LIMIT = 32 << 20
EXPORT_PLAN = digest(
    encode(
        {
            "provider": api.PROVIDER,
            "source": api.EXPORT,
            "contract": api.CONTRACT,
            "fields": api.FIELDS,
        }
    )
)


def _require(value):
    if not value:
        raise ValueError("invalid APIC plan or receipt")


def _stamp(t):
    try:
        return isinstance(t, str) and datetime.fromisoformat(t).utcoffset() is not None
    except (ValueError, OverflowError):
        return False


def _hex(value, length=64):
    return (
        isinstance(value, str)
        and len(value) == length
        and re.fullmatch("[0-9a-f]+", value)
    )


def original(plan):
    if plan["source"] != "recovery":
        return plan
    return {
        **{
            k: v
            for k, v in plan.items()
            if k not in ("original_source", "recovered_from", "request_count")
        },
        "source": plan["original_source"],
        "id": plan["recovered_from"],
    }


def validate(plan):
    try:
        keys = {
            "id",
            "schema",
            "contract",
            "collector",
            "source",
            "provider",
            "started",
            "scope",
            "plan_sha256",
            "settings",
        }
        _require(
            isinstance(plan, dict)
            and plan["collector"] in APIC
            and plan["provider"] == api.PROVIDER
        )
        _require(
            _stamp(plan["started"])
            and _hex(plan["id"], 32)
            and type(plan["schema"]) is int
            and plan["schema"] == api.SCHEMA
        )
        _require(type(plan["contract"]) is int and plan["contract"] == api.CONTRACT)
        if plan["source"] == "recovery":
            keys.update(("original_source", "recovered_from", "request_count"))
            _require(
                _hex(plan["recovered_from"], 32)
                and plan["recovered_from"] != plan["id"]
            )
        _require(plan.keys() == keys)
        mode = original(plan)["source"]
        _require(mode in (api.LIVE, api.EXPORT, api.FILES))
        settings = plan["settings"]
        if mode == api.EXPORT:
            _require(plan["scope"] is None and plan["plan_sha256"] == EXPORT_PLAN)
            steps = (None,)
        else:
            scope = api.parse_scope(plan["scope"])
            _require(
                scope.record() == plan["scope"]
                and api.review(scope)["plan_sha256"] == plan["plan_sha256"]
            )
            steps = scope.classes
        if mode == api.LIVE:
            api.live_host(scope)
            _require(
                set(settings) == {"timeout", "ca_sha256"}
                and type(settings["timeout"]) is int
                and 1 <= settings["timeout"] <= 180
                and (settings["ca_sha256"] is None or _hex(settings["ca_sha256"]))
            )
        else:
            _require(settings == {})
        if plan["source"] == "recovery":
            _require(
                type(plan["request_count"]) is int
                and 1 <= plan["request_count"] <= len(steps)
            )
        return steps
    except (
        TypeError,
        KeyError,
        ValueError,
        AttributeError,
        RecursionError,
        OverflowError,
    ):
        raise ValueError("invalid APIC capture plan") from None


def _new(path, plan):
    validate(plan)
    root = create_local_folder(path)
    create_local_folder(root / "requests")
    create_local_folder(root / "projections")
    write(root / "plan.json", encode(plan))
    return root


def _commit(folder, n, body):
    pending = folder / f"{n}.pending"
    write(pending, body)
    pending.rename(folder / f"{n}.json")


def _verify_event(item, n, key, live):
    _require(
        isinstance(item, dict)
        and set(item)
        == {
            "ordinal",
            "class",
            "path",
            "error",
            "http_status",
            "input_sha256",
            "projection_sha256",
            "stored_bytes",
            "objects",
            "captured",
            "elapsed_ms",
        }
    )
    _require(
        type(item["ordinal"]) is int
        and item["ordinal"] == n
        and key == item["class"]
        and item["path"] == api.PATHS.get(key)
    )
    error = item["error"]
    status = item["http_status"]
    _require(
        _stamp(item["captured"])
        and type(item["elapsed_ms"]) is int
        and 0 <= item["elapsed_ms"] <= 86400000
    )
    _require(type(item["objects"]) is int and type(item["stored_bytes"]) is int)
    _require(status is None or live and type(status) is int and 100 <= status <= 599)
    if not error:
        _require(
            error is None
            and status == (200 if live else None)
            and _hex(item["input_sha256"])
            and _hex(item["projection_sha256"])
        )
        _require(
            0 <= item["objects"] <= api.MAX_ROWS
            and 0 < item["stored_bytes"] <= PROJECTION_LIMIT
        )
        return
    _require(
        isinstance(error, str)
        and error in (api.ERRORS | (NETWORK_ERRORS if live else LOCAL_ERRORS))
    )
    _require(
        item["input_sha256"] is None
        and item["projection_sha256"] is None
        and item["stored_bytes"] == item["objects"] == 0
    )
    if not live:
        return
    if error == "api_access_denied":
        _require(status in (401, 403))
    elif error == "rate_limited":
        _require(status == 429)
    elif error == "api_redirect":
        _require(status is not None and 300 <= status < 400)
    elif error == "api_http_status":
        _require(
            status is not None
            and status not in (200, 401, 403, 429)
            and not 300 <= status < 400
        )
    elif error in ("certificate_rejected", "tls_failed"):
        _require(status is None)
    elif error in ("timeout", "api_incomplete", "disconnected"):
        _require(status in (None, 200))
    else:
        _require(status == 200)


class Capture:
    def __init__(self, root, plan, source=None, stop=None, progress=None):
        self.root = root
        self.plan = plan
        self.steps = validate(plan)
        self.mode = original(plan)["source"]
        self.live = self.mode == api.LIVE
        self.prefix = digest(encode(original(plan)))
        self.tail = self.prefix
        self.scope = api.parse_scope(plan["scope"]) if plan["scope"] else None
        self.receipts = checked_subdir(root, "requests")
        self.output = checked_subdir(root, "projections")
        self.stop = stop or threading.Event()
        self.source = source
        self.progress = progress
        self.events = []
        self.items = []
        self.omitted = self.size = 0
        self.sample = False
        self.halt = None
        self.board = activity.current() if self.source is not None else None
        if self.board is not None:
            self.board.controller(api.PROVIDER, self.mode)

    def envelope(self, event):
        link = {"event": event, "previous": self.tail, "plan_sha256": self.prefix}
        return {**link, "sha256": digest(encode(link))}

    def capture(self, n, key):
        begun = time.perf_counter_ns()
        event = {
            "class": key,
            "ordinal": n,
            "path": api.PATHS.get(key),
            "input_sha256": None,
            "projection_sha256": None,
            "captured": timestamp(),
            "stored_bytes": 0,
            "objects": 0,
            "error": None,
            "http_status": None,
        }
        projection = stored = None
        try:
            raw, projection = self.source.read(self.scope, key, self.stop)
            event["http_status"] = 200 if self.live else None
            stored = encode(projection)
            if projection["sample"]:
                _require(digest(stored) == api.DEMO_PROJECTION)
            if (
                len(stored) > PROJECTION_LIMIT
                or self.size + len(stored) > api.TOTAL_LIMIT
                or len(self.items) + len(projection["items"]) > api.MAX_ROWS
            ):
                raise api.Refusal("memory_limit")
            event.update(
                input_sha256=digest(raw),
                projection_sha256=digest(stored),
                stored_bytes=len(stored),
                objects=len(projection["items"]),
            )
        except Failure as e:
            event.update(error=e.code, http_status=e.status)
        except api.Refusal as e:
            event.update(error=str(e), http_status=200 if self.live else None)
            projection = stored = None
        event["elapsed_ms"] = elapsed(begun)
        _verify_event(event, n, key, self.live)
        linked = self.envelope(event)
        if stored is not None:
            _commit(self.output, n, stored)
        _commit(self.receipts, n, encode(linked))
        return linked, projection

    def read(self, n, key):
        body = read_file(self.receipts / f"{n}.json", 65536)
        linked = json.loads(body.decode("utf8"), object_pairs_hook=_unique)
        event = linked["event"]
        _verify_event(event, n, key, self.live)
        _require(encode(self.envelope(event)) == body)
        if event["error"]:
            return linked, None
        captured = read_file(self.output / f"{n}.json", PROJECTION_LIMIT)
        _require(
            digest(captured) == event["projection_sha256"]
            and len(captured) == event["stored_bytes"]
        )
        data = json.loads(captured.decode("utf-8"), object_pairs_hook=_unique)
        api.validate_projection(data, key)
        _require(encode(data) == captured and len(data["items"]) == event["objects"])
        _require(data["sample"] == (key is None and event["input_sha256"] == api.DEMO))
        if data["sample"]:
            _require(event["projection_sha256"] == api.DEMO_PROJECTION)
        return linked, data

    def execute(self, finished=None):
        from .apic_model import assemble

        for n, key in enumerate(self.steps, 1):
            if self.stop.is_set():
                raise InterruptedError
            if self.plan["source"] == "recovery" and n > self.plan["request_count"]:
                self.halt = "interrupted"
                break
            if self.board is not None:
                self.board.request(n, key or "export")
            linked, data = (
                self.read(n, key) if self.source is None else self.capture(n, key)
            )
            self.tail = linked["sha256"]
            event = linked["event"]
            self.events.append(event)
            if data is not None:
                self.size += event["stored_bytes"]
                self.omitted += data["omitted"]
                self.sample = self.sample or data["sample"]
                self.items.extend({**obj, "request": n} for obj in data["items"])
                _require(
                    self.size <= api.TOTAL_LIMIT and len(self.items) <= api.MAX_ROWS
                )
            if self.board is not None:
                self.board.receipt(n, event["error"], data is not None)
            if self.progress:
                self.progress(n, key or "export", event["error"])
            if event["error"]:
                self.halt = event["error"]
                break
        if self.stop.is_set():
            raise InterruptedError
        if self.plan["source"] == "recovery":
            _require(self.plan["request_count"] == len(self.events))
        return assemble(self, finished or timestamp())


@activity.monitored
def collect(scope, source, out, *, expected=None, stop=None, progress=None):
    if type(source) not in (Controller, Export, Responses):
        raise TypeError("unknown APIC source")
    try:
        settings = {}
        if isinstance(source, Export):
            _require(scope is None)
            pin = EXPORT_PLAN
            local_folder(source.path.parent)
        else:
            scope = api.parse_scope(scope.record())
            pin = api.review(scope)["plan_sha256"]
            if isinstance(source, Responses):
                local_folder(source.folder)
            else:
                _require(scope == source.scope)
                if expected is None:
                    raise ValueError(
                        "review and supply the APIC plan digest before collection"
                    )
                settings = {"timeout": source.timeout, "ca_sha256": source.ca_digest}
        if expected is not None and expected != pin:
            raise ValueError("APIC plan digest mismatch")
        if stop and stop.is_set():
            raise InterruptedError
        plan = {
            "schema": api.SCHEMA,
            "contract": api.CONTRACT,
            "collector": __version__,
            "provider": api.PROVIDER,
            "id": uuid.uuid4().hex,
            "started": timestamp(),
            "source": source.mode,
            "scope": scope.record() if scope else None,
            "plan_sha256": pin,
            "settings": settings,
        }
        root = _new(out, plan)
        snapshot = Capture(root, plan, source, stop, progress).execute()
        return _seal(root, snapshot)
    finally:
        if type(source) is Controller:
            source.close()


def count(root):
    receipts = checked_subdir(root, "requests")
    return sum(
        (receipts / f"{n}.json").exists(follow_symlinks=False)
        for n in range(1, len(api.PATHS) + 1)
    )


def replay(root, plan, finished, *, recovering=False):
    _require(_stamp(finished))
    ledger = Capture(root, plan)
    result = ledger.execute(finished)
    names = {f"{n}.json" for n in range(1, len(ledger.events) + 1)}
    projected = {
        f"{e['ordinal']}.json" for e in ledger.events if e["projection_sha256"]
    }
    actual = {p.name for p in ledger.receipts.iterdir()}
    material = {p.name for p in ledger.output.iterdir()}
    if (
        recovering
        and len(ledger.events) < len(ledger.steps)
        and ledger.halt == "interrupted"
    ):
        next_slot = len(ledger.events) + 1
        actual.discard(f"{next_slot}.pending")
        material.discard(f"{next_slot}.pending")
        material.discard(f"{next_slot}.json")
    _require(names == actual and material == projected)
    return result


def recover(root, plan, out):
    validate(plan)
    total = count(root)
    _require(plan["source"] != "recovery" and total)
    draft = {
        **plan,
        "source": "recovery",
        "id": uuid.uuid4().hex,
        "original_source": plan["source"],
        "recovered_from": plan["id"],
        "request_count": total,
    }
    stamp = timestamp()
    checked = replay(root, draft, stamp, recovering=True)
    target = _new(out, draft)
    for event in checked["apic"]["receipts"]:
        n = event["ordinal"]
        if event["projection_sha256"]:
            body = read_file(root / "projections" / f"{n}.json", PROJECTION_LIMIT)
            _require(digest(body) == event["projection_sha256"])
            _commit(target / "projections", n, body)
        _commit(
            target / "requests", n, read_file(root / "requests" / f"{n}.json", 65536)
        )
    rebuilt = replay(target, draft, stamp)
    _require(encode(checked) == encode(rebuilt))
    return _seal(target, rebuilt)


def input_check(snapshot, number, file):
    """Bind an explicitly selected original file to both recorded digests."""
    if (
        snapshot.get("provider") != api.PROVIDER
        or type(number) is not int
        or not 1 <= number <= len(snapshot["apic"]["receipts"])
    ):
        raise ValueError("select an existing APIC receipt")
    receipt = snapshot["apic"]["receipts"][number - 1]
    if not receipt["input_sha256"]:
        raise ValueError("no accepted APIC input at this position")
    raw = read_file(Path(file), api.CAPTURE_LIMIT)
    if digest(raw) != receipt["input_sha256"]:
        raise ValueError("APIC input digest mismatch")
    projection = api.project(raw, receipt["class"])
    _require(digest(encode(projection)) == receipt["projection_sha256"])
    return {
        "ordinal": number,
        "objects": receipt["objects"],
        "input_sha256": receipt["input_sha256"],
        "projection_sha256": receipt["projection_sha256"],
        "matched": True,
    }
