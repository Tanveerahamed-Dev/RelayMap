"""Sequential Catalyst Center receipts. Regenerate every request and projection on replay."""

import json
import re
import threading
import time
import uuid
from datetime import datetime

from . import CATALYST, __version__, activity
from . import catalyst_contract as api
from .acquire import digest, timestamp
from .catalyst_input import (
    LIVE,
    LOCAL_ERRORS,
    OFFLINE,
    TLS_ERRORS,
    Center,
    Failure,
    Responses,
)
from .engine import _seal, encode, write
from .inventory import _unique, read_file
from .storage import create_local_folder, local_folder

SCHEMA = 6
FORMAT = 1


def _require(condition, code="invalid_catalyst_receipt"):
    if not condition:
        raise ValueError(code)


def _timestamp(text):
    try:
        return (
            isinstance(text, str)
            and datetime.fromisoformat(text).utcoffset() is not None
        )
    except (ValueError, OverflowError):
        return False


def _id(value, size=64):
    return (
        isinstance(value, str)
        and len(value) == size
        and re.fullmatch("[a-f0-9]+", value)
    )


def _original(plan):
    if plan["source"] != "recovery":
        return plan
    return {
        **{
            k: v
            for k, v in plan.items()
            if k not in {"original_source", "recovered_from", "request_count"}
        },
        "source": plan["original_source"],
        "id": plan["recovered_from"],
    }


def validate(plan):
    try:
        keys = {
            "id",
            "schema",
            "provider",
            "source",
            "started",
            "collector",
            "contract",
            "scope",
            "settings",
            "plan_sha256",
        }
        if plan["source"] == "recovery":
            keys.update(("original_source", "recovered_from", "request_count"))
            _require(
                _id(plan["recovered_from"], 32)
                and plan["id"] != plan["recovered_from"]
                and type(plan["request_count"]) is int
                and 1 <= plan["request_count"] <= api.MAX_REQUESTS
            )
        _require(
            set(plan) == keys
            and _id(plan["id"], 32)
            and plan["provider"] == api.PROVIDER
            and plan["collector"] in CATALYST
            and type(plan["schema"]) is int
            and plan["schema"] == SCHEMA
            and type(plan["contract"]) is int
            and plan["contract"] == FORMAT
            and _timestamp(plan["started"])
        )
        scope = api.parse_scope(plan["scope"])
        _require(
            scope.record() == plan["scope"]
            and api.plan(scope)["plan_sha256"] == plan["plan_sha256"]
        )
        source = _original(plan)["source"]
        settings = plan["settings"]
        _require(isinstance(settings, dict) and source in {OFFLINE, LIVE})
        if source == LIVE:
            api.live_host(scope)
            _require(
                set(settings) == {"timeout", "ca_sha256"}
                and type(settings["timeout"]) is int
                and 1 <= settings["timeout"] <= 180
                and (settings["ca_sha256"] is None or _id(settings["ca_sha256"]))
            )
        else:
            _require(settings == {})
        return scope
    except (TypeError, KeyError, AttributeError, IndexError, ValueError):
        raise ValueError("invalid Catalyst Center plan") from None


def _create(path, plan):
    validate(plan)
    root = create_local_folder(path)
    create_local_folder(root / "requests")
    create_local_folder(root / "responses")
    write(root / "plan.json", encode(plan))
    return root


def _commit(folder, index, raw):
    tmp = folder / f"{index}.pending"
    write(tmp, raw)
    tmp.rename(folder / f"{index}.json")


def count(root):
    folder = local_folder(root / "requests")
    names = {f.name for f in folder.iterdir() if f.name.endswith(".json")}
    _require(
        len(names) <= api.MAX_REQUESTS
        and names == {f"{n}.json" for n in range(1, len(names) + 1)},
        "noncontiguous Catalyst Center receipts",
    )
    return len(names)


def _check_event(event, wanted, live):
    fields = {
        "captured",
        "elapsed_ms",
        "http_status",
        "error",
        "stored_bytes",
        "response_sha256",
    }
    _require(isinstance(event, dict) and set(event) == set(wanted) | fields)
    _require(
        encode({k: event[k] for k in wanted}) == encode(wanted),
        "unexpected Catalyst Center request",
    )
    _require(
        _timestamp(event["captured"])
        and type(event["elapsed_ms"]) is int
        and 0 <= event["elapsed_ms"] < 2**53
    )
    n, error, status = event["stored_bytes"], event["error"], event["http_status"]
    _require(type(n) is int and 0 <= n <= api.MAX_FILE)
    _require(status is None or live and type(status) is int and 100 <= status <= 599)
    if error is None:
        _require(
            n > 0
            and _id(event["response_sha256"])
            and (status == 200 if live else status is None)
        )
        return
    _require(
        n == 0
        and event["response_sha256"] is None
        and isinstance(error, str)
        and error in api.ERRORS | (TLS_ERRORS if live else LOCAL_ERRORS)
    )
    if not live:
        return
    if error == "api_access_denied":
        _require(status in {401, 403})
    elif error == "rate_limited":
        _require(status == 429)
    elif error == "api_redirect":
        _require(status is not None and 300 <= status < 400)
    elif error == "api_http_status":
        _require(
            status is not None
            and status not in {200, 401, 403, 429}
            and not 300 <= status < 400
        )
    elif error in {"certificate_rejected", "tls_failed"}:
        _require(status is None)
    elif error in {"api_incomplete", "timeout", "disconnected"}:
        _require(status in (None, 200))
    else:
        _require(status == 200)


class Ledger:
    def __init__(self, root, plan, source=None, stop=None, progress=None):
        self.plan = plan
        self.cursor = api.Cursor(validate(plan))
        self.source = source
        self.stop = stop or threading.Event()
        self.progress = progress
        self.requests = local_folder(root / "requests")
        self.responses = local_folder(root / "responses")
        self.events = []
        self.pages = {"devices": [], "interfaces": []}
        self.topology = None
        self.live = _original(plan)["source"] == LIVE
        self.board=activity.current() if source is not None else None
        if self.board is not None:
            self.board.controller(api.PROVIDER,plan["source"])
        self.plan_hash = digest(encode(_original(plan)))
        self.tail = self.plan_hash
        self.total = 0

    def _project(self, action, body):
        api.require(self.total + len(body) <= api.MAX_TOTAL, "response_limit")
        data = api.project(action.key, body)
        self.total += len(body)
        return data

    def _link(self, event):
        item = {
            "plan_sha256": self.plan_hash,
            "previous_sha256": self.tail,
            "entry": event,
        }
        return {**item, "sha256": digest(encode(item))}

    def _source(self, wanted, action):
        started = time.perf_counter_ns()
        value = body = status = error = None
        try:
            body, status = self.source.read(self.cursor.scope, action, self.stop)
            value = self._project(action, body)
        except Failure as e:
            error, status = e.code, e.status
        except api.Refusal as e:
            error = str(e)
        if error is not None:
            value = body = None
        event = {
            **wanted,
            "captured": timestamp(),
            "elapsed_ms": (time.perf_counter_ns() - started) // 1000000,
            "stored_bytes": len(body) if body else 0,
            "response_sha256": digest(body) if body else None,
            "http_status": status,
            "error": error,
        }
        _check_event(event, wanted, self.live)
        linked = self._link(event)
        ordinal = wanted["ordinal"]
        if body is not None:
            _commit(self.responses, ordinal, body)
        _commit(self.requests, ordinal, encode(linked))
        return linked, value

    def _saved(self, wanted, action):
        ordinal = wanted["ordinal"]
        data = read_file(self.requests / f"{ordinal}.json", 65536)
        linked = json.loads(data, object_pairs_hook=_unique)
        event = linked["entry"]
        _check_event(event, wanted, self.live)
        _require(
            encode(self._link(event)) == data, "Catalyst Center request chain mismatch"
        )
        value = None
        if event["response_sha256"]:
            raw = read_file(self.responses / f"{ordinal}.json", api.MAX_FILE)
            _require(
                digest(raw) == event["response_sha256"]
                and len(raw) == event["stored_bytes"],
                "Catalyst Center response digest mismatch",
            )
            value = self._project(action, raw)
        return linked, value

    def advance(self):
        while self.cursor.pending is not None:
            if self.stop.is_set():
                raise InterruptedError
            ordinal = len(self.events) + 1
            if (
                self.plan["source"] == "recovery"
                and ordinal > self.plan["request_count"]
            ):
                self.cursor.stop("interrupted")
                break
            _require(
                ordinal <= self.cursor.scope.maximum(),
                "Catalyst Center request budget exceeded",
            )
            action = self.cursor.pending
            wanted = {**action.record(), "ordinal": ordinal}
            if self.board is not None:
                self.board.request(ordinal,action.key)
            linked, value = (
                self._source(wanted, action)
                if self.source is not None
                else self._saved(wanted, action)
            )
            event = linked["entry"]
            self.events.append(event)
            self.tail = linked["sha256"]
            if event["error"]:
                self.cursor.stop(event["error"])
            else:
                self.cursor.consume(action, value)
                if action.key in self.pages:
                    self.pages[action.key].extend(
                        (row, ordinal, i) for i, row in enumerate(value, 1)
                    )
                elif action.key == "topology" and self.cursor.topology_seen:
                    self.topology = value, ordinal
            if self.board is not None:
                self.board.receipt(ordinal,event["error"] or self.cursor.halt,event["response_sha256"] is not None)
            if self.progress:
                self.progress(ordinal, action.key, event["error"] or self.cursor.halt)
        if self.stop.is_set():
            raise InterruptedError
        if self.plan["source"] == "recovery":
            _require(
                len(self.events) == self.plan["request_count"],
                "unexpected request count",
            )
        from .catalyst_model import assemble

        return assemble(self)


@activity.monitored
def collect(scope, source, out, *, stop=None, progress=None, expected=None):
    if type(source) not in (Responses, Center):
        raise TypeError("unknown Catalyst Center source")
    try:
        scope = api.parse_scope(scope.record())
        proof = api.plan(scope)["plan_sha256"]
        if expected is not None and expected != proof:
            raise ValueError("Catalyst Center plan digest mismatch")
        settings = {}
        if isinstance(source, Center):
            if expected is None or scope != source.scope:
                raise ValueError("a reviewed Catalyst Center plan digest is required")
            settings = {"ca_sha256": source.ca_digest, "timeout": source.timeout}
        else:
            local_folder(source.folder)
        plan = {
            "id": uuid.uuid4().hex,
            "schema": SCHEMA,
            "provider": api.PROVIDER,
            "source": source.mode,
            "started": timestamp(),
            "collector": __version__,
            "contract": FORMAT,
            "scope": scope.record(),
            "settings": settings,
            "plan_sha256": proof,
        }
        if stop is not None and stop.is_set():
            raise InterruptedError
        root = _create(out, plan)
        snapshot = Ledger(root, plan, source, stop, progress).advance()
        snapshot["finished"] = timestamp()
        return _seal(root, snapshot)
    finally:
        if isinstance(source, Center):
            source.close()


def replay(root, plan, finished, *, recovering=False):
    validate(plan)
    _require(_timestamp(finished), "invalid Catalyst Center finish")
    ledger = Ledger(root, plan)
    result = ledger.advance()
    result["finished"] = finished
    used_requests = {str(row["ordinal"]) + ".json" for row in ledger.events}
    used_bodies = {
        str(row["ordinal"]) + ".json" for row in ledger.events if row["response_sha256"]
    }
    req = {p.name for p in ledger.requests.iterdir()}
    raw = {p.name for p in ledger.responses.iterdir()}
    if recovering:
        following = len(ledger.events) + 1
        req.discard(f"{following}.pending")
        raw.discard(f"{following}.pending")
        raw.discard(f"{following}.json")
    _require(
        req == used_requests and raw == used_bodies,
        "unexpected Catalyst Center evidence file",
    )
    return result


def recover(root, original, out):
    validate(original)
    n = count(root)
    _require(
        original["source"] in (LIVE, OFFLINE) and n >= 1,
        "no original Catalyst Center receipts",
    )
    plan = {
        **original,
        "id": uuid.uuid4().hex,
        "source": "recovery",
        "recovered_from": original["id"],
        "original_source": original["source"],
        "request_count": n,
    }
    finished = timestamp()
    first = replay(root, plan, finished, recovering=True)
    actual = _create(out, plan)
    for event in first["catalyst"]["receipts"]:
        ordinal = event["ordinal"]
        if event["response_sha256"]:
            payload = read_file(root / "responses" / f"{ordinal}.json", api.MAX_FILE)
            _require(
                digest(payload) == event["response_sha256"],
                "Catalyst Center response changed",
            )
            _commit(actual / "responses", ordinal, payload)
        _commit(
            actual / "requests",
            ordinal,
            read_file(root / "requests" / f"{ordinal}.json", 65536),
        )
    record = replay(actual, plan, finished)
    _require(
        encode(record) == encode(first),
        "Catalyst Center evidence changed during recovery",
    )
    return _seal(actual, record)
