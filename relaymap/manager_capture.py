"""Record and independently replay a single reviewed SD-WAN Manager plan."""

import re
import threading
import time
import uuid
from datetime import datetime

from . import MANAGER, __version__, activity
from . import manager_contract as api
from .acquire import digest, timestamp
from .engine import _seal, encode, exact_receipts, read_receipt, write
from .inventory import checked_subdir, read_file
from .manager_contract import ContractError, require
from .manager_input import Export, Failed, Manager, Responses
from .storage import create_local_folder, local_folder

PROVIDER = "sdwan_manager"
MODES = {Export.mode, Manager.mode, Responses.mode}
SCHEMA = 5
CONTRACT = 1
_RESPONSE_ERRORS = {
    "missing_response",
    "unsafe_or_large_response",
    "empty_manager_response",
    "invalid_manager_response",
    "invalid_manager_json",
    "manager_depth_limit",
    "invalid_manager_number",
    "sensitive_manager_response",
    "invalid_manager_cell",
    "invalid_manager_address",
    "invalid_system_ip",
    "invalid_manager_table",
    "duplicate_manager_key",
    "unsupported_manager_envelope",
    "invalid_manager_header",
    "ambiguous_manager_header",
    "undeclared_manager_field",
    "missing_manager_field",
    "manager_identity_mismatch",
    "duplicate_manager_identity",
    "manager_owner_mismatch",
    "invalid_manager_inventory",
    "invalid_manager_export",
    "unsupported_export_table",
    "manager_row_limit",
    "manager_byte_limit",
    "api_content_type",
    "unsupported_pagination",
    "invalid_manager_sequence",
    "api_framing",
    "api_access_denied",
    "api_redirect",
    "api_http_status",
    "api_encoding",
    "api_incomplete",
    "output_limit",
    "rate_limited",
    "timeout",
    "certificate_rejected",
    "tls_failed",
    "disconnected",
}
_FATAL = {
    "api_access_denied",
    "api_redirect",
    "certificate_rejected",
    "tls_failed",
    "sensitive_manager_response",
    "invalid_manager_sequence",
    "manager_owner_mismatch",
    "manager_byte_limit",
    "manager_row_limit",
    "unsupported_pagination",
    "rate_limited",
    "timeout",
    "disconnected",
}


def _stamp(value):
    try:
        return (
            isinstance(value, str)
            and datetime.fromisoformat(value).utcoffset() is not None
        )
    except ValueError:
        return False


def _original(plan):
    if plan["source"] != "recovery":
        return plan
    base = {
        k: v
        for k, v in plan.items()
        if k not in {"original_source", "recovered_from", "request_count"}
    }
    return {**base, "id": plan["recovered_from"], "source": plan["original_source"]}


def validate(plan):
    fields = {
        "schema",
        "provider",
        "collector",
        "contract",
        "id",
        "scope",
        "source",
        "started",
        "settings",
    }
    require(isinstance(plan, dict), "invalid_manager_plan")
    if plan.get("source") == "recovery":
        fields.update({"original_source", "recovered_from", "request_count"})
        require(
            type(plan["request_count"]) is int
            and 1 <= plan["request_count"] <= api.MAX_REQUESTS
        )
        require(
            plan["id"] != plan["recovered_from"]
            and re.fullmatch("[a-f0-9]{32}", plan["recovered_from"])
        )
    require(
        set(plan) == fields
        and type(plan["schema"]) is int
        and plan["schema"] == SCHEMA
        and plan["provider"] == PROVIDER
        and plan["collector"] in MANAGER
        and type(plan["contract"]) is int
        and plan["contract"] == CONTRACT
        and re.fullmatch("[a-f0-9]{32}", plan["id"])
        and _stamp(plan["started"]),
        "invalid_manager_plan",
    )
    mode = _original(plan)["source"]
    require(mode in MODES, "invalid_manager_plan")
    if mode == Manager.mode:
        settings = plan["settings"]
        require(
            isinstance(settings, dict)
            and set(settings) == {"timeout", "ca_sha256"}
            and type(settings["timeout"]) is int
            and 1 <= settings["timeout"] <= 180
            and (
                settings["ca_sha256"] is None
                or re.fullmatch(r"[a-f0-9]{64}", settings["ca_sha256"])
            )
        )
    else:
        require(plan["settings"] == {})
    if mode == Export.mode:
        require(plan["scope"] is None)
        return None
    scope = api.parse_scope(plan["scope"])
    require(scope.record() == plan["scope"])
    if mode == Manager.mode:
        api.live_host(scope)
    return scope


def _create(root, plan):
    validate(plan)
    create_local_folder(root)
    (root / "requests").mkdir()
    (root / "responses").mkdir()
    write(root / "plan.json", encode(plan))


def _verify_receipt(event, wanted, mode, limit):
    require(
        isinstance(event, dict)
        and set(event)
        == set(wanted)
        | {
            "captured",
            "elapsed_ms",
            "http_status",
            "error",
            "stored_bytes",
            "response_sha256",
        },
        "invalid_manager_receipt",
    )
    require(
        encode({k: event[k] for k in wanted}) == encode(wanted),
        "manager_request_mismatch",
    )
    require(
        _stamp(event["captured"])
        and type(event["elapsed_ms"]) is int
        and 0 <= event["elapsed_ms"] < 2**53
    )
    n = event["stored_bytes"]
    code = event["http_status"]
    error = event["error"]
    require(type(n) is int and 0 <= n <= limit)
    require(
        code is None
        or mode == Manager.mode
        and type(code) is int
        and 100 <= code <= 599
    )
    if error is None:
        require(
            (code == 200 if mode == Manager.mode else code is None)
            and n > 0
            and re.fullmatch("[a-f0-9]{64}", event["response_sha256"])
        )
    else:
        require(
            error in _RESPONSE_ERRORS and n == 0 and event["response_sha256"] is None
        )
        if mode != Manager.mode:
            require(
                not error.startswith("api_")
                and error
                not in {
                    "certificate_rejected",
                    "tls_failed",
                    "disconnected",
                    "timeout",
                    "rate_limited",
                }
            )
        if error == "api_access_denied":
            require(code in (401, 403))
        if error == "rate_limited":
            require(code == 429)
        if error == "api_redirect":
            require(code is not None and 300 <= code < 400)
        if error == "api_http_status":
            require(
                code is not None
                and code not in (200, 401, 403, 429)
                and not 300 <= code < 400
            )


def _commit(folder, ordinal, content):
    staging = folder / f"{ordinal}.pending"
    write(staging, content)
    staging.rename(folder / f"{ordinal}.json")


class Journal:
    def __init__(self, root, plan, source=None, stop=None, progress=None):
        self.scope = validate(plan)
        self.plan = plan
        self.source = source
        self.mode = _original(plan)["source"]
        self.plan_hash = digest(encode(_original(plan)))
        self.stop = stop or threading.Event()
        self.progress = progress
        self.receipts = checked_subdir(root, "requests")
        self.responses = checked_subdir(root, "responses")
        self.events = []
        self.tail = self.plan_hash
        self.halt = None
        self.bytes = 0
        self.rows = 0
        self.board=activity.current() if source is not None else None
        if self.board is not None:
            self.board.controller(PROVIDER,self.mode)

    def _envelope(self, event):
        link = {
            "plan_sha256": self.plan_hash,
            "previous_sha256": self.tail,
            "entry": event,
        }
        return {**link, "sha256": digest(encode(link))}

    def _project(self, raw, table, owner):
        data = (
            self.source.unpack(raw)
            if isinstance(self.source, Manager)
            else api.decode(raw)
        )
        if self.mode == Export.mode:
            projected = api.export_tables(data)
            total = len(projected[api.DEVICES]) + sum(
                len(rows)
                for key, pieces in projected.items()
                if key != api.DEVICES
                for rows in pieces.values()
            )
        else:
            projected = api.project(table, api.payload(data, table), owner)
            total = len(projected)
        require(self.bytes + len(raw) <= api.MAX_TOTAL, "manager_byte_limit")
        require(self.rows + total <= api.MAX_ROWS, "manager_row_limit")
        self.bytes += len(raw)
        self.rows += total
        return projected

    def _acquire(self, wanted, owner):
        table = wanted["table"]
        status = error = raw = rows = None
        start = time.perf_counter_ns()
        try:
            raw, status = self.source.read(
                self.scope, table, wanted["system_ip"], self.stop
            )
            rows = self._project(raw, table, owner)
            if table == api.DEVICES and isinstance(self.source, Manager):
                self.source.authorize(raw)
        except Failed as exc:
            error, status = exc.code, exc.status
        except ContractError as exc:
            error = str(exc)
        if error:
            require(error in _RESPONSE_ERRORS, "invalid_manager_diagnostic")
            # No unchecked payload or secret is persisted after a refusal.
            raw = rows = None
        event = {
            **wanted,
            "captured": timestamp(),
            "elapsed_ms": (time.perf_counter_ns() - start) // 1_000_000,
            "http_status": status,
            "error": error,
            "response_sha256": digest(raw) if raw else None,
            "stored_bytes": len(raw) if raw else 0,
        }
        return event, raw, rows

    def request(self, table, address=None, owner=None):
        if self.stop.is_set():
            raise InterruptedError
        ordinal = len(self.events) + 1
        if self.plan["source"] == "recovery" and ordinal > self.plan["request_count"]:
            self.halt = self.halt or "interrupted"
        if self.halt:
            return None, None
        require(ordinal <= api.MAX_REQUESTS, "manager_request_limit")
        exported = self.mode == Export.mode
        limit = api.MAX_EXPORT if exported else api.MAX_FILE
        wanted = {
            "ordinal": ordinal,
            "table": table,
            "system_ip": address,
            "path": None if exported else api.path(self.scope, table, address),
            "file": api.file_name(table, address)
            if self.mode == Responses.mode
            else None,
        }
        if self.source is None:
            stored = read_receipt(self.receipts / f"{ordinal}.json", 64 << 10, exact=exact_receipts(self.plan))
            event = stored["entry"]
            _verify_receipt(event, wanted, self.mode, limit)
            envelope = self._envelope(event)
            require(
                encode(envelope) == encode(stored), "manager_receipt_chain_mismatch"
            )
            rows = None
            if event["response_sha256"] is not None:
                raw = read_file(self.responses / f"{ordinal}.json", limit)
                require(
                    len(raw) == event["stored_bytes"]
                    and digest(raw) == event["response_sha256"],
                    "manager_response_digest_mismatch",
                )
                rows = self._project(raw, table, owner)
        else:
            if self.board is not None:
                self.board.request(ordinal,table)
            event, raw, rows = self._acquire(wanted, owner)
            _verify_receipt(event, wanted, self.mode, limit)
            envelope = self._envelope(event)
            if raw is not None:
                _commit(self.responses, ordinal, raw)
            _commit(self.receipts, ordinal, encode(envelope))
        self.events.append(event)
        self.tail = envelope["sha256"]
        code = event["error"]
        if code and (table in (api.DEVICES, "export") or code in _FATAL):
            self.halt = code
        if self.board is not None:
            self.board.receipt(ordinal,code,event["response_sha256"] is not None)
        if self.progress:
            self.progress(ordinal, event["table"], code)
        return event, rows


@activity.monitored
def collect(scope, source, out, *, stop=None, progress=None):
    from .manager_model import execute

    if not isinstance(source, (Export, Manager, Responses)):
        raise TypeError("unknown Manager input")
    try:
        settings = {}
        if isinstance(source, Export):
            require(scope is None, "offline_export_has_no_target_scope")
            local_folder(source.path.parent)
        else:
            require(scope is not None, "missing_manager_scope")
            scope = api.parse_scope(scope.record())
            if isinstance(source, Manager):
                require(scope == source.scope, "invalid_manager_scope")
                settings = {"timeout": source.timeout, "ca_sha256": source.ca_digest}
            else:
                local_folder(source.folder)
        plan = {
            "schema": SCHEMA,
            "provider": PROVIDER,
            "collector": __version__,
            "contract": CONTRACT,
            "id": uuid.uuid4().hex,
            "scope": scope.record() if scope else None,
            "started": timestamp(),
            "source": source.mode,
            "settings": settings,
        }
        _create(out, plan)
        journal = Journal(out, plan, source, stop, progress)
        snapshot = execute(journal)
        if journal.stop.is_set():
            raise InterruptedError
        snapshot["finished"] = timestamp()
        return _seal(out, snapshot)
    finally:
        if isinstance(source, Manager):
            source.close()


def replay(root, plan, finished, *, recovering=False):
    from .manager_model import execute

    validate(plan)
    require(_stamp(finished), "invalid_manager_timestamp")
    journal = Journal(root, plan)
    snapshot = execute(journal)
    snapshot["finished"] = finished
    if plan["source"] == "recovery":
        require(
            len(journal.events) == plan["request_count"],
            "unexpected_manager_receipt_count",
        )
    receipts = {str(e["ordinal"]) + ".json" for e in journal.events}
    bodies = {
        str(e["ordinal"]) + ".json" for e in journal.events if e["response_sha256"]
    }

    def members(path):
        return {f.name for f in path.iterdir()}

    all_receipts = members(journal.receipts)
    all_bodies = members(journal.responses)
    if recovering:
        number = len(receipts) + 1
        all_receipts.discard(f"{number}.pending")
        all_bodies.discard(f"{number}.pending")
        all_bodies.discard(f"{number}.json")
    require(
        all_receipts == receipts and all_bodies == bodies, "unexpected_manager_file"
    )
    return snapshot


def count(root):
    folder = checked_subdir(root, "requests")
    committed = {item.name for item in folder.iterdir() if item.name.endswith(".json")}
    require(
        len(committed) <= api.MAX_REQUESTS
        and committed == {f"{i}.json" for i in range(1, len(committed) + 1)},
        "noncontiguous_manager_receipts",
    )
    return len(committed)


def recover(root, original, destination):
    validate(original)
    n = count(root)
    require(original["source"] in MODES and n > 0, "no_manager_receipts")
    plan = {
        **original,
        "id": uuid.uuid4().hex,
        "source": "recovery",
        "original_source": original["source"],
        "recovered_from": original["id"],
        "request_count": n,
    }
    finished = timestamp()
    baseline = replay(root, plan, finished, recovering=True)
    _create(destination, plan)
    for row in baseline["manager"]["receipts"]:
        ordinal = row["ordinal"]
        if row["response_sha256"]:
            body = read_file(root / "responses" / f"{ordinal}.json", api.MAX_EXPORT)
            require(
                digest(body) == row["response_sha256"],
                "manager_response_digest_mismatch",
            )
            _commit(destination / "responses", ordinal, body)
        evidence = read_file(root / "requests" / f"{ordinal}.json", 64 << 10)
        _commit(destination / "requests", ordinal, evidence)
    restored = replay(destination, plan, finished)
    require(
        encode(restored) == encode(baseline), "manager_evidence_changed_during_recovery"
    )
    return _seal(destination, restored)
