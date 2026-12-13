"""Bounded, scope-checked collection and deterministic offline replay of Dashboard pages."""

import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime

from . import DASHBOARD_NETWORK, TIMED, __version__, activity
from . import meraki_network as extra
from .acquire import digest, elapsed, timestamp
from .engine import _seal, encode, exact_receipts, read_receipt, write
from .inventory import checked_subdir, read_file
from .meraki_contract import (
    AVAILABILITY,
    DEVICES,
    HOST,
    MAX_DEVICES,
    MAX_PAGES,
    MAX_REQUESTS,
    NEIGHBORS,
    OAUTH_SCOPES,
    OBJECT_GETS,
    PAGED,
    PATHS,
    PORTS,
    STACKS,
    STATUSES,
    UPLINKS,
    ContractError,
    Request,
    next_cursor,
    parse_json,
    parse_scope,
    project,
)
from .meraki_input import MAX_BODY_TOTAL, MAX_RESPONSE, Dashboard, InputError, Responses

CONTRACT = "fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6"
HALT = {
    "rate_limited",
    "api_access_denied",
    "api_redirect",
    "certificate_rejected",
    "tls_failed",
    "credential_reflection",
    "timeout",
    "api_transport",
    "job_size_limit",
    "response_outside_network",
    "response_outside_device",
    "response_outside_stack",
    "page_scope_changed",
    "untrusted_page_link",
    "request_limit",
    "device_limit",
}
MAX_SELECTED = 16 << 20
MERAKI_SOURCES = {"meraki_files", "meraki_https"}
PLAN_KEYS = {
    "schema",
    "provider",
    "contract",
    "collector",
    "id",
    "scope",
    "started",
    "source",
}
PROJECTION_ERRORS = {
    "duplicate_json_key",
    "invalid_array",
    "invalid_field_type",
    "invalid_json_number",
    "invalid_page_cursor",
    "invalid_page_link",
    "invalid_port_id",
    "invalid_port_map",
    "invalid_record",
    "invalid_response_json",
    "invalid_stack_id",
    "invalid_stack_serial",
    "invalid_text_value",
    "missing_or_invalid_serial",
    "missing_port_map",
    "null_array_member",
    "page_scope_changed",
    "response_outside_network",
    "response_outside_device",
    "response_outside_stack",
    "unexpected_continuation",
    "unknown_enum",
    "untrusted_page_link",
    "output_limit",
    "job_size_limit",
}


def _error_matches(code, mode, status):
    if code in PROJECTION_ERRORS:
        return status == (None if mode == "meraki_files" else 200)
    if mode == "meraki_files":
        return code in {"missing_response", "unsafe_response"}
    if status == 429:
        return code == "rate_limited"
    if status in {401, 403}:
        return code == "api_access_denied"
    if status is not None and 300 <= status < 400:
        return code == "api_redirect"
    if status not in (None, 200):
        return code == "api_http_status"
    if code in {"tls_failed", "timeout", "api_transport"}:
        return True
    if status is None:
        return code in {"closed_session", "certificate_rejected"}
    return code in {
        "api_content_type",
        "api_encoding",
        "api_framing",
        "api_incomplete",
        "credential_reflection",
    }


def _original(plan):
    return (
        {
            **{k: plan[k] for k in PLAN_KEYS},
            "id": plan["recovered_from"],
            "source": plan["original_source"],
        }
        if plan["source"] == "recovery"
        else plan
    )


def _validate_plan(plan):
    recovering = plan.get("source") == "recovery"
    extras = (
        {"original_source", "recovered_from", "request_count"} if recovering else set()
    )
    _require(
        set(plan) == PLAN_KEYS | extras
        and type(plan["schema"]) is int
        and plan["schema"] == 4
        and plan["provider"] == "meraki"
        and plan["collector"] in ("0.4.0","0.5.0","0.6.0","0.7.0","0.8.0","0.9.0",*TIMED)
        and plan["contract"] == CONTRACT
        and re.fullmatch("[a-f0-9]{32}", plan["id"])
    )
    if recovering:
        _require(
            re.fullmatch("[a-f0-9]{32}", plan["recovered_from"])
            and plan["id"] != plan["recovered_from"]
            and type(plan["request_count"]) is int
            and 1 <= plan["request_count"] <= MAX_REQUESTS
        )
    _require(
        _original(plan)["source"] in MERAKI_SOURCES
        and datetime.fromisoformat(plan["started"]).utcoffset() is not None
    )
    _require(parse_scope(plan["scope"]).record() == plan["scope"])
    if set(plan["scope"]["operations"]).intersection(extra.PATHS):
        _require(plan["collector"] in DASHBOARD_NETWORK)


def proposal(scope):
    return {
        "provider": "meraki",
        "hostname": HOST,
        "method": "GET",
        "scope": scope.record(),
        "oauth_scopes": sorted(
            {OAUTH_SCOPES[operation] for operation in scope.operations}
        ),
        "organization_requests": [
            Request(scope, operation, network).relative()
            for operation in scope.operations
            if operation in PAGED
            for network in scope.networks
        ],
        "conditional_requests": [PATHS[o] for o in scope.operations if o not in PAGED],
        "max_pages_per_query": MAX_PAGES,
        "max_devices": MAX_DEVICES,
        "max_requests": MAX_REQUESTS,
    }


@dataclass
class Group:
    """Only a fully read group can drive another query."""

    operation: str
    network: str
    serial: str | None
    events: list = field(default_factory=list)
    pairs: list = field(default_factory=list)
    error: str | None = None

    def select(self, serial):
        return [(row, ref) for row, ref in self.pairs if row.get("serial") == serial]


def _require(test):
    if not test:
        raise ValueError("invalid controller receipt")


class Journal:
    def __init__(self, root, plan, *, source=None, stop=None, progress=None):
        self.root = root
        self.plan = plan
        self.plan_sha256 = digest(encode(_original(plan)))
        self.progress = progress
        self.mode = _original(plan)["source"]
        self.scope = parse_scope(plan["scope"])
        self.source = source
        self.stop = stop if stop is not None else threading.Event()
        self.events = []
        self.halt = None
        self.total = 0
        self.index = checked_subdir(root, "requests")
        self.bodies = checked_subdir(root, "responses")
        self.board=activity.current() if source is not None else None
        if self.board is not None:
            self.board.controller("meraki",self.mode)

    @property
    def replay(self):
        return self.source is None

    def _capture(self, query, cursor, item):
        start = time.perf_counter_ns()
        follow = selected = None
        try:
            packet = self.source.read(query, cursor, item["page"], self.stop)
            item["http_status"] = packet.status
            if len(packet.payload) > MAX_RESPONSE:
                raise InputError("output_limit")
            self.total += len(packet.payload)
            if self.total > MAX_BODY_TOTAL:
                raise InputError("job_size_limit")
            follow = next_cursor(query, packet.link)
            selected = project(query, parse_json(packet.payload))
            data = encode(selected)
            if len(data) > MAX_SELECTED:
                raise InputError("output_limit")
            if isinstance(self.source, Dashboard):
                self.source.check_selected(data)
            write(self.bodies / f"{item['ordinal']}.json", data)
            item.update(
                response_sha256=digest(data),
                received_sha256=digest(packet.payload),
                next_sha256=query.fingerprint(follow) if follow else None,
            )
        except InputError as exc:
            item.update(
                error=exc.code,
                http_status=exc.http_status or item["http_status"],
                retry_after=exc.retry_seconds,
            )
            selected = follow = None
        except ContractError as exc:
            item["error"] = str(exc)
            selected = follow = None
        item["elapsed_ms"] = elapsed(start)
        return selected, follow

    def _load(self, query, expected, stored):
        _require(isinstance(stored, dict) and set(stored) == set(expected))
        if query.stack_id is not None:
            _require(stored["switchStackId"]==query.stack_id)
        for key in (
            "ordinal",
            "operation",
            "path",
            "request_sha256",
            "networkId",
            "serial",
            "page",
            "plan_sha256",
        ):
            _require(
                type(stored[key]) is type(expected[key])
                and stored[key] == expected[key]
            )
        _require(type(stored["elapsed_ms"]) is int and stored["elapsed_ms"] >= 0)
        _require(
            isinstance(stored["captured"], str)
            and datetime.fromisoformat(stored["captured"]).utcoffset() is not None
        )
        _require(
            stored["http_status"] is None
            or (
                type(stored["http_status"]) is int
                and 100 <= stored["http_status"] <= 599
            )
        )
        if self.mode == "meraki_files":
            _require(stored["http_status"] is None)
        if stored["retry_after"] is not None:
            _require(
                stored["http_status"] == 429
                and type(stored["retry_after"]) is int
                and stored["retry_after"] >= 0
            )
        if stored["error"] is not None:
            _require(
                _error_matches(stored["error"], self.mode, stored["http_status"])
                and all(
                    stored[k] is None
                    for k in ("response_sha256", "received_sha256", "next_sha256")
                )
            )
            return None
        _require(re.fullmatch("[a-f0-9]{64}", stored["received_sha256"]))
        _require(
            stored["http_status"] == (200 if self.mode == "meraki_https" else None)
        )
        if stored["next_sha256"] is not None:
            _require(
                query.operation in PAGED
                and re.fullmatch("[a-f0-9]{64}", stored["next_sha256"])
            )
        data = read_file(self.bodies / f"{stored['ordinal']}.json", MAX_SELECTED)
        self.total += len(data)
        _require(self.total <= MAX_BODY_TOTAL * 6)
        if digest(data) != stored["response_sha256"]:
            raise ValueError("controller response digest mismatch")
        selected = project(query, parse_json(data))
        if encode(selected) != data:
            raise ValueError("unexpected stored controller fields")
        return selected

    def read(self, operation, network, serial=None, *, stack_id=None, members=()):
        group = Group(operation, network, serial)
        req = Request(self.scope, operation, network, serial, stack_id, members)
        if self.halt:
            group.error = "collection_halted"
            return group
        cursor = None
        expected = req.fingerprint()
        seen = set()
        for page in range(1, MAX_PAGES + 1):
            if self.stop.is_set():
                raise InterruptedError
            if len(self.events) == self.plan.get("request_count"):
                self.halt = group.error = "interrupted"
                return group
            if len(self.events) >= MAX_REQUESTS:
                self.halt = group.error = "request_limit"
                return group
            if expected in seen:
                group.error = "pagination_cycle"
                return group
            seen.add(expected)
            ordinal = len(self.events) + 1
            item = {
                "ordinal": ordinal,
                "operation": operation,
                "networkId": network,
                "serial": serial,
                **({"switchStackId":stack_id} if stack_id is not None else {}),
                "page": page,
                "path": req.path,
                "plan_sha256": self.plan_sha256,
                "request_sha256": expected,
                "response_sha256": None,
                "received_sha256": None,
                "captured": timestamp(),
                "elapsed_ms": None,
                "http_status": None,
                "retry_after": None,
                "next_sha256": None,
                "error": None,
            }
            path = self.index / f"{ordinal}.json"
            if self.replay:
                stored = read_receipt(path,exact=exact_receipts(self.plan))
                data = self._load(req, item, stored)
                item = stored
            else:
                if self.board is not None:
                    self.board.request(ordinal,operation)
                data, cursor = self._capture(req, cursor, item)
                pending = path.with_suffix(".pending")
                write(pending, encode(item))
                pending.rename(path)
            self.events.append(item)
            group.events.append(item)
            if self.board is not None:
                self.board.receipt(ordinal,item["error"],item["response_sha256"] is not None)
            if self.progress:
                self.progress(ordinal, operation)
            if item["error"]:
                group.error = item["error"]
                if group.error in HALT:
                    self.halt = group.error
                return group
            rows = [data] if operation in OBJECT_GETS else data
            for n, row in enumerate(rows, 1):
                group.pairs.append((row, (ordinal, n)))
            expected = item["next_sha256"]
            if not expected:
                return group
            if not rows:
                group.error = "empty_continuation"
                return group
        group.error = "page_limit"
        return group


def execute(journal):
    """First resolve all scoped inventories. Duplicate serials cannot drive per-device GETs."""
    from .meraki_model import assemble

    scope = journal.scope
    inventory = {}
    supplemental = {}
    shared = []
    count = 0
    for network in scope.networks:
        group = inventory[network] = journal.read(DEVICES, network)
        count += len(group.pairs)
        if count > MAX_DEVICES:
            journal.halt = group.error = "device_limit"
    by_serial = {}
    for group in inventory.values():
        for row, _ in group.pairs:
            serial = row["serial"].casefold()
            by_serial[serial] = by_serial.get(serial, 0) + 1
    if count <= MAX_DEVICES:
        for network, group in inventory.items():
            if group.error:
                continue
            valid = [
                obj
                for obj, _ in group.pairs
                if by_serial[obj["serial"].casefold()] == 1
            ]
            if not valid:
                continue
            for operation in (AVAILABILITY, UPLINKS, STACKS):
                if operation not in scope.operations:
                    continue
                if operation == STACKS and not any(
                    d.get("productType") == "switch" for d in valid
                ):
                    continue
                supplemental[network, operation, None] = journal.read(
                    operation, network
                )
            shared.extend(extra.collect_shared(journal,network,valid,supplemental.get((network,STACKS,None))))
            for device in valid:
                for operation in (PORTS, STATUSES, NEIGHBORS, extra.WIRELESS,
                                  extra.SWITCH_INTERFACES, extra.SWITCH_ROUTES):
                    if operation not in scope.operations:
                        continue
                    kind = device.get("productType")
                    if operation in extra.DEVICE_GETS:
                        if not extra.participates(operation,kind):
                            continue
                    elif kind != "switch" and not (
                        operation == NEIGHBORS and kind in {"appliance", "wireless"}
                    ):
                        continue
                    serial = device["serial"]
                    supplemental[network, operation, serial] = journal.read(
                        operation, network, serial
                    )
    result=assemble(journal, inventory, supplemental, by_serial)
    if set(scope.operations).intersection(extra.PATHS):
        extra.attach(result,shared)
    return result


def check_live(scope):
    if scope.organization.casefold() == "demo-org":
        raise ValueError("the supplied simulation is offline only")


def _start_output(out):
    """Check the local parent before creating a new directory and any missing ancestors."""
    from .storage import create_local_folder

    create_local_folder(out)
    (out / "responses").mkdir()
    (out / "requests").mkdir()


@activity.monitored
def collect(scope, source, out, *, stop=None, progress=None):
    """Capture only a reviewed locally defined scope. Neither files nor replay require credentials."""
    if not isinstance(source, (Dashboard, Responses)):
        raise TypeError("unknown Dashboard source")
    try:
        scope = parse_scope(scope.record())
        if isinstance(source, Dashboard):
            check_live(scope)
        _start_output(out)
        plan = {
            "schema": 4,
            "provider": "meraki",
            "collector": __version__,
            "contract": CONTRACT,
            "id": uuid.uuid4().hex,
            "scope": scope.record(),
            "started": timestamp(),
            "source": source.mode,
        }
        write(out / "plan.json", encode(plan))
        journal = Journal(out, plan, source=source, stop=stop, progress=progress)
        snapshot = execute(journal)
        if journal.stop.is_set():
            raise InterruptedError
        snapshot["finished"] = timestamp()
        return _seal(out, snapshot)
    finally:
        if isinstance(source, Dashboard):
            source.close()


def replay(root, plan, finished):
    _validate_plan(plan)
    _require(datetime.fromisoformat(finished).utcoffset() is not None)
    journal = Journal(root, plan)
    snapshot = execute(journal)
    snapshot["finished"] = finished
    expected = {f"{e['ordinal']}.json" for e in journal.events}
    responses = {f"{e['ordinal']}.json" for e in journal.events if e["response_sha256"]}
    if plan["source"] == "recovery":
        _require(plan["request_count"] == len(journal.events))
    _require({file.name for file in journal.index.iterdir()} == expected)
    _require({file.name for file in journal.bodies.iterdir()} == responses)
    return snapshot


def interrupted_count(root):
    """Count contiguous committed receipts without interpreting pending responses."""
    folder = checked_subdir(root, "requests")
    files = {p.name for p in folder.iterdir()}
    count = sum(name.endswith(".json") for name in files)
    _require(count <= MAX_REQUESTS)
    expected = {f"{i}.json" for i in range(1, count + 1)}
    _require(files == expected or files == expected | {f"{count + 1}.pending"})
    return count


def recover_controller(root, original, out):
    """Rebuild an unsealed request prefix. Never retry or reuse a continuation token."""
    _validate_plan(original)
    _require(original["source"] in MERAKI_SOURCES)
    count = interrupted_count(root)
    if not count:
        raise ValueError("no committed Dashboard receipts")
    plan = {
        **original,
        "source": "recovery",
        "recovered_from": original["id"],
        "id": uuid.uuid4().hex,
        "original_source": original["source"],
        "request_count": count,
    }
    journal = Journal(root, plan)
    preview = execute(journal)
    _require(len(journal.events) == count)
    permitted = {f"{e['ordinal']}.json" for e in journal.events if e["response_sha256"]}
    present = {p.name for p in journal.bodies.iterdir()}
    _require(present == permitted or present == permitted | {f"{count + 1}.json"})
    _require(not (root / "snapshot.sha256").exists(follow_symlinks=False))
    _start_output(out)
    write(out / "plan.json", encode(plan))
    for event in journal.events:
        key = f"{event['ordinal']}.json"
        if event["response_sha256"]:
            data = read_file(journal.bodies / key, MAX_SELECTED)
            _require(digest(data) == event["response_sha256"])
            write(out / "responses" / key, data)
        write(out / "requests" / key, encode(event))
    _require(
        interrupted_count(root) == count
        and not (root / "snapshot.sha256").exists(follow_symlinks=False)
    )
    _require(read_receipt(root / "plan.json") == original)
    snapshot = replay(out, plan, timestamp())
    _require(snapshot == {**preview, "finished": snapshot["finished"]})
    return _seal(out, snapshot)
