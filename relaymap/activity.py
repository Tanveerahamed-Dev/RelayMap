"""A bounded, in-process view of collection. Never used to dispatch a request.

The engine publishes only positions, catalog keys, phases and counters. No raw
record, address, account, exception, VRF argument, URL or network stream is stored.
Only the consumer renders text. An observer failure cannot abort a transaction.
"""

import json
import threading
import time
from collections import deque
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass, replace
from functools import wraps

RECENT = 2048
ATTACHED = ContextVar("relaymap_activity", default=None)
FINAL = frozenset(
    (
        "complete",
        "partial",
        "failed",
        "unobserved",
        "retained",
        "continued",
        "interrupted",
        "not_started",
        "finished",
    )
)
PENDING = frozenset(("command_pending", "setup_pending", "request_pending"))
MEDIA = frozenset(
    (
        "ssh",
        "nxapi",
        "eapi",
        "files",
        "toolkit",
        "manager_files",
        "manager_https",
        "manager_export",
        "meraki_https",
        "meraki_files",
        "apic_https",
        "apic_files",
        "apic_export",
        "catalyst_https",
        "catalyst_files",
    )
)
DELIVERY = frozenset(("sent", "not_sent", "uncertain", "offline"))
PROVIDERS = ("devices", "meraki", "sdwan_manager", "catalyst_center", "apic")


@dataclass(frozen=True, slots=True)
class Entry:
    run: int
    provider: str
    position: int
    platform: str
    transport: str
    stage: str
    sequence: int = 0
    elapsed_ms: int = 0
    depth: int | None = None
    slot: int | None = None
    operation: str | None = None
    planned: int | None = None
    processed: int = 0
    accepted: int = 0
    stored: int = 0
    failed: int = 0
    skipped: int = 0
    uncertain: int = 0
    delivery: str | None = None


@dataclass(frozen=True, slots=True)
class Frame:
    run: int
    provider: str | None
    phase: str
    elapsed_ms: int
    sequence: int
    rows: tuple[Entry, ...]
    recent: tuple[Entry, ...]
    discarded: int
    degraded: bool

    def totals(self):
        current = [x for x in self.rows if x.stage not in {"retained", "continued"}]
        return {
            "finished": sum(
                x.stage in FINAL and x.stage not in ("interrupted", "not_started")
                for x in self.rows
            ),
            "total": len(self.rows),
            "active": sum(
                x.stage not in FINAL
                and x.stage not in {"waiting", "queued", "unreached"}
                for x in self.rows
            ),
            "previous": len(self.rows) - len(current),
            **{
                k: sum(getattr(x, k) for x in current)
                for k in (
                    "processed",
                    "accepted",
                    "stored",
                    "failed",
                    "skipped",
                    "uncertain",
                )
            },
            "pending": sum(x.stage in PENDING for x in current),
        }


def best_effort(method):
    """Isolate optional display failures. Never catch cancellation or process exits."""

    @wraps(method)
    def publish(self, *args, **kwargs):
        if self.degraded:
            return None
        try:
            with self.lock:
                if not self.degraded:
                    return method(self, *args, **kwargs)
        except (
            ValueError,
            TypeError,
            RuntimeError,
            LookupError,
            AttributeError,
            ArithmeticError,
            OSError,
            MemoryError,
        ):
            with self.lock:
                self.degraded = True
        return None

    return publish


class Board:
    def __init__(self):
        from . import (
            apic_contract,
            catalyst_contract,
            manager_contract,
            meraki_contract,
        )
        from .catalog import COMMANDS, profile_commands

        self.profiles = frozenset((*COMMANDS, "auto"))
        self.operations = {
            "devices": frozenset(
                {key for name in COMMANDS for key in profile_commands(name)}
                | {"stp", "route_summary", "routes", "disable_paging"}
            ),
            "meraki": frozenset(meraki_contract.PATHS),
            "catalyst_center": frozenset(catalyst_contract.PATHS),
            "apic": frozenset((*apic_contract.PATHS, "export")),
            "sdwan_manager": frozenset((*manager_contract.PATHS, "export")),
        }
        self.lock = threading.Lock()
        self.recent = deque(maxlen=RECENT)
        self.rows = {}
        self.degraded = False
        self.sequence = self.run = self.t0 = 0
        self.frozen = None
        self.provider = None
        self.phase = "idle"

    def _ms(self):
        if self.frozen is not None:
            return self.frozen
        return (time.perf_counter_ns() - self.t0) // 1_000_000 if self.t0 else 0

    def _append(self, record):
        self.sequence += 1
        current = replace(record, sequence=self.sequence, elapsed_ms=self._ms())
        if current.position:
            self.rows[current.position] = current
        self.recent.append(current)

    def _set(self, position, **fields):
        self._append(replace(self.rows[position], **fields))

    def _begin(self, provider):
        if self.phase == "collecting" or provider not in PROVIDERS:
            raise ValueError
        self.rows = {}
        self.t0 = time.perf_counter_ns()
        self.frozen = None
        self.run += 1
        self.provider = provider
        self.phase = "collecting"

    def _profile(self, platform):
        return platform if platform in self.profiles else "unknown"

    def _operation(self, key):
        # Scoped values can contain customer names. Keep only the catalog family.
        family = key.partition(".")[0]
        return family if family in self.operations[self.provider] else None

    @best_effort
    def devices(self, devices, mode, initial, kept):
        self._begin("devices")
        for i, d in enumerate(devices):
            medium = mode if mode in ("files", "toolkit") else d.transport
            stage = (
                "copying"
                if i in kept
                else "queued"
                if d.seed or d.name in initial
                else "waiting"
            )
            self.rows[i + 1] = Entry(
                self.run,
                self.provider,
                i + 1,
                self._profile(d.platform),
                medium if medium in MEDIA else "",
                stage,
                planned=len(d.datasets),
            )
        self._append(
            Entry(self.run, self.provider, 0, "", "", "begin", planned=len(devices))
        )

    @best_effort
    def ready(self, index, depth):
        self._set(
            index + 1, depth=depth, stage="queued" if depth is not None else "unreached"
        )

    @best_effort
    def phase_at(self, index, stage, slot=None, operation=None, delivery=None):
        if stage not in {
            "starting",
            "opening",
            "setup_pending",
            "setup_complete",
            "setup_failed",
            "session_issue",
            "command_pending",
            "reading",
            "processing",
            "closing",
        }:
            raise ValueError
        self._set(
            index + 1,
            stage=stage,
            slot=slot,
            operation=self._operation(operation) if operation else None,
            delivery=delivery if delivery in DELIVERY else None,
        )

    @best_effort
    def step(self, index, platform, planned, result):
        row = self.rows[index + 1]
        state = result["status"]
        stage = {
            "ok": "parsed",
            "failed": "rejected"
            if result["phase"] == "rejected"
            else "parse_failed"
            if result["phase"] == "parse"
            else "step_failed",
            "skipped": "withheld" if result["phase"] == "dependency" else "skipped",
        }[state]
        delivery = result.get("delivery")
        self._set(
            index + 1,
            platform=self._profile(platform),
            planned=planned,
            operation=self._operation(result["dataset"]),
            slot=row.processed + 1,
            processed=row.processed + 1,
            stage=stage,
            accepted=row.accepted + (state == "ok"),
            failed=row.failed + (state == "failed"),
            skipped=row.skipped + (state == "skipped"),
            stored=row.stored + (result.get("sha256") is not None),
            uncertain=row.uncertain + (delivery == "uncertain"),
            delivery=delivery if delivery in DELIVERY else None,
        )

    @best_effort
    def device_done(self, index, record, *, previous=None):
        results = record["results"]
        if previous:
            if previous not in ("retained", "continued"):
                raise ValueError
            self._set(
                index + 1,
                stage=previous,
                operation=None,
                platform=self._profile(record["platform"]),
                planned=len(results),
                depth=record.get("depth"),
            )
            return
        state = record["status"]
        if state not in ("complete", "partial", "failed"):
            raise ValueError
        if record["depth"] is None:
            state = "unobserved"
        self._set(
            index + 1,
            stage=state,
            operation=None,
            slot=None,
            delivery=None,
            platform=self._profile(record["platform"]),
            depth=record["depth"],
            processed=len(results),
            planned=len(results),
            accepted=sum(r["status"] == "ok" for r in results),
            failed=sum(r["status"] == "failed" for r in results),
            skipped=sum(r["status"] == "skipped" for r in results),
            stored=sum(r.get("sha256") is not None for r in results),
            uncertain=sum(r.get("delivery") == "uncertain" for r in results)
            + int(
                (record["session"].get("setup") or {}).get("delivery") == "uncertain"
            ),
        )

    @best_effort
    def controller(self, provider, mode):
        self._begin(provider)
        self._append(Entry(self.run, provider, 0, "", "", "begin", planned=1))
        self._append(
            Entry(self.run, provider, 1, "", mode if mode in MEDIA else "", "starting")
        )

    @best_effort
    def request(self, ordinal, key):
        medium = self.rows[1].transport
        network = medium.endswith("_https")
        self._set(
            1,
            stage="request_pending" if network else "reading",
            slot=ordinal,
            operation=self._operation(key),
            delivery=None,
        )

    @best_effort
    def receipt(self, ordinal, error, stored):
        row = self.rows[1]
        if ordinal != row.processed + 1 or row.slot != ordinal:
            raise ValueError
        self._set(
            1,
            stage="receipt_issue" if error else "receipt",
            processed=ordinal,
            accepted=row.accepted + (not error),
            failed=row.failed + bool(error),
            stored=row.stored + bool(stored),
        )

    @best_effort
    def end(self, phase):
        if self.phase != "collecting":
            return
        if phase not in {"sealed", "stopped", "aborted"}:
            raise ValueError
        for pos, row in self.rows.items():
            if row.stage in FINAL:
                continue
            if self.provider != "devices" and phase == "sealed":
                self._set(
                    pos,
                    stage="partial" if row.failed else "finished",
                    operation=None,
                    slot=None,
                )
                continue
            pending = row.stage in PENDING
            state = (
                "not_started"
                if row.stage in {"queued", "waiting", "unreached", "copying"}
                else "interrupted"
            )
            self._set(
                pos,
                stage=state,
                uncertain=row.uncertain + pending,
                delivery="uncertain" if pending else row.delivery,
            )
        self.phase = phase
        self._append(Entry(self.run, self.provider, 0, "", "", phase))
        self.frozen = self._ms()

    def frame(self):
        with self.lock:
            return Frame(
                self.run,
                self.provider,
                self.phase,
                self._ms(),
                self.sequence,
                tuple(self.rows.values()),
                tuple(self.recent),
                self.sequence - len(self.recent),
                self.degraded,
            )


@contextmanager
def observe(board):
    if type(board) is not Board:
        raise TypeError("expected an activity board")
    token = ATTACHED.set(board)
    try:
        yield board
    finally:
        ATTACHED.reset(token)


def current():
    return ATTACHED.get()


def run_with(board, function, *args, **kwargs):
    with observe(board):
        return function(*args, **kwargs)


def monitored(function):
    """A seal means files were committed. Verification is a separate operation."""

    @wraps(function)
    def wrapper(*args, **kwargs):
        board = current()
        if board is None:
            return function(*args, **kwargs)
        prior = board.run
        phase = "aborted"
        try:
            result = function(*args, **kwargs)
            phase = "sealed"
            return result
        except (InterruptedError, KeyboardInterrupt):
            phase = "stopped"
            raise
        finally:
            if board.run > prior:
                board.end(phase)

    return wrapper


@contextmanager
def stream(output):
    """Write optional JSON updates away from the collection threads."""
    board = Board()
    done = threading.Event()

    def emit():
        number = 0

        def line(value):
            output.write(
                "activity "
                + json.dumps(value, ensure_ascii=True, separators=(",", ":"))
                + "\n"
            )

        try:
            while True:
                finished = done.wait(0.12)
                view = board.frame()
                if view.discarded > number:
                    line({"stage": "updates_omitted", "count": view.discarded - number})
                    number = view.discarded
                for entry in view.recent:
                    if entry.sequence > number:
                        line(asdict(entry))
                        number = entry.sequence
                if view.degraded:
                    line({"stage": "display_unavailable"})
                if number or view.degraded:
                    output.flush()
                if view.degraded or finished:
                    return
        except (OSError, ValueError, RuntimeError, AttributeError):
            # The display has no authority to cancel an approved collection.
            return

    display = threading.Thread(target=emit, daemon=True, name="relaymap-activity")
    display.start()
    try:
        with observe(board):
            yield board
    finally:
        done.set()
        display.join(timeout=2)
