"""Local SSH response policy and bounded, non-content exchange measurements."""

import math
import time
from dataclasses import asdict, dataclass, field

DEFAULT_QUIET_MS = 500


@dataclass(frozen=True)
class Policy:
    total_ms: int
    quiet_ms: int = DEFAULT_QUIET_MS
    idle_ms: int | None = None

    def __post_init__(self):
        if type(self.total_ms) is not int or not 1 <= self.total_ms <= 86400000:
            raise ValueError("invalid SSH total response limit")
        if type(self.quiet_ms) is not int or not 100 <= self.quiet_ms <= 5000:
            raise ValueError("choose 100 to 5000 milliseconds for the SSH prompt wait")
        if self.quiet_ms >= self.total_ms:
            raise ValueError("SSH prompt wait must be shorter than the response limit")
        if self.idle_ms is not None and (
            type(self.idle_ms) is not int
            or not self.quiet_ms <= self.idle_ms <= self.total_ms
        ):
            raise ValueError(
                "SSH idle limit must be at least the prompt wait and at most the total limit"
            )

    def record(self):
        return asdict(self)


def limits(timeout, *, seconds=None, quiet=None, idle=None):
    if seconds is not None:
        if type(seconds) is not int or not 1 <= seconds <= 10800:
            raise ValueError("choose an SSH response limit from 1 to 10800 seconds")
        timeout = seconds
    if (
        type(timeout) not in (int, float)
        or not math.isfinite(timeout)
        or not 0 < timeout <= 86400
    ):
        raise ValueError("invalid SSH response timeout")
    return Policy(
        int(timeout * 1000), DEFAULT_QUIET_MS if quiet is None else quiet, idle
    )


def load(value):
    if not isinstance(value, dict) or set(value) != {"total_ms", "quiet_ms", "idle_ms"}:
        raise ValueError("invalid SSH response policy")
    return Policy(**value)


@dataclass
class Reading:
    started_ns: int = field(default_factory=time.perf_counter_ns)
    received: int = 0
    chunks: int = 0
    first_us: int | None = None
    last_ns: int | None = None
    longest_gap_us: int | None = None
    resumed: int = 0

    def note(self, part, possible_prompt):
        now = time.perf_counter_ns()
        if self.last_ns is None:
            self.first_us = (now - self.started_ns) // 1000
        else:
            self.longest_gap_us = max(
                self.longest_gap_us or 0, (now - self.last_ns) // 1000
            )
            if possible_prompt and part.strip(b" \t\r\n"):
                self.resumed += 1
        self.last_ns = now
        self.received += len(part)
        self.chunks += 1

    def record(self, policy):
        return {
            "received": self.received,
            "chunks": self.chunks,
            "first_us": self.first_us,
            "longest_gap_us": self.longest_gap_us,
            "resumed": self.resumed,
            "limits": policy.record(),
        }


def _number(n):
    return type(n) is int and n >= 0


def validate(row, policy, *, retained=False, body_bytes=None, limit=0):
    detail = row["ssh_read"]
    msg = "inconsistent SSH response measurement"
    if not isinstance(detail, dict) or set(detail) != {
        "received",
        "chunks",
        "first_us",
        "longest_gap_us",
        "resumed",
        "limits",
    }:
        raise ValueError(msg)
    captured = load(detail["limits"])
    if not retained and captured != policy:
        raise ValueError(msg)
    count, size, resumed = (detail[k] for k in ("chunks", "received", "resumed"))
    pause, first = detail["longest_gap_us"], detail["first_us"]
    duration = row["elapsed_ms"]
    if not (
        all(map(_number, (size, count, resumed, duration)))
        and count <= size <= limit
        and bool(count) == bool(size)
        and resumed <= max(count - 1, 0)
        and (_number(first) if count else first is None)
        and (_number(pause) if count > 1 else pause is None)
    ):
        raise ValueError(msg)
    available = (duration + 1) * 1000
    if (first or 0) + (pause or 0) > available:
        raise ValueError(msg)
    if body_bytes is not None:
        if (
            size <= body_bytes
            or not count
            or (first or 0) + (pause or 0) + captured.quiet_ms * 1000 > available
        ):
            raise ValueError(msg)
    elif row["error"] not in (
        "timeout",
        "ssh_idle_timeout",
        "disconnected",
        "pager",
        "output_limit",
    ):
        raise ValueError(msg)
    if row["error"] == "ssh_idle_timeout" and (
        captured.idle_ms is None or duration < captured.idle_ms - 1
    ):
        raise ValueError(msg)


def report(snapshot, device=None, *, include_rows=True):
    """Only actual SSH dataset responses. File imports never gain timings."""
    from .refresh import freshness

    settings = snapshot.get("settings", {}).get("ssh_response")
    if not settings or snapshot.get("provider"):
        raise ValueError("no SSH response measurements in this run")
    readings = []
    current = earlier = received = resumed = failed = skipped = selected = 0
    waits = []
    first = []
    for d, age in zip(snapshot["devices"], freshness(snapshot), strict=True):
        if d.get("transport") != "ssh" or device is not None and d["name"] != device:
            continue
        selected += 1
        basis = age["basis"]
        if basis == "selected" and snapshot["source"] == "recovery":
            basis = "recovery"
        for row in d["results"]:
            detail = row.get("ssh_read")
            if basis == "selected":
                if row["delivery"] == "not_sent":
                    skipped += 1
                if row["status"] != "ok":
                    failed += 1
                if detail is not None:
                    current += 1
                    resumed += int(detail["resumed"] > 0)
                    received += detail["received"]
                    if detail["first_us"] is not None:
                        first.append(detail["first_us"])
                    if detail["longest_gap_us"] is not None:
                        waits.append(detail["longest_gap_us"])
            else:
                earlier += 1
            if include_rows:
                readings.append(
                    {
                        "device": d["name"],
                        "dataset": row["dataset"],
                        "basis": basis,
                        "delivery": row["delivery"],
                        "status": row["status"],
                        "error": row["error"],
                        "elapsed_ms": row["elapsed_ms"],
                        "sha256": row["sha256"],
                        "body_bytes": row.get("processing", {}).get("body_bytes"),
                        "read": detail,
                    }
                )
    if not selected:
        raise ValueError("select a device with the SSH transport")
    return {
        "snapshot": snapshot["id"],
        "policy": settings,
        "devices": selected,
        "measured": current,
        "earlier_or_recovered": earlier,
        "unavailable": failed,
        "not_sent": skipped,
        "received": received if current else None,
        "resumed_after_prompt": resumed,
        "largest_first_us": max(first, default=None),
        "longest_gap_us": max(waits, default=None),
        **({"commands": readings} if include_rows else {}),
    }
