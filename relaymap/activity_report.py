"""Offline diagnostic view of a single board, independent of the snapshot."""

import hashlib
import os
import sys
from dataclasses import asdict
from pathlib import Path

from . import __version__, activity
from .activity_window import NAMES, REVIEW, STAGES
from .engine import encode, write
from .operation_sources import _asset, _hash
from .storage import local_folder, local_output, local_read


def render(frame):
    if not isinstance(frame, activity.Frame) or not frame.recent:
        raise ValueError("no collection activity available")
    doc = {
        **asdict(frame),
        "version": __version__,
        "totals": frame.totals(),
        "stages": STAGES,
        "providers": NAMES,
        "review": sorted(REVIEW),
        "pending": sorted(activity.PENDING),
    }
    data = (
        encode(doc)
        .decode("ascii")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )
    style, script = _asset("activity.css"), _asset("activity.js")
    policy = (
        "default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; connect-src 'none'; "
        "script-src "
        + _hash(script)
        + " "
        + _hash(data)
        + "; style-src "
        + _hash(style)
    )
    return (
        _asset("activity.html")
        .replace("{{CSP}}", policy)
        .replace("{{CSS}}", style)
        .replace("{{JS}}", script)
        .replace("{{DATA}}", data)
    ).encode()


def destination(path):
    path = Path(path)
    dest = local_output(Path(os.path.normpath(local_folder(path.parent))) / path.name)
    if dest.suffix.lower() != ".html":
        raise ValueError("choose a new local .html activity file in an existing folder")
    if dest.exists(follow_symlinks=False):
        raise FileExistsError
    return dest


def save(frame, path):
    target = destination(path)
    body = render(frame)
    write(target, body)
    if local_read(target, len(body), expected=len(body)) != body:
        raise ValueError("activity file write check failed")
    return hashlib.sha256(body).hexdigest()


def execute(args, command):
    actions = {
        "import",
        "collect",
        "lab",
        "identification-demo",
        "routing-demo",
        "wireless-demo",
        "vedge-demo",
        "switching-demo",
    }
    operation = getattr(args, "operation", None)
    demo = operation == "demo" and args.action in {
        "apic",
        "catalyst",
        "meraki",
        "manager",
        "scope",
        "route-limits",
        "access",
        "chassis",
        "forwarding",
        "xr",
        "routeros",
    }
    controller = args.action in {"meraki", "manager", "catalyst", "apic"} and operation in (
        "import",
        "import-export",
        "collect",
        "files",
    )
    if args.action not in actions and not demo and not controller:
        raise ValueError(
            "choose a device collection, controller collection or supported demonstration for the activity report"
        )
    target = destination(args.activity_report)
    if target == Path(os.path.abspath(args.out)):
        raise ValueError(
            "the activity file must be separate from the snapshot directory"
        )
    context = (
        activity.stream(sys.stderr)
        if args.activity
        else activity.observe(activity.Board())
    )
    with context as board:
        try:
            result = command(args)
        finally:
            if board.run:
                interrupted = sys.exc_info()[0] is not None
                try:
                    digest = save(board.frame(), target)
                except (OSError, ValueError, MemoryError, RecursionError):
                    problem = "Activity report write failed. Inspect the collection output separately."
                    if interrupted:
                        print(problem, file=sys.stderr)
                    else:
                        raise ValueError(problem) from None
                else:
                    print(f"Activity report SHA-256 {digest}", file=sys.stderr)
    if not board.run:
        raise ValueError("no activity was available to export")
    return result
