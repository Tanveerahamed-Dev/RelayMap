"""RelayMap APIC capture, replay, provenance and bounded offline inspection."""

import getpass
import sys
import warnings
from pathlib import Path

from . import apic_contract as api
from .apic_capture import collect, input_check
from .apic_input import Controller, Export, Responses
from .apic_model import TABLES, summary
from .engine import digest, encode, verify
from .inventory import read_json
from .storage import local_output
from .workspace import build_apic_demo


def configure(commands):
    group = commands.add_parser(
        "apic", help="inspect ACI exports or collect reviewed APIC classes"
    )
    operations = group.add_subparsers(dest="operation", required=True)
    for mode, title in (
        ("plan", "show fixed GETs, order and selected properties offline"),
        ("demo", "inspect the pinned synthetic Cisco DevNet export"),
        ("import-export", "import a supported local APIC export"),
        ("files", "read a directory of selected class responses"),
        ("collect", "use an existing APIC session on one reviewed HTTPS origin"),
        ("evidence", "page verified objects, receipts and associations"),
        ("check-input", "match an original file against input and projection hashes"),
        ("projection-receipt", "trace a pinned local APIC projection without exposing values"),
    ):
        p = operations.add_parser(mode, help=title)
        if mode in {"plan", "files", "collect"}:
            p.add_argument("scope", type=Path)
        if mode in {"import-export", "files", "evidence", "check-input", "projection-receipt"}:
            p.add_argument("source", type=Path)
        if mode in {"demo", "import-export", "files", "collect"}:
            p.add_argument("--out", type=Path, required=True)
        if mode in {"collect", "files"}:
            p.add_argument(
                "--plan-sha256",
                required=mode == "collect",
                help="reviewed APIC plan digest",
            )
        if mode == "collect":
            p.add_argument("--ca-file", type=Path)
            p.add_argument("--timeout", type=int, default=20)
        if mode in {"evidence", "check-input"}:
            p.add_argument("--expected", help="separately retained snapshot digest")
        if mode == "check-input":
            p.add_argument("request", type=int)
            p.add_argument("file", type=Path)
        if mode == "projection-receipt":
            p.add_argument("--receipt", type=int, required=True, help="one-based saved APIC plan/receipt position")
            p.add_argument("--object", type=int, help="one exact one-based run-wide object number")
            p.add_argument("--expected", required=True, help="separately retained original snapshot SHA-256")
            p.add_argument("--input", type=Path, help="exact original local source for this receipt, if supplied")
            p.add_argument("--report", type=Path, help="new private local HTML report")
        if mode == "evidence":
            p.add_argument("--table", choices=TABLES, default="objects")
            p.add_argument(
                "--class",
                dest="kind",
                choices=sorted(api.FIELDS),
                help="object class, on the objects table",
            )
            p.add_argument(
                "--object",
                type=int,
                help="one-based object number, on the objects table",
            )
            p.add_argument(
                "--request",
                type=int,
                help="one-based receipt number, on the objects table",
            )
            p.add_argument("--offset", type=int, default=0)
            p.add_argument("--limit", type=int, default=100)


def evidence(
    snap, *, table="objects", kind=None, number=None, request=None, offset=0, limit=100
):
    if snap.get("provider") != api.PROVIDER:
        raise ValueError("choose an APIC capture")
    if (
        table not in TABLES
        or type(offset) is not int
        or type(limit) is not int
        or offset < 0
        or not 1 <= limit <= 10000
    ):
        raise ValueError(
            "choose an APIC table, a nonnegative offset and 1 to 10000 rows"
        )
    meta = snap["apic"]
    rows = meta[table]
    if table != "objects" and any(x is not None for x in (kind, number, request)):
        raise ValueError(
            "use class, object and receipt filters only with the objects table"
        )
    if number is not None:
        if type(number) is not int or not 1 <= number <= len(rows):
            raise ValueError("object number outside this capture")
        rows = rows[number - 1 : number]
    if request is not None:
        if type(request) is not int or not 1 <= request <= len(meta["receipts"]):
            raise ValueError("receipt number outside this capture")
        rows = [r for r in rows if r["request"] == request]
    if kind is not None:
        if kind not in api.FIELDS:
            raise ValueError("unsupported APIC class")
        rows = [r for r in rows if r["kind"] == kind]
    end = offset + limit
    return {
        "snapshot": snap["id"],
        "sha256": digest(encode(snap)),
        "source": snap["source"],
        "scope": snap["scope"],
        "plan_sha256": snap["plan_sha256"],
        **summary(snap),
        "receipt_sha256": meta["receipt_sha256"],
        "table": table,
        "offset": offset,
        "total": len(rows),
        "next_offset": end if end < len(rows) else None,
        "rows": rows[offset:end],
    }


def execute(args, display, complete):
    if args.operation == "projection-receipt":
        from .apic_projection_receipt_entry import build_saved_apic_projection_receipt

        result = build_saved_apic_projection_receipt(
            args.source, args.receipt, expected=args.expected, object_number=args.object,
            original=args.input, report=args.report,
        )
        display(result)
        return 0 if result["status"] == "bound_original_projection" else 2
    if args.operation in ("evidence", "check-input"):
        snap = verify(args.source, expected=args.expected)
        if args.operation == "check-input":
            display(input_check(snap, args.request, args.file))
            return 0
        data = evidence(
            snap,
            table=args.table,
            kind=args.kind,
            number=args.object,
            request=args.request,
            offset=args.offset,
            limit=args.limit,
        )
        display(data)
        return 2 if data["incomplete"] else 0
    if args.operation == "demo":
        return complete(args.out, build_apic_demo(args.out))
    if args.operation == "import-export":
        collect(None, Export(args.source), args.out)
        return complete(args.out, verify(args.out))
    scope = api.parse_scope(read_json(args.scope))
    proposal = api.review(scope)
    if args.operation == "plan":
        display(proposal)
        return 0
    if args.plan_sha256 is not None and args.plan_sha256 != proposal["plan_sha256"]:
        raise ValueError("APIC plan digest mismatch")
    target = local_output(args.out)
    if target.exists(follow_symlinks=False):
        raise FileExistsError
    if args.operation == "collect":
        api.live_host(scope)
        if not 1 <= args.timeout <= 180:
            raise ValueError("choose a controller timeout from 1 to 180 seconds")
        print(
            f"APIC {scope.controller}, port {scope.port}. Up to {proposal['max_requests']} GETs. "
            + proposal["scope_note"],
            file=sys.stderr,
        )
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            source = Controller(
                scope,
                getpass.getpass("Existing APIC session cookie value (hidden) "),
                timeout=args.timeout,
                ca_file=args.ca_file,
            )
    else:
        source = Responses(args.source)
    collect(scope, source, target, expected=args.plan_sha256)
    return complete(target, verify(target))
