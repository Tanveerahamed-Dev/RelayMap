"""RelayMap's plan, reviewed dispatch and local evidence commands."""

import getpass
import sys
import warnings
from pathlib import Path

from . import catalyst_contract as api
from .catalyst_capture import collect
from .catalyst_input import Center, Responses
from .catalyst_model import summary
from .engine import digest, encode, verify
from .inventory import read_file, read_json
from .storage import local_folder, local_output
from .workspace import build_catalyst_demo


def configure(commands):
    group = commands.add_parser(
        "catalyst",
        help="review Catalyst Center 2.3.7.9 inventory, interface pages and reported links",
    )
    operations = group.add_subparsers(dest="operation", required=True)
    for mode, title in (
        ("plan", "list fixed GETs, limits, controller and plan digest offline"),
        ("demo", "replay ten local sample responses"),
        ("files", "read a folder of archived responses without network access"),
        ("collect", "use an existing token on one reviewed HTTPS origin"),
        ("evidence", "verify an existing capture and inspect its receipts"),
    ):
        p = operations.add_parser(mode, help=title)
        if mode in {"plan", "files", "collect"}:
            p.add_argument("scope", type=Path)
        if mode in {"files", "evidence"}:
            p.add_argument("source", type=Path)
        if mode in {"demo", "files", "collect"}:
            p.add_argument("--out", type=Path, required=True)
        if mode in {"collect", "files"}:
            p.add_argument(
                "--plan-sha256",
                required=mode == "collect",
                help="digest from the reviewed catalyst plan",
            )
        if mode == "collect":
            p.add_argument("--ca-file", type=Path)
            p.add_argument("--timeout", type=int, default=20)
        if mode == "evidence":
            p.add_argument("--expected", help="separately retained snapshot digest")
            p.add_argument(
                "--request",
                type=int,
                help="show one verified receipt and projected response",
            )


def evidence(folder, expected=None, request=None):
    root = local_folder(folder)
    snap = verify(root, expected=expected)
    if snap.get("provider") != api.PROVIDER:
        raise ValueError("choose a Catalyst Center snapshot")
    meta = snap["catalyst"]
    data = {
        "snapshot": snap["id"],
        "sha256": digest(encode(snap)),
        "source": snap["source"],
        "scope": snap["scope"],
        "plan_sha256": snap["plan_sha256"],
        **summary(snap),
    }
    if request is None:
        return {
            **data,
            **{
                k: meta[k]
                for k in (
                    "receipts",
                    "receipt_sha256",
                    "link_checks",
                    "unbound_nodes",
                    "count_differences",
                    "orphan_interfaces",
                )
            },
        }
    if type(request) is not int or not 1 <= request <= len(meta["receipts"]):
        raise ValueError("request number is outside this capture")
    receipt = meta["receipts"][request - 1]
    projection = None
    if receipt["response_sha256"] is not None:
        raw = read_file(
            local_folder(root / "responses") / f"{request}.json", api.MAX_FILE
        )
        if digest(raw) != receipt["response_sha256"]:
            raise ValueError("Catalyst Center response changed after replay")
        projection = api.project(receipt["key"], raw)
    return {**data, "receipt": receipt, "projection": projection}


def execute(args, display, complete):
    if args.operation == "evidence":
        record = evidence(args.source, args.expected, args.request)
        display(record)
        return 2 if record["incomplete"] else 0
    if args.operation == "demo":
        return complete(args.out, build_catalyst_demo(args.out))
    scope = api.parse_scope(read_json(args.scope))
    proposal = api.plan(scope)
    if args.operation == "plan":
        display(proposal)
        return 0
    if args.plan_sha256 is not None and args.plan_sha256 != proposal["plan_sha256"]:
        raise ValueError("Catalyst Center plan digest mismatch")
    target = local_output(args.out)
    if target.exists(follow_symlinks=False):
        raise FileExistsError
    if args.operation == "collect":
        api.live_host(scope)
        if not 1 <= args.timeout <= 180:
            raise ValueError("choose a controller timeout from 1 to 180 seconds")
        print(
            f"Catalyst Center {scope.controller}, port {scope.port}. "
            f"Up to {proposal['max_requests']} GETs. The selected inventory can include all managed devices.",
            file=sys.stderr,
        )
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            source = Center(
                scope,
                getpass.getpass("Existing Catalyst Center token (hidden) "),
                timeout=args.timeout,
                ca_file=args.ca_file,
            )
    else:
        source = Responses(args.source)
    collect(scope, source, target, expected=args.plan_sha256)
    return complete(target, verify(target))
