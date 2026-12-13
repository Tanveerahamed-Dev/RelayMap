"""Local operations for saved TAR exports. Only regular collection commands can connect."""

from pathlib import Path


def configure(commands):
    p = commands.add_parser(
        "archive", help="review saved IP Fabric export files offline"
    )
    sub = p.add_subparsers(dest="operation", required=True)
    for name, desc in (
        ("review", "review one TAR, optionally comparing an earlier export"),
        ("verify", "rebuild a report from the original TAR input or pair"),
        ("table", "return the verified rows of one matched event to a private folder"),
        ("restore", "stage matching responses from the export for a files job"),
        ("plan", "prepare a reviewed job for missing evidence without connecting"),
        ("demo", "try the self-contained before and after example"),
    ):
        op = sub.add_parser(name, help=desc)
        if name == "demo":
            op.add_argument("--out", type=Path, required=True)
            continue
        if name != "review":
            op.add_argument("folder", type=Path, help="previous archive review folder")
            op.add_argument(
                "--expected",
                required=True,
                help="trusted SHA-256 of archive-receipt.json",
            )
        op.add_argument("source", type=Path, help="latest TAR export")
        op.add_argument("--before", type=Path, help="earlier TAR used in a comparison")
        if name == "review":
            op.add_argument("--source-sha256")
            op.add_argument("--before-sha256")
            op.add_argument(
                "--identify",
                action="store_true",
                help="include private device labels, addresses and port names",
            )
        if name == "table":
            op.add_argument("--role", choices=("current", "earlier"), default="current")
            op.add_argument("--device", type=int, required=True)
            op.add_argument("--event", type=int, required=True)
            op.add_argument(
                "--verify-output",
                action="store_true",
                help="check a previously exported table",
            )
        if name in ("restore", "plan"):
            op.add_argument(
                "--inventory",
                type=Path,
                required=True,
                help="separately approved device inventory",
            )
            op.add_argument("--limits", type=Path)
            op.add_argument("--workers", type=int)
            op.add_argument(
                "--assignment-sha256",
                help="verify the existing assignment instead of creating one",
            )
        if name != "verify":
            op.add_argument(
                "--out",
                type=Path,
                required=True,
                help="new folder, or existing output when verifying",
            )


def execute(args, printer):
    from . import archive_bundle as bundle

    action = args.operation
    if action == "demo":
        from .archive_demo import demo

        printer(demo(args.out))
        return 2
    if action == "review":
        result = bundle.build(
            args.source,
            args.out,
            before=args.before,
            current_sha256=args.source_sha256,
            before_sha256=args.before_sha256,
            identify=args.identify,
        )
        printer(result)
        # A review does not release a collection. A valid receipt can describe
        # a partial result, or a complete review of a strictly limited corpus.
        return 2 if result["review"] else 0
    options = {"before": args.before, "expected": args.expected}
    if action == "verify":
        printer(bundle.verify(args.folder, args.source, **options))
    elif action == "table":
        printer(
            bundle.table(
                args.folder,
                args.source,
                args.out,
                device=args.device,
                event=args.event,
                role=args.role,
                verify_output=args.verify_output,
                **options,
            )
        )
    else:
        from .archive_jobs import prepare

        stats = prepare(
            args.folder,
            args.source,
            args.inventory,
            args.out,
            action,
            workers=args.workers,
            limits=args.limits,
            assignment_sha256=args.assignment_sha256,
            **options,
        )
        printer(stats)
        if not args.assignment_sha256 and not stats["job_sha256"]:
            return 2
    return 0
