"""Review gap selections and verify report pairs. Never connect here."""

from pathlib import Path


def configure(commands):
    command = commands.add_parser(
        "gaps", help="prepare a smaller device job and compare its returned tables"
    )
    operations = command.add_subparsers(dest="operation", required=True)
    for kind in ("plan", "build", "compare", "verify", "demo"):
        item = operations.add_parser(kind)
        if kind in ("plan", "build"):
            item.add_argument(
                "inventory", type=Path, help="original inventory, scope or assigned job"
            )
            item.add_argument(
                "--job-sha256", help="required digest for the original assigned job"
            )
            item.add_argument(
                "--device",
                action="append",
                help="exact original name with a gap, repeatable",
            )
            item.add_argument(
                "--dataset",
                action="append",
                help="exact selected dataset with a gap, repeatable",
            )
            item.add_argument(
                "--table",
                action="append",
                help="one exact device/dataset pair, repeat for another pair",
            )
        elif kind in ("verify", "compare"):
            item.add_argument(
                "folder", type=Path, help="follow-up plan or comparison folder"
            )
        if kind != "demo":
            item.add_argument(
                "previous", type=Path, help="original sealed device snapshot"
            )
            item.add_argument(
                "--expected",
                required=True,
                help="original snapshot SHA-256"
                if kind in ("plan", "build")
                else "follow-up receipt SHA-256",
            )
        if kind == "compare":
            item.add_argument(
                "current", type=Path, help="fresh return from the follow-up job"
            )
            item.add_argument(
                "--current-sha256", required=True, help="new device snapshot SHA-256"
            )
        if kind == "verify":
            item.add_argument(
                "--current",
                type=Path,
                help="also select the fresh snapshot for a comparison",
            )
        if kind in ("build", "compare", "demo"):
            item.add_argument("--out", type=Path, required=True)


def execute(args, printer):
    from . import gap_plan, gap_review

    kind = args.operation
    if kind == "demo":
        from . import gap_demo

        printer(gap_demo.run(args.out))
        return 2
    if kind in ("plan", "build"):
        options = {
            "expected": args.expected,
            "job_sha256": args.job_sha256,
            "devices": args.device,
            "datasets": args.dataset,
            "tables": args.table,
        }
        if kind == "plan":
            proposed = gap_plan.plan(args.inventory, args.previous, **options)
            data = proposed.document()
            printer({**data, "selection_sha256": proposed.digest})
            return 2 if data["summary"]["held"] else 0
        info = gap_review.prepare(args.inventory, args.previous, args.out, **options)
        info = gap_review.verify(args.out, args.previous, expected=info["sha256"])
    elif kind == "compare":
        info = gap_review.compare(
            args.folder,
            args.previous,
            args.current,
            args.out,
            expected=args.expected,
            current_sha256=args.current_sha256,
        )
        info = gap_review.verify(
            args.out, args.previous, expected=info["sha256"], current=args.current
        )
    else:
        info = gap_review.verify(
            args.folder, args.previous, expected=args.expected, current=args.current
        )
    printer(info)
    return 2 if info["review"] else 0
