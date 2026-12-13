"""RelayMap-local batch controls. All live credentials come from the foreground operator."""

import getpass
import json
import sys
import warnings
from pathlib import Path

from . import batch, batch_plan, batch_repeat


def configure(commands):
    p = commands.add_parser(
        "batch", help="review and run multiple direct or controller sources"
    )
    tasks = p.add_subparsers(dest="operation", required=True)
    for op in (
        "demo",
        "plan",
        "run",
        "verify",
        "status",
        "recover",
        "repeat-plan",
        "repeat",
        "repeat-demo",
    ):
        q = tasks.add_parser(op)
        if op in ("plan", "run", "repeat-plan", "repeat"):
            q.add_argument("config", type=Path, help="local batch JSON")
        if op in ("status", "verify", "recover", "repeat-plan", "repeat"):
            q.add_argument("folder", type=Path)
        if op in ("demo", "run", "recover", "repeat", "repeat-demo"):
            q.add_argument("--out", type=Path, required=True)
        if op in ("plan", "repeat-plan"):
            q.add_argument(
                "--sources-out",
                type=Path,
                help="build an offline source catalog for this exact review",
            )
        if op in ("repeat-plan", "repeat"):
            q.add_argument(
                "--job",
                action="append",
                required=True,
                help="exact previous source name, repeat for another job",
            )
            q.add_argument("--expected", required=True, help="previous result SHA-256")
            q.add_argument(
                "--source",
                type=Path,
                help="original interrupted folder if the previous view was recovered",
            )
        if op in ("run", "repeat"):
            q.add_argument(
                "--live",
                action="store_true",
                help="allow only the reviewed live jobs in the batch",
            )
            q.add_argument(
                "--plan-sha256",
                required=op == "repeat",
                help="reviewed plan digest, required for live or repeat collections",
            )
        if op == "recover":
            q.add_argument(
                "--plan-sha256",
                required=True,
                help="reviewed plan digest from the original run",
            )
        if op == "verify":
            q.add_argument(
                "--parent",
                type=Path,
                help="also verify the previous batch named by a repeat",
            )
            q.add_argument(
                "--parent-source",
                type=Path,
                help="original interrupted folder if the parent was recovered",
            )
            q.add_argument("--expected", help="separately retained batch result digest")
            q.add_argument("--plan-sha256", help="reviewed batch plan digest")
            q.add_argument(
                "--source", type=Path, help="original batch folder for a recovered view"
            )


def execute(args, printer, ask_accounts):
    op = args.operation
    if op in ("repeat-plan", "repeat"):
        selected = batch_repeat.review(
            args.config,
            args.folder,
            expected=args.expected,
            names=args.job,
            source=args.source,
        )
    if op in ("plan", "repeat-plan"):
        plan = selected if op == "repeat-plan" else batch_plan.load(args.config)
        preview = plan.preview()
        if args.sources_out is not None:
            from . import operation_sources

            target = batch_plan.destination(args.sources_out)
            batch_repeat.protect(plan, target)
            preview["source_report"] = operation_sources.build(target, plan)
        printer(preview)
        return 0
    if op == "status":
        result = batch.status(args.folder)
        printer(result)
        return 2 if result["review"] else 0
    if op == "verify":
        report = batch.verify_batch(
            args.folder,
            expected=args.expected,
            source=args.source,
            plan_digest=args.plan_sha256,
            parent=args.parent,
            parent_source=args.parent_source,
        )
    elif op == "recover":
        restored = batch.recover(args.folder, args.out, plan_digest=args.plan_sha256)
        report = batch.verify_batch(
            args.out,
            source=args.folder,
            expected=restored["sha256"],
            plan_digest=args.plan_sha256,
        )
    else:
        last = {}

        def progress(index, stage, frame):
            if not args.activity:
                return
            if frame and stage == "working" and last.get(index) == frame.sequence:
                return
            value = {"source_position": index, "stage": stage}
            if frame:
                value.update(
                    run_state=frame.phase,
                    steps=frame.totals(),
                    display_degraded=frame.degraded,
                )
                last[index] = frame.sequence
            try:
                print(
                    "activity "
                    + json.dumps(value, ensure_ascii=True, separators=(",", ":")),
                    file=sys.stderr,
                    flush=True,
                )
            except (OSError, ValueError):
                pass

        if op == "repeat-demo":
            from . import repeat_demo

            result = repeat_demo.run(args.out, progress=progress)
            printer({**batch.brief(result), "parent_checked": True})
            return 2 if result["summary"]["review"] else 0
        if op == "demo":
            result = batch.demo(args.out, progress=progress)
        else:
            plan = selected if op == "repeat" else batch_plan.load(args.config)

            def credential(job):
                print(f"{job.name} · {batch_plan.LABELS[job.kind]}", file=sys.stderr)
                if job.kind == "devices":
                    return ask_accounts(job.devices, ())
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    if job.kind == "apic":
                        return getpass.getpass(
                            "Existing APIC session cookie value (hidden) "
                        )
                    return getpass.getpass("Read-only controller token (hidden): ")

            result = batch.collect(
                plan,
                args.out,
                expected=args.plan_sha256,
                allow_live=args.live,
                credential=credential,
                progress=progress,
            )
        report = batch.verify_batch(
            args.out,
            expected=result["sha256"],
            plan_digest=result["plan_sha256"],
            parent=args.folder if op == "repeat" else None,
            parent_source=args.source if op == "repeat" else None,
        )
    detail = batch.brief(report)
    if "repeat" in report:
        detail["parent_checked"] = bool(
            op == "repeat" or op == "verify" and args.parent is not None
        )
    printer(detail)
    return 2 if report["summary"]["review"] else 0
