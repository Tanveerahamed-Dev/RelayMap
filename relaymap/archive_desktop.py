"""Offline archive workflow. Run all reads in the collection worker."""

import re
import webbrowser
from dataclasses import dataclass
from pathlib import Path

from . import archive_bundle, archive_demo, archive_jobs

NAME = "IP Fabric archives"
ONE = "Review one export"
PAIR = "Compare two exports"
DEMO = "Offline archive example"
CHECK = "Verify a saved review"
TABLE = "Export one parsed table"
RESTORE = "Restore accepted responses"
PLAN = "Plan missing requests"
ACTIONS = {
    ONE: "Review export",
    PAIR: "Compare exports",
    DEMO: "Run example",
    CHECK: "Verify review",
    TABLE: "Select event",
    RESTORE: "Restore files",
    PLAN: "Prepare job",
}
GUIDE = {
    ONE: "Choose a saved IP Fabric TAR. Review matched requests, coverage and neighbor evidence without connecting to the appliance.",
    PAIR: "Choose both original TAR exports. Compare paired devices, requests and reciprocal links. The source records stay on this computer.",
    DEMO: "Review two simulated collections, one missing response and a repeated request. No archive or credentials needed.",
    CHECK: "Rebuild every output from the original archives. Use the receipt digest kept when you created the report.",
    TABLE: "Use the device and event numbers from the review. The resulting private JSON contains operational values.",
    RESTORE: "Supply a separate inventory when prompted. Restore unambiguous, accepted exact responses for a local files job.",
    PLAN: "Prepare a smaller live job for a separate inventory. Review targets and commands in Live collection before connecting.",
}
SOURCE = ("archive_source", "Current TAR")
BEFORE = ("archive_before", "Earlier TAR")
FOLDER = ("archive_review", "Review folder")
OUTPUT = ("out", "Save under")
DIGEST = ("archive_digest", "Receipt SHA-256")
OPTIONAL = ("archive_before", "Earlier TAR (if used)")
NONE = (None, "")


def fields(kind):
    use = {
        ONE: [SOURCE, NONE, NONE, OUTPUT],
        PAIR: [SOURCE, BEFORE, NONE, OUTPUT],
        DEMO: [NONE, NONE, NONE, OUTPUT],
        CHECK: [SOURCE, OPTIONAL, FOLDER, DIGEST],
    }
    return [NONE] + use.get(kind, [SOURCE, OPTIONAL, FOLDER, OUTPUT])


@dataclass(frozen=True)
class Request:
    action: str
    source: str
    before: str
    folder: str
    digest: str
    output: str
    identify: bool
    inventory: str = ""
    role: str = "current"
    device: int = 0
    event: int = 0


def choose(app):
    from tkinter import filedialog, simpledialog

    kind = app.archive_kind.get()

    def get(name):
        return app.values[name].get().strip()

    source = get("archive_source")
    before = get("archive_before") if kind not in (ONE, DEMO) else ""
    folder = get("archive_review")
    digest = get("archive_digest")
    options = {}
    if kind != DEMO and (not source or kind == PAIR and not before):
        app.status.configure(text="Choose the required TAR files.")
        return None
    if kind in (TABLE, RESTORE, PLAN, CHECK):
        if not folder:
            app.status.configure(text="Choose the saved review folder.")
            return None
        if kind != CHECK and not digest:
            digest = simpledialog.askstring(
                "Verify review", "Saved receipt SHA-256", parent=app.root
            )
        if not digest or not re.fullmatch(r"[a-f0-9]{64}", digest.strip()):
            app.status.configure(text="Use the original 64-character review digest.")
            return None
    if kind in (RESTORE, PLAN):
        config = filedialog.askopenfilename(
            title="Choose a separate approved inventory JSON", parent=app.root
        )
        if not config:
            app.status.configure(text="Cancelled. No assignment written.")
            return None
        options["inventory"] = config
    elif kind == TABLE:
        desc = (
            "Enter current or earlier, device number and event number, separated by spaces."
            if before
            else "Enter current, device number and event number, separated by spaces."
        )
        answer = simpledialog.askstring(
            "Export private evidence", desc, parent=app.root
        )
        match = re.fullmatch(
            r"(current|earlier) +([1-9][0-9]{0,4}) +([1-9][0-9]{0,6})",
            (answer or "").strip(),
        )
        if not match or (match[1] == "earlier" and not before):
            app.status.configure(text="Use a role, device and event, e.g. current 2 3.")
            return None
        options.update(role=match[1], device=int(match[2]), event=int(match[3]))
    return Request(
        kind,
        source,
        before,
        folder,
        digest.strip(),
        get("out"),
        app.archive_names.get(),
        **options,
    )


def process(events, stop, request, output):
    def cancelled():
        if stop.is_set():
            raise InterruptedError

    def update(role, n, total):
        if n == 1 or n == total or n % 8 == 0:
            events.put(("archive_progress", (role, n, total)))

    action = request.action
    cancelled()
    source = Path(request.source)
    before = Path(request.before) if request.before else None
    folder = Path(request.folder)
    extra = {"stop": cancelled, "progress": update}
    if action == DEMO:
        root = output(request.output)
        result = archive_demo.demo(root, **extra)["review"]
        source = root / "later.tar"
        before = root / "earlier.tar"
        folder = root / "comparison"
    elif action in (ONE, PAIR):
        folder = output(request.output)
        result = archive_bundle.build(
            source, folder, before=before, identify=request.identify, **extra
        )
    elif action == CHECK:
        result = archive_bundle.verify(
            folder, source, before=before, expected=request.digest, **extra
        )
    elif action in (RESTORE, PLAN, TABLE):
        target = output(request.output)
        if action == TABLE:
            result = archive_bundle.table(
                folder,
                source,
                target,
                device=request.device,
                event=request.event,
                role=request.role,
                before=before,
                expected=request.digest,
                **extra,
            )
        else:
            result = archive_jobs.prepare(
                folder,
                source,
                Path(request.inventory),
                target,
                "plan" if action == PLAN else "restore",
                before=before,
                expected=request.digest,
                **extra,
            )
        cancelled()
        events.put(("archive_output", (action, target, result)))
        return
    else:
        raise ValueError("choose an archive operation")
    cancelled()
    events.put(("archive_done", (folder, source, before, result, action)))


def finish(app, kind, data):
    if kind == "archive_output":
        action, target, result = data
        if action == TABLE:
            message = f"{result['rows']} rows · Private table.json"
        else:
            amount = result["selected"]
            message = (
                f"{amount} selections · "
                + (
                    "Live job saved, no connections"
                    if action == PLAN
                    else "Files job saved"
                )
                if amount
                else "No eligible tables. See assignment.json."
            )
        return app.finish(message + "\n" + target.name)
    folder, source, before, result, action = data
    app.values["archive_source"].set(str(source))
    app.values["archive_before"].set(str(before or ""))
    app.values["archive_review"].set(str(folder))
    app.values["archive_digest"].set(result["sha256"])
    current = result["summary"]["inputs"][-1]
    app.gauge.configure(value=1, maximum=1)
    try:
        opened = webbrowser.open_new_tab((folder / "report.html").absolute().as_uri())
    except (webbrowser.Error, ValueError, OSError, RuntimeError):
        opened = False
    state = "Verified" if action == CHECK else "Offline"
    app.finish(
        f"{state} · {current['parsed']} parsed · {current['withheld']} withheld\n"
        + ("" if opened else "Open report.html in ")
        + folder.name
    )
