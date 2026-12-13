"""Desktop follow-up actions. No network clients are created here."""

import webbrowser
from dataclasses import dataclass, replace
from pathlib import Path

from . import gap_demo, gap_plan, gap_review, site_jobs
from .batch_plan import _sha

NAME = "Missing tables"
DEMO = "Three-request example"
BUILD = "Prepare a follow-up job"
CHECK = "Verify a follow-up plan"
LOAD = "Load a verified job"
COMPARE = "Compare the returned tables"
CHECK_PAIR = "Verify a comparison"
CREATE = "write the selected positions"
OPTIONS = (DEMO, BUILD, CHECK, LOAD, COMPARE, CHECK_PAIR)
ACTION = {
    DEMO: "Run example",
    BUILD: "Choose tables",
    CHECK: "Check plan",
    LOAD: "Load job",
    COMPARE: "Compare tables",
    CHECK_PAIR: "Check both snapshots",
}
TEXT = {
    DEMO: "Try two missing tables and one shared discovery request. Compare success with the case where the original neighbor observation cannot be confirmed. Local files only.",
    BUILD: "Select the original inventory and a verified direct snapshot. Choose the missing tables to include in a new job. No devices will be contacted.",
    CHECK: "Rebuild the review from the earlier snapshot. Use the separately retained follow-up receipt digest.",
    LOAD: "Recheck the assignment, then open its collection form. Review targets and inputs separately. Loading a job cannot start collection.",
    COMPARE: "Verify the assignment against the original run and compare a fresh return. Supply both digests when prompted.",
    CHECK_PAIR: "Check the saved comparison against both device snapshots. Use the digest of the comparison receipt.",
}
PRIOR = ("gap_prior", "Original snapshot")
PLAN = ("gap_plan", "Follow-up plan")
NEW = ("gap_new", "New snapshot")
RECEIPT = ("gap_receipt", "Plan receipt SHA-256")
OUT = ("out", "Save under")
ENTRIES = {
    DEMO: (OUT,),
    BUILD: (
        ("gap_input", "Original inventory"),
        PRIOR,
        ("gap_original", "Original SHA-256"),
        OUT,
    ),
    CHECK: (PLAN, PRIOR, RECEIPT),
    LOAD: (PLAN, PRIOR, RECEIPT),
    COMPARE: (PLAN, PRIOR, NEW, OUT),
    CHECK_PAIR: (
        ("gap_view", "Comparison folder"),
        PRIOR,
        NEW,
        ("gap_final", "Receipt SHA-256"),
    ),
}
DIGESTS = ("gap_final", "gap_receipt", "gap_original")
CLEARS = {
    "gap_prior": "gap_original",
    "gap_plan": "gap_receipt",
    "gap_view": "gap_final",
    "gap_new": "gap_current",
}


def entries(kind):
    fields = list(ENTRIES[kind])
    return [(None, "")] + fields + [(None, "")] * (4 - len(fields))


@dataclass(frozen=True, slots=True)
class Task:
    kind: str
    save: str = ""
    inventory: str = ""
    prior: str = ""
    pin: str = ""
    receipt: str = ""
    review: str = ""
    current: str = ""
    current_pin: str = ""
    assigned: str | None = None
    tables: tuple[str, ...] | None = None


def request(app):
    from tkinter import simpledialog

    def get(name):
        return app.values[name].get()

    kind = app.gap_kind.get()
    assigned = None
    if kind == BUILD and get("gap_input").lower().endswith(".site.json"):
        value = simpledialog.askstring(
            "Original job", "SHA-256 from the original site assignment", parent=app.root
        )
        if not value:
            return None
        assigned = value.lower().strip()
    receipt = get("gap_final" if kind == CHECK_PAIR else "gap_receipt")
    current_pin = ""
    if kind == COMPARE:
        receipt = simpledialog.askstring(
            "Check follow-up plan",
            "SHA-256 from the separately kept follow-up receipt",
            parent=app.root,
            initialvalue=receipt,
        )
        if not receipt:
            return None
        current_pin = simpledialog.askstring(
            "Check follow-up snapshot",
            "SHA-256 from the new device snapshot",
            parent=app.root,
            initialvalue=get("gap_current"),
        )
        if not current_pin:
            return None
    return Task(
        kind,
        get("out"),
        get("gap_input"),
        get("gap_prior"),
        get("gap_original").strip().lower(),
        receipt.strip().lower(),
        get("gap_view" if kind == CHECK_PAIR else "gap_plan"),
        get("gap_new"),
        current_pin.strip().lower(),
        assigned,
    )


def choose(parent, rows):
    import tkinter as tk
    from tkinter import simpledialog, ttk

    class Picker(simpledialog.Dialog):
        def body(self, host):
            self.result = None
            ttk.Label(
                host, text="Choose missing tables", font=("Segoe UI", 13, "bold")
            ).grid(row=0, column=0, sticky="w")
            ttk.Label(
                host,
                text="Select exact rows with Ctrl or Shift. The plan recalculates prerequisites for this selection. Held rows remain visible without a request.",
                wraplength=680,
            ).grid(row=1, column=0, sticky="w", pady=8)
            fields = ("device", "dataset", "earlier", "reason")
            tree = self.tree = ttk.Treeview(
                host,
                columns=fields,
                show="headings",
                selectmode="extended",
                height=min(9, max(3, len(rows))),
            )
            for title, key, width in zip(
                ("Device", "Table", "Previous result", "Review"),
                fields,
                (150, 170, 174, 191),
                strict=True,
            ):
                tree.column(key, width=width, minwidth=68)
                tree.heading(key, text=title)
            for index, row in enumerate(rows):
                comment = (
                    "Held · " + row["reasons"][0].replace("_", " ")
                    if row["role"] == "held"
                    else "Check prerequisites"
                )
                tree.insert(
                    "",
                    "end",
                    iid=str(index),
                    values=(
                        row["name"],
                        row["dataset"],
                        (row["prior_error"] or row["prior_status"]).replace("_", " "),
                        comment,
                    ),
                )
            tree.grid(row=2, column=0, sticky="nsew")
            scroll = ttk.Scrollbar(host, command=tree.yview)
            scroll.grid(row=2, column=1, sticky="ns")
            tree.configure(yscrollcommand=scroll.set)
            bar = ttk.Frame(host)
            bar.grid(row=3, column=0, sticky="ew", pady=8)
            ttk.Button(
                bar,
                text="Select all gaps",
                command=lambda: tree.selection_set(tree.get_children()),
            ).pack(side="left")
            ttk.Button(
                bar,
                text="Clear",
                command=lambda: tree.selection_remove(tree.selection()),
            ).pack(side="left", padx=7)
            self.message = tk.StringVar(host, "No tables selected.")
            ttk.Label(bar, textvariable=self.message).pack(side="left", padx=6)
            tree.bind(
                "<<TreeviewSelect>>",
                lambda event: self.message.set(
                    f"{len(tree.selection())} of {len(rows)} selected. No connections."
                ),
            )
            return tree

        def validate(self):
            if not self.tree.selection():
                self.message.set("Select one or more rows, or cancel.")
                return False
            return True

        def apply(self):
            self.result = tuple(
                rows[int(key)]["name"] + "/" + rows[int(key)]["dataset"]
                for key in self.tree.selection()
            )

        def buttonbox(self):
            bar = ttk.Frame(self)
            bar.pack(fill="x", padx=12, pady=9)
            ttk.Button(bar, text="Save review", command=self.ok).pack(side="right")
            ttk.Button(bar, text="Cancel", command=self.cancel).pack(
                side="right", padx=6
            )
            self.bind("<Escape>", self.cancel)

    return Picker(parent, title="Missing tables  |  RelayMap").result


def process(events, stop, task, output):
    def check():
        if stop.is_set():
            raise InterruptedError

    error = "Check the original snapshot, its independently retained digest and the selected inventory."
    try:
        check()
        options = {}
        kind = task.kind
        if kind == DEMO:
            error = "Cannot create the simulated example. Check the installed lab and local output directory."
            root = output(task.save)
            demo = gap_demo.run(root, stop=stop)
            result = demo["compared"]
            shown = root / "compared"
            options = {
                "gap_input": root / "inventory.json",
                "gap_prior": root / "baseline",
                "gap_original": result["prior_sha256"],
                "gap_plan": root / "plan",
                "gap_receipt": demo["plan"]["sha256"],
                "gap_new": root / "followup",
                "gap_current": result["current_sha256"],
                "gap_view": shown,
                "gap_final": result["sha256"],
            }
        elif kind in (BUILD, CREATE):
            if not task.prior or not task.inventory or not _sha(task.pin):
                raise ValueError
            if kind == BUILD:
                candidate = gap_plan.plan(
                    task.inventory,
                    task.prior,
                    expected=task.pin,
                    job_sha256=task.assigned,
                )
                rows = [
                    row
                    for row in candidate.document()["tables"]
                    if row["role"] != "support"
                ]
                if rows:
                    check()
                    events.put(("gap_pick", (task, rows)))
                    return
            elif not task.tables:
                raise ValueError
            check()
            shown = output(task.save)
            result = gap_review.prepare(
                task.inventory,
                task.prior,
                shown,
                expected=task.pin,
                job_sha256=task.assigned,
                tables=task.tables,
                stop=stop,
            )
            result = gap_review.verify(shown, task.prior, expected=result["sha256"])
            options = {
                "gap_plan": shown,
                "gap_receipt": result["sha256"],
                "gap_new": "",
                "gap_view": "",
                "gap_current": "",
                "gap_final": "",
            }
        elif kind in (CHECK, LOAD, CHECK_PAIR):
            error = "Cannot verify this review. Check the original snapshot, report folder and matching receipt digest."
            if (
                not task.review
                or not task.prior
                or kind == CHECK_PAIR
                and not task.current
            ):
                raise ValueError
            shown = Path(task.review)
            result = gap_review.verify(
                shown,
                task.prior,
                expected=task.receipt,
                current=task.current if kind == CHECK_PAIR else None,
            )
            if kind == LOAD:
                error = (
                    "No verified job is available. Inspect the plan for held tables."
                )
                if not result["job_sha256"]:
                    raise ValueError
                path = shown / gap_review.JOB
                job = site_jobs.read_job(path, expected=result["job_sha256"])
                check()
                events.put(("gap_ready", (path, job.method)))
                return
        elif kind == COMPARE:
            error = "Check the plan receipt, original snapshot, returned job and new snapshot digest."
            if not task.prior or not task.review or not task.current:
                raise ValueError
            shown = output(task.save)
            result = gap_review.compare(
                task.review,
                task.prior,
                task.current,
                shown,
                expected=task.receipt,
                current_sha256=task.current_pin,
                stop=stop,
            )
            result = gap_review.verify(
                shown, task.prior, expected=result["sha256"], current=task.current
            )
            options = {
                "gap_view": shown,
                "gap_final": result["sha256"],
                "gap_current": task.current_pin,
                "gap_receipt": task.receipt,
            }
        else:
            raise ValueError
        check()
        events.put(("gap_done", (shown, result, options, kind)))
    except InterruptedError:
        events.put(("error", "Stopped. No new collection authorized."))
    except (ValueError, TypeError, OSError, LookupError, ArithmeticError, RuntimeError):
        events.put(("error", error))


def event(app, kind, data):
    """Run only on the Tk main thread."""
    from . import desktop

    if app.stop.is_set():
        return app.finish("Stopped. No job loaded.")
    if kind == "gap_pick":
        task, rows = data
        tables = choose(app.root, rows)
        if not tables:
            return app.finish("Cancelled. No job saved.")
        app.status.configure(
            text="Rechecking the selected tables and their prerequisites…"
        )
        return app.launch(request=(NAME, replace(task, kind=CREATE, tables=tables)))
    if kind == "gap_ready":
        path, method = data
        mode = {"live": desktop.LIVE, "files": desktop.RAW, "toolkit": desktop.TOOLKIT}[
            method
        ]
        # Keep a previous recovery, seed selection or response folder out of this new assignment.
        if app.selections.get(mode) is not None or app.values["resume"].get():
            return app.finish(
                "Clear the previous refresh or recovery selection in "
                + mode
                + " before loading a fresh job."
            )
        app.values["inventory"].set(str(path))
        app.values[mode].set("")
        if mode == desktop.LIVE:
            app.values["ca"].set("")
        app.select(mode)
        return app.finish(
            "Verified job loaded. Select the matching inputs and review before running."
        )
    shown, info, changes, action = data
    for key, value in changes.items():
        app.values[key].set(str(value))
    totals = info["summary"]
    app.gauge.configure(value=1, maximum=1)
    try:
        opened = webbrowser.open_new_tab(
            (shown / "report.html").resolve(strict=True).as_uri()
        )
    except (OSError, RuntimeError, ValueError, webbrowser.Error):
        opened = False
    if action == DEMO:
        message = (
            "Two gaps accepted. The withheld example blocks both when discovery fails."
        )
    elif info["kind"] == "comparison":
        message = f"{totals['now_accepted']} of {totals['target_gaps']} gaps accepted · {totals['held']} held"
    elif info["job_sha256"]:
        message = f"{totals['planned_tables']} tables · {totals['held']} held · Use Load a verified job"
    else:
        message = "No job issued. Check the selection and held rows."
    return app.finish(
        message + ("\n" if opened else "\nOpen report.html in ") + shown.name
    )
