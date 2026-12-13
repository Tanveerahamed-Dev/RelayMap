"""Non-modal Tk activity view. Only the Tk thread touches widgets."""

from . import activity

INK = "#163346"
MUTED = "#476273"
GREEN = "#056c62"
PALE = "#eef4f5"
PANEL = "#ffffff"
REVIEW = frozenset(
    (
        "rejected",
        "parse_failed",
        "step_failed",
        "skipped",
        "withheld",
        "receipt_issue",
        "setup_failed",
        "session_issue",
        "aborted",
        "stopped",
        "interrupted",
        "not_started",
        "partial",
        "failed",
        "unobserved",
    )
)
NAMES = {
    "devices": "Devices",
    "meraki": "Meraki Dashboard",
    "sdwan_manager": "SD-WAN Manager",
    "catalyst_center": "Catalyst Center",
    "apic": "Cisco APIC",
}
STAGES = {
    "begin": "Started",
    "waiting": "Waiting for evidence",
    "queued": "Queued",
    "unreached": "No matching evidence",
    "copying": "Copying prior evidence",
    "starting": "Starting",
    "opening": "Opening SSH",
    "setup_pending": "Session setup pending",
    "setup_complete": "Setup confirmed",
    "setup_failed": "Setup failed",
    "session_issue": "Session issue",
    "command_pending": "Command pending",
    "request_pending": "Request pending",
    "reading": "Reading local input",
    "processing": "Processing response",
    "parsed": "Parsed",
    "withheld": "Withheld",
    "rejected": "Command rejected",
    "parse_failed": "Parser refused",
    "step_failed": "Step failed",
    "skipped": "Skipped",
    "closing": "Saving device journal",
    "complete": "Complete",
    "partial": "Partial",
    "failed": "Failed",
    "unobserved": "No eligible evidence",
    "retained": "Retained",
    "continued": "Copied from recovery",
    "receipt": "Receipt saved",
    "receipt_issue": "Receipt with issue",
    "finished": "Receipts closed",
    "sealed": "Snapshot sealed",
    "stopped": "Stopped",
    "aborted": "Aborted",
    "interrupted": "Interrupted",
    "not_started": "No new session",
}
CURRENT = "Current positions"
ACTIVE = "Active now"
ISSUES = "Review events"
RECENT = "Recent events"
VIEWS = (CURRENT, ACTIVE, ISSUES, RECENT)
SIZE = 100


def duration(ms):
    seconds = ms // 1000
    return f"{seconds // 60:02d}:{seconds % 60:02d}.{ms % 1000 // 100}"


def title(row):
    if not row.position:
        return f"Run {row.run}"
    return (
        f"Device {row.position}" if row.provider == "devices" else NAMES[row.provider]
    )


def status(frame):
    if frame.degraded:
        return "Activity unavailable · Collection is independent"
    if frame.phase != "collecting":
        return None
    if frame.provider == "devices":
        running = [
            row
            for row in frame.rows
            if row.stage not in activity.FINAL
            and row.stage not in ("waiting", "queued", "unreached")
        ]
        if not running:
            return None
        item = min(running, key=lambda r: r.elapsed_ms)
        noun = "position" if len(running) == 1 else "positions"
        return f"{len(running)} active {noun} · {title(item)}\n{STAGES[item.stage]} · {duration(frame.elapsed_ms - item.elapsed_ms)}"
    if frame.rows:
        item = frame.rows[0]
        return f"{item.processed} receipts · {item.stored} stored\n{STAGES[item.stage]} · {duration(frame.elapsed_ms - item.elapsed_ms)}"
    return None


def view_rows(frame, mode, query):
    latest = mode in (CURRENT, ACTIVE)
    source = frame.rows if latest else reversed(frame.recent)
    query = query.strip().casefold()
    selected = []
    for entry in source:
        if mode == ACTIVE and entry.stage in activity.FINAL | {
            "waiting",
            "queued",
            "unreached",
        }:
            continue
        if (
            mode == ISSUES
            and entry.stage not in REVIEW
            and entry.delivery != "uncertain"
        ):
            continue
        if query:
            detail = " ".join(
                (
                    title(entry),
                    entry.platform,
                    entry.transport,
                    entry.operation or "",
                    STAGES[entry.stage],
                    entry.delivery or "",
                    f"run {entry.run}",
                )
            )
            if query.isdigit():
                if (
                    len(query) > 6
                    or not query.isascii()
                    or entry.position != int(query)
                ):
                    continue
            elif query not in detail.casefold():
                continue
        selected.append(entry)
    return selected


class Window:
    """Render at most one page per refresh. Pausing holds the view only."""

    def __init__(self, root, board):
        import tkinter as tk
        from tkinter import ttk

        self.board = board
        self.view = None
        self.page = 0
        self.paused = False
        self.pending = None
        self.by_id = {}
        self.last_key = None
        w = self.window = tk.Toplevel(root)
        w.title("RelayMap · Collection activity")
        w.configure(bg=PALE)
        w.geometry(
            f"{min(1160, w.winfo_screenwidth() - 60)}x{min(710, w.winfo_screenheight() - 100)}"
        )
        w.minsize(745, 465)
        w.columnconfigure(0, weight=1)
        w.rowconfigure(3, weight=1)
        w.protocol("WM_DELETE_WINDOW", self.close)
        w.bind("<Escape>", lambda _: self.close())
        bar = tk.Frame(w, bg=INK, padx=19, pady=13)
        bar.grid(row=0, column=0, sticky="ew")
        self.heading = tk.Label(
            bar,
            text="Collection activity",
            bg=INK,
            fg=PANEL,
            font=("Segoe UI", 15, "bold"),
        )
        self.heading.pack(side="left")
        self.pause = ttk.Button(bar, text="Pause view", command=self.toggle)
        self.pause.pack(side="right")
        self.export = ttk.Button(bar, text="Save HTML…", command=self.save)
        self.export.pack(side="right", padx=(0, 8))
        self.clock = tk.Label(bar, bg=INK, fg="#a7e2cf", font=("Consolas", 12))
        self.clock.pack(side="right", padx=18)
        stats = tk.Frame(w, bg=PANEL, padx=17, pady=8)
        stats.grid(row=1, column=0, sticky="ew")
        self.stats = []
        for index in range(6):
            stats.columnconfigure(index, weight=1, uniform="measure")
            label = tk.Label(
                stats, fg=MUTED, bg=PANEL, anchor="w", font=("Segoe UI", 9)
            )
            label.grid(row=0, column=index, sticky="ew")
            val = tk.Label(
                stats, fg=INK, bg=PANEL, anchor="w", font=("Segoe UI", 15, "bold")
            )
            val.grid(row=1, column=index, sticky="ew")
            self.stats.append((label, val))
        tools = tk.Frame(w, bg=PALE)
        tools.grid(row=2, column=0, sticky="ew", padx=16, pady=11)
        tools.columnconfigure(3, weight=1)
        self.mode = tk.StringVar(w, CURRENT)
        self.choice = ttk.Combobox(
            tools, textvariable=self.mode, values=VIEWS, width=20, state="readonly"
        )
        self.choice.grid(row=0, column=0)
        self.choice.bind("<<ComboboxSelected>>", self.changed)
        tk.Label(tools, text="Filter", bg=PALE, fg=MUTED).grid(
            row=0, column=1, padx=(16, 6)
        )
        self.query = tk.StringVar(w)
        self.search = ttk.Entry(tools, textvariable=self.query, width=18)
        self.search.grid(row=0, column=2, sticky="ew")
        self.query.trace_add("write", self.changed)
        self.found = tk.Label(tools, bg=PALE, fg=MUTED, anchor="e")
        self.found.grid(row=0, column=3, sticky="ew", padx=10)
        self.prev = ttk.Button(
            tools, text="Previous", width=9, command=lambda: self.turn(-1)
        )
        self.prev.grid(row=0, column=4)
        self.next = ttk.Button(
            tools, text="Next", width=8, command=lambda: self.turn(1)
        )
        self.next.grid(row=0, column=5, padx=(5, 0))

        area = tk.Frame(w, bg=PANEL)
        area.grid(row=3, column=0, sticky="nsew", padx=16)
        area.columnconfigure(0, weight=1)
        area.rowconfigure(0, weight=1)
        columns = [
            ("run", "Run", 48),
            ("who", "Position", 110),
            ("time", "At", 85),
            ("round", "Round", 61),
            ("kind", "Source", 116),
            ("work", "Operation", 150),
            ("stage", "Stage", 166),
            ("counts", "Processed", 94),
            ("delivery", "Delivery", 90),
        ]
        style = ttk.Style(w)
        style.configure(
            "Activity.Treeview",
            font=("Segoe UI", 9),
            rowheight=26,
            background=PANEL,
            fieldbackground=PANEL,
            foreground=INK,
        )
        self.tree = ttk.Treeview(
            area,
            show="headings",
            columns=[c for c, _, _ in columns],
            height=7,
            selectmode="browse",
            style="Activity.Treeview",
        )
        for key, label, width in columns:
            self.tree.heading(key, text=label, anchor="w")
            self.tree.column(
                key,
                width=width,
                minwidth=width,
                anchor="w",
                stretch=key in ("who", "work", "stage"),
            )
        self.tree.tag_configure("even", background="#f4f8fa")
        self.tree.tag_configure("review", background="#fff2dc", foreground="#81441c")
        self.tree.tag_configure("pending", background="#e0f1ed", foreground="#104c49")
        self.tree.grid(row=0, column=0, sticky="nsew")
        y = ttk.Scrollbar(area, command=self.tree.yview)
        x = ttk.Scrollbar(area, command=self.tree.xview, orient="horizontal")
        y.grid(row=0, column=1, sticky="ns")
        x.grid(row=1, column=0, sticky="ew")
        self.tree.configure(yscrollcommand=y.set, xscrollcommand=x.set)
        self.tree.bind("<<TreeviewSelect>>", self.describe)
        self.detail = tk.Label(
            w, justify="left", fg=INK, bg=PALE, anchor="w", font=("Segoe UI", 10)
        )
        self.detail.grid(row=4, column=0, sticky="ew", padx=17, pady=(8, 4))
        self.note = tk.Label(
            w, justify="left", fg=MUTED, bg=PALE, anchor="w", font=("Segoe UI", 9)
        )
        self.note.grid(row=5, column=0, sticky="ew", padx=17, pady=(0, 12))

        def resize(event):
            if event.widget == w:
                for label in (self.note, self.detail):
                    label.configure(wraplength=max(360, event.width - 48))

        w.bind("<Configure>", resize)
        self.tick()

    def use(self, board):
        if self.board is board:
            return
        self.board = board
        self.view = None
        self.paused = False
        self.last_key = None
        self.pause.configure(text="Pause view")
        self.mode.set(CURRENT)
        self.query.set("")
        self.draw()

    def save(self):
        from tkinter import filedialog, messagebox

        from . import activity_report

        visible = self.view
        if visible is None or not visible.recent:
            return
        path = filedialog.asksaveasfilename(
            parent=self.window,
            defaultextension=".html",
            title="Save displayed activity privately",
            filetypes=[("HTML report", "*.html")],
            initialfile="relaymap-activity.html",
            confirmoverwrite=False,
        )
        if not path:
            return
        try:
            digest = activity_report.save(visible, path)
        except (OSError, ValueError, MemoryError):
            messagebox.showerror(
                "Activity report",
                "Use a new .html file in an existing local folder. Collection is independent of this export.",
                parent=self.window,
            )
            return
        messagebox.showinfo(
            "Activity saved",
            f"Exported through event {visible.sequence}. Keep the file private.\nSHA-256\n{digest}",
            parent=self.window,
        )

    def toggle(self):
        self.paused = not self.paused
        self.pause.configure(text="Resume view" if self.paused else "Pause view")
        self.draw()

    def turn(self, delta):
        self.page = max(0, self.page + delta)
        self.draw()

    def changed(self, *_):
        self.page = 0
        self.draw()

    def tick(self):
        self.pending = None
        if not self.paused:
            self.draw()
        self.pending = self.window.after(400, self.tick)

    def close(self):
        if self.pending:
            self.window.after_cancel(self.pending)
        self.pending = None
        self.window.destroy()

    def draw(self):
        if self.view is None or not self.paused:
            self.view = self.board.frame()
        view = self.view
        group = NAMES.get(view.provider, "Collection activity")
        if view.degraded:
            state = "Display unavailable"
        elif self.paused:
            state = "View paused"
        elif view.phase == "idle":
            state = "Waiting to start"
        elif view.phase == "collecting":
            state = "Collecting"
        else:
            state = STAGES[view.phase]
        self.heading.configure(text=f"{group}   ·   {state}")
        self.export.configure(state="normal" if view.recent else "disabled")
        self.clock.configure(text=f"Run {view.run}    {duration(view.elapsed_ms)}")
        mode = self.mode.get()
        key = (
            id(self.board),
            view.sequence,
            view.phase,
            mode,
            self.query.get(),
            self.page,
            self.paused,
            view.degraded,
        )
        if key == self.last_key:
            return
        self.last_key = key
        counts = view.totals()
        if view.provider == "devices":
            values = (
                ("Final records", f"{counts['finished']} / {counts['total']}"),
                ("Previous", counts["previous"]),
                ("Parsed", counts["accepted"]),
                ("Failed steps", counts["failed"]),
                ("Skipped steps", counts["skipped"]),
                ("Uncertain", counts["uncertain"]),
            )
        else:
            values = (
                ("Receipts", counts["processed"]),
                ("Stored replies", counts["stored"]),
                ("Clean receipts", counts["accepted"]),
                ("Receipt issues", counts["failed"]),
                ("Pending", counts["pending"]),
                ("Uncertain", counts["uncertain"]),
            )
        for (label, val), (name, value) in zip(self.stats, values, strict=True):
            label.configure(text=name)
            val.configure(text=str(value))
        rows = view_rows(view, mode, self.query.get())
        self.page = min(self.page, max(0, len(rows) - 1) // SIZE)
        start = self.page * SIZE
        shown = rows[start : start + SIZE]
        self.prev.configure(state="normal" if start else "disabled")
        self.next.configure(state="normal" if start + SIZE < len(rows) else "disabled")
        self.found.configure(
            text=f"{start + 1}–{start + len(shown)} of {len(rows)}"
            if shown
            else "No matches"
        )
        keyed = {}
        for row in shown:
            slot = row.position if mode in (CURRENT, ACTIVE) else row.sequence
            keyed[f"{mode}-{row.run}-{slot}"] = row
        prior = self.tree.selection()
        obsolete = [k for k in self.by_id if k not in keyed]
        if obsolete:
            self.tree.delete(*obsolete)
        for n, (iid, row) in enumerate(keyed.items()):
            reviewed = row.stage in REVIEW or row.delivery == "uncertain"
            tag = (
                "review"
                if reviewed
                else "pending"
                if row.stage in activity.PENDING
                else ("even" if n % 2 == 0 else "")
            )
            progress = (
                (
                    f"{row.processed}/{row.planned}"
                    if row.planned is not None
                    else str(row.processed)
                )
                if row.position
                else "—"
            )
            if row.stage in ("retained", "continued"):
                progress = "Previous"
            label = row.operation or "—"
            if row.slot:
                label = f"{row.slot} · {label}"
            values = (
                row.run,
                title(row),
                duration(row.elapsed_ms),
                row.depth + 1 if row.depth is not None else "—",
                row.transport or "—",
                label,
                STAGES[row.stage],
                progress,
                (row.delivery or "—").replace("_", " "),
            )
            if iid in self.by_id:
                self.tree.item(iid, values=values, tags=(tag,))
                self.tree.move(iid, "", n)
            else:
                self.tree.insert("", n, iid=iid, values=values, tags=(tag,))
        self.by_id = keyed
        if shown and (not prior or prior[0] not in keyed):
            self.tree.selection_set(next(iter(keyed)))
        self.describe()
        info = "Totals cover the current run. Previous work is separate. A seal still needs verification."
        if view.provider and view.provider != "devices":
            info = "Receipt totals cover the current run. Check the verified snapshot for coverage and topology findings."
        if self.paused:
            info = "The display is paused. This does not pause a collection."
        if mode in (ISSUES, RECENT):
            info += f" Showing the last {len(view.recent):,} stage updates."
            if view.discarded:
                info += f" {view.discarded:,} older updates omitted."
        if view.degraded:
            info = "Display updates stopped. Check the snapshot or recovery records for collection status."
        self.note.configure(text=info)

    def describe(self, *_):
        if not self.view:
            return
        selected = self.tree.selection()
        row = self.by_id.get(selected[0]) if selected else None
        if not row:
            text = "No matching positions. Try Current positions or clear the filter."
        elif row.stage in ("retained", "continued"):
            text = "Previous evidence. This position did not start a new session."
        elif not row.position:
            text = f"Run {row.run} · {NAMES[row.provider]} · {STAGES[row.stage]}"
        else:
            step = f"Step {row.slot} · " if row.slot else ""
            identity = row.platform if row.platform else NAMES[row.provider]
            text = f"{identity}   ·   {step}{row.operation or STAGES[row.stage]}   ·   {row.stored} stored   ·   {row.accepted} accepted   ·   {row.failed} failed   ·   {row.skipped} skipped"
            if row.stage in activity.PENDING:
                text += "   ·   Delivery unconfirmed"
            elif row.uncertain:
                text += f"   ·   {row.uncertain} uncertain"
        self.detail.configure(text=text)
