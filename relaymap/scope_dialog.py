"""Local filter editor. No connection settings or credentials are requested."""

from pathlib import Path

from . import collection_scope
from .editor import read_inventory
from .inventory import read_json


def _items(raw):
    return [v.strip() for v in raw.split(",")] if raw.strip() else []


class Draft:
    def __init__(self, path):
        self.source = Path(path)
        source = read_inventory(self.source)
        if isinstance(source, collection_scope.Selection):
            raise TypeError(
                "Choose the original inventory to create a different scope."
            )
        self.devices = tuple(source)
        self.names = [d.name for d in self.devices]
        self.tasks = sorted(
            {key for d in self.devices for _, key in collection_scope.selections(d)}
        )
        self.allow = ""
        self.deny = ""
        self.rules = []

    def load(self, filters):
        selection = collection_scope.prepare(self.devices, filters)
        policy = selection.receipt()["filters"]
        self.allow = ", ".join(policy.get("include", []))
        self.deny = ", ".join(policy.get("exclude", []))
        self.rules = policy.get("rules", [])
        return selection

    def policy(self):
        data = {}
        if _items(self.allow):
            data["include"] = _items(self.allow)
        if _items(self.deny):
            data["exclude"] = _items(self.deny)
        if self.rules:
            data["rules"] = self.rules
        return data

    def review(self):
        return collection_scope.prepare(self.devices, self.policy())

    def add(self, label, targets, tasks, whole):
        if not targets:
            raise ValueError("Select devices or choose All devices.")
        if not whole and not tasks:
            raise ValueError("Select datasets or choose Exclude these devices.")
        addition = {"name": label.strip(), "devices": list(targets)}
        if whole:
            addition["omit_device"] = True
        else:
            addition["omit"] = list(tasks)
        selection = collection_scope.prepare(
            self.devices, {**self.policy(), "rules": [*self.rules, addition]}
        )
        self.rules.append(addition)
        return selection

    def save(self, path, reviewed):
        if self.review() != reviewed:
            raise ValueError("Review the changed filters before saving.")
        current = read_inventory(self.source)
        if (
            isinstance(current, collection_scope.Selection)
            or tuple(current) != self.devices
        ):
            raise ValueError(
                "Inventory changed. Reopen the editor with the current inventory."
            )
        return collection_scope.save(reviewed, path)


def describe(rule):
    conditions = []
    for field in ("devices", "networks", "platforms", "accounts"):
        if field in rule:
            conditions.append(field + " " + ", ".join(rule[field]))
    action = (
        "Exclude device"
        if rule.get("omit_device")
        else "Omit " + ", ".join(rule["omit"])
    )
    return (
        rule["name"]
        + "   ·   "
        + action
        + "   ·   "
        + (" / ".join(conditions) or "All devices")
    )


def choose(owner, source):
    import tkinter as tk
    from tkinter import filedialog, ttk

    draft = Draft(source)
    win = tk.Toplevel(owner)
    win.title("Collection scope  |  RelayMap")
    win.transient(owner)
    win.minsize(750, 520)
    win.columnconfigure(0, weight=1)
    win.rowconfigure(1, weight=1)
    title = ttk.Frame(win, padding=(18, 12, 18, 6))
    title.grid(row=0, sticky="ew")
    ttk.Label(title, text="Filter the inventory", font=("Segoe UI", 15, "bold")).pack(
        side="left"
    )
    ttk.Label(title, text=f"{len(draft.devices)} listed devices  ·  Offline").pack(
        side="right"
    )
    tabs = ttk.Notebook(win)
    tabs.grid(row=1, sticky="nsew", padx=16, pady=6)
    edit = ttk.Frame(tabs, padding=14)
    audit = ttk.Frame(tabs, padding=14)
    tabs.add(edit, text="  Filters  ")
    tabs.add(audit, text="  Review  ")
    edit.columnconfigure(1, weight=1)
    edit.columnconfigure(2, weight=1)
    edit.rowconfigure(5, weight=1)
    edit.rowconfigure(9, weight=1)
    allow = tk.StringVar(win)
    deny = tk.StringVar(win)
    label = tk.StringVar(win, "Rule 1")
    whole = tk.BooleanVar(win, False)
    message = tk.StringVar(
        win, "Start with an IP filter or add a rule. Review the result before saving."
    )
    result = None
    reviewed = None

    def invalidate(*_):
        nonlocal reviewed
        reviewed = None
        store.configure(state="disabled")
        tabs.tab(audit, state="disabled")
        message.set("Review the current filters before saving.")

    for row, (name, value) in enumerate(
        (("Include addresses", allow), ("Exclude addresses", deny))
    ):
        ttk.Label(edit, text=name).grid(
            row=row, column=0, sticky="w", padx=(0, 12), pady=3
        )
        ttk.Entry(edit, textvariable=value).grid(
            row=row, column=1, columnspan=2, sticky="ew"
        )
    ttk.Label(
        edit,
        text="Optional comma-separated IPs or CIDRs. Empty include keeps every listed address. Exclusions win.",
        wraplength=690,
    ).grid(row=2, columnspan=3, sticky="w", pady=(1, 8))
    ttk.Label(edit, text="Rule name").grid(row=3, column=0, sticky="w")
    ttk.Entry(edit, textvariable=label).grid(row=3, column=1, sticky="ew")
    check = ttk.Checkbutton(edit, text="Exclude these devices", variable=whole)
    check.grid(row=3, column=2, padx=12, sticky="w")
    ttk.Label(edit, text="Devices").grid(row=4, column=0, sticky="w", pady=(8, 2))
    ttk.Label(edit, text="Datasets to omit").grid(
        row=4, column=2, sticky="w", pady=(8, 2)
    )

    def listbox(start, span):
        holder = ttk.Frame(edit)
        holder.grid(
            row=5,
            column=start,
            columnspan=span,
            sticky="nsew",
            padx=(0, 10) if start == 0 else 0,
        )
        holder.columnconfigure(0, weight=1)
        holder.rowconfigure(0, weight=1)
        area = tk.Listbox(
            holder,
            height=6,
            selectmode="multiple",
            exportselection=False,
            selectbackground="#c0ebe1",
            selectforeground="#113c42",
            activestyle="none",
        )
        bar = ttk.Scrollbar(holder, command=area.yview)
        area.configure(yscrollcommand=bar.set)
        area.grid(row=0, column=0, sticky="nsew")
        bar.grid(row=0, column=1, sticky="ns")
        return area

    targets = listbox(0, 2)
    datasets = listbox(2, 1)
    for item in draft.devices:
        targets.insert(
            "end", item.name + "   ·   " + item.host + "   ·   " + item.platform
        )
    for item in draft.tasks:
        datasets.insert("end", item)
    check.configure(
        command=lambda: datasets.configure(
            state="disabled" if whole.get() else "normal"
        )
    )
    ttk.Button(
        edit, text="All devices", command=lambda: targets.selection_set(0, "end")
    ).grid(row=6, column=0, sticky="w", pady=6)
    ttk.Button(
        edit, text="Clear devices", command=lambda: targets.selection_clear(0, "end")
    ).grid(row=6, column=1, sticky="w")
    ttk.Label(edit, text="Applied rules").grid(row=8, column=0, sticky="w", pady=(6, 0))
    rule_area = ttk.Frame(edit)
    rule_area.grid(row=9, column=0, columnspan=3, sticky="nsew")
    rule_area.rowconfigure(0, weight=1)
    rule_area.columnconfigure(0, weight=1)
    rules = tk.Listbox(rule_area, height=3, exportselection=False)
    rules.grid(row=0, column=0, sticky="nsew")
    vertical = ttk.Scrollbar(rule_area, command=rules.yview)
    horizontal = ttk.Scrollbar(rule_area, orient="horizontal", command=rules.xview)
    rules.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
    vertical.grid(row=0, column=1, sticky="ns")
    horizontal.grid(row=1, column=0, sticky="ew")

    audit.rowconfigure(1, weight=1)
    audit.columnconfigure(0, weight=1)
    head = ttk.Label(audit, font=("Segoe UI", 11, "bold"))
    head.grid(sticky="w", pady=(0, 7))
    columns = ("device", "host", "state", "before", "after", "rules")
    grid = ttk.Treeview(
        audit, columns=columns, show="headings", height=8, selectmode="browse"
    )
    for col, title_text, size in zip(
        columns,
        ("Device", "Address", "Selection", "Before", "After", "Rule matches"),
        (130, 140, 95, 60, 60, 180),
        strict=True,
    ):
        grid.heading(col, text=title_text, anchor="w")
        grid.column(col, width=size, minwidth=48, anchor="w")
    scroll = ttk.Scrollbar(audit, command=grid.yview)
    grid.configure(yscrollcommand=scroll.set)
    grid.grid(row=1, column=0, sticky="nsew")
    scroll.grid(row=1, column=1, sticky="ns")
    body = tk.Text(
        audit, height=9, width=68, wrap="word", font=("Consolas", 10), state="disabled"
    )
    body.grid(row=2, column=0, sticky="ew", pady=(10, 0))
    text_scroll = ttk.Scrollbar(audit, command=body.yview)
    body.configure(yscrollcommand=text_scroll.set)
    text_scroll.grid(row=2, column=1, sticky="ns", pady=(10, 0))
    metrics = {}
    active = {}

    def show_detail(*_):
        if reviewed is None or not grid.selection():
            return
        item = metrics[grid.selection()[0]]
        lines = [
            item["device"] + "  ·  " + item["platform"] + "  ·  " + item["account"]
        ]
        if item["reasons"]:
            lines.append("Excluded  ·  " + ", ".join(item["reasons"]))
        for omitted in item["omitted"]:
            lines.append(
                "Omit  "
                + omitted["profile"]
                + "/"
                + omitted["dataset"]
                + "  ·  "
                + omitted["reason"]
                + ("  ·  " + ", ".join(omitted["rules"]) if omitted["rules"] else "")
            )
            for profile, literal in omitted["commands"].items():
                lines.append("      " + profile + "  ·  " + literal)
        device = active.get(item["device"])
        if device:
            detail = device.preview()
            if "session_setup" in detail:
                lines.append("Setup  " + detail["session_setup"])
            for key, literal in detail["commands"].items():
                lines.append("Keep  " + key + "  ·  " + literal)
            for platform, commands in detail.get("after_identification", {}).items():
                for key, literal in commands.items():
                    lines.append("If " + platform + "  " + key + "  ·  " + literal)
        body.configure(state="normal")
        body.delete("1.0", "end")
        body.insert("1.0", "\n".join(lines))
        body.configure(state="disabled")

    grid.bind("<<TreeviewSelect>>", show_detail)

    def update_rules():
        rules.delete(0, "end")
        for item in draft.rules:
            rules.insert("end", describe(item))
        n = 1
        names = {rule["name"].casefold() for rule in draft.rules}
        while f"rule {n}" in names:
            n += 1
        label.set(f"Rule {n}")
        whole.set(False)
        datasets.configure(state="normal")
        targets.selection_clear(0, "end")
        datasets.selection_clear(0, "end")
        invalidate()

    def update_addresses():
        draft.allow = allow.get()
        draft.deny = deny.get()

    def add():
        update_addresses()
        try:
            draft.add(
                label.get(),
                [draft.names[i] for i in targets.curselection()],
                [draft.tasks[i] for i in datasets.curselection()],
                whole.get(),
            )
        except ValueError as exc:
            message.set(str(exc))
            return
        update_rules()
        message.set("Rule added. Only rules listed below will apply.")

    def remove():
        if rules.curselection():
            del draft.rules[rules.curselection()[0]]
            update_rules()
        else:
            message.set("Choose an applied rule to remove.")

    def load():
        path = filedialog.askopenfilename(parent=win, title="Load collection filters")
        if not path:
            return
        try:
            draft.load(read_json(Path(path)))
        except (ValueError, OSError, TypeError):
            message.set("Check the filter file and the original inventory names.")
            return
        allow.set(draft.allow)
        deny.set(draft.deny)
        update_rules()
        tabs.select(edit)
        message.set("Filter file loaded. Review each device before saving.")

    def review():
        nonlocal reviewed
        if targets.curselection() or datasets.curselection() or whole.get():
            message.set(
                "Add the pending rule or clear its selections before reviewing."
            )
            return
        update_addresses()
        try:
            reviewed = draft.review()
        except ValueError as exc:
            invalidate()
            message.set(str(exc))
            return
        report = reviewed.review()
        metrics.clear()
        active.clear()
        active.update((d.name, d) for d in reviewed)
        grid.delete(*grid.get_children())
        for i, item in enumerate(report["entries"]):
            metrics[str(i)] = item
            grid.insert(
                "",
                "end",
                iid=str(i),
                values=(
                    item["device"],
                    item["host"],
                    item["state"],
                    item["before"],
                    item["after"],
                    ", ".join(item["matched"]),
                ),
            )
        grid.selection_set("0")
        show_detail()
        head.configure(
            text=f"{report['active_devices']} active  ·  {report['excluded_devices']} excluded  ·  "
            f"{report['removed_selections']} selections removed"
        )
        tabs.tab(audit, state="normal")
        tabs.select(audit)
        store.configure(state="normal")
        message.set("The saved file includes the original inventory. Keep it private.")

    def write():
        nonlocal result
        if reviewed is None:
            return
        if (
            tabs.select() != str(audit)
            or targets.curselection()
            or datasets.curselection()
            or whole.get()
        ):
            message.set("Review the current selection before saving.")
            return
        path = filedialog.asksaveasfilename(
            parent=win,
            title="Create a new filtered inventory",
            defaultextension=".json",
        )
        if not path:
            return
        try:
            draft.save(Path(path), reviewed)
        except (OSError, ValueError, TypeError) as exc:
            message.set(
                str(exc)
                if isinstance(exc, ValueError)
                else "Choose a new local JSON file."
            )
            return
        result = Path(path)
        win.destroy()

    ttk.Button(edit, text="Add rule", command=add).grid(row=6, column=2, sticky="e")
    ttk.Button(edit, text="Remove rule", command=remove).grid(
        row=8, column=2, sticky="e", pady=4
    )
    bottom = ttk.Frame(win, padding=(18, 6, 18, 13))
    bottom.grid(row=2, sticky="ew")
    bottom.columnconfigure(0, weight=1)
    ttk.Label(bottom, textvariable=message, wraplength=350).grid(
        row=0, column=0, sticky="w"
    )
    ttk.Button(bottom, text="Load filters…", command=load).grid(row=0, column=1, padx=4)
    ttk.Button(bottom, text="Review scope", command=review).grid(
        row=0, column=2, padx=4
    )
    store = ttk.Button(bottom, text="Save new scope…", command=write, state="disabled")
    store.grid(row=0, column=3, padx=4)
    for field in (allow, deny):
        field.trace_add("write", invalidate)
    tabs.tab(audit, state="disabled")
    win.bind("<Escape>", lambda _: win.destroy())
    win.grab_set()
    owner.wait_window(win)
    return result
