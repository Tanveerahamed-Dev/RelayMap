"""Local route-limit editor. No files, tokens or device discovery are needed."""

import re

from . import route_limits
from .scopes import name_of

LABELS = {
    route_limits.IOS: "Networks plus subnets",
    route_limits.NX: "Best and backup paths",
    route_limits.XR: "Routes plus backups",
}


def editable(profile, keys):
    return [
        key
        for key in dict.fromkeys(keys)
        if profile in LABELS
        and (key == "routes" or profile != route_limits.XR and name_of(key))
    ]


def limits(values):
    result = {}
    for target, entry in values.items():
        fields = {}
        for key, raw in entry.items():
            value = raw.strip()
            if value:
                if (
                    key not in ("total", "bgp")
                    or not re.fullmatch("[0-9]{1,16}", value)
                    or int(value) > route_limits.MAX_COUNT
                ):
                    raise ValueError(
                        "Enter a nonnegative integer or leave a limit blank."
                    )
                fields[key] = int(value)
        if fields:
            result[target] = fields
    return result


def choose(owner, profile, keys, previous):
    import tkinter as tk
    from tkinter import ttk

    allowed = editable(profile, keys)
    options = list(dict.fromkeys([*allowed, *previous]))
    if not options:
        raise ValueError(
            "Select routes on IOS, NX-OS or IOS XR, or a route VRF on IOS or NX-OS."
        )
    draft = {
        target: {
            name: str(previous.get(target, {}).get(name, ""))
            for name in ("total", "bgp")
        }
        for target in options
    }
    answer = None
    win = tk.Toplevel(owner)
    win.title("RelayMap  |  Route limits")
    win.transient(owner)
    frame = ttk.Frame(win, padding=18)
    frame.grid(sticky="nsew")
    win.columnconfigure(0, weight=1)
    win.rowconfigure(0, weight=1)
    frame.columnconfigure(1, weight=1)
    frame.rowconfigure(2, weight=1)
    ttk.Label(frame, text="Route limits", font=("Segoe UI", 15, "bold")).grid(
        row=0, columnspan=2, sticky="w"
    )
    description = LABELS.get(profile, "Unsupported profile")
    ttk.Label(
        frame,
        text=description
        + "  ·  Set one or both limits per table. Each limited table needs a summary first. "
        "Missing evidence or an exceeded limit skips the full table. Blank values leave it unrestricted.",
        wraplength=500,
        justify="left",
    ).grid(row=1, columnspan=2, sticky="w", pady=(4, 12))
    holder = ttk.Frame(frame)
    holder.grid(row=2, columnspan=2, sticky="nsew")
    holder.columnconfigure(0, weight=1)
    holder.rowconfigure(0, weight=1)
    tree = ttk.Treeview(
        holder,
        columns=("request", "total", "bgp"),
        height=min(8, len(options)),
        show="headings",
        selectmode="browse",
    )
    for key, title, width in (
        ("request", "Table", 240),
        ("total", "Total limit", 125),
        ("bgp", "BGP limit", 125),
    ):
        tree.heading(key, text=title, anchor="w")
        tree.column(key, width=width, anchor="w")
    scroll = ttk.Scrollbar(holder, command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    tree.grid(row=0, column=0, sticky="nsew")
    scroll.grid(row=0, column=1, sticky="ns")
    active = None
    fields = {}
    hint = tk.StringVar(win)
    for i, (key, text) in enumerate(
        (("total", "Maximum total"), ("bgp", "Maximum BGP")), 3
    ):
        variable = fields[key] = tk.StringVar(win)
        ttk.Label(frame, text=text).grid(
            row=i, column=0, sticky="w", pady=5, padx=(0, 15)
        )
        ttk.Entry(frame, textvariable=variable).grid(
            row=i, column=1, sticky="ew", pady=5
        )
    ttk.Label(frame, textvariable=hint, justify="left", wraplength=500).grid(
        row=5, columnspan=2, sticky="w", pady=8
    )

    def display(target):
        entry = draft[target]
        columns = (
            target if target in allowed else target + " (removed)",
            entry["total"] or "—",
            entry["bgp"] or "—",
        )
        if tree.exists(target):
            tree.item(target, values=columns)
        else:
            tree.insert("", "end", iid=target, values=columns)

    def change(*_):
        if active is None:
            return
        draft[active] = {name: field.get() for name, field in fields.items()}
        display(active)
        try:
            settings = limits(draft)
            if set(settings) - set(allowed):
                raise ValueError(
                    "Clear the limits on removed or unsupported tables before applying."
                )
            if len(settings) > 33:
                raise ValueError(
                    "Limit the ordinary table and at most 32 named tables."
                )
            hint.set(
                f"{len(settings)} limited tables. Zero is a limit. Equality is accepted."
            )
        except ValueError as exc:
            hint.set(str(exc))

    def select(_event=None):
        nonlocal active
        if not tree.selection():
            return
        target = tree.selection()[0]
        active = None
        for k, var in fields.items():
            var.set(draft[target][k])
        active = target
        change()

    def done():
        nonlocal answer
        try:
            settings = limits(draft)
            if set(settings) - set(allowed):
                raise ValueError("Clear the limits for removed tables.")
            normalized = [
                k for k in keys if k != route_limits.SUMMARY or "routes" not in settings
            ]
            route_limits.prepare(profile, normalized, settings)
        except ValueError as exc:
            hint.set(str(exc))
            return
        answer = settings
        win.destroy()

    def clear():
        for field in fields.values():
            field.set("")

    for key in options:
        display(key)
    for field in fields.values():
        field.trace_add("write", change)
    tree.bind("<<TreeviewSelect>>", select)
    tree.selection_set(options[0])
    select()
    bar = ttk.Frame(frame)
    bar.grid(row=6, columnspan=2, sticky="ew", pady=(5, 0))
    ttk.Button(bar, text="Clear selected", command=clear).pack(side="left")
    ttk.Button(bar, text="Apply limits", command=done).pack(side="right")
    ttk.Button(bar, text="Cancel", command=win.destroy).pack(side="right", padx=7)
    win.bind("<Escape>", lambda _: win.destroy())
    win.grab_set()
    owner.wait_window(win)
    return answer
