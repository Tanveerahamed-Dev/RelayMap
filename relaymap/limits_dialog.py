"""Offline editor for RelayMap session ceilings. No requests or credential inputs."""

from dataclasses import dataclass
from pathlib import Path

from .collection_scope import Selection
from .inventory import Device, read_json
from .scheduling import Limits, effective, parse_limits


@dataclass(frozen=True)
class Options:
    devices: tuple[Device, ...]
    workers: int | None
    limits: Limits | None

    def bind(self, devices, inherited):
        if not self.matches(devices):
            raise ValueError("inventory changed, review the session limits again")
        return effective(devices, self.workers, self.limits, inherited)

    def matches(self, devices):
        return tuple(devices)==self.devices or (
            isinstance(devices,Selection) and [d.record() for d in self.devices]==devices.receipt()["source"]
        )


def _count(value):
    if (
        not value.isascii()
        or not value.isdecimal()
        or len(value) > 2
        or not 1 <= int(value) <= 32
    ):
        raise ValueError("Use whole numbers from 1 to 32.")
    return int(value)


class Draft:
    def __init__(self, devices, selection=None):
        self.devices = tuple(devices)
        self.validated = devices if isinstance(devices,Selection) else self.devices
        self.assigned = {}
        self.account = ""
        self.workers = ""
        if selection is not None and selection.matches(self.validated):
            self.workers = str(selection.workers or "")
            if selection.limits:
                self.load(selection.limits.record())

    def load(self, document):
        limits = parse_limits(document, self.validated)
        self.assigned = {d: (s.name, s.limit) for s in limits.sites for d in s.devices}
        self.account = str(limits.per_account or "")

    def assign(self, members, name, value):
        chosen = tuple(d for d in self.devices if d.name in members)
        if not chosen:
            raise ValueError("Select at least one device.")
        site = {
            "name": name,
            "limit": _count(value),
            "devices": [d.name for d in chosen],
        }
        parse_limits({"sites": [site]}, chosen)
        if any(
            other != name and other.casefold() == name.casefold()
            for other, _ in self.assigned.values()
        ):
            raise ValueError("Use the same capitalization for this site.")
        # Editing a site's ceiling affects all devices assigned to it.
        for device in self.devices:
            member = device.name
            if member in members or self.assigned.get(member, (None,))[0] == name:
                self.assigned[member] = (name, site["limit"])

    def choice(self):
        workers = _count(self.workers) if self.workers else None
        settings = {}
        if self.account:
            settings["per_account"] = _count(self.account)
        sites = {}
        for device in self.devices:
            if device.name in self.assigned:
                name, limit = self.assigned[device.name]
                site = sites.setdefault(
                    name, {"name": name, "limit": limit, "devices": []}
                )
                site["devices"].append(device.name)
        if sites:
            settings["sites"] = list(sites.values())
        limits = parse_limits(settings, self.devices) if settings else None
        return Options(self.devices, workers, limits)


def save_limits(path, options):
    """Export just the site and account rules, never replace an existing file."""
    from .engine import encode, write
    from .storage import local_output

    if not options.limits:
        raise ValueError("Set a site or account limit first.")
    if path.suffix.casefold() != ".json":
        raise ValueError("Choose a new JSON file.")
    path = local_output(path)
    write(path, encode(options.limits.record()))
    if parse_limits(read_json(path), options.devices) != options.limits:
        raise ValueError("Could not verify the saved limits.")


def choose(parent, devices, selection=None):
    import tkinter as tk
    from tkinter import filedialog, ttk

    win = tk.Toplevel(parent)
    win.title("Session limits")
    win.transient(parent)
    win.resizable(True, True)
    win.minsize(705, 472)
    win.columnconfigure(0, weight=1)
    win.rowconfigure(0, weight=1)
    frame = ttk.Frame(win, padding=16)
    frame.grid(sticky="nsew")
    frame.columnconfigure(0, weight=1)
    frame.rowconfigure(3, weight=1)
    draft = Draft(devices, selection)
    result = None
    status = tk.StringVar(win)
    account = tk.StringVar(win, draft.account)
    workers = tk.StringVar(win, draft.workers)
    label = tk.StringVar(win)
    cap = tk.StringVar(win, "1")
    query = tk.StringVar(win)
    ttk.Label(
        frame, text="Concurrent device transactions", font=("Segoe UI", 14, "bold")
    ).grid(sticky="w")
    line = ttk.Frame(frame)
    line.grid(row=1, sticky="ew", pady=(10, 4))
    for text, var in (("Overall", workers), ("Per account", account)):
        ttk.Label(line, text=text).pack(side="left")
        ttk.Entry(line, textvariable=var, width=5).pack(side="left", padx=(7, 22))
    ttk.Label(line, text="Find").pack(side="left")
    ttk.Entry(line, textvariable=query, width=20).pack(
        side="left", padx=6, expand=True, fill="x"
    )
    ttk.Label(
        frame,
        text="Use 1–32. Leave overall blank to inherit a limited parent or use 4. Assign every device if using sites.\n"
        "A new rule set replaces both inherited site and account limits. Use defaults to inherit both.",
        justify="left",
        wraplength=694,
    ).grid(row=2, sticky="w", pady=(4, 10))
    grid = ttk.Frame(frame)
    grid.grid(row=3, sticky="nsew")
    grid.columnconfigure(0, weight=1)
    grid.rowconfigure(0, weight=1)
    table = ttk.Treeview(
        grid,
        show="headings",
        columns=("device", "account", "site", "limit"),
        height=9,
        selectmode="extended",
    )
    for k, title, width in (
        ("device", "Device", 210),
        ("account", "Account", 160),
        ("site", "Site", 165),
        ("limit", "Site limit", 86),
    ):
        table.heading(k, text=title)
        table.column(k, width=width, minwidth=70, anchor="w")
    table.grid(row=0, column=0, sticky="nsew")
    bar = ttk.Scrollbar(grid, command=table.yview)
    bar.grid(row=0, column=1, sticky="ns")
    table.configure(yscrollcommand=bar.set)

    def populate(*_):
        selected = table.selection()
        table.delete(*table.get_children())
        match = query.get().strip().casefold()
        for i, d in enumerate(draft.devices):
            group, maximum = draft.assigned.get(d.name, ("", ""))
            if match and match not in f"{d.name} {d.account} {group}".casefold():
                continue
            table.insert(
                "",
                "end",
                iid=str(i),
                values=(d.name, d.account, group or "—", maximum or "—"),
            )
        table.selection_set([key for key in selected if table.exists(key)])
        status.set(
            f"{len(draft.assigned)} of {len(draft.devices)} assigned to sites. Select rows to edit a site."
        )

    def show_error(exc):
        status.set(
            str(exc)
            if isinstance(exc, ValueError)
            else "Choose a readable file or a new local destination."
        )

    def apply_site():
        try:
            chosen = {draft.devices[int(k)].name for k in table.selection()}
            draft.assign(chosen, label.get().strip(), cap.get().strip())
            populate()
        except ValueError as exc:
            show_error(exc)

    def clear():
        for k in table.selection():
            draft.assigned.pop(draft.devices[int(k)].name, None)
        populate()

    def current():
        draft.account = account.get().strip()
        draft.workers = workers.get().strip()
        return draft.choice()

    def load():
        path = filedialog.askopenfilename(
            parent=win,
            title="Read site and account limits",
            filetypes=[("JSON", "*.json")],
        )
        if not path:
            return
        try:
            draft.load(read_json(Path(path)))
            account.set(draft.account)
            query.set("")
            populate()
        except (ValueError, OSError, TypeError) as exc:
            show_error(exc)

    def save():
        try:
            options = current()
            if not options.limits:
                raise ValueError("Set a site or account limit first.")
            path = filedialog.asksaveasfilename(
                parent=win,
                title="New site and account limits file",
                defaultextension=".json",
                filetypes=[("JSON", "*.json")],
            )
            if path:
                save_limits(Path(path), options)
                status.set(
                    "Site and account limits saved. The overall worker setting stays in the launcher."
                )
        except (ValueError, OSError) as exc:
            show_error(exc)

    def accept():
        nonlocal result
        try:
            result = current()
            win.destroy()
        except ValueError as exc:
            show_error(exc)

    def reset():
        draft.assigned.clear()
        account.set("")
        workers.set("")
        label.set("")
        cap.set("1")
        query.set("")
        populate()

    query.trace_add("write", populate)
    controls = ttk.Frame(frame)
    controls.grid(row=4, sticky="ew", pady=9)
    ttk.Label(controls, text="Site").pack(side="left")
    ttk.Entry(controls, textvariable=label, width=21).pack(side="left", padx=(8, 16))
    ttk.Label(controls, text="Limit").pack(side="left")
    ttk.Entry(controls, textvariable=cap, width=5).pack(side="left", padx=(8, 16))
    ttk.Button(controls, text="Assign selected", command=apply_site).pack(side="left")
    ttk.Button(controls, text="Unassign", command=clear).pack(side="left", padx=7)
    ttk.Label(frame, textvariable=status, wraplength=680, foreground="#344f67").grid(
        row=5, sticky="w"
    )
    buttons = ttk.Frame(frame)
    buttons.grid(row=6, sticky="ew", pady=(12, 0))
    for text, cmd in (
        ("Load JSON…", load),
        ("Save JSON…", save),
        ("Use defaults", reset),
    ):
        ttk.Button(buttons, text=text, command=cmd).pack(side="left", padx=(0, 5))
    ttk.Button(buttons, text="Apply limits", command=accept).pack(side="right")
    ttk.Button(buttons, text="Cancel", command=win.destroy).pack(side="right", padx=7)
    populate()
    if selection and not selection.matches(draft.validated):
        status.set(
            "Inventory changed. Review the new device list and apply a fresh selection."
        )
    win.bind("<Escape>", lambda e: win.destroy())
    win.grab_set()
    parent.wait_window(win)
    return result
