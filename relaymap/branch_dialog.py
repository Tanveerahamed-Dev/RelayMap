"""Select exact, pre-reviewed profile branches. No device access from the editor."""

from .catalog import COMMANDS, DEFAULT_DATASETS
from .identification import VERSION_PROFILES
from .inventory import version_branches, version_command

LABELS = {
    "cisco_ios": "IOS / XE",
    "cisco_nxos": "NX-OS",
    "arista_eos": "EOS",
    "juniper_junos": "Junos",
    "cisco_asa": "ASA",
    "cisco_xr": "IOS XR",
    "cisco_s300": "S300",
    "brocade_fastiron": "FastIron",
}


def choose(parent, current):
    import tkinter as tk
    from tkinter import ttk

    win = tk.Toplevel(parent)
    win.title("Automatic profile selection")
    win.transient(parent)
    win.columnconfigure(0, weight=1)
    win.rowconfigure(0, weight=1)
    win.minsize(670, 446)
    frame = ttk.Frame(win, padding=15)
    frame.grid(sticky="nsew")
    frame.columnconfigure(0, weight=1)
    frame.rowconfigure(2, weight=1)
    ttk.Label(
        frame, text="Review possible follow-ups", font=("Segoe UI", 14, "bold")
    ).grid(sticky="w")
    ttk.Label(
        frame,
        text="First request · "
        + version_command(VERSION_PROFILES)
        + "\nOnly one matching profile can proceed. Select a tab and explicitly include each candidate.",
        wraplength=685,
    ).grid(row=1, sticky="w", pady=9)
    book = ttk.Notebook(frame)
    book.grid(row=2, sticky="nsew")
    options = {}
    result = None
    counter = tk.StringVar(win)
    status = tk.StringVar(win)

    def update(*_):
        present = [p for p, (enabled, _, _) in options.items() if enabled.get()]
        counter.set(
            f"{len(present)} approved profiles · "
            + ", ".join(LABELS[p] for p in present)
        )
        for p, (enabled, listbox, _) in options.items():
            on = enabled.get()
            book.tab(listbox.master, text=("✓ " if on else "") + LABELS[p])
            listbox.configure(state="normal" if on else "disabled")
        status.set("")

    def make(profile):
        tab = ttk.Frame(book, padding=12)
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(1, weight=1)
        book.add(tab, text=LABELS[profile])
        row = ttk.Frame(tab)
        row.grid(columnspan=2, sticky="ew", pady=(0, 6))
        active = tk.BooleanVar(win, profile in current)
        ttk.Checkbutton(
            row, text="Include " + profile, variable=active, command=update
        ).pack(side="left")
        selected = current.get(profile, [])
        catalog = COMMANDS[profile]
        # Retain the exact operator order when reopening a reviewed branch.
        names = [
            *selected,
            *(k for k in catalog if k != "version" and k not in selected),
        ]
        box = tk.Listbox(
            tab,
            selectmode="multiple",
            exportselection=False,
            height=10,
            width=73,
            font=("Consolas", 10),
            selectbackground="#087869",
            activestyle="dotbox",
        )
        box.grid(row=1, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(tab, command=box.yview)
        scroll.grid(row=1, column=1, sticky="ns")
        box.configure(yscrollcommand=scroll.set)
        for i, key in enumerate(names):
            box.insert("end", f"{key:<23} {catalog[key]}")
            if key in selected:
                box.selection_set(i)

        def preset(used):
            if not active.get():
                status.set("Include this profile before selecting its datasets.")
                return
            box.selection_clear(0, "end")
            for i, key in enumerate(names):
                if key in used:
                    box.selection_set(i)
            status.set("")

        ttk.Button(
            row, text="Use defaults", command=lambda: preset(DEFAULT_DATASETS[profile])
        ).pack(side="right")
        ttk.Button(row, text="Version only", command=lambda: preset(())).pack(
            side="right", padx=5
        )
        ttk.Label(
            tab,
            text="Highlighted rows will run in the displayed order. No highlights means version only.",
            wraplength=655,
        ).grid(row=2, columnspan=2, sticky="w", pady=(7, 0))
        options[profile] = (active, box, names)

    for profile in VERSION_PROFILES:
        make(profile)
    update()
    if current:
        book.select(VERSION_PROFILES.index(next(iter(current))))
    ttk.Label(frame, textvariable=counter, wraplength=680).grid(
        row=3, sticky="w", pady=(8, 0)
    )
    ttk.Label(frame, textvariable=status, foreground="#91381a", wraplength=680).grid(
        row=4, sticky="w"
    )
    bar = ttk.Frame(frame)
    bar.grid(row=5, sticky="ew", pady=6)

    def shared():
        nonlocal result
        result = {}
        win.destroy()

    def accept():
        nonlocal result
        try:
            approved = version_branches(
                {
                    p: [keys[n] for n in box.curselection()]
                    for p, (enabled, box, keys) in options.items()
                    if enabled.get()
                }
            )
        except ValueError as exc:
            status.set(str(exc))
            return
        result = {p: list(keys) for p, keys in approved}
        win.destroy()

    ttk.Button(bar, text="Use original four-profile plan", command=shared).pack(
        side="left"
    )
    ttk.Button(bar, text="Apply branches", command=accept).pack(side="right")
    ttk.Button(bar, text="Cancel", command=win.destroy).pack(side="right", padx=6)
    win.bind("<Escape>", lambda _: win.destroy())
    original = parent.grab_current()
    try:
        win.grab_set()
        parent.wait_window(win)
    finally:
        if original is not None and original.winfo_exists():
            original.grab_set()
    return result
