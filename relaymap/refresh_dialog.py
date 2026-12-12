"""Offline refresh picker. The worker validates the parent. Tk sees only summary rows."""

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from .accounts import DEFAULT
from .refresh import _chosen, baseline_for


@dataclass(frozen=True)
class Choice:
    folder: Path
    expected: str
    names: tuple[str, ...]
    allow_retained: bool
    total: int


@dataclass(frozen=True)
class Item:
    name: str
    host: str
    seed: bool
    account: str
    status: str
    finished: str | None
    probes: int
    required: int


@dataclass(frozen=True)
class Review:
    folder: Path
    expected: str
    identifier: str
    finished: str
    items: tuple[Item, ...]

    def choose(self, names, allow_retained=False):
        indices = _chosen(self.items, names, allow_retained)
        return Choice(
            self.folder,
            self.expected,
            tuple(self.items[i].name for i in indices),
            allow_retained,
            len(self.items),
        )


def review(folder, devices, kind):
    from .engine import digest, encode

    original = baseline_for(folder, devices, source=kind, limit=4 << 20)
    items = []
    for device, old in zip(devices, original["devices"], strict=True):
        items.append(
            Item(
                device.name,
                device.host,
                device.seed or device.name in original.get("seed_history",{}).get("selected",{}),
                old.get("account", DEFAULT),
                old["status"],
                old["finished"],
                sum(t["status"] == "ok" for t in old["results"]),
                len(old["results"]),
            )
        )
    return Review(
        folder,
        digest(encode(original)),
        original["id"],
        original["finished"],
        tuple(items),
    )


def choose_devices(root, details, existing=None):
    import tkinter as tk
    from tkinter import simpledialog, ttk

    class Picker(simpledialog.Dialog):
        def body(self, frame):
            same = existing and existing.expected == details.expected
            ttk.Label(
                frame, text="Refresh selected devices", font=("Segoe UI", 14, "bold")
            ).pack(anchor="w", pady=6)
            ttk.Label(
                frame,
                text=f"Verified parent {details.identifier[:12]}   ·   {details.finished}",
            ).pack(anchor="w")
            ttk.Label(
                frame,
                text="Ctrl-click to change individual selections. Unselected evidence stays at its previous time.",
            ).pack(anchor="w", pady=(3, 10))
            tools = ttk.Frame(frame)
            tools.pack(fill="x", pady=(0, 8))
            self.search = ttk.Entry(tools, width=22)
            self.search.pack(side="left", padx=(0, 4))
            ttk.Button(tools, text="Select matching", command=self.matching).pack(
                side="left", padx=4
            )
            for title, predicate in (
                ("Prior gaps", lambda r: r.probes < r.required),
                ("Seeds", lambda r: r.seed),
                ("All", lambda r: True),
                ("None", lambda r: False),
            ):
                ttk.Button(
                    tools, text=title, command=lambda fn=predicate: self.select(fn)
                ).pack(side="left", padx=3)
            panel = ttk.Frame(frame)
            panel.pack(fill="both", expand=True)
            fields = (
                ("device", "Device", 134),
                ("host", "Address", 133),
                ("seed", "Trigger", 98),
                ("account", "Account", 98),
                ("status", "Prior status", 98),
                ("coverage", "Parsed", 65),
                ("time", "Previous time", 163),
            )
            self.table = ttk.Treeview(
                panel,
                columns=[k for k, _, _ in fields],
                show="headings",
                height=12,
                selectmode="extended",
            )
            for key, title, width in fields:
                self.table.heading(key, text=title, anchor="w")
                self.table.column(key, width=width, minwidth=52, anchor="w")
            bar = ttk.Scrollbar(panel, command=self.table.yview)
            self.table.configure(yscrollcommand=bar.set)
            bar.pack(side="right", fill="y")
            self.table.pack(side="left", fill="both", expand=True)
            for i, item in enumerate(details.items):
                when = (
                    datetime.fromisoformat(item.finished)
                    .astimezone(UTC)
                    .strftime("%Y-%m-%d %H:%M:%S UTC")
                    if item.finished
                    else "Not observed"
                )
                self.table.insert(
                    "",
                    "end",
                    iid=str(i),
                    values=(
                        item.name,
                        item.host,
                        "Seed" if item.seed else "Conditional",
                        item.account,
                        item.status,
                        f"{item.probes}/{item.required}",
                        when,
                    ),
                )
            self.allow = tk.BooleanVar(self, bool(same and existing.allow_retained))
            ttk.Checkbutton(
                frame,
                text="Allow earlier evidence from unselected devices to qualify selected conditional targets",
                variable=self.allow,
            ).pack(anchor="w", pady=(12, 3))
            ttk.Label(
                frame,
                text="Earlier observations may be stale. No address outside the reviewed inventory can be selected.",
            ).pack(anchor="w")
            self.count = ttk.Label(frame, wraplength=740)
            self.count.pack(anchor="w", pady=8)
            self.table.bind("<<TreeviewSelect>>", self.update_count)
            if same:
                self.select(lambda row: row.name in existing.names)
            self.update_count()
            return self.table

        def select(self, predicate):
            ids = [str(i) for i, row in enumerate(details.items) if predicate(row)]
            self.table.selection_set(ids)
            if ids:
                self.table.see(ids[0])
            self.update_count()

        def matching(self):
            term = self.search.get().strip().casefold()
            if term:
                self.select(
                    lambda row: any(
                        term in text.casefold()
                        for text in (row.name, row.host, row.account)
                    )
                )

        def update_count(self, *_):
            number = len(self.table.selection())
            self.count.configure(
                text=f"{number} selected   ·   {len(details.items) - number} retained",
                foreground="#075f55",
            )

        def buttonbox(self):
            box = ttk.Frame(self)
            box.pack(fill="x", padx=12, pady=(0, 12))
            ttk.Button(box, text="Use selection", command=self.ok).pack(side="right")
            ttk.Button(box, text="Cancel", command=self.cancel).pack(
                side="right", padx=8
            )
            self.bind("<Escape>", self.cancel)

        def validate(self):
            try:
                names = tuple(
                    details.items[int(key)].name for key in self.table.selection()
                )
                self.saved = details.choose(names, bool(self.allow.get()))
            except ValueError as exc:
                self.count.configure(text=str(exc), foreground="#9a3b13")
                return False
            return True

        def apply(self):
            self.result = self.saved

    return Picker(root, title="RelayMap  |  Selective refresh").result
