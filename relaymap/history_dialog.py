"""Choose existing snapshots for verified offline inspection or pairwise comparison."""

from dataclasses import dataclass
from pathlib import Path

from .engine import digest, encode


@dataclass(frozen=True)
class Book:
    folder: Path
    source: Path | None
    expected: str
    issues: int
    records: tuple


def summarize_book(folder, source, model):
    fields = [
        "id",
        "folder",
        "finished",
        "sort_time",
        "family",
        "earlier",
        "parsed",
        "requested",
        "sha256",
    ]
    items = tuple({k: r[k] for k in fields} for r in model["runs"])
    return Book(folder, source, digest(encode(model)), len(model["issues"]), items)


def choose(root, book):
    from tkinter import simpledialog, ttk

    class Dialog(simpledialog.Dialog):
        def body(self, frame):
            ttk.Label(
                frame,
                text="Open or compare verified snapshots",
                font=("Segoe UI", 14, "bold"),
            ).pack(anchor="w", pady=6)
            ttk.Label(
                frame,
                text="Select one run to open or Ctrl-click two to compare. Original files are checked again.",
            ).pack(anchor="w")
            table = ttk.Frame(frame)
            table.pack(fill="both", expand=True, pady=(12, 8))
            cols = (
                ("folder", "Snapshot folder", 229),
                ("time", "Finished (UTC)", 155),
                ("source", "Source", 105),
                ("parsed", "Parsed now", 94),
                ("held", "Earlier", 60),
                ("run", "Snapshot ID", 115),
            )
            self.view = ttk.Treeview(
                table,
                columns=[k for k, _, _ in cols],
                show="headings",
                selectmode="extended",
                height=14,
            )
            for key, name, width in cols:
                self.view.heading(key, text=name, anchor="w")
                self.view.column(key, width=width, anchor="w", minwidth=45)
            bar = ttk.Scrollbar(table, command=self.view.yview)
            self.view.configure(yscrollcommand=bar.set)
            bar.pack(side="right", fill="y")
            self.view.pack(side="left", fill="both", expand=True)
            for i in reversed(range(len(book.records))):
                r = book.records[i]
                self.view.insert(
                    "",
                    "end",
                    iid=str(i),
                    values=(
                        r["folder"],
                        r["sort_time"][:19].replace("T", " "),
                        r["family"],
                        f"{r['parsed']} / {r['requested']}",
                        r["earlier"],
                        r["id"][:12],
                    ),
                )
            self.note = ttk.Label(frame, wraplength=734)
            self.note.pack(anchor="w", pady=5)
            self.view.bind("<<TreeviewSelect>>", self.changed)
            self.view.bind("<Double-1>", self.ok)
            return self.view

        def buttonbox(self):
            frame = ttk.Frame(self)
            frame.pack(fill="x", padx=12, pady=12)
            self.go = ttk.Button(frame, text="Open snapshot", command=self.ok)
            self.go.pack(side="right")
            ttk.Button(frame, text="Cancel", command=self.cancel).pack(
                side="right", padx=7
            )
            self.changed()
            self.bind("<Escape>", self.cancel)

        def changed(self, *_):
            size = len(self.view.selection())
            self.go.configure(
                text="Compare snapshots" if size == 2 else "Open snapshot",
                state="normal" if size in (1, 2) else "disabled",
            )
            self.note.configure(
                text=f"{size} of {len(book.records)} selected", foreground="#075f55"
            )

        def validate(self):
            rows = tuple(sorted(int(x) for x in self.view.selection()))
            if len(rows) not in (1, 2):
                return False
            if len(rows) == 2:
                a, b = (book.records[i] for i in rows)
                if a["family"] != b["family"] or a["sort_time"] >= b["sort_time"]:
                    self.note.configure(
                        text="Select runs of one input type with distinct finish times.",
                        foreground="#96391a",
                    )
                    return False
            self.pending = rows
            return True

        def apply(self):
            self.result = self.pending

    return Dialog(root, title="RelayMap  |  Discovery history").result
