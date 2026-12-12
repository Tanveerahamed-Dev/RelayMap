"""Local review of already-verified history. Only explicit selections are returned."""

import re

from . import seed_history


def window(root):
    from tkinter import simpledialog

    value = simpledialog.askstring(
        "Evidence age",
        "Maximum age in days (1–3650) or an earliest UTC date (YYYY-MM-DD)",
        parent=root,
        initialvalue="7",
    )
    if value is None:
        return None
    text = value.strip()
    return (int(text), None) if re.fullmatch(r"[0-9]{1,4}", text) else (None, text)


def choose(root, folder, review):
    from tkinter import simpledialog, ttk

    class Picker(simpledialog.Dialog):
        def body(self, frame):
            self.result = None
            self.chosen = set()
            frame.columnconfigure(0, weight=1)
            frame.rowconfigure(2, weight=1)
            ttk.Label(
                frame,
                text="Additional first-round devices",
                font=("Segoe UI", 13, "bold"),
            ).grid(row=0, sticky="w", pady=(3, 8))
            basis = review["basis"]
            ttk.Label(
                frame,
                wraplength=725,
                justify="left",
                text=f"Prior run {basis['id'][:12]} · {basis['source']} · Since {review['cutoff'][:19]} UTC\n"
                "Use Space or double-click an eligible row. No devices are selected by default. "
                "The first version response must confirm the same platform and hardware serial.",
            ).grid(row=1, sticky="ew", pady=(0, 10))
            table = self.table = ttk.Treeview(
                frame,
                show="headings",
                height=12,
                selectmode="browse",
                columns=("start", "name", "host", "serial", "reason"),
            )
            for field, name, width in [
                ("start", "Start", 56),
                ("name", "Device", 144),
                ("host", "Address", 145),
                ("serial", "Prior serial", 139),
                ("reason", "Evidence", 204),
            ]:
                table.heading(field, text=name, anchor="w")
                table.column(field, width=width, anchor="w", minwidth=48)
            scroll = ttk.Scrollbar(frame, orient="vertical", command=table.yview)
            table.configure(yscrollcommand=scroll.set)
            table.grid(row=2, column=0, sticky="nsew")
            scroll.grid(row=2, column=1, sticky="ns")
            table.tag_configure("chosen", foreground="#08675b", background="#def2ef")
            table.tag_configure("held", foreground="#52647e", background="#f2f6fa")
            for index, item in enumerate(review["decisions"]):
                name = item["device"]
                proof = item["proof"] or {}
                table.insert(
                    "",
                    "end",
                    iid=str(index),
                    values=(
                        "—" if not proof else "No",
                        name,
                        item["host"],
                        proof.get("serial", "—"),
                        item["status"].replace("_", " ").capitalize(),
                    ),
                    tags=() if proof else ("held",),
                )
            table.bind("<space>", self.toggle)
            table.bind("<Double-Button-1>", self.toggle)
            panel = ttk.Frame(frame)
            panel.grid(row=3, sticky="ew", pady=(8, 0))
            ttk.Button(panel, text="Toggle device", command=self.toggle).pack(
                side="left"
            )
            self.hint = ttk.Label(panel)
            self.hint.pack(side="left", padx=8)
            self.count()
            ttk.Label(
                frame, text="Basis SHA-256   " + basis["sha256"], font=("Consolas", 9)
            ).grid(row=4, sticky="w", pady=(10, 1))
            return table

        def count(self):
            self.hint.configure(
                text=f"{len(self.chosen)} selected · {review['counts'].get('eligible', 0)} eligible"
            )

        def toggle(self, event=None):
            index = self.table.focus()
            if event is not None and getattr(event, "num", None) == 1:
                index = self.table.identify_row(event.y)
            if not index:
                return "break"
            item = review["decisions"][int(index)]
            if item["status"] != "eligible":
                self.hint.configure(
                    text="Unavailable · " + item["status"].replace("_", " ")
                )
                return "break"
            name = item["device"]
            self.chosen.symmetric_difference_update({name})
            active = name in self.chosen
            self.table.set(index, "start", "Yes" if active else "No")
            self.table.item(index, tags=("chosen",) if active else ())
            self.count()
            return "break"

        def validate(self):
            if not self.chosen:
                self.hint.configure(text="Select an eligible device or cancel.")
                return False
            self.result = seed_history.choose(folder, review, sorted(self.chosen))
            return True

    return Picker(root, title="Review historical seeds").result
