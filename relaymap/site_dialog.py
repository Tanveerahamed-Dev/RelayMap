"""Local site labels and source selections. No credential fields or network actions."""

from pathlib import Path

from . import site_jobs


def choose(root, *, named):
    import tkinter as tk
    from tkinter import filedialog, simpledialog, ttk

    class SelectSites(simpledialog.Dialog):
        def body(self, frame):
            self.items = []
            self.result = None
            self.name = tk.StringVar(self)
            self.mode = tk.StringVar(self, "files")
            self.source = tk.StringVar(self)
            self.limits = tk.StringVar(self)
            self.workers = tk.StringVar(self, "4")
            self.status = tk.StringVar(self, "Add at least one site.")
            frame.columnconfigure(1, weight=1)
            title = (
                "Combine verified snapshots" if named else "Issue separate site jobs"
            )
            ttk.Label(frame, text=title, font=("Segoe UI", 14, "bold")).grid(
                row=0, columnspan=3, sticky="w"
            )
            text = (
                "Choose a unique site label and a previously collected snapshot folder. No devices will be contacted."
                if named
                else "Select an inventory per site. Use files for individual responses, toolkit for indexed captures or live for a reviewed connection plan. No network access during preparation."
            )
            ttk.Label(frame, text=text, wraplength=632, justify="left").grid(
                row=1, columnspan=3, sticky="ew", pady=(5, 10)
            )

            def title_at(line, value):
                ttk.Label(frame, text=value).grid(
                    row=line, column=0, sticky="w", pady=4
                )

            title_at(2, "Site label")
            self.label = ttk.Entry(frame, textvariable=self.name, width=40)
            self.label.grid(row=2, column=1, sticky="ew", padx=8)
            if not named:
                title_at(3, "Source method")
                ttk.Combobox(
                    frame,
                    textvariable=self.mode,
                    values=site_jobs.METHODS,
                    state="readonly",
                ).grid(row=3, column=1, sticky="ew", padx=8)
                title_at(5, "Limits (optional)")
                ttk.Entry(frame, textvariable=self.limits, state="readonly").grid(
                    row=5, column=1, sticky="ew", padx=8
                )
                self.limits_button = ttk.Button(
                    frame, text="Browse…", command=self.select_limits
                )
                self.limits_button.grid(row=5, column=2, sticky="ew")
                title_at(7, "Workers per site")
                ttk.Spinbox(
                    frame, from_=1, to=32, textvariable=self.workers, width=6
                ).grid(row=7, column=1, sticky="w", padx=8, pady=6)
            title_at(4, "Snapshot folder" if named else "Site inventory")
            ttk.Entry(frame, textvariable=self.source, state="readonly").grid(
                row=4, column=1, sticky="ew", padx=8
            )
            ttk.Button(frame, text="Browse…", command=self.select_source).grid(
                row=4, column=2, sticky="ew"
            )
            actions = ttk.Frame(frame)
            actions.grid(row=6, columnspan=3, sticky="ew", pady=6)
            ttk.Button(actions, text="Add site", command=self.add).pack(side="left")
            ttk.Button(actions, text="Remove selected", command=self.remove).pack(
                side="left", padx=6
            )
            self.table = ttk.Treeview(
                frame,
                columns=("site", "method", "source", "limits"),
                show="headings",
                height=7,
            )
            for k, caption, width in [
                ("site", "Site", 118),
                ("method", "Method", 96),
                ("source", "Source", 248),
                ("limits", "Limits", 138),
            ]:
                self.table.heading(k, text=caption, anchor="w")
                self.table.column(k, width=width, anchor="w")
            self.table.grid(row=8, columnspan=3, sticky="nsew")
            frame.rowconfigure(8, weight=1)
            ttk.Label(frame, textvariable=self.status, wraplength=620).grid(
                row=9, columnspan=3, sticky="w", pady=(8, 1)
            )
            return self.label

        def select_source(self):
            path = (
                filedialog.askdirectory(parent=self, mustexist=True)
                if named
                else filedialog.askopenfilename(parent=self)
            )
            if path:
                self.source.set(path)

        def select_limits(self):
            if self.limits.get():
                self.limits.set("")
                self.limits_button.configure(text="Browse…")
                return
            path = filedialog.askopenfilename(parent=self)
            if path:
                self.limits.set(path)
                self.limits_button.configure(text="Clear")

        def refresh(self):
            self.table.delete(*self.table.get_children())
            for n, (name, kind, source, limits) in enumerate(self.items):
                self.table.insert(
                    "",
                    "end",
                    iid=str(n),
                    values=(
                        name,
                        kind,
                        Path(source).name,
                        Path(limits).name if limits else "—",
                    ),
                )
            self.status.set(
                f"{len(self.items)} sites. Select OK to check all inputs and create a new folder."
            )

        def remove(self):
            selected = set(self.table.selection())
            self.items = [
                row for i, row in enumerate(self.items) if str(i) not in selected
            ]
            self.refresh()

        def add(self):
            try:
                site = site_jobs.label(self.name.get().strip())
            except ValueError as exc:
                self.status.set(str(exc))
                return False
            if any(row[0].casefold() == site.casefold() for row in self.items):
                self.status.set("A site with this label is already listed.")
                return False
            if not self.source.get() or len(self.items) >= site_jobs.MAX_SITES:
                self.status.set("Choose a source for each site. Maximum 128 sites.")
                return False
            self.items.append(
                (
                    site,
                    "snapshot" if named else self.mode.get(),
                    self.source.get(),
                    self.limits.get(),
                )
            )
            self.refresh()
            self.name.set("")
            self.source.set("")
            if self.limits.get():
                self.select_limits()
            self.label.focus_set()
            return True

        def validate(self):
            if (
                self.name.get() or self.source.get() or self.limits.get()
            ) and not self.add():
                return False
            if not self.items:
                self.status.set("Add at least one site.")
                return False
            if named:
                self.result = {
                    "named": tuple((n, source) for n, _, source, _ in self.items)
                }
            else:
                workers = self.workers.get()
                if (
                    not workers.isascii()
                    or not workers.isdecimal()
                    or len(workers) > 2
                    or not 1 <= int(workers) <= 32
                ):
                    self.status.set("Choose 1 to 32 workers per site.")
                    return False
                self.result = {
                    "sites": tuple(
                        (n, method, source) for n, method, source, _ in self.items
                    ),
                    "limits": tuple(
                        (n, limits) for n, _, _, limits in self.items if limits
                    ),
                    "workers": int(workers),
                }
            return True

    return SelectSites(root, title="Site collections").result


def receipts(root, directory, report):
    import tkinter as tk
    from tkinter import ttk

    win = tk.Toplevel(root)
    win.title("Site job digests")
    win.transient(root)
    pane = ttk.Frame(win, padding=16)
    pane.pack(fill="both", expand=True)
    ttk.Label(
        pane,
        text=f"{report['sites']} jobs · {report['devices']} devices",
        font=("Segoe UI", 14, "bold"),
    ).pack(anchor="w")
    ttk.Label(
        pane,
        text="Each file contains one original site inventory, including any entries filtered from it. "
        "Keep it private. Retain its digest separately.",
        wraplength=680,
    ).pack(anchor="w", pady=7)
    text = tk.Text(pane, width=87, height=14, font=("Consolas", 10), wrap="none")
    scroll = ttk.Scrollbar(pane, command=text.yview)
    text.configure(yscrollcommand=scroll.set)
    text.insert(
        "end", f"{directory}\n\nManifest SHA-256\n{report['manifest_sha256']}\n"
    )
    for row in report["jobs"]:
        text.insert(
            "end",
            f"\njobs/{row['site']}.site.json  ·  {row['method']}  ·  {row['devices']} devices\n{row['sha256']}\n",
        )
    text.configure(state="disabled")
    ttk.Button(pane, text="Close", command=win.destroy).pack(
        side="bottom", anchor="e", pady=(8, 0)
    )
    scroll.pack(side="right", fill="y")
    text.pack(fill="both", expand=True)
    win.bind("<Escape>", lambda _: win.destroy())
    return win
