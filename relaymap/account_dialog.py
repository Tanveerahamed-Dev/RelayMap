"""Collect the login for each reviewed group before allowing the first connection."""

from .accounts import KEY, Login, close_logins, groups


def approve_accounts(root, plan, review):
    import tkinter as tk
    from tkinter import filedialog, simpledialog, ttk

    required = groups(plan.devices, plan.retained)
    pending = {}

    class LoginDialog(simpledialog.Dialog):
        def __init__(self, group, index):
            self.group = group
            self.sequence = index
            self.key_based = group.method == KEY
            self.last = index == len(required)
            self.prepared = None
            super().__init__(root, title="Review account assignments")

        def body(self, frame):
            g = self.group
            ttk.Label(
                frame,
                text=f"Account {self.sequence} of {len(required)}    ·    {g.label}    ·    {g.method}",
                font=("Segoe UI", 12, "bold"),
            ).grid(row=0, columnspan=3, sticky="w", pady=6)
            text = tk.Text(
                frame,
                width=78,
                height=14,
                font=("Consolas", 10),
                wrap="word",
                fg="#103347",
            )
            scroll = ttk.Scrollbar(frame, command=text.yview)
            text.configure(yscrollcommand=scroll.set)
            text.grid(row=1, columnspan=3, sticky="ew")
            scroll.grid(row=1, column=3, sticky="ns")
            text.insert("1.0", f"Devices assigned to {g.label}\n")
            for i in g.indices:
                d = plan.devices[i]
                text.insert("end", f"  {d.name}  {d.host}  ·  {d.transport}\n")
            text.insert("end", "\nFull collection plan\n" + review)
            text.configure(state="disabled")
            self.note = ttk.Label(
                frame,
                text="Use authorized read-only credentials. No connection begins until all accounts are ready.",
                wraplength=608,
            )
            self.note.grid(row=2, columnspan=3, sticky="w", pady=10)
            ttk.Label(frame, text="Username").grid(row=3, column=0, sticky="w")
            self.user = ttk.Entry(frame, exportselection=False)
            self.user.grid(row=3, column=1, columnspan=2, sticky="ew", pady=4)
            frame.columnconfigure(1, weight=1)
            self.key_path = tk.StringVar(self)
            if self.key_based:
                ttk.Label(frame, text="Local OpenSSH key").grid(
                    row=4, column=0, sticky="w", padx=(0, 15)
                )
                ttk.Entry(frame, textvariable=self.key_path, state="readonly").grid(
                    row=4, column=1, sticky="ew", pady=4
                )
                ttk.Button(frame, text="Choose…", command=self.pick_key).grid(
                    row=4, column=2, padx=(8, 0)
                )
            caption = "Passphrase (if used)" if self.key_based else "Password"
            ttk.Label(frame, text=caption).grid(
                row=5, column=0, sticky="w", padx=(0, 15)
            )
            self.secret = ttk.Entry(frame, show="*", exportselection=False)
            self.secret.grid(row=5, column=1, columnspan=2, sticky="ew", pady=4)
            return self.user

        def pick_key(self):
            value = filedialog.askopenfilename(
                parent=self, title="Choose one authorized local OpenSSH private key"
            )
            if value:
                self.key_path.set(value)

        def buttonbox(self):
            bar = ttk.Frame(self)
            bar.pack(fill="x", padx=14, pady=(0, 12))
            action = "Connect and collect" if self.last else "Review next account"
            ttk.Button(bar, text=action, command=self.ok).pack(side="right")
            ttk.Button(bar, text="Cancel all", command=self.cancel).pack(
                side="right", padx=8
            )
            self.bind("<Escape>", self.cancel)

        def validate(self):
            try:
                if self.prepared:
                    self.prepared.close()
                    self.prepared = None
                value = Login(
                    self.user.get().strip(),
                    self.secret.get(),
                    key_file=self.key_path.get() if self.key_based else None,
                )
                for i in self.group.indices:
                    value.value(self.group.method, plan.devices[i].transport)
                self.prepared = value
                return True
            except (ValueError, TypeError, OSError):
                self.note.configure(
                    foreground="#91381a",
                    text=(
                        "Check the username, OpenSSH key and passphrase."
                        if self.key_based
                        else "Enter an appropriate username and password for this group."
                    ),
                )
                return False

        def apply(self):
            self.result, self.prepared = self.prepared, None
            self.secret.delete(0, "end")
            self.user.delete(0, "end")
            self.key_path.set("")

        def cancel(self, event=None):
            if self.prepared:
                self.prepared.close()
                self.prepared = None
            super().cancel(event)

    complete = False
    try:
        for index, group in enumerate(required, 1):
            dialog = LoginDialog(group, index)
            if not dialog.result:
                return None
            pending[group.label], dialog.result = dialog.result, None
        complete = True
        return pending
    finally:
        if not complete:
            close_logins(pending)
