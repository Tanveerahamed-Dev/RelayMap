"""Set and review SSH response timing without connecting to any device."""

from .ssh_response import limits


def choose(root, existing=None):
    import tkinter as tk
    from tkinter import simpledialog, ttk

    class Settings(simpledialog.Dialog):
        def body(self, frame):
            self.result = None
            self.seconds = tk.StringVar(self)
            self.idle = tk.StringVar(self)
            self.quiet = tk.StringVar(self)
            self.note = tk.StringVar(self)
            self.set_values(existing or limits(20))
            ttk.Label(
                frame, text="SSH response timing", font=("Segoe UI", 14, "bold")
            ).grid(row=0, columnspan=2, sticky="w", pady=(0, 7))
            ttk.Label(
                frame,
                wraplength=510,
                justify="left",
                text="Applies to SSH commands only. Login and HTTPS keep their own limits. "
                "A longer prompt wait reduces the risk of stopping inside a response and takes longer on every command.",
            ).grid(row=1, columnspan=2, sticky="w", pady=(0, 11))
            controls = []
            for row, (caption, variable) in enumerate(
                (
                    ("Total time per response · seconds", self.seconds),
                    ("Maximum silence · ms (blank for total only)", self.idle),
                    ("Wait after a possible prompt · ms", self.quiet),
                ),
                2,
            ):
                ttk.Label(frame, text=caption).grid(
                    row=row, column=0, sticky="w", pady=5
                )
                entry = ttk.Entry(frame, textvariable=variable, width=15)
                entry.grid(row=row, column=1, sticky="e", padx=8)
                controls.append(entry)
            ttk.Button(
                frame, text="Use defaults", command=lambda: self.set_values(limits(20))
            ).grid(row=5, column=0, sticky="w", pady=6)
            ttk.Label(
                frame, textvariable=self.note, foreground="#8a4606", wraplength=510
            ).grid(row=6, columnspan=2, sticky="ew", pady=6)
            return controls[0]

        def set_values(self, settings):
            self.seconds.set(str(settings.total_ms // 1000))
            self.idle.set(str(settings.idle_ms or ""))
            self.quiet.set(str(settings.quiet_ms))
            self.note.set("")

        def validate(self):
            values = [v.get().strip() for v in (self.seconds, self.idle, self.quiet)]
            if any(
                not s.isascii() or not s.isdecimal() or len(s) > 8
                for i, s in enumerate(values)
                if i != 1 or s
            ):
                self.note.set("Use whole numbers. Only maximum silence can be blank.")
                return False
            try:
                self.result = limits(
                    20,
                    seconds=int(values[0]),
                    idle=int(values[1]) if values[1] else None,
                    quiet=int(values[2]),
                )
            except ValueError as e:
                self.note.set(str(e))
                return False
            return True

    return Settings(root, title="SSH timing").result
