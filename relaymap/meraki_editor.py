"""Edit only RelayMap's organization, network and allowlisted operation selection."""

import json
from pathlib import Path

from .inventory import read_json
from .meraki_contract import (
    AVAILABILITY,
    DEVICES,
    NEIGHBORS,
    PATHS,
    PORTS,
    STACKS,
    STATUSES,
    UPLINKS,
    parse_scope,
)
from .storage import local_folder

LABELS = {
    DEVICES: "Assigned devices (required)",
    AVAILABILITY: "Availability",
    UPLINKS: "Uplink addresses",
    STACKS: "Switch stacks",
    PORTS: "Port configuration",
    STATUSES: "Port status",
    NEIGHBORS: "Neighbor reports",
}


def draft(organization, networks, operations):
    return parse_scope(
        {
            "organizationId": organization.strip(),
            "networkIds": [
                v.strip() for v in networks.replace("\n", ",").split(",") if v.strip()
            ],
            "operations": list(operations),
        }
    )


def save_scope(scope, destination):
    path = Path(destination)
    if path.suffix.casefold() != ".json":
        raise ValueError("choose a new JSON file")
    local_folder(path.parent)
    obj = parse_scope(scope.record())
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(obj.record(), indent=2) + "\n")
    if parse_scope(read_json(path)) != obj:
        raise ValueError("could not verify saved scope")
    return path


def edit_scope(parent, current=None):
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk

    initial = None
    if current:
        try:
            initial = parse_scope(read_json(Path(current)))
        except (ValueError, OSError, TypeError):
            messagebox.showerror(
                "Cannot read scope",
                "Choose a valid RelayMap Dashboard scope, or clear the selection.",
                parent=parent,
            )
            return None

    class ScopeEditor(simpledialog.Dialog):
        def body(self, frame):
            ttk.Label(
                frame, text="Dashboard collection scope", font=("Segoe UI", 14, "bold")
            ).grid(row=0, columnspan=2, sticky="w", pady=8)
            ttk.Label(
                frame,
                text="Save the approved IDs and operations only. No token or connection is needed.",
            ).grid(row=1, columnspan=2, sticky="w", pady=(0, 14))
            ttk.Label(frame, text="Organization ID").grid(row=2, column=0, sticky="w")
            self.organization = ttk.Entry(frame, width=44)
            self.organization.grid(row=2, column=1, sticky="ew")
            ttk.Label(frame, text="Network IDs\nOne per line or comma-separated").grid(
                row=3, column=0, sticky="nw", pady=10, padx=(0, 16)
            )
            self.networks = tk.Text(frame, height=4, width=44, wrap="word")
            self.networks.grid(row=3, column=1, sticky="ew", pady=10)
            if initial:
                self.organization.insert(0, initial.organization)
                self.networks.insert("1.0", "\n".join(initial.networks))
            self.chosen = {}
            for i, key in enumerate(PATHS, 4):
                enabled = key in initial.operations if initial else key == DEVICES
                flag = self.chosen[key] = tk.BooleanVar(frame, value=enabled)
                ttk.Checkbutton(
                    frame,
                    text=LABELS[key],
                    variable=flag,
                    state="disabled" if key == DEVICES else "normal",
                ).grid(row=i, column=0, sticky="w", pady=3)
                ttk.Label(
                    frame, text=key, foreground="#375369", font=("Consolas", 9)
                ).grid(row=i, column=1, sticky="w")
            self.error = ttk.Label(frame, foreground="#91381a", wraplength=620)
            self.error.grid(row=4 + len(PATHS), columnspan=2, sticky="w", pady=8)
            return self.organization

        def buttonbox(self):
            bar = ttk.Frame(self)
            bar.pack(fill="x", padx=14, pady=(2, 12))
            ttk.Button(bar, text="Save new scope…", command=self.ok).pack(side="right")
            ttk.Button(bar, text="Cancel", command=self.cancel).pack(
                side="right", padx=8
            )
            self.bind("<Escape>", self.cancel)

        def validate(self):
            try:
                details = draft(
                    self.organization.get(),
                    self.networks.get("1.0", "end"),
                    (key for key, flag in self.chosen.items() if flag.get()),
                )
            except ValueError:
                self.error.configure(
                    text="Enter one organization and 1–20 distinct network IDs using letters, digits, underscores or dashes."
                )
                return False
            path = filedialog.asksaveasfilename(
                parent=self, defaultextension=".json", title="New Dashboard scope JSON"
            )
            if not path:
                return False
            try:
                self.saved = save_scope(details, path)
            except FileExistsError:
                self.error.configure(
                    text="Choose a new file name. The existing file was preserved."
                )
                return False
            except (ValueError, OSError, TypeError):
                self.error.configure(
                    text="Cannot save the scope. Choose a new local JSON file."
                )
                return False
            return True

        def apply(self):
            self.result = self.saved

    return ScopeEditor(parent, title="RelayMap  |  Dashboard scope").result
