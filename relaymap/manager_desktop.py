"""Offline plan builder and frozen Manager selection for the Windows launcher."""

import re
from dataclasses import dataclass
from pathlib import Path

from .acquire import digest
from .engine import encode, write
from .inventory import read_file, read_json
from .manager_capture import collect
from .manager_contract import INDIVIDUAL, Scope, live_host, parse_scope, proposal
from .manager_input import Export, Manager, Responses
from .storage import local_folder, local_output
from .vendor_api import tls_context
from .workspace import build_manager_demo

NAME = "SD-WAN Manager"
DEMO = "Simulated export"
FILE = "Import DevNet export"
FOLDER = "Saved Manager responses"
LIVE = "Live HTTPS"
KINDS = (DEMO, FILE, FOLDER, LIVE)
TITLES = {
    "interfaces": "Interfaces",
    "wan_interfaces": "WAN transport interfaces",
    "bfd_sessions": "Edge BFD sessions",
    "control_connections": "Cached control connections",
}


@dataclass(frozen=True)
class Plan:
    kind: str
    output: Path
    scope: Scope | None = None
    source: Path | None = None
    ca_file: Path | None = None
    ca_sha256: str | None = None


def prepare(kind, output, config=None, source=None, ca=None):
    if kind == DEMO:
        return Plan(kind, output)
    if kind == FILE and source:
        path = local_output(Path(source))
        if not path.is_file():
            raise ValueError("choose a local export file")
        return Plan(kind, output, source=path)
    if kind not in (FOLDER, LIVE) or not config:
        raise ValueError("choose a Manager scope")
    selected = parse_scope(read_json(Path(config)))
    if kind == FOLDER:
        if not source:
            raise ValueError("select the folder of saved responses")
        return Plan(kind, output, selected, source=local_folder(source, strict=True))
    live_host(selected)
    path = Path(ca) if ca else None
    material = read_file(path, 4 << 20) if path else None
    tls_context(material)
    return Plan(
        kind,
        output,
        selected,
        ca_file=path,
        ca_sha256=digest(material) if material else None,
    )


def describe(plan):
    review = proposal(plan.scope)
    return "\n".join(
        [
            "Cisco SD-WAN Manager  ·  "
            + plan.scope.manager
            + "  ·  HTTPS port "
            + str(plan.scope.port),
            "Read-only GET requests with verified TLS. No login exchange, redirects or retries.",
            "CA SHA-256  " + (plan.ca_sha256 or "System trust"),
            review["note"],
            "The saved responses can include the full inventory. Keep the output private.",
            "Plan SHA-256  " + digest(encode(review)),
            f"Up to {review['max_requests']} requests",
            "",
            "GET " + review["inventory"],
            "Conditional requests for explicitly selected system IPs",
            *("GET " + entry["path"] for entry in review["conditional"]),
        ]
    )


def run(plan, credentials, stop, events):
    if stop.is_set():
        raise InterruptedError
    if plan.kind == DEMO:
        events.put(("starting", plan.output))
        return build_manager_demo(plan.output, stop=stop)
    if plan.kind == FILE:
        source = Export(plan.source)
    elif plan.kind == FOLDER:
        source = Responses(plan.source)
    elif plan.kind == LIVE and credentials and len(credentials) == 1:
        source = Manager(plan.scope, credentials[0], ca_file=plan.ca_file)
        if source.ca_digest != plan.ca_sha256:
            source.close()
            raise ValueError("trust changed after review")
    else:
        raise ValueError("review the Manager selection")
    events.put(("starting", plan.output))
    return collect(
        plan.scope,
        source,
        plan.output,
        stop=stop,
        progress=lambda count, table, code: events.put(
            ("dashboard_progress", (count, table))
        ),
    )


def save(scope, destination):
    dest = local_output(destination)
    if dest.suffix.lower() != ".json":
        raise ValueError("Choose a new JSON file.")
    data = parse_scope(scope.record()).record()
    write(dest, encode(data))
    if read_json(dest) != data:
        raise ValueError("Manager selection changed during save.")
    return dest


def edit(owner, initial=None):
    import tkinter as tk
    from tkinter import filedialog, ttk

    win = tk.Toplevel(owner)
    win.title("Manager plan  |  RelayMap")
    win.transient(owner)
    box = ttk.Frame(win, padding=20)
    box.grid(sticky="nsew")
    win.columnconfigure(0, weight=1)
    win.rowconfigure(0, weight=1)
    box.columnconfigure(1, weight=1)
    box.rowconfigure(5, weight=1)
    ip = tk.StringVar(win)
    port = tk.StringVar(win, "443")
    result = None
    selected = {k: tk.BooleanVar(win, False) for k in INDIVIDUAL}
    status = tk.StringVar(
        win, "Create a new local file. No credentials or connections are used."
    )
    ttk.Label(box, text="SD-WAN Manager", font=("Segoe UI", 15, "bold")).grid(
        row=0, columnspan=2, sticky="w"
    )
    ttk.Label(
        box,
        text="The inventory request can include every visible device. Only listed IDs can receive follow-ups through this Manager.",
        wraplength=510,
        justify="left",
    ).grid(row=1, columnspan=2, sticky="w", pady=(5, 15))
    for index, (name, value) in enumerate(
        (("Manager IP", ip), ("HTTPS port", port)), 2
    ):
        ttk.Label(box, text=name).grid(row=index, column=0, sticky="w", padx=(0, 18))
        ttk.Entry(box, textvariable=value, width=42).grid(
            row=index, column=1, sticky="ew", pady=4
        )
    ttk.Label(box, text="System IPs, separated by commas or new lines").grid(
        row=4, columnspan=2, sticky="w", pady=(12, 4)
    )
    ids = tk.Text(box, width=56, height=5, wrap="word", font=("Consolas", 10))
    ids.grid(row=5, columnspan=2, sticky="nsew")
    ttk.Label(box, text="Leave all tables unchecked to collect inventory only.").grid(
        row=6, columnspan=2, sticky="w", pady=(12, 5)
    )
    for i, k in enumerate(INDIVIDUAL, 7):
        ttk.Checkbutton(box, text=TITLES[k], variable=selected[k]).grid(
            row=i, columnspan=2, sticky="w"
        )
    ttk.Label(box, textvariable=status, wraplength=480).grid(
        row=11, columnspan=2, sticky="w", pady=12
    )

    def read():
        value = port.get().strip()
        if not re.fullmatch("[0-9]{1,5}", value):
            raise ValueError("Enter a valid port.")
        items = ids.get("1.0", "end").strip()
        return parse_scope(
            {
                "manager": ip.get().strip(),
                "port": int(value),
                "system_ips": [x.strip() for x in re.split(r"[,\n]", items)]
                if items
                else [],
                "tables": [k for k in INDIVIDUAL if selected[k].get()],
            }
        )

    def load(location=None):
        path = location or filedialog.askopenfilename(
            parent=win, title="Choose a Manager scope"
        )
        if not path:
            return
        try:
            stored = parse_scope(read_json(Path(path)))
        except (OSError, ValueError, TypeError):
            status.set("Could not verify this Manager scope.")
            return
        ip.set(stored.manager)
        port.set(str(stored.port))
        ids.delete("1.0", "end")
        ids.insert("1.0", "\n".join(stored.system_ips))
        for key, value in selected.items():
            value.set(key in stored.tables)
        status.set("The original file stays unchanged. Save to a new file.")

    def persist():
        nonlocal result
        try:
            values = read()
            path = filedialog.asksaveasfilename(
                parent=win, defaultextension=".json", title="Save a new Manager scope"
            )
            if path:
                result = save(values, Path(path))
                win.destroy()
        except (ValueError, TypeError, OSError):
            status.set(
                "Use a literal Manager IP, TCP port and unique system IPv4 addresses. Individual tables require at least one system IP. Choose a new file."
            )

    ttk.Button(box, text="Load scope…", command=load).grid(row=12, column=0, sticky="w")
    ttk.Button(box, text="Save new scope…", command=persist).grid(
        row=12, column=1, sticky="e"
    )
    if initial:
        load(initial)
    win.bind("<Escape>", lambda _: win.destroy())
    win.grab_set()
    owner.wait_window(win)
    return result
