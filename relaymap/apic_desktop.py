"""Build a local Cisco APIC class selection, freeze live scope and check trust."""

import re
from dataclasses import dataclass
from pathlib import Path

from . import apic_contract as api
from .apic_capture import collect
from .apic_input import Controller, Export, Responses
from .engine import digest, encode, write
from .inventory import read_file, read_json
from .storage import local_folder, local_output
from .vendor_api import tls_context
from .workspace import build_apic_demo

NAME = "Cisco APIC"
DEMO = "Cisco DevNet example"
FILE = "Saved ACI export"
FILES = "Saved class responses"
LIVE = "Live HTTPS"
KINDS = (DEMO, FILE, FILES, LIVE)


@dataclass(frozen=True)
class Plan:
    kind: str
    output: Path
    scope: api.Scope | None = None
    pin: str | None = None
    source: Path | None = None
    ca_file: Path | None = None
    ca_sha256: str | None = None


def prepare(kind, output, config=None, source=None, ca=None):
    target = local_output(Path(output))
    if target.exists(follow_symlinks=False):
        raise FileExistsError
    if kind == DEMO:
        return Plan(kind, target)
    if kind == FILE:
        if not source:
            raise ValueError("choose an ACI export")
        path = local_output(Path(source))
        return Plan(
            kind, target, source=path, pin=digest(read_file(path, api.CAPTURE_LIMIT))
        )
    if kind not in (FILES, LIVE) or not config:
        raise ValueError("choose a reviewed APIC scope")
    scope = api.parse_scope(read_json(Path(config)))
    pin = api.review(scope)["plan_sha256"]
    if kind == FILES:
        if not source:
            raise ValueError("choose saved class responses")
        return Plan(kind, target, scope, pin, source=local_folder(source, strict=True))
    api.live_host(scope)
    trust = local_output(Path(ca)) if ca else None
    raw = read_file(trust, 4 << 20) if trust else None
    tls_context(raw)
    return Plan(
        kind, target, scope, pin, ca_file=trust, ca_sha256=digest(raw) if raw else None
    )


def describe(choice):
    if choice.kind != LIVE or choice.scope is None:
        raise ValueError("live APIC review required")
    scope = choice.scope
    api.live_host(scope)
    plan = api.review(scope)
    if plan["plan_sha256"] != choice.pin:
        raise ValueError("APIC plan changed")
    lines = [
        f"Cisco APIC  ·  {scope.controller}  ·  HTTPS port {scope.port}",
        plan["scope_note"],
        "Use an existing authorized read-only session. No device logins.",
        "Only selected properties are saved. Treat the result as sensitive.",
        "CA SHA-256  " + (choice.ca_sha256 or "System trust"),
        "Plan SHA-256  " + choice.pin,
        f"Up to {plan['max_requests']} GETs. Maximum 12 MiB per response. No body or retry.",
        "",
    ]
    for item in plan["requests"]:
        lines.extend(
            [
                f"{item['ordinal']}. GET {item['path']}",
                ", ".join(item["properties"]),
                "",
            ]
        )
    if "fvTenant" in scope.classes:
        lines.append(
            "Tenant list only. Nested policy requires a separate local export."
        )
    return "\n".join(lines)


def run(choice, credentials, stop, events):
    if stop.is_set():
        raise InterruptedError

    def progress(n, table, _error):
        events.put(("apic_progress", (n, table)))

    if choice.kind == DEMO:
        events.put(("starting", choice.output))
        return build_apic_demo(choice.output, stop=stop, progress=progress)
    if choice.kind == FILE and choice.source:
        if digest(read_file(choice.source, api.CAPTURE_LIMIT)) != choice.pin:
            raise ValueError("the selected export changed")
        events.put(("starting", choice.output))
        result = collect(
            None, Export(choice.source), choice.output, stop=stop, progress=progress
        )
        event = result["apic"]["receipts"][0]
        if not event["error"] and event["input_sha256"] != choice.pin:
            raise ValueError("the selected export changed")
        return result
    if choice.scope is None or api.review(choice.scope)["plan_sha256"] != choice.pin:
        raise ValueError("APIC selection changed")
    if choice.kind == FILES and choice.source:
        source = Responses(choice.source)
    elif choice.kind == LIVE and credentials and len(credentials) == 1:
        source = Controller(choice.scope, credentials[0], ca_file=choice.ca_file)
        if source.ca_digest != choice.ca_sha256:
            source.close()
            raise ValueError("APIC trust changed after review")
    else:
        raise ValueError("incomplete APIC review")
    events.put(("starting", choice.output))
    return collect(
        choice.scope,
        source,
        choice.output,
        expected=choice.pin,
        stop=stop,
        progress=progress,
    )


def save(scope, path):
    target = local_output(Path(path))
    if target.suffix.lower() != ".json":
        raise ValueError("save as JSON")
    values = api.parse_scope(scope.record()).record()
    write(target, encode(values))
    if read_json(target) != values:
        raise ValueError("file changed while saving")
    return target


def edit(owner, initial=None):
    import tkinter as tk
    from tkinter import filedialog, ttk

    window = tk.Toplevel(owner)
    window.title("APIC selection  |  RelayMap")
    window.transient(owner)
    window.columnconfigure(0, weight=1)
    box = ttk.Frame(window, padding=18)
    box.grid(sticky="nsew")
    box.columnconfigure(1, weight=1)
    ttk.Label(box, text="Cisco APIC", font=("Segoe UI", 16, "bold")).grid(
        row=0, columnspan=2, sticky="w"
    )
    ttk.Label(
        box,
        text="Select only the classes you need. Each GET can return the entire visible class. This editor saves a local file without connecting.",
        wraplength=495,
        justify="left",
    ).grid(row=1, columnspan=2, sticky="w", pady=(4, 12))
    address = tk.StringVar(window, "")
    port = tk.StringVar(window, "443")
    for i, (label, value) in enumerate(
        (("Controller IP", address), ("HTTPS port", port)), 2
    ):
        ttk.Label(box, text=label).grid(row=i, column=0, sticky="w", padx=(0, 20))
        ttk.Entry(box, textvariable=value, width=32).grid(
            row=i, column=1, sticky="ew", pady=4
        )
    ttk.Label(box, text="Object classes", font=("Segoe UI", 10, "bold")).grid(
        row=4, columnspan=2, sticky="w", pady=(10, 4)
    )
    choices = {}
    labels = (
        "Nodes",
        "Membership",
        "System details",
        "LLDP reports",
        "Explicit pairs",
        "Pair members",
        "vPC domains",
        "Tenant list",
        "Endpoints",
        "Endpoint IPs",
        "Endpoint paths",
    )
    for i, (key, label) in enumerate(zip(api.ROOTS, labels, strict=True)):
        var = tk.BooleanVar(window, i == 0)
        choices[key] = var
        control = ttk.Checkbutton(box, variable=var, text=label + "  ·  " + key)
        control.grid(row=5 + i % 6, column=i // 6, sticky="w", padx=(0, 14), pady=3)
        if i == 0:
            control.state(["disabled"])
    ttk.Label(
        box,
        text="Select explicit pairs before members. Endpoint addresses and paths require endpoints. Nested policies are available from exports only.",
        wraplength=495,
        justify="left",
    ).grid(row=11, columnspan=2, sticky="w", pady=(12, 2))
    status = tk.StringVar(
        window, "Enter a controller address. No credentials are stored."
    )
    ttk.Label(box, textvariable=status, wraplength=495, justify="left").grid(
        row=12, columnspan=2, sticky="w", pady=8
    )
    chosen = None
    previous = None

    def read():
        text = port.get().strip()
        if not re.fullmatch(r"[0-9]{1,5}", text):
            raise ValueError("Use a numeric port.")
        keys = [k for k, v in choices.items() if v.get()]
        # Preserve an unchanged original order. A changed set uses the displayed order.
        if previous and set(keys) == set(previous.classes):
            keys = list(previous.classes)
        return api.parse_scope(
            {"controller": address.get().strip(), "port": int(text), "classes": keys}
        )

    def update(*_):
        try:
            current = read()
            status.set(
                f"Up to {len(current.classes)} GETs. Review paths and properties before using HTTPS."
            )
        except ValueError as exc:
            status.set(str(exc))

    def commit():
        nonlocal chosen
        try:
            current = read()
            filename = filedialog.asksaveasfilename(
                parent=window,
                title="Save a new APIC plan",
                defaultextension=".json",
                filetypes=[("JSON", "*.json")],
            )
            if filename:
                chosen = save(current, filename)
                window.destroy()
        except FileExistsError:
            status.set("Choose a new file. The existing plan was kept.")
        except (ValueError, OSError):
            status.set("Check the address, port, classes and new file location.")

    if initial:
        try:
            previous = api.parse_scope(read_json(Path(initial)))
            address.set(previous.controller)
            port.set(str(previous.port))
            for key, var in choices.items():
                var.set(key in previous.classes)
            update()
        except (OSError, ValueError):
            status.set(
                "Could not load this selection. Choose the classes and a new file."
            )
    for variable in (address, port, *choices.values()):
        variable.trace_add("write", update)
    buttons = ttk.Frame(box)
    buttons.grid(row=13, columnspan=2, sticky="e")
    ttk.Button(buttons, text="Cancel", command=window.destroy).pack(side="left", padx=8)
    ttk.Button(buttons, text="Save new plan…", command=commit).pack(side="left")
    window.bind("<Escape>", lambda _: window.destroy())
    window.grab_set()
    owner.wait_window(window)
    return chosen
