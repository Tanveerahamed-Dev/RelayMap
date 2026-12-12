"""Build a local Catalyst Center scope and freeze it before prompting for an access token."""

import re
from dataclasses import dataclass
from pathlib import Path

from . import catalyst_contract as api
from .acquire import digest
from .catalyst_capture import collect
from .catalyst_input import Center, Responses
from .engine import encode, write
from .inventory import read_file, read_json
from .storage import local_folder, local_output
from .vendor_api import tls_context
from .workspace import build_catalyst_demo

NAME = "Catalyst Center"
DEMO = "Simulated controller"
FILES = "Saved JSON responses"
LIVE = "Live HTTPS"
KINDS = (DEMO, FILES, LIVE)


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
    if kind not in (FILES, LIVE) or not config:
        raise ValueError("select a Catalyst Center plan")
    scope = api.parse_scope(read_json(Path(config)))
    pin = api.plan(scope)["plan_sha256"]
    if kind == FILES:
        if not source:
            raise ValueError("select the response directory")
        return Plan(kind, target, scope, pin, source=local_folder(source, strict=True))
    api.live_host(scope)
    trust = local_output(Path(ca)) if ca else None
    raw = read_file(trust, 4 << 20) if trust else None
    tls_context(raw)
    return Plan(
        kind, target, scope, pin, ca_file=trust, ca_sha256=digest(raw) if raw else None
    )


def describe(choice):
    scope = choice.scope
    if choice.kind != LIVE or scope is None:
        raise ValueError("live Catalyst Center review required")
    proposal = api.plan(scope)
    if choice.pin != proposal["plan_sha256"]:
        raise ValueError("plan changed")
    items = [
        f"Cisco Catalyst Center {api.API_VERSION}  ·  {scope.controller}  ·  HTTPS port {scope.port}",
        "One controller. No device logins, token creation, redirect following or retries.",
        "Responses may contain the full inventory. Store the result privately.",
        "The count limits stop processing if exceeded. They do not filter the source.",
        "CA SHA-256  " + (choice.ca_sha256 or "System trust"),
        f"Up to {scope.maximum()} GET requests. Maximum 8 MiB per response and 64 MiB total.",
        "Plan SHA-256  " + choice.pin,
        "",
    ]
    for group in proposal["groups"]:
        items.extend(
            [
                group["table"].capitalize() + "  ·  maximum " + str(group["maximum"]),
                "GET " + group["initial_count"]["path"] + " before and after pages",
                "GET " + group["page_path"],
                f"offset starts at 1. Each limit is at most {scope.page_size}. Stop on a short or repeated page.",
                "",
            ]
        )
    if proposal["topology"]:
        items.extend(
            [
                "Physical topology for the whole visible inventory",
                "GET " + proposal["topology"]["path"],
            ]
        )
    return "\n".join(items)


def run(choice, credentials, stop, events):
    if stop.is_set():
        raise InterruptedError

    def progress(n, table, _reason):
        events.put(("dashboard_progress", (n, table)))

    if choice.kind == DEMO:
        events.put(("starting", choice.output))
        return build_catalyst_demo(choice.output, stop=stop, progress=progress)
    if choice.scope is None or api.plan(choice.scope)["plan_sha256"] != choice.pin:
        raise ValueError("plan digest changed")
    if choice.kind == FILES and choice.source:
        source = Responses(choice.source)
    elif choice.kind == LIVE and credentials and len(credentials) == 1:
        source = Center(choice.scope, credentials[0], ca_file=choice.ca_file)
        if source.ca_digest != choice.ca_sha256:
            source.close()
            raise ValueError("controller trust changed after review")
    else:
        raise ValueError("incomplete Catalyst Center selection")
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
    output = local_output(Path(path))
    if output.suffix.lower() != ".json":
        raise ValueError("save the plan as a JSON file")
    values = api.parse_scope(scope.record()).record()
    write(output, encode(values))
    if read_json(output) != values:
        raise ValueError("file changed while saving")
    return output


def edit(owner, initial=None):
    import tkinter as tk
    from tkinter import filedialog, ttk

    window = tk.Toplevel(owner)
    window.title("Catalyst Center plan  |  RelayMap")
    window.transient(owner)
    box = ttk.Frame(window, padding=18)
    box.grid(sticky="nsew")
    box.columnconfigure(1, weight=1)
    window.columnconfigure(0, weight=1)
    window.rowconfigure(0, weight=1)
    ttk.Label(box, text="Catalyst Center", font=("Segoe UI", 16, "bold")).grid(
        row=0, columnspan=2, sticky="w"
    )
    ttk.Label(
        box,
        text="Choose one controller. Both count checks cover all visible records. A count above the limit stops collection.",
        wraplength=482,
        justify="left",
    ).grid(row=1, columnspan=2, sticky="w", pady=(4, 13))
    config = [
        ("controller", "Controller IP", ""),
        ("port", "HTTPS port", "443"),
        ("page_size", "Rows per page  ·  1 to 500", "100"),
        ("max_devices", "Device limit  ·  1 to 4,096", "500"),
        ("max_interfaces", "Interface limit  ·  0 to 32,768", "0"),
    ]
    fields = {}
    for index, (key, label, default) in enumerate(config, 2):
        fields[key] = tk.StringVar(window, default)
        ttk.Label(box, text=label).grid(row=index, column=0, sticky="w", padx=(0, 20))
        ttk.Entry(box, textvariable=fields[key], width=34).grid(
            row=index, column=1, sticky="ew", pady=5
        )
    include = tk.BooleanVar(window, False)
    ttk.Checkbutton(
        box, variable=include, text="Include the controller’s physical topology"
    ).grid(row=7, columnspan=2, sticky="w", pady=(10, 5))
    ttk.Label(
        box,
        text="Set the interface limit to zero to skip interfaces. Verifying link owners requires interface evidence.",
        wraplength=480,
        justify="left",
    ).grid(row=8, columnspan=2, sticky="w")
    status = tk.StringVar(
        window, "Local plan only. Use an existing access token at live review."
    )
    ttk.Label(box, textvariable=status, wraplength=485, justify="left").grid(
        row=9, columnspan=2, sticky="w", pady=12
    )
    chosen = None

    def read():
        values = {
            "controller": fields["controller"].get().strip(),
            "topology": include.get(),
        }
        for key, label, _ in config[1:]:
            value = fields[key].get().strip()
            if not re.fullmatch(r"[0-9]{1,5}", value):
                raise ValueError("Use digits for " + label.split("  ")[0].lower())
            values[key] = int(value)
        return api.parse_scope(values)

    def update(*_):
        try:
            selected = read()
        except ValueError as exc:
            status.set(str(exc))
            return
        status.set(
            f"Up to {selected.maximum()} GETs. A new local plan contains no credentials."
        )

    def commit():
        nonlocal chosen
        try:
            selected = read()
            filename = filedialog.asksaveasfilename(
                parent=window,
                title="Save a new Catalyst Center plan",
                defaultextension=".json",
                filetypes=[("JSON", "*.json")],
            )
            if filename:
                chosen = save(selected, filename)
                window.destroy()
        except FileExistsError:
            status.set("Choose a new file. The existing plan was kept.")
        except (ValueError, OSError):
            status.set("Check the controller address, limits and new file location.")

    if initial:
        try:
            previous = api.parse_scope(read_json(Path(initial)))
            for key, value in fields.items():
                value.set(str(getattr(previous, key)))
            include.set(previous.topology)
            update()
        except (OSError, ValueError):
            status.set(
                "Could not open that plan. Review the defaults and choose a new file."
            )
    for field in (*fields.values(), include):
        field.trace_add("write", update)
    buttons = ttk.Frame(box)
    buttons.grid(row=10, columnspan=2, sticky="e")
    ttk.Button(buttons, text="Cancel", command=window.destroy).pack(side="left", padx=8)
    ttk.Button(buttons, text="Save new plan…", command=commit).pack(side="left")
    window.bind("<Escape>", lambda _: window.destroy())
    window.grab_set()
    owner.wait_window(window)
    return chosen
