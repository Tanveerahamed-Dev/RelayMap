"""Native, read-only view of a local pinned application evidence question."""

from dataclasses import dataclass
from pathlib import Path
from queue import Empty, SimpleQueue
import re
from threading import Thread

from .application_input import explain_saved_application
from .application_report import _check, _excerpt_plan

_HEX = re.compile(r"[0-9a-f]{64}", re.ASCII | re.IGNORECASE)
_EMPTY = "No verified result. Choose the three local inputs and independently kept digests, then run the review."
_SCOPE = (
    "Saved declarations and IPv4 route tables only. Protocol and port select the declaration; "
    "they do not enter route lookup. This does not run a service test, open a device session, or create a report."
)
_TABS = ("Declaration", "Forward RIB", "Return RIB", "Pins and limits")
_FIELDS = (
    ("snapshot", "Selected snapshot folder", "folder"),
    ("bindings", "Reviewed service bindings JSON", "json"),
    ("question", "Exact selector question JSON", "json"),
    ("snapshot_sha", "Snapshot SHA-256 (required)", None),
    ("bindings_sha", "Bindings file SHA-256 (required)", None),
    ("question_sha", "Question file SHA-256 (optional)", None),
)


@dataclass(frozen=True)
class _Action:
    snapshot: Path
    bindings: Path
    question: Path
    snapshot_sha: str
    bindings_sha: str
    question_sha: str | None


@dataclass(frozen=True)
class _View:
    heading: str
    declaration: str
    forward: str
    returned: str
    limits: str

    @property
    def tabs(self):
        return self.declaration, self.forward, self.returned, self.limits


@dataclass(frozen=True)
class _Failure:
    message: str


def _path(values, key, label, *, json=False):
    text = values.get(key, "").strip()
    if not text:
        raise ValueError("Choose " + label + ".")
    if (len(text) > 2048 or text.startswith(("//", "\\\\"))
            or (re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", text) and not re.match(r"^[A-Za-z]:[/\\]", text))
            or any(ord(ch) < 32 or ch == '"' for ch in text)):
        raise ValueError(f"Choose an ordinary local path for {label}. Do not use a URL or network share.")
    path = Path(text)
    if ".." in path.parts or path.drive and not path.is_absolute():
        raise ValueError(f"Choose a local path without parent segments for {label}.")
    if json and path.suffix.casefold() != ".json":
        raise ValueError(f"Choose a .json file for {label}.")
    return path


def _pin(values, key, label, *, optional=False):
    value = values.get(key, "").strip()
    if not value and optional:
        return None
    if not _HEX.fullmatch(value):
        raise ValueError(label + " needs 64 hexadecimal characters from your independent receipt.")
    return value.lower()


def _make_action(values):
    return _Action(
        _path(values, "snapshot", "the selected snapshot folder"),
        _path(values, "bindings", "the reviewed bindings file", json=True),
        _path(values, "question", "the exact selector question file", json=True),
        _pin(values, "snapshot_sha", "Snapshot SHA-256"),
        _pin(values, "bindings_sha", "Bindings file SHA-256"),
        _pin(values, "question_sha", "Question file SHA-256", optional=True),
    )


def _plain(value, maximum=160):
    if value is None:
        return "not recorded"
    text = "".join(ch if ch.isprintable() else " " for ch in str(value)[:maximum + 1])
    return text if len(text) <= maximum else text[:maximum] + "…"


def _scope(value):
    return "@unnamed (not default)" if value in ("", "@unnamed") else _plain(value, 64)


def _anchor(value, *, address="address"):
    return (f"{_plain(value['device'], 96)} / {_plain(value[address], 18)} / {_scope(value['vrf'])}"
            if value else "No declaration selected.")


def _gaps(items, limit=10):
    codes = [f"  • {_plain(item, 120)}" for item in (items or ())[:limit]]
    if len(items or ()) > limit:
        codes.append(f"  • {len(items) - limit} more reasons in the full local CLI result.")
    return codes


def _locator(value):
    if not value:
        return "No saved result locator."
    row = value.get("row")
    bound = value.get("binding") == "bound" and type(row) is int and row >= 1
    label = f"one-based saved row {row:,}" if bound else "no bound native row"
    basis = ("current in this saved run, not live" if value.get("basis") == "current"
             else _plain(value.get("basis"), 30))
    digest = f" · reply SHA-256 {_plain(value['sha256'], 64)}" if value.get("sha256") else ""
    origin = f" · origin {_plain(value['origin_snapshot'], 32)}" if value.get("origin_snapshot") else ""
    return (f"{_plain(value.get('device'), 96)} / {_plain(value.get('dataset'), 80)} · "
            f"{label} · {_plain(value.get('binding'), 40)} · {basis}{origin}{digest}")


def _direction(name, view, sample):
    state = "Recorded RIB direction" if view["pair_status"] == "recorded_rib_direction" else "Held RIB direction"
    branches = view["branches"]
    lines = [
        f"{name} RIB: {state}",
        "Declared start: " + _anchor(view["declared_start"], address="ip"),
        "Declared terminal: " + _anchor(view["declared_terminal"], address="ip"),
        (f"Excerpts: {len(sample)} of {len(branches)} saved branches, "
         f"{sum(count for _, count in sample)} of {sum(len(branch['steps']) for branch in branches)} saved steps. "
         "At most 3 branches and 6 steps are shown across both directions."),
    ]
    if view["truncated"]:
        lines.append("The underlying RIB result also reached its own branch limit.")
    if view.get("pair_gaps"):
        lines += ["Held reasons:", *_gaps(view["pair_gaps"])]
    for index, count in sample:
        branch = branches[index]
        kind = "Recorded candidate" if branch.get("evidence_status") == "recorded_candidate" else "Withheld candidate"
        lines += ["", f"Branch {index + 1} excerpt: {kind}; stop {_plain(branch['stop'], 104)}",
                  f"Stopped on saved candidate device {_plain(branch['device'], 96)}.",
                  *_gaps(branch.get("evidence_gaps"), 6)]
        if not count:
            lines.append("No route rows from this branch appear in this excerpt.")
        for n, step in enumerate(branch["steps"][:count], 1):
            lines += [f"  {n}. {_plain(step['device'], 96)} · prefix {_plain(step['prefix'], 34)} · "
                      f"scope {_scope(step['vrf'])} · next-hop value {_plain(step.get('via'), 20)}",
                      "     Route locator: " + _locator(step.get("route_receipt"))]
            owner = step.get("owners") or ()
            if owner:
                lines.append("     First interface-owner candidate: " + _locator(owner[0].get("receipt")))
    lines += ["", _plain(view.get("receipt_scope"), 900)]
    return "\n".join(lines)


def _project(result):
    pins = _check(result)
    choice, ident, manifest = result["selection"], result["identity"], result["manifest"]
    recorded = result["status"] == "recorded_service_rib_pair"
    heading = "Exact declaration selected · recorded RIB pair" if recorded else "Evidence held · no service outcome inferred"
    identity = {
        "declared_binding_selected": "Exact service declaration selected",
        "not_attempted": "Identity not evaluated",
        "inconclusive": "No qualified declaration",
    }[ident["status"]]
    declarations = [
        "Operator-declared identity, not an observed service or host owner.",
        f"Workload: {_plain(choice['workload'], 64)}",
        f"Service: {_plain(choice['service'], 64)}",
        f"Requested revision: {_plain(choice['revision'], 64)}",
        f"Bindings revision: {_plain(manifest['revision'], 64)}",
        f"Transport selector: {_plain(choice['protocol'].upper(), 4)}/{_plain(choice['port'], 5)}",
        "Protocol and port do not enter route lookup.",
        f"Identity outcome: {identity}",
        f"One-based declaration row: {_plain(ident.get('row_number'), 3)}",
        f"Declared query source: {_anchor(result['source'])}",
        f"Selected declaration’s destination: {_anchor(ident.get('binding'))}",
    ]
    if not recorded:
        declarations += ["", "Reason: " + _plain(result.get("reason"), 120), *_gaps(result.get("evidence_gaps"))]
    routing = result.get("routing")
    if routing is None:
        forward = returned = ("No saved RIB direction attached to this result. This does not mean a route is absent "
                              "or a service is down.")
    else:
        budget = _excerpt_plan(routing)
        forward = _direction("Forward", routing["forward"], budget["forward"])
        returned = _direction("Return", routing["return"], budget["return"])
    question_check = "independent pin checked" if pins["expected_question_checked"] else "no independent question pin supplied"
    limits = [
        f"Selected saved run: {_plain(result['snapshot'], 32)} · source {_plain(result.get('snapshot_source'), 50)}",
        f"Bindings target run: {_plain(manifest['snapshot'], 32)}",
        f"Snapshot file SHA-256 (checked): {pins['snapshot_sha256']}",
        f"Bindings file SHA-256 (checked): {pins['bindings_file_sha256']}",
        f"Question file SHA-256 ({question_check}): {pins['question_file_sha256']}",
        f"Canonical declaration content SHA-256 (not a file pin): {manifest['canonical_sha256']}",
        "",
        "A digest binds bytes; it does not verify who declared them, collection time or live network truth.",
        _plain(result["receipt_scope"], 950),
        "Not established:",
        *[f"  • {_plain(term.replace('_', ' '), 100)}" for term in result["unestablished"][:20]],
        "",
        "Keep this view private. The selected files can contain workload labels, device names and IPv4 addresses.",
    ]
    return _View(heading, "\n".join(declarations), forward, returned, "\n".join(limits))


def _run_action(action):
    result = explain_saved_application(
        action.snapshot, action.bindings, action.question, expected=action.snapshot_sha,
        expected_bindings=action.bindings_sha, expected_question=action.question_sha, report=None,
    )
    return _project(result)


def _worker(action, events):
    try:
        output = _run_action(action)
    except FileNotFoundError:
        output = _Failure("A selected local file or directory was not found. Check all three choices.")
    except ValueError as exc:
        message = _plain(exc, 320)
        if message in ("unsafe_local_folder", "unsafe_local_file", "local_file_changed"):
            message = "A selected input is not a stable, ordinary local file or directory."
        output = _Failure(message)
    except OSError:
        output = _Failure("A selected local input could not be read. Check the path and access permissions.")
    except Exception:
        output = _Failure("The local application review could not finish. No evidence is displayed.")
    events.put(output)


class _ApplicationPanel:
    def __init__(self, owner, tk, ttk, dialogs):
        self.tk, self.dialogs = tk, dialogs
        self.window = win = tk.Toplevel(owner)
        self.prior_grab = win.grab_current()
        win.withdraw()
        win.title("RelayMap | Saved application evidence")
        win.transient(owner)
        win.minsize(610, 450)
        win.geometry(f"{min(880, win.winfo_screenwidth() - 60)}x{min(705, win.winfo_screenheight() - 90)}")
        win.protocol("WM_DELETE_WINDOW", self.close)
        win.bind("<Escape>", self.close)
        win.bind("<Control-Return>", self._start)
        win.bind("<Destroy>", self._destroyed, add="+")
        body = ttk.Frame(win, padding=12)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(5, weight=1)
        ttk.Label(body, text="Declared service and saved routes", font=("TkDefaultFont", 14, "bold")).grid(row=0, sticky="w")
        self.summary = ttk.Label(body, text=_SCOPE, wraplength=790, justify="left")
        self.summary.grid(row=1, sticky="ew", pady=(4, 8))
        fields = ttk.Frame(body)
        fields.grid(row=2, sticky="ew")
        fields.columnconfigure(1, weight=1)
        self.fields, self.controls = {}, []
        for row, (key, label, picker) in enumerate(_FIELDS):
            variable = self.fields[key] = tk.StringVar(master=win)
            ttk.Label(fields, text=label).grid(row=row, column=0, sticky="w", padx=(0, 8), pady=2)
            entry = ttk.Entry(fields, textvariable=variable)
            entry.grid(row=row, column=1, sticky="ew", pady=2)
            if row == 0:
                self.first = entry
            self.controls.append(entry)
            if picker:
                button = ttk.Button(fields, text=f"Choose {'folder' if picker == 'folder' else 'file'}…",
                                    command=lambda k=key, p=picker, title=label: self._choose(k, p, title))
                button.grid(row=row, column=2, sticky="ew", padx=(6, 0))
                self.controls.append(button)
        ttk.Label(body, text="Use separately kept file digests. Paste 64 hexadecimal characters.").grid(
            row=3, sticky="w", pady=(3, 0)
        )
        bar = ttk.Frame(body)
        bar.grid(row=4, sticky="ew", pady=(5, 8))
        self.run = ttk.Button(bar, text="Review saved evidence", command=self._start)
        self.run.pack(side="left")
        self.controls.append(self.run)
        ttk.Label(bar, text="Ctrl+Enter runs · Ctrl+Tab changes evidence tab").pack(side="left", padx=7)
        ttk.Button(bar, text="Close", command=self.close).pack(side="right")

        self.book = ttk.Notebook(body)
        self.book.grid(row=5, sticky="nsew")
        self.book.enable_traversal()
        self.views = []
        for title in _TABS:
            frame = ttk.Frame(self.book, padding=6)
            self.book.add(frame, text=title)
            content = tk.Text(frame, wrap="word", width=52, height=8, state="disabled", takefocus=True)
            scroll = ttk.Scrollbar(frame, orient="vertical", command=content.yview)
            content.configure(yscrollcommand=scroll.set)
            scroll.pack(side="right", fill="y")
            content.pack(side="left", fill="both", expand=True)
            self.views.append(content)
        self.status = tk.StringVar(master=win, value=_EMPTY)
        self.footer = ttk.Label(body, textvariable=self.status, wraplength=790, justify="left")
        self.footer.grid(row=6, sticky="ew", pady=(6, 0))

        self.result, self.poll, self.busy = None, None, False
        self.events = SimpleQueue()
        self._clear()
        for var in self.fields.values():
            var.trace_add("write", self._changed)
        win.bind("<Configure>", self._resize, add="+")
        win.deiconify()
        win.update_idletasks()
        win.grab_set()
        self.first.focus_set()

    def _resize(self, event):
        if event.widget is self.window:
            width = max(270, event.width - 32)
            self.summary.configure(wraplength=width)
            self.footer.configure(wraplength=width)

    def _choose(self, key, picker, title):
        if self.busy:
            return
        chosen = (self.dialogs.askdirectory(parent=self.window, title=title, mustexist=True)
                  if picker == "folder" else self.dialogs.askopenfilename(
                      parent=self.window, title=title, filetypes=(("JSON files", "*.json"),),
                  ))
        if chosen:
            self.fields[key].set(chosen)

    def _fill(self, texts):
        for area, content in zip(self.views, texts):
            area.configure(state="normal")
            area.delete("1.0", "end")
            area.insert("1.0", content)
            area.configure(state="disabled")
            area.yview_moveto(0)

    def _clear(self):
        self.result = None
        self._fill((_EMPTY,) * len(_TABS))

    def _changed(self, *_):
        if self.result is not None:
            self._clear()
            self.status.set("Inputs changed. Run the new explicit selection to review it.")

    def _start(self, _event=None):
        if self.busy:
            return "break"
        self._clear()
        try:
            action = _make_action({key: value.get() for key, value in self.fields.items()})
        except ValueError as exc:
            self.status.set(str(exc))
            return "break"
        self.busy = True
        for control in self.controls:
            control.state(("disabled",))
        self.status.set("Reading the explicit saved inputs and checking the pins. Nothing is being written.")
        try:
            Thread(target=_worker, args=(action, self.events), daemon=True, name="RelayMap application evidence").start()
        except RuntimeError:
            self._unlock()
            self.status.set("Could not start the local review. No result was displayed.")
            return "break"
        self.poll = self.window.after(60, self._collect)
        return "break"

    def _unlock(self):
        self.busy = False
        for control in self.controls:
            control.state(("!disabled",))

    def _collect(self):
        self.poll = None
        try:
            result = self.events.get_nowait()
        except Empty:
            self.poll = self.window.after(60, self._collect)
            return
        self._unlock()
        if isinstance(result, _Failure):
            self.status.set(result.message)
            self.run.focus_set()
            return
        self.result = result
        self._fill(result.tabs)
        self.status.set(result.heading)
        self.book.select(0)
        self.views[0].focus_set()

    def _destroyed(self, event):
        if event.widget is self.window and self.poll is not None:
            self.window.after_cancel(self.poll)
            self.poll = None

    def close(self, _event=None):
        if self.busy:
            self.status.set("This local read is still running. Close after it finishes.")
        else:
            previous = self.prior_grab
            self.window.destroy()
            if previous is not None:
                try:
                    if previous.winfo_exists():
                        previous.grab_set()
                        previous.focus_set()
                except self.tk.TclError:
                    pass
        return "break"


def open_application_evidence(parent):
    """Open or reuse one app-owned saved evidence viewport without starting a read."""
    import tkinter as tk
    from tkinter import filedialog, ttk

    owner = parent.winfo_toplevel()
    prior = getattr(owner, "_relaymap_application_panel", None)
    if prior is not None and prior.window.winfo_exists():
        prior.window.lift()
        prior.window.focus_set()
        return prior.window
    view = _ApplicationPanel(owner, tk, ttk, filedialog)
    owner._relaymap_application_panel = view
    return view.window
