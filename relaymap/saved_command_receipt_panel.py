"""Read one expressly selected saved Files receipt in a private app-owned panel."""

from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from queue import Empty, SimpleQueue
import re
from threading import Thread

from .catalog import COMMANDS
from .saved_command_receipt import _selection
from .saved_command_receipt_entry import build_saved_command_receipt
from .saved_command_receipt_report import _ADDRESS, _BIND, _ORIGIN, _PROFILE, _REASON, _validate

_TITLE = "Saved reply receipt"
_EMPTY = "No verified receipt. Choose the saved folder and enter its independently kept SHA-256."
_SCOPE = (
    "Read one selected saved dataset. This does not send a command, collect new data, write files, "
    "or open a browser. Only indexed field names, not their values, can be shown."
)
_TABS = ("Saved Files response", "Installed catalog", "Native row shape")
_FIELDS = (
    ("folder", "Saved snapshot folder", True),
    ("expected", "Snapshot SHA-256", False),
    ("device", "Exact saved device selector", False),
    ("dataset", "Exact saved dataset key", False),
    ("row", "Native row, one-based (optional)", False),
)
_HEX = re.compile(r"[0-9a-f]{64}", re.ASCII | re.IGNORECASE)
_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_TOKEN = re.compile(r"[a-z][a-z0-9_]{0,95}", re.ASCII)
_URI = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_DRIVE = re.compile(r"^[A-Za-z]:[/\\]")
_ROW = re.compile(r"[1-9][0-9]{0,6}", re.ASCII)


@dataclass(frozen=True)
class _Action:
    folder: Path
    expected: str
    device: str
    dataset: str
    row: int | None


@dataclass(frozen=True)
class _View:
    heading: str
    tabs: tuple[str, ...]


@dataclass(frozen=True)
class _Failure:
    message: str


def _make_action(values):
    form = {key: values.get(key, "").strip() for key, *_ in _FIELDS}
    path = form["folder"]
    if not path:
        raise ValueError("Choose the saved snapshot folder.")
    if (len(path) > 2048 or path.startswith(("//", "\\\\"))
            or (_URI.match(path) and not _DRIVE.match(path))
            or any(ord(c) < 32 or c == '"' for c in path) or ".." in PureWindowsPath(path).parts or ".." in Path(path).parts):
        raise ValueError("Choose an ordinary local snapshot folder, not a URL or network share.")
    if not _HEX.fullmatch(form["expected"]):
        raise ValueError("Snapshot SHA-256 needs 64 hexadecimal characters from your independent record.")
    if form["row"] and not _ROW.fullmatch(form["row"]):
        raise ValueError("Native row needs a one-based number from 1 to 1,000,000.")
    row = int(form["row"]) if form["row"] else None
    try:
        _selection(form["device"], form["dataset"], row)
    except ValueError as exc:
        raise ValueError(str(exc)) from None  # This validator's two messages do not contain supplied values.
    return _Action(Path(path), form["expected"].lower(), form["device"], form["dataset"], row)


def _match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _words(value):
    return value.replace("_", " ") if _match(_TOKEN, value) else "Not reported"


def _named(values, key, missing):
    return values.get(key, missing) if isinstance(key, str) else missing


def _profile(profile):
    if profile is None:
        return []
    declared = profile.get("declared")
    effective = profile.get("effective")
    lines = ["", "Saved profile decision: " + _PROFILE[profile["selection"]],
             "  Declared profile: " + (declared if isinstance(declared, str) and declared in (*COMMANDS, "auto") else "Not recorded"),
             "  Effective saved profile: " + (effective if isinstance(effective, str) and effective in COMMANDS else "Not resolved"),
             "  Requires a saved version decision: " + ("Yes" if profile["version_required"] else "No")]
    if type(profile.get("version_result_number")) is int:
        lines.append(f"  One-based saved version dataset position: {profile['version_result_number']}")
    if _match(_HEX, profile.get("version_raw_sha256")):
        lines.append(f"  Saved version response SHA-256: {profile['version_raw_sha256']}")
    return lines


def _response(result, dataset, saved, origin, profile):
    selected = dataset if not _ADDRESS.search(dataset) else "Address-like dataset label withheld"
    lines = [
        "Selected device (label withheld)",
        f"Exact saved dataset key: {selected}",
        f"Saved run ID: {result['snapshot']}",
        f"Snapshot SHA-256: {result['snapshot_sha256']}",
        "",
        "Saved Files response",
    ]
    if saved is not None:
        lines += [
            f"  Saved device index (zero-based): {saved['device_index']}",
            f"  Saved dataset position (one-based): {saved['result_number']}",
            "  Saved status: " + _words(saved["status"]),
            "  Saved phase: " + _words(saved["phase"]),
            "  Delivery: " + ("Offline Files input, not a recorded send" if saved["delivery"] == "offline"
                              else _words(saved["delivery"])),
            f"  Saved response SHA-256: {saved.get('raw_sha256') or 'Not recorded'}",
        ]
        if _match(_TOKEN, saved.get("reason")):
            lines.append("  Saved response reason: " + saved["reason"])
        if saved.get("clock") == "local_processing":
            lines.append("  Clock basis: local processing, not device observation time.")
    else:
        lines.append("No qualifying saved Files response receipt is shown.")
    if origin is not None:
        lines += ["", "Evidence origin: " + _ORIGIN[origin["basis"]], f"  Origin run ID: {origin['snapshot']}"]
        if origin.get("snapshot_sha256"):
            lines.append(f"  Earlier origin SHA-256: {origin['snapshot_sha256']}")
    lines.extend(_profile(profile))
    lines.extend(("", "A checked digest identifies saved input bytes, not a device, author, send, or observation time."))
    return "\n".join(lines)


def _catalog(reader):
    if reader is None:
        return "No installed fixed catalog or template receipt qualified for this selection."
    lines = [
        _BIND[reader["command_binding"]], "",
        f"Logical fixed index ID (not a file path): {reader['entry_id']}",
        f"Installed RelayMap version: {reader['installed_relaymap_version']}",
        f"Installed source index SHA-256: {reader['source_index_sha256']}",
        f"Pinned upstream template revision: {reader['ntc_revision']}",
        f"Upstream index SHA-256: {reader['upstream_ntc_index_sha256']}",
        f"Upstream index position (not a response line): {reader['ntc_index_line']}",
        f"Upstream index match: {reader['ntc_index_match']}",
    ]
    if reader["catalog_command"] is not None:
        lines.append(f"Observed catalog label, not a command to send: {reader['catalog_command']}")
    templates = reader["configured_templates"]
    lines += ["", "Installed configured template receipts in configured order:"]
    lines += [f"  {i}. {template['name']}\n     SHA-256 {template['sha256']}" for i, template in enumerate(templates, 1)]
    if not templates:
        lines.append("  No configured templates were listed.")
    lines += ["", "The installed metadata was checked independently. It does not identify the historical reader, "
              "show a template execution trace, or map any raw response line."]
    return "\n".join(lines)


def _native(native, row, reason):
    lines = [f"Requested one-based native row: {row}" if row is not None else "No specific native row was requested."]
    if native is None:
        lines.append("No accepted saved native table is available.")
    else:
        lines += [
            f"Saved native row count: {native['row_count']}",
            "Saved table storage: " + ("Paged" if native["storage"] == "paged" else "Inline"),
        ]
        if native.get("recorded_nonempty_fields") is not None:
            lines += [f"Selected one-based native row (not a physical line): {native['row_number']}",
                      "", "Indexed field names with a saved nonempty value:"]
            lines += ["  • " + item for item in native["recorded_nonempty_fields"]]
        elif row is not None:
            lines.append(_named(_REASON, reason, "No qualified selected native row is shown."))
        if native["row_count"] == 0:
            lines.append("Zero accepted rows apply to this saved input only, not to a live table.")
    lines += ["", "Field names only. No values, raw lines, normalized entities, relationships, forwarding, or reachability are established."]
    return "\n".join(lines)


def _project(result, action):
    choices = result.get("selection") if isinstance(result, dict) else None
    if (not isinstance(choices, dict) or result.get("snapshot_sha256") != action.expected or
        (choices.get("device"), choices.get("dataset"), choices.get("native_row")) != (action.device, action.dataset, action.row)):
        raise ValueError("saved receipt does not match its exact selection")
    dataset, row, origin, profile, saved, reader, native = _validate(result)
    reason = result["reason"]
    status = "Recorded native receipt" if result["status"] == "recorded_native_receipt" else "Held"
    heading = status + " · " + _named(_REASON, reason, "Review the saved receipt reason.")
    tabs = (
        _response(result, dataset, saved, origin, profile),
        _catalog(reader),
        _native(native, row, reason),
    )
    if any(len(item) > 20 << 10 for item in tabs):
        raise ValueError("saved receipt view exceeds its excerpt bound")
    return _View(heading, tabs)


_ERROR = {
    "choose one exact device in the verified snapshot": "This exact device selector does not exist in the selected saved run.",
    "snapshot digest mismatch": "Snapshot SHA-256 did not match the selected saved run.",
    "unsafe_local_folder": "The selected input is not an ordinary local folder.",
    "unsafe_local_file": "A selected input is not an ordinary local file.",
    "local_file_changed": "A selected saved file changed during verification. Recheck the input and its SHA-256.",
    "selected saved response changed after verification": "The selected saved response changed after verification. No evidence is shown.",
}


def _worker(action, queue):
    try:
        value = _project(build_saved_command_receipt(
            action.folder, action.device, action.dataset, expected=action.expected, native_row=action.row, report=None,
        ), action)
    except FileNotFoundError:
        value = _Failure("The selected saved folder or a required receipt was not found.")
    except ValueError as exc:
        value = _Failure(_ERROR.get(str(exc), "The exact saved receipt could not be verified. Check the selected folder, "
                                    "independent SHA-256 and saved selectors. No evidence is shown."))
    except OSError:
        value = _Failure("A selected saved input could not be read. No evidence is shown.")
    except Exception:
        value = _Failure("The local receipt could not be completed. No evidence is shown.")
    queue.put(value)


class _Cycle:
    """No previous projection may apply to a changed selection."""

    def __init__(self):
        self.busy = self.edited = False
        self.view = None

    def start(self, values):
        if self.busy:
            return None
        self.view = None
        action = _make_action(values)
        self.busy, self.edited = True, False
        return action

    def change(self):
        self.view = None
        if self.busy:
            self.edited = True

    def finish(self, result):
        if not self.busy:
            return None, None
        self.busy = False
        self.view = None
        if self.edited:
            return None, "Inputs changed during verification. Read the exact new selection."
        if isinstance(result, _Failure):
            return None, result.message
        if (not isinstance(result, _View) or not isinstance(result.heading, str)
                or not isinstance(result.tabs, tuple) or len(result.tabs) != len(_TABS)
                or any(not isinstance(value, str) for value in result.tabs)):
            return None, "The local receipt did not return valid display evidence."
        self.view = result
        return result, result.heading


class _ReceiptPanel:
    def __init__(self, owner, tk, ttk, dialogs, *, folder="", expected=""):
        self.owner, self.tk, self.dialogs = owner, tk, dialogs
        self.previous_focus, self.previous_grab = owner.focus_get(), owner.grab_current()
        self.window = win = tk.Toplevel(owner)
        win.withdraw()
        win.title("RelayMap | " + _TITLE)
        win.transient(owner)
        win.minsize(560, 436)
        win.geometry(f"{min(830, win.winfo_screenwidth() - 50)}x{min(670, win.winfo_screenheight() - 70)}")
        win.protocol("WM_DELETE_WINDOW", self.close)
        win.bind("<Escape>", self.close)
        win.bind("<Control-Return>", self.start)
        win.bind("<Destroy>", self._destroyed, add="+")
        self.cycle, self.queue, self.poll = _Cycle(), SimpleQueue(), None
        body = ttk.Frame(win, padding=12)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(5, weight=1)
        ttk.Label(body, text=_TITLE, font=("TkDefaultFont", 14, "bold")).grid(row=0, sticky="w")
        self.scope = ttk.Label(body, text=_SCOPE, justify="left", wraplength=750)
        self.scope.grid(row=1, sticky="ew", pady=(3, 7))
        input_area = ttk.LabelFrame(body, text="Exact local selection and independent pin", padding=6)
        input_area.grid(row=2, sticky="ew")
        input_area.columnconfigure(1, weight=1)
        self.fields, self.controls = {}, []
        prefill = {"folder": folder if isinstance(folder, str) and len(folder) <= 2048 else "",
                   "expected": expected if isinstance(expected, str) and len(expected) <= 80 else ""}
        for i, (key, title, pick) in enumerate(_FIELDS):
            value = self.fields[key] = tk.StringVar(master=win, value=prefill.get(key, ""))
            entry = ttk.Entry(input_area, textvariable=value)
            label = ttk.Label(input_area, text=title)
            label.grid(row=i, column=0, sticky="w", padx=(0, 7), pady=1)
            label.bind("<Button-1>", lambda _event, field=entry: field.focus_set())
            entry.grid(row=i, column=1, sticky="ew", pady=1)
            self.controls.append(entry)
            if (key == "folder" and not (prefill["folder"] and prefill["expected"])) or (
                key == "device" and prefill["folder"] and prefill["expected"]
            ):
                self.first = entry
            if pick:
                button = ttk.Button(input_area, text="Choose snapshot…", command=self._choose)
                button.grid(row=i, column=2, sticky="ew", padx=(6, 0))
                self.controls.append(button)
        menu = ttk.Frame(body)
        menu.grid(row=3, sticky="ew", pady=(7, 3))
        self.run = ttk.Button(menu, text="Read saved receipt", command=self.start)
        self.run.pack(side="left")
        ttk.Label(menu, text="Ctrl+Enter runs; Ctrl+Tab switches tabs.").pack(side="left", padx=7)
        end = ttk.Button(menu, text="Close", command=self.close)
        end.pack(side="right")
        self.controls.extend((self.run, end))
        self.status = tk.StringVar(master=win, value=_EMPTY)
        self.status_label = ttk.Label(body, textvariable=self.status, justify="left", wraplength=750)
        self.status_label.grid(row=4, sticky="ew", pady=(0, 5))
        self.book = ttk.Notebook(body, takefocus=True)
        self.book.grid(row=5, sticky="nsew")
        self.book.enable_traversal()
        self.pages = []
        for title in _TABS:
            tab = ttk.Frame(self.book, padding=5)
            self.book.add(tab, text=title)
            text = tk.Text(tab, wrap="word", width=47, height=7, state="disabled", takefocus=True)
            scroll = ttk.Scrollbar(tab, orient="vertical", command=text.yview, takefocus=False)
            text.configure(yscrollcommand=scroll.set)
            scroll.pack(side="right", fill="y")
            text.pack(side="left", fill="both", expand=True)
            for key, back in (("<Tab>", False), ("<Shift-Tab>", True), ("<ISO_Left_Tab>", True)):
                text.bind(key, lambda event, reverse=back: self._traverse(event, reverse))
            text.bind("<Control-a>", self._select_all)
            self.pages.append(text)
        self._fill()
        for var in self.fields.values():
            var.trace_add("write", self._changed)
        win.bind("<Configure>", self._resize, add="+")
        win.deiconify()
        win.update_idletasks()
        win.grab_set()
        self.first.focus_set()

    @staticmethod
    def _traverse(event, backwards):
        target = event.widget.tk_focusPrev() if backwards else event.widget.tk_focusNext()
        if target is not None:
            target.focus_set()
        return "break"

    @staticmethod
    def _select_all(event):
        event.widget.tag_add("sel", "1.0", "end-1c")
        return "break"

    def _fill(self, view=None):
        content = view.tabs if view is not None else (_EMPTY,) * len(_TABS)
        for page, value in zip(self.pages, content, strict=True):
            page.configure(state="normal")
            page.delete("1.0", "end")
            page.insert("1.0", value)
            page.configure(state="disabled")
            page.yview_moveto(0)

    def _resize(self, event):
        if event.widget is self.window:
            for label in (self.scope, self.status_label):
                label.configure(wraplength=max(280, event.width - 34))

    def _choose(self):
        if self.cycle.busy:
            return
        selection = self.dialogs.askdirectory(parent=self.window, title="Choose the saved snapshot folder", mustexist=True)
        if selection:
            self.fields["folder"].set(selection)

    def _changed(self, *_):
        had_result = self.cycle.view is not None
        self.cycle.change()
        if had_result:
            self._fill()
        if not self.cycle.busy:
            self.status.set("Inputs changed. Read the exact new selection to show evidence.")

    def _lock(self, busy):
        for widget in self.controls:
            widget.state(("disabled" if busy else "!disabled",))

    def start(self, _event=None):
        if self.cycle.busy:
            return "break"
        self._fill()
        try:
            action = self.cycle.start({key: value.get() for key, value in self.fields.items()})
        except ValueError as exc:
            self.status.set(str(exc))
            return "break"
        self._lock(True)
        self.status.set("Verifying the exact saved snapshot and selected reply. Nothing is being written.")
        try:
            Thread(target=_worker, args=(action, self.queue), daemon=True, name="RelayMap saved reply receipt").start()
        except RuntimeError:
            self._finish(_Failure("Could not start the local verification. No evidence is shown."))
            return "break"
        self.poll = self.window.after(55, self._poll)
        return "break"

    def _poll(self):
        self.poll = None
        try:
            value = self.queue.get_nowait()
        except Empty:
            self.poll = self.window.after(55, self._poll)
            return
        self._finish(value)

    def _finish(self, result):
        view, heading = self.cycle.finish(result)
        self._lock(False)
        if heading is None:
            return
        self.status.set(heading)
        self._fill(view)
        if view is not None:
            self.book.select(0)
            self.pages[0].focus_set()
        else:
            self.run.focus_set()

    def _destroyed(self, event):
        if event.widget is self.window:
            if self.poll is not None:
                self.window.after_cancel(self.poll)
                self.poll = None
            if getattr(self.owner, "_relaymap_saved_reply_receipt", None) is self:
                del self.owner._relaymap_saved_reply_receipt

    def close(self, _event=None):
        if self.cycle.busy:
            self.status.set("The saved local read is still running. Close after it finishes.")
            return "break"
        self.window.destroy()
        try:
            if self.previous_grab is not None and self.previous_grab.winfo_exists():
                self.previous_grab.grab_set()
            if self.previous_focus is not None and self.previous_focus.winfo_exists():
                self.previous_focus.focus_set()
        except self.tk.TclError:
            pass
        return "break"


def open_saved_command_receipt(parent, *, folder="", expected=""):
    """Show one owned inspector. Prefill explicitly entered text, never start a read."""
    import tkinter as tk
    from tkinter import filedialog, ttk

    owner = parent.winfo_toplevel()
    existing = getattr(owner, "_relaymap_saved_reply_receipt", None)
    if existing is not None and existing.window.winfo_exists():
        existing.window.lift()
        if not existing.cycle.busy:
            (existing.pages[0] if existing.cycle.view else existing.first).focus_set()
        return existing.window
    inspector = _ReceiptPanel(owner, tk, ttk, filedialog, folder=folder, expected=expected)
    owner._relaymap_saved_reply_receipt = inspector
    return inspector.window
