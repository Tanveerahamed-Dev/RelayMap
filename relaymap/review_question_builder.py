"""Build a small local saved-evidence question set without opening a snapshot."""

from dataclasses import dataclass
import os
from pathlib import Path
import re

from .engine import encode
from .inventory import read_file
from .review_request import validate_review_request
from .storage import inside_local_folder, local_folder, local_output

_MAX_QUESTIONS = 24
_MAX_FILE_BYTES = 64 << 10
_INT = re.compile(r"[0-9]{1,10}", re.ASCII)
_SCOPE_HINT = "Use the exact saved label. @unnamed and default are different; neither is assumed."
_DEVICE = "Saved device label, such as fictional demo-floor"
_KIND_LABELS = {
    "facts": "Normalized facts",
    "endpoint": "Local IOS IPv4 endpoint evidence",
    "vendor_endpoint": "Local NX-OS/EOS IPv4 endpoint evidence",
    "adjacency": "Neighbor adjacency evidence",
    "rib": "One-way saved IPv4 RIB",
    "feature_plan": "Why this evidence plan?",
}
_KIND_BY_LABEL = {label: key for key, label in _KIND_LABELS.items()}


@dataclass(frozen=True)
class _Field:
    key: str
    label: str
    purpose: str = "text"
    default: str | bool = ""
    choices: tuple[str, ...] = ()


_FIELDS = {
    "facts": (
        _Field("device", "Device name (exact saved label)"),
        _Field("table", "Normalized table", "choice", "interfaces", ("interfaces", "addresses", "components", "peers")),
        _Field("offset", "Skip this many rows (optional; default 0)", "number"),
        _Field("limit", "Maximum rows (optional; default 64; 1–256)", "number"),
    ),
    "endpoint": (
        _Field("device", "Device name (exact saved label)"),
        _Field("address", "IPv4 address (one endpoint)"),
        _Field("vlan", "VLAN (1–4094)", "number"),
    ),
    "vendor_endpoint": (
        _Field("device", "NX-OS or EOS device (exact saved label)"),
        _Field("address", "IPv4 address (one endpoint)"),
        _Field("vlan", "VLAN (1–4094)", "number"),
        _Field("vrf", "ARP context (exact printed label)"),
    ),
    "adjacency": (
        _Field("source", "Source device (exact saved label)"),
        _Field("target", "Target device (exact saved label)"),
        _Field("one_sided", "Allow one-sided input (not reciprocal proof)", "bool", False),
    ),
    "rib": (
        _Field("device", "Start device (exact saved label)"),
        _Field("destination", "Destination IPv4 address"),
        _Field("vrf", "Routing scope (exact saved label)"),
        _Field("max_hops", "Hop bound (optional; default 16; 1–64)", "number"),
    ),
    "feature_plan": (
        _Field("device", "Device name (exact saved label)"),
        _Field("goal", "Evidence goal", "choice", "endpoint", ("endpoint", "ipv4-rib")),
        _Field("vrf", "Routing scope (optional; IPv4 RIB only)"),
    ),
}
_HINTS = {
    "facts": f"{_DEVICE}. This asks for stored normalized values, not current device state.",
    "endpoint": "Fictional example only: demo-floor, 192.0.2.11, VLAN 10. A learned label is not physical attachment.",
    "vendor_endpoint": ("Fictional example: demo-nexus, 198.51.100.82, VLAN 381, context Site.Blue. "
                        "The saved FDB does not identify a VRF. A learned label is not physical attachment."),
    "adjacency": "Fictional pair: demo-core and demo-floor. A one-sided observation is not reciprocal.",
    "rib": f"{_SCOPE_HINT} Fictional destination: 198.51.100.55. A recorded RIB does not prove delivery.",
    "feature_plan": f"{_SCOPE_HINT} This explains selection and evidence gaps; it does not schedule collection.",
}
_REQUIRED_NUMBERS = {"vlan"}


def _from_form(ident, kind, values):
    """Only translate native field types; the shared validator is authoritative."""
    if kind not in _FIELDS or not isinstance(values, dict):
        raise ValueError("Choose a question type.")
    fields = _FIELDS[kind]
    if set(values) - {f.key for f in fields}:
        raise ValueError("Unexpected fields for this question type.")
    question = {"id": ident, "kind": kind}
    for f in fields:
        value = values.get(f.key, f.default)
        if f.purpose == "number":
            if value == "":
                if f.key in _REQUIRED_NUMBERS:
                    raise ValueError(f"Enter {f.label}.")
                continue
            if not isinstance(value, str) or not _INT.fullmatch(value):
                raise ValueError(f"Enter a whole number for {f.label}.")
            value = int(value)
        elif f.purpose == "choice" and value not in f.choices:
            raise ValueError(f"Choose {f.label.lower()}.")
        elif f.key == "vrf" and kind == "feature_plan" and value == "":
            continue
        question[f.key] = value
    return question


class _QuestionSet:
    def __init__(self):
        self._items = []

    @property
    def rows(self):
        return tuple(dict(item) for item in self._items)

    def new_id(self):
        used = {x["id"] for x in self._items}
        return next(f"question-{n}" for n in range(1, _MAX_QUESTIONS + 2) if f"question-{n}" not in used)

    def set(self, ident, kind, values, *, replace=None):
        question = _from_form(ident, kind, values)
        staged = list(self._items)
        if replace is None:
            staged.append(question)
        elif type(replace) is int and 0 <= replace < len(staged):
            staged[replace] = question
        else:
            raise ValueError("Select the question to replace.")
        normalized = validate_review_request({"schema": 1, "questions": staged})
        self._items = normalized["questions"]
        return len(staged) - 1 if replace is None else replace

    def remove(self, position):
        if type(position) is not int or not 0 <= position < len(self._items):
            raise ValueError("Select the question to remove.")
        del self._items[position]

    def manifest(self):
        return validate_review_request({"schema": 1, "questions": list(self._items)})


_LOCAL_OUTPUT = "Choose a new local JSON file in an existing directory."
_LOCAL_SOURCE = ("Choose an existing local selected snapshot or baseline folder in the review panel, "
                 "or clear that field.")


def _local_path(value, message):
    try:
        path = os.fspath(value)
    except TypeError:
        raise ValueError(message) from None
    if (not isinstance(path, str) or not path or len(path) > 2048
            or path != path.strip() or path.startswith(("//", "\\\\"))
            or (re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", path) and not re.match(r"^[A-Za-z]:[/\\]", path))
            or any(ord(c) < 32 or c == '"' for c in path)):
        raise ValueError(message)
    return Path(path)


def _destination(value):
    name = _local_path(value, _LOCAL_OUTPUT)
    if name.suffix.casefold() != ".json":
        raise ValueError("Use a new filename ending in .json.")
    return local_output(name)


def _finite_protected_folders(folders):
    if not isinstance(folders, (tuple, list)) or len(folders) > 2:
        raise ValueError("Protect at most two selected snapshot folders.")
    return tuple(folders)


def _protect_destination(target, folders):
    for folder in _finite_protected_folders(folders):
        if folder is None or isinstance(folder, str) and not folder.strip():
            continue
        try:
            source = local_folder(_local_path(folder, _LOCAL_SOURCE), strict=True)
            conflict = inside_local_folder(target, source)
        except (OSError, ValueError):
            raise ValueError(_LOCAL_SOURCE) from None
        if conflict:
            raise ValueError("Choose a question file outside the selected snapshot and baseline folders.")


def _save_and_notify(value, questions, on_saved=None, *, protected_folders=()):
    """Create a private file once and notify the caller only after exact readback."""
    data = encode(questions.manifest())
    if len(data) > _MAX_FILE_BYTES:
        raise ValueError("The question file exceeds the local request size limit.")
    path = _destination(value)
    _protect_destination(path, protected_folders)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    if read_file(path, _MAX_FILE_BYTES) != data:
        raise ValueError("The new file changed before readback. Do not use it.")
    notified = True
    if on_saved is not None:
        try:
            on_saved(path)
        except Exception:
            # The file is already saved; a caller's UI callback cannot undo that.
            notified = False
    return path, notified


class _QuestionBuilder:
    def __init__(self, owner, on_saved, tk, ttk, dialogs, messages, protected_folders):
        self.on_saved, self.tk, self.ttk = on_saved, tk, ttk
        self.protected_folders = protected_folders
        self.dialogs, self.messages = dialogs, messages
        self.questions = _QuestionSet()
        self.editing = None
        self.saved_rows = ()
        self.window = win = tk.Toplevel(owner)
        self.prior_grab = win.grab_current()
        win.withdraw()
        win.title("RelayMap | Build saved-evidence questions")
        win.transient(owner)
        win.minsize(580, 430)
        win.geometry(f"{min(780, win.winfo_screenwidth() - 60)}x{min(650, win.winfo_screenheight() - 90)}")
        win.protocol("WM_DELETE_WINDOW", self._close)
        win.bind("<Escape>", self._close)
        win.bind("<Control-Return>", self._add)
        win.bind("<Control-s>", self._save)

        frame = ttk.Frame(win, padding=11)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(5, weight=1)
        ttk.Label(frame, text="Build saved-evidence questions", font=("TkDefaultFont", 14, "bold")).grid(row=0, sticky="w")
        scope = ttk.Label(frame, text=(
            "Save 1–24 questions to one local JSON file. This does not read a snapshot, start a review, "
            "connect to devices or upload anything."
        ), wraplength=710, justify="left")
        scope.grid(row=1, sticky="ew", pady=(4, 8))
        top = ttk.Frame(frame)
        top.grid(row=2, sticky="ew")
        top.columnconfigure(1, weight=1)
        top.columnconfigure(3, weight=1)
        self.ident = tk.StringVar(master=win)
        ttk.Label(top, text="Question ID").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.id_entry = ttk.Entry(top, textvariable=self.ident)
        self.id_entry.grid(row=0, column=1, sticky="ew")
        ttk.Label(top, text="Question type").grid(row=0, column=2, sticky="w", padx=(10, 6))
        self.kind = tk.StringVar(master=win, value=_KIND_LABELS["facts"])
        kind_control = ttk.Combobox(top, textvariable=self.kind, values=tuple(_KIND_LABELS.values()), state="readonly")
        kind_control.grid(row=0, column=3, sticky="ew")
        kind_control.bind("<<ComboboxSelected>>", self._new_kind)
        ttk.Label(top, text="ID: lowercase letters, digits, hyphen or underscore; start with a letter.").grid(
            row=1, column=0, columnspan=4, sticky="w"
        )

        self.form = ttk.Frame(frame)
        self.form.grid(row=3, sticky="ew", pady=(5, 4))
        self.form.columnconfigure(1, weight=1)
        actions = ttk.Frame(frame)
        actions.grid(row=4, sticky="ew", pady=(2, 7))
        self.add_button = ttk.Button(actions, text="Add question", command=self._add)
        self.add_button.pack(side="left")
        self.clear = ttk.Button(actions, text="Clear draft", command=self._clear_draft)
        self.clear.pack(side="left", padx=5)
        ttk.Button(actions, text="Edit selected", command=self._edit).pack(side="left", padx=(4, 0))
        ttk.Button(actions, text="Remove selected", command=self._remove).pack(side="left", padx=5)
        self.count = tk.StringVar(master=win, value="0 / 24")
        ttk.Label(actions, textvariable=self.count).pack(side="right")

        rows = ttk.LabelFrame(frame, text="Questions ready to save", padding=5)
        rows.grid(row=5, sticky="nsew")
        self.tree = ttk.Treeview(rows, columns=("kind", "scope"), show="tree headings", selectmode="browse", height=5)
        for col, label, size, minimum in (
            ("#0", "Question ID", 150, 90), ("kind", "Type", 200, 140), ("scope", "Scope preview", 300, 130),
        ):
            self.tree.heading(col, text=label)
            self.tree.column(col, width=size, minwidth=minimum)
        tree_scroll = ttk.Scrollbar(rows, orient="vertical", command=self.tree.yview)
        tree_scroll.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=tree_scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        end = ttk.Frame(frame)
        end.grid(row=6, sticky="ew", pady=(7, 0))
        ttk.Button(end, text="Save question JSON…", command=self._save).pack(side="left")
        ttk.Button(end, text="Close", command=self._close).pack(side="right")
        ttk.Label(end, text="Ctrl+Enter adds or updates · Ctrl+S saves").pack(side="left", padx=7)
        self.status = tk.StringVar(master=win, value="Set the exact saved labels you intend to review, then add the question.")
        self.note = ttk.Label(frame, textvariable=self.status, wraplength=710, justify="left")
        self.note.grid(row=7, sticky="ew", pady=(4, 0))
        self._reset_form()
        win.bind("<Configure>", lambda event: self._resize(event, scope), add="+")
        win.deiconify()
        win.update_idletasks()
        win.grab_set()
        self.id_entry.focus_set()

    def _resize(self, event, scope):
        if event.widget is not self.window:
            return
        wrap = max(250, event.width - 28)
        scope.configure(wraplength=wrap)
        self.note.configure(wraplength=wrap)
        self.hint.configure(wraplength=wrap)

    def _new_kind(self, _event=None):
        previous = self.rendered_kind
        if previous == self._form_kind():
            return
        if self._draft_changed(kind=previous) and not self.messages.askyesno(
            "Reset field draft?", "Changing question type clears the current field values. Continue?",
            parent=self.window,
        ):
            self.kind.set(_KIND_LABELS[previous])
            return
        self._render_fields()
        self.status.set("Question type changed. The field draft was reset; previously added questions are unchanged.")

    def _form_kind(self):
        return _KIND_BY_LABEL[self.kind.get()]

    def _render_fields(self, values=None):
        for widget in self.form.winfo_children():
            widget.destroy()
        self.values, self.editors = {}, {}
        kind = self.rendered_kind = self._form_kind()
        for row, f in enumerate(_FIELDS[kind]):
            value = f.default if values is None else values.get(f.key, f.default)
            if f.purpose == "bool":
                var = self.tk.BooleanVar(master=self.window, value=value)
                widget = self.ttk.Checkbutton(self.form, text=f.label, variable=var)
                widget.grid(row=row, column=0, columnspan=2, sticky="w", pady=2)
            else:
                var = self.tk.StringVar(master=self.window, value="" if value is None else str(value))
                label = self.ttk.Label(self.form, text=f.label)
                label.grid(row=row, column=0, sticky="w", padx=(0, 8), pady=2)
                if f.purpose == "choice":
                    widget = self.ttk.Combobox(self.form, textvariable=var, values=f.choices, state="readonly")
                    if f.key == "goal":
                        widget.bind("<<ComboboxSelected>>", self._goal_changed)
                else:
                    widget = self.ttk.Entry(self.form, textvariable=var)
                widget.grid(row=row, column=1, sticky="ew", pady=2)
            self.values[f.key], self.editors[f.key] = var, widget
        self.hint = self.ttk.Label(self.form, text=_HINTS[kind], wraplength=max(250, self.window.winfo_width() - 28),
                                   justify="left")
        self.hint.grid(row=len(_FIELDS[kind]), column=0, columnspan=2, sticky="ew", pady=(4, 0))
        if kind == "feature_plan":
            self._goal_changed()

    def _goal_changed(self, _event=None):
        endpoint = self.values["goal"].get() == "endpoint"
        if endpoint:
            self.values["vrf"].set("")
        self.editors["vrf"].state(("disabled",) if endpoint else ("!disabled",))

    def _reset_form(self):
        self.editing = None
        self.ident.set(self.questions.new_id())
        self.add_button.configure(text="Add question")
        self.clear.configure(text="Clear draft")
        self._render_fields()

    def _clear_draft(self):
        self._reset_form()
        self.status.set("Field draft cleared. Added questions were not modified.")
        self.id_entry.focus_set()

    def _rebuild_list(self, select=None):
        for item in self.tree.get_children():
            self.tree.delete(item)
        items = self.questions.rows
        for i, q in enumerate(items):
            preview = " · ".join(str(q[k]) for k in ("device", "source", "target", "address", "destination", "vrf")
                                 if q.get(k) is not None)
            self.tree.insert("", "end", iid=str(i), text=q["id"], values=(_KIND_LABELS[q["kind"]], preview))
        if select is not None:
            self.tree.selection_set(str(select))
            self.tree.focus(str(select))
            self.tree.see(str(select))
        self.count.set(f"{len(items)} / {_MAX_QUESTIONS}")

    def _add(self, _event=None):
        try:
            idx = self.questions.set(self.ident.get(), self._form_kind(),
                                     {k: var.get() for k, var in self.values.items()}, replace=self.editing)
        except ValueError as exc:
            self.status.set(str(exc))
            return "break"
        ident = self.ident.get()
        self._rebuild_list(idx)
        self._reset_form()
        self.status.set(f"{ident} is in the question set. This is not a review result.")
        self.id_entry.focus_set()
        return "break"

    def _select(self):
        selected = self.tree.selection()
        if not selected:
            self.status.set("Select a question in the list first.")
            return None
        return int(selected[0])

    def _edit(self):
        if self._draft_changed():
            self.status.set("Add, update, or clear the current draft before editing another question.")
            return
        idx = self._select()
        if idx is None:
            return
        question = self.questions.rows[idx]
        self.editing = idx
        self.kind.set(_KIND_LABELS[question["kind"]])
        self.ident.set(question["id"])
        self.add_button.configure(text="Update question")
        self.clear.configure(text="Cancel edit")
        self._render_fields(question)
        self.status.set("Edit the fields and choose Update question. Cancel edit leaves the saved list unchanged.")
        self.id_entry.focus_set()

    def _remove(self):
        idx = self._select()
        if idx is None:
            return
        if self._draft_changed():
            self.status.set("Add, update, or clear the current draft before removing a question.")
            return
        self.questions.remove(idx)
        remaining = len(self.questions.rows)
        self._rebuild_list(min(idx, remaining - 1) if remaining else None)
        self._reset_form()
        self.status.set("Question removed from the draft list. No file was modified.")

    def _draft_changed(self, *, kind=None):
        return self.editing is not None or self.ident.get() != self.questions.new_id() or any(
            self.values[f.key].get() != f.default for f in _FIELDS[kind or self._form_kind()]
        )

    def _save(self, _event=None):
        if self._draft_changed():
            self.status.set("Add, update, or clear the current draft before saving the question set.")
            return "break"
        try:
            self.questions.manifest()
        except ValueError as exc:
            self.status.set(str(exc))
            return "break"
        path = self.dialogs.asksaveasfilename(
            parent=self.window, title="Save a new local question JSON file", initialfile="review-questions.json",
            defaultextension=".json", filetypes=(("JSON files", "*.json"),), confirmoverwrite=False,
        )
        if not path:
            return "break"
        try:
            saved, notified = _save_and_notify(path, self.questions, self.on_saved,
                                              protected_folders=self.protected_folders)
        except FileExistsError:
            self.status.set("That file already exists. Choose a new name; nothing was overwritten.")
        except (ValueError, OSError) as exc:
            message = str(exc) if isinstance(exc, ValueError) else "Could not write or verify the chosen local file."
            self.status.set(f"{message} Do not use an incomplete file.")
        else:
            self.saved_rows = self.questions.rows
            if notified and self.on_saved is not None:
                self._destroy()
            else:
                message = (f"Saved {saved.name}. No review was run." if notified else
                           f"Saved {saved.name}; the parent was not updated. Choose that file manually. No review was run.")
                self.status.set(message)
        return "break"

    def _destroy(self):
        prior = self.prior_grab
        self.window.destroy()
        if prior is not None:
            try:
                if prior.winfo_exists():
                    prior.grab_set()
                    prior.focus_set()
            except self.tk.TclError:
                pass  # The owning window can have been closed by the application.

    def _close(self, _event=None):
        if self.questions.rows != self.saved_rows or self._draft_changed():
            if not self.messages.askyesno("Discard draft?", "Close without saving these draft questions?",
                                          parent=self.window):
                return "break"
        self._destroy()
        return "break"


def open_question_builder(parent, *, on_saved=None, protected_folders=()):
    """Open or reuse the owned question-builder window; callback receives a Path."""
    if on_saved is not None and not callable(on_saved):
        raise TypeError("on_saved must be callable")
    locked = _finite_protected_folders(protected_folders)
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    owner = parent.winfo_toplevel()
    active = getattr(owner, "_relaymap_question_builder", None)
    if active is not None and active.window.winfo_exists():
        active.window.lift()
        active.window.focus_set()
        return active.window
    builder = _QuestionBuilder(owner, on_saved, tk, ttk, filedialog, messagebox, locked)
    owner._relaymap_question_builder = builder
    return builder.window
