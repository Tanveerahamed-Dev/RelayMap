"""Native panel for private reviews of explicitly selected, saved RelayMap files."""

from dataclasses import dataclass
from itertools import islice
from pathlib import Path, PureWindowsPath
from queue import Empty, SimpleQueue
import re
from threading import Thread

from .engine import digest
from .evidence_review import (
    _SCOPE,
    _TITLES,
    _gaps,
    _next_recheck,
    _outline,
    _result_samples,
    _walk_receipts,
    build_saved_review,
    verify_saved_review,
)
from .inventory import decode_json, read_file

_REVIEW_LIMIT = 16 << 20
_MAX_QUESTIONS = 24
_DIGEST = re.compile("[0-9a-f]{64}", re.IGNORECASE | re.ASCII)
_MODE_CREATE = "create"
_MODE_VERIFY = "verify"
_CLOSE_BUSY = "This local review is still running. Wait for it to finish before closing; it cannot be cancelled safely."


@dataclass(frozen=True)
class _Action:
    mode: str
    current: Path
    target: Path
    request: Path | None
    baseline: Path | None
    review_sha: str | None
    current_sha: str | None
    baseline_sha: str | None


@dataclass(frozen=True)
class _Question:
    id: str
    qualification: str
    detail: str


@dataclass(frozen=True)
class _Review:
    folder: Path
    sha256: str
    recorded: int
    needs_review: int
    pins: tuple[bool, bool, bool]
    questions: tuple[_Question, ...]


@dataclass(frozen=True)
class _Failure:
    message: str


def _local_text(values, key, label, *, optional=False):
    text = values.get(key, "").strip()
    if not text:
        if optional:
            return None
        raise ValueError("Choose " + label + ".")
    if (text.startswith(("//", "\\\\")) or "\\\\" in text
            or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", text) and not re.match(r"^[A-Za-z]:[/\\]", text)
            or any(ord(c) < 32 or c == '"' for c in text)):
        raise ValueError("Use a local filesystem path for " + label + ", without quotes.")
    return Path(text)


def _pin(values, name, label):
    value = values.get(name, "").strip()
    if not value:
        return None
    if not _DIGEST.fullmatch(value):
        raise ValueError(label + " must be exactly 64 hexadecimal characters.")
    return value.lower()


def _make_action(mode, values):
    if mode not in (_MODE_CREATE, _MODE_VERIFY):
        raise ValueError("Choose Create or Verify.")
    current = _local_text(values, "current", "the selected snapshot folder")
    baseline = _local_text(values, "baseline", "the optional baseline folder", optional=True)
    current_sha = _pin(values, "current_sha", "Selected snapshot SHA-256")
    baseline_sha = _pin(values, "baseline_sha", "Baseline SHA-256")
    if baseline_sha is not None and baseline is None:
        raise ValueError("Choose the original baseline folder before entering its SHA-256.")
    if mode == _MODE_CREATE:
        request = _local_text(values, "request", "the question JSON file")
        parent = _local_text(values, "output_parent", "an existing parent folder for the new review")
        name = values.get("output_name", "").strip()
        if (not name or name in (".", "..") or name.endswith(".")
                or re.search(r'[<>:"/\\|?*\x00-\x1f]', name) or PureWindowsPath(name).is_reserved()):
            raise ValueError("Enter one new local folder name, without a path.")
        return _Action(mode, current, parent / name, request, baseline, None, current_sha, baseline_sha)
    target = _local_text(values, "review", "the existing review folder")
    return _Action(mode, current, target, None, baseline,
                   _pin(values, "review_sha", "Saved review SHA-256"), current_sha, baseline_sha)


def _display(value, limit=280):
    """Use bounded plain text, not a raw reply or arbitrary rendered JSON."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(value)[:limit + 1])
    return text if len(text) <= limit else text[:limit] + "…"


def _project(item):
    question, evidence = item["request"], item["evidence"]
    kind, qual = question["kind"], item["qualification"]
    label = "Recorded" if qual == "recorded" else "Needs review"
    lines = [_TITLES[kind], f"{label}: {_display(evidence['status']).replace('_', ' ')}",
             _display(_outline(item), 560), ""]
    values = _result_samples(item)
    if values:
        lines += ["Bounded result examples", *("  " + _display(v) for v in values), ""]
    if kind == "rib_pair" and "forward" in evidence:
        for side in ("forward", "return"):
            state = evidence[side]["pair_status"].replace("_", " ")
            lines.append(f"{side.title()}: {_display(state)}")
        lines.append("")
    gaps = _gaps(evidence)
    if gaps:
        lines += ["Gaps: " + ", ".join(_display(x, 96) for x in gaps[:8])]
        if len(gaps) > 8:
            lines.append(f"{len(gaps) - 8} additional gap codes in review.json.")
        lines += ["Next recheck: " + _display(_next_recheck(kind, gaps)), ""]
    if kind == "command_receipt":
        from .evidence_review import _command_receipt_lines

        lines.append("Saved response, installed configuration and native table")
        refs = _command_receipt_lines(evidence)
        lines.extend("  " + _display(ref, 360) for ref in refs)
        if not refs:
            lines.append("  No qualifying saved command receipt locator for this question.")
    else:
        lines.append("Receipt examples (one-based rows; raw line only if bound)")
        refs = list(islice(_walk_receipts(item), 4))
        for ref in refs:
            position = f"row {_display(ref.get('row', '?'), 24)}"
            if ref.get("line") is not None:
                position += f", raw line {_display(ref['line'], 24)}"
            where = " · ".join(_display(ref.get(k, "?"), 96) for k in ("device", "dataset"))
            how = " · ".join(_display(ref.get(k) or default, 72) for k, default in (
                ("basis", "scope unknown"), ("binding", "saved projection"), ("sha256", "digest unknown"),
            ))
            lines += [f"  {where} · {position}", f"  {how}"]
        if not refs:
            lines.append("  No example row locator for this question.")
    scope = evidence.get("scope") or evidence.get("receipt_scope") or evidence.get("statement_scope")
    if scope:
        lines += ["", _display(scope, 680)]
    return _Question(question["id"], label, "\n".join(lines))


def _load_projection(action, summary):
    expected = summary.get("review_sha256")
    if summary.get("integrity") != "verified" or not isinstance(expected, str) or not _DIGEST.fullmatch(expected):
        raise ValueError("No verified review digest was returned.")
    raw = read_file(action.target / "review.json", _REVIEW_LIMIT)
    if digest(raw) != expected:
        raise ValueError("Review changed after verification. No question results were displayed.")
    review = decode_json(raw)
    if not isinstance(review, dict) or review.get("kind") != "saved_snapshot_evidence_review":
        raise ValueError("The verified review has an unsupported format.")
    items = review.get("questions")
    if not isinstance(items, list) or not 1 <= len(items) <= _MAX_QUESTIONS:
        raise ValueError("The verified review has an unsupported question count.")
    questions = tuple(_project(item) for item in items)
    recorded = sum(q.qualification == "Recorded" for q in questions)
    needs_review = len(questions) - recorded
    if summary.get("counts") != {"recorded": recorded, "needs_review": needs_review}:
        raise ValueError("Review question counts differ from the verification summary.")
    pins = tuple(bool(summary.get(key)) for key in (
        "expected_run_checked", "expected_baseline_checked", "expected_review_checked",
    ))
    return _Review(action.target, expected, recorded, needs_review, pins, questions)


def _run_action(action):
    """Worker side only: four saved filesystem inputs and no GUI or network."""
    options = dict(before=action.baseline, expected_run=action.current_sha, expected_before=action.baseline_sha)
    if action.mode == _MODE_CREATE:
        summary = build_saved_review(action.current, action.request, action.target, **options)
    elif action.mode == _MODE_VERIFY:
        summary = verify_saved_review(action.target, action.current, expected_review=action.review_sha, **options)
    else:
        raise ValueError("Choose Create or Verify.")
    return _load_projection(action, summary)


def _worker(action, events):
    try:
        result = _run_action(action)
    except FileNotFoundError:
        result = _Failure("A required local file or folder was not found. Check the original inputs and try again.")
    except FileExistsError:
        result = _Failure("The review output already exists. Use Verify or choose a new folder name.")
    except ValueError as exc:
        result = _Failure(_display(exc, 460))
    except OSError:
        result = _Failure("The selected local files could not be read or written. Check permissions and available space.")
    except Exception:
        result = _Failure("The local review could not finish. No result was displayed. Use the CLI for diagnostics.")
    events.put(result)


class _EvidencePanel:
    def __init__(self, parent, tk, ttk, dialogs):
        self.window = win = tk.Toplevel(parent)
        self.dialogs = dialogs
        win.withdraw()
        win.title("RelayMap | Saved evidence review")
        win.transient(parent)
        win.minsize(620, 500)
        win.geometry(f"{min(920, win.winfo_screenwidth() - 60)}x{min(720, win.winfo_screenheight() - 90)}")
        win.protocol("WM_DELETE_WINDOW", self.close)
        win.bind("<Escape>", self.close)
        win.bind("<Control-Return>", self._start)
        win.bind("<Destroy>", self._destroyed, add="+")
        frame = ttk.Frame(win, padding=12)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(5, weight=1)
        ttk.Label(frame, text="Saved evidence review", font=("TkDefaultFont", 14, "bold")).grid(row=0, sticky="w")
        self.scope = ttk.Label(frame, text=_SCOPE, wraplength=800, justify="left")
        self.scope.grid(row=1, sticky="ew", pady=(4, 7))
        modes = ttk.Frame(frame)
        modes.grid(row=2, sticky="ew")
        self.mode = tk.StringVar(master=win, value=_MODE_CREATE)
        self.inputs = []
        for mode, label in ((_MODE_CREATE, "Create local review"), (_MODE_VERIFY, "Verify saved review")):
            control = ttk.Radiobutton(modes, text=label, variable=self.mode, value=mode, command=self._mode_changed)
            control.pack(side="left", padx=(0, 12))
            self.inputs.append(control)

        form = ttk.Frame(frame)
        form.grid(row=3, sticky="ew", pady=(5, 4))
        form.columnconfigure(1, weight=1)
        self.values, self.rows, self.editors = {}, {}, {}
        fields = (
            ("current", "Selected snapshot folder", "folder"),
            ("baseline", "Baseline folder (optional)", "folder"),
            ("request", "Question JSON file", "json"),
            ("output_parent", "Output parent folder", "folder"),
            ("output_name", "New review folder name", None),
            ("review", "Existing review folder", "folder"),
            ("current_sha", "Selected snapshot SHA-256 (optional)", None),
            ("baseline_sha", "Baseline SHA-256 (optional)", None),
            ("review_sha", "Saved review SHA-256 (optional)", None),
        )
        for row, (key, label, picker) in enumerate(fields):
            self.values[key] = value = tk.StringVar(master=win)
            title = ttk.Label(form, text=label)
            title.grid(row=row, column=0, sticky="w", padx=(0, 8), pady=2)
            entry = ttk.Entry(form, textvariable=value)
            entry.grid(row=row, column=1, sticky="ew", pady=2)
            controls = [title, entry]
            self.editors[key] = entry
            self.inputs.append(entry)
            if picker is not None:
                button = ttk.Button(form, text="Browse…", command=lambda k=key, p=picker, t=label: self._choose(k, p, t))
                button.grid(row=row, column=2, sticky="ew", padx=(6, 0))
                controls.append(button)
                self.inputs.append(button)
            if key == "request":
                builder = ttk.Button(form, text="Build questions…", command=self._build_questions)
                builder.grid(row=row, column=3, sticky="ew", padx=(6, 0))
                controls.append(builder)
                self.inputs.append(builder)
            self.rows[key] = controls

        buttons = ttk.Frame(frame)
        buttons.grid(row=4, sticky="ew", pady=(3, 7))
        self.run = ttk.Button(buttons, text="Create review", command=self._start)
        self.run.pack(side="left")
        self.inputs.append(self.run)
        self.inspect_reply = ttk.Button(buttons, text="Inspect a saved reply…", command=self._inspect_reply)
        self.inspect_reply.pack(side="left", padx=(7, 0))
        self.inputs.append(self.inspect_reply)
        self.close_button = ttk.Button(buttons, text="Close", command=self.close)
        self.close_button.pack(side="right")
        ttk.Label(buttons, text="Ctrl+Enter runs · Esc closes when idle").pack(side="left", padx=8)

        results = ttk.LabelFrame(frame, text="Verified questions", padding=7)
        results.grid(row=5, sticky="nsew")
        results.columnconfigure(0, weight=2)
        results.columnconfigure(1, weight=3)
        results.rowconfigure(1, weight=1)
        self.counts = tk.StringVar(master=win, value="No verified result.")
        ttk.Label(results, textvariable=self.counts).grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 5))
        left, right = ttk.Frame(results), ttk.Frame(results)
        left.grid(row=1, column=0, sticky="nsew", padx=(0, 6))
        right.grid(row=1, column=1, sticky="nsew")
        self.tree = ttk.Treeview(left, columns=("state",), selectmode="browse", height=4, show="tree headings")
        self.tree.heading("#0", text="Question ID")
        self.tree.heading("state", text="State")
        self.tree.column("#0", width=145, minwidth=80)
        self.tree.column("state", width=100, minwidth=90)
        tree_scroll = ttk.Scrollbar(left, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=tree_scroll.set)
        tree_scroll.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._selection)
        self.details = tk.Text(right, wrap="word", width=34, height=5, takefocus=True, state="disabled")
        text_scroll = ttk.Scrollbar(right, orient="vertical", command=self.details.yview)
        self.details.configure(yscrollcommand=text_scroll.set)
        text_scroll.pack(side="right", fill="y")
        self.details.pack(side="left", fill="both", expand=True)

        self.status = tk.StringVar(master=win)
        self.footer = ttk.Label(frame, textvariable=self.status, wraplength=800, justify="left")
        self.footer.grid(row=6, sticky="ew", pady=(7, 0))
        self.busy = False
        self.result = None
        self.events = SimpleQueue()
        self.poll = None
        win.bind("<Configure>", self._resize, add="+")
        self._mode_changed()
        for value in self.values.values():
            value.trace_add("write", self._changed)
        win.deiconify()
        win.update_idletasks()
        win.grab_set()
        self.editors["current"].focus_set()

    def _resize(self, event):
        if event.widget is self.window:
            wrap = max(280, event.width - 32)
            self.scope.configure(wraplength=wrap)
            self.footer.configure(wraplength=wrap)

    def _mode_changed(self):
        create = self.mode.get() == _MODE_CREATE
        for key in ("request", "output_parent", "output_name", "review", "review_sha"):
            visible = create if key in ("request", "output_parent", "output_name") else not create
            for control in self.rows[key]:
                control.grid() if visible else control.grid_remove()
        self.run.configure(text="Create review" if create else "Verify review")
        self._clear()
        self.status.set(
            "Create writes a new folder only. Keep the original snapshots and an independent copy of the printed digests."
            if create else "Verify reads the existing review and its original snapshots. It does not modify files."
        )

    def _changed(self, *_):
        if self.result is not None:
            self._clear()
            self.status.set("Inputs changed. Run the new selection to verify a result.")

    def _choose(self, key, picker, title):
        if self.busy:
            return
        path = (self.dialogs.askopenfilename(
            parent=self.window, title=title, filetypes=(("JSON files", "*.json"), ("All files", "*")),
        ) if picker == "json" else self.dialogs.askdirectory(parent=self.window, title=title, mustexist=True))
        if path:
            self.values[key].set(path)

    def _inspect_reply(self):
        if self.busy:
            return
        from .saved_command_receipt_panel import open_saved_command_receipt

        # Carry only the two current entries the operator can see. Do
        # not infer an expected pin, open files or launch a review here.
        folder = self.values["current"].get().strip()
        expected = self.values["current_sha"].get().strip()
        return open_saved_command_receipt(self.window, folder=folder, expected=expected)

    def _build_questions(self):
        if self.busy or self.mode.get() != _MODE_CREATE:
            return
        from .review_question_builder import open_question_builder

        def selected(path):
            if not self.busy and self.mode.get() == _MODE_CREATE:
                self.values["request"].set(str(path))
                self.status.set("Question file saved. Choose Create review when ready. No review was run.")

        return open_question_builder(
            self.window, on_saved=selected,
            protected_folders=(self.values["current"].get().strip(), self.values["baseline"].get().strip()),
        )

    def _clear(self):
        self.result = None
        self.counts.set("No verified result.")
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._text("Select a question after a verified review. Preview text is not the full saved receipt.")

    def _text(self, value):
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        self.details.insert("1.0", value)
        self.details.configure(state="disabled")

    def _start(self, _event=None):
        if self.busy:
            return "break"
        self._clear()
        try:
            action = _make_action(self.mode.get(), {key: var.get() for key, var in self.values.items()})
        except ValueError as problem:
            self.status.set(str(problem))
            return "break"
        self.busy = True
        for control in self.inputs:
            control.state(("disabled",))
        self.status.set("Checking only selected local files. This operation cannot be cancelled safely.")
        try:
            Thread(target=_worker, args=(action, self.events), daemon=True, name="RelayMap evidence review").start()
        except RuntimeError:
            self._unlock()
            self.status.set("Could not start the local review. Try again.")
            return "break"
        self.poll = self.window.after(60, self._collect)
        return "break"

    def _unlock(self):
        self.busy = False
        for control in self.inputs:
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
            self.status.set(f"{result.message} If Create was interrupted, do not use its incomplete output.")
            self.run.focus_set()
            return
        self.result = result
        self.counts.set(f"Integrity verified · {result.recorded} recorded · {result.needs_review} need review")
        for index, question in enumerate(result.questions):
            self.tree.insert("", "end", iid=str(index), text=question.id, values=(question.qualification,))
        self.tree.selection_set("0")
        self.tree.focus("0")
        self.tree.focus_set()
        self._selection()
        names = ("selected snapshot", "baseline", "saved review")
        checked = ", ".join(name for name, used in zip(names, result.pins) if used)
        self.status.set(f"Review folder: {result.folder}\nReview SHA-256: {result.sha256}\n"
                        f"Independent digest checks: {checked or 'none supplied'}.")

    def _selection(self, _event=None):
        selected = self.tree.selection()
        if selected and self.result is not None:
            question = self.result.questions[int(selected[0])]
            self._text(question.detail + "\n\nFull saved receipt: review.json")

    def close(self, _event=None):
        if self.busy:
            self.status.set(_CLOSE_BUSY)
        else:
            self.window.destroy()
        return "break"

    def _destroyed(self, event):
        if event.widget is self.window and self.poll is not None:
            self.window.after_cancel(self.poll)
            self.poll = None


def open_evidence_review(parent):
    """Create or raise the single modal panel owned by this RelayMap window."""
    import tkinter as tk
    from tkinter import filedialog, ttk

    owner = parent.winfo_toplevel()
    existing = getattr(owner, "_relaymap_evidence_panel", None)
    if existing is not None and existing.window.winfo_exists():
        existing.window.lift()
        existing.window.focus_set()
        return existing.window
    panel = _EvidencePanel(owner, tk, ttk, filedialog)
    owner._relaymap_evidence_panel = panel
    return panel.window
