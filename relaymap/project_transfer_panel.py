"""App-owned, local-only create and reopen controls for saved evidence transfers."""

from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from queue import Empty, SimpleQueue
import re
from threading import Thread

_PACK, _OPEN = "create", "reopen"
_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII | re.IGNORECASE)
_WARNING = (
    "A transfer ZIP can contain original device replies and inventory. It is not encrypted. "
    "Keep it in a private, controlled folder. RelayMap does not send, upload or open a browser."
)
_EMPTY = "No verified transfer. Specify the local inputs and independently saved digests, then choose the action."
_FIELDS = (
    ("review", "Original saved review folder", "folder", (_PACK,)),
    ("current", "Original selected snapshot folder", "folder", (_PACK,)),
    ("baseline", "Original baseline folder (if used)", "folder", (_PACK,)),
    ("review_sha", "Review SHA-256 (required)", None, (_PACK,)),
    ("current_sha", "Selected snapshot SHA-256 (required)", None, (_PACK,)),
    ("baseline_sha", "Baseline SHA-256 (required with baseline)", None, (_PACK,)),
    ("archive_out", "New private archive (.zip)", "newzip", (_PACK,)),
    ("archive_in", "Existing private archive (.zip)", "zip", (_OPEN,)),
    ("archive_sha", "Archive SHA-256 (required)", None, (_OPEN,)),
    ("index_sha", "Kept project index SHA-256 (optional)", None, (_OPEN,)),
    ("output_parent", "Existing local parent folder", "folder", (_OPEN,)),
    ("output_name", "New project folder name", None, (_OPEN,)),
)


@dataclass(frozen=True)
class _Action:
    mode: str
    archive: Path
    output: Path | None = None
    review: Path | None = None
    current: Path | None = None
    baseline: Path | None = None
    archive_sha: str | None = None
    index_sha: str | None = None
    review_sha: str | None = None
    current_sha: str | None = None
    baseline_sha: str | None = None


@dataclass(frozen=True)
class _Success:
    heading: str
    detail: str


@dataclass(frozen=True)
class _Failure:
    message: str


def _path(values, key, label, *, optional=False, zip_file=False):
    text = values.get(key, "").strip()
    if not text:
        if optional:
            return None
        raise ValueError(f"Choose {label}.")
    if (len(text) > 2048 or text.startswith(("//", "\\\\"))
            or (re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", text) and not re.match(r"^[A-Za-z]:[/\\]", text))
            or any(ord(ch) < 32 or ch == '"' for ch in text)):
        raise ValueError(f"Choose a plain local path for {label}; do not use a URL or network share.")
    path = Path(text)
    if ".." in path.parts or path.drive and not path.is_absolute():
        raise ValueError(f"Choose a local path without parent segments for {label}.")
    if zip_file and path.suffix.casefold() != ".zip":
        raise ValueError(f"Use a .zip filename for {label}.")
    return path


def _pin(values, key, label, *, optional=False):
    text = values.get(key, "").strip()
    if not text and optional:
        return None
    if not _SHA.fullmatch(text):
        raise ValueError(f"{label} needs the 64 hexadecimal characters from your independent receipt.")
    return text.lower()


def _make_action(mode, values):
    if mode == _PACK:
        baseline = _path(values, "baseline", "the original baseline folder", optional=True)
        basis = _pin(values, "baseline_sha", "Baseline SHA-256", optional=True)
        if (baseline is None) != (basis is None):
            raise ValueError("Enter both the original baseline folder and its SHA-256, or leave both blank.")
        return _Action(
            mode,
            archive=_path(values, "archive_out", "a new private archive", zip_file=True),
            review=_path(values, "review", "the original review folder"),
            current=_path(values, "current", "the original selected snapshot folder"),
            baseline=baseline,
            review_sha=_pin(values, "review_sha", "Review SHA-256"),
            current_sha=_pin(values, "current_sha", "Selected snapshot SHA-256"),
            baseline_sha=basis,
        )
    if mode == _OPEN:
        name = values.get("output_name", "").strip()
        if (not name or len(name) > 180 or name in (".", "..") or name.endswith(".")
                or re.search(r'[<>:"/\\|?*\x00-\x1f]', name) or PureWindowsPath(name).is_reserved()):
            raise ValueError("Enter one new project folder name, not a path.")
        parent = _path(values, "output_parent", "an existing local parent folder")
        return _Action(mode, archive=_path(values, "archive_in", "the existing local archive", zip_file=True),
                       output=parent / name, archive_sha=_pin(values, "archive_sha", "Archive SHA-256"),
                       index_sha=_pin(values, "index_sha", "Kept project index SHA-256", optional=True))
    raise ValueError("Choose Create private ZIP or Reopen ZIP.")


def _printable(value, limit=260):
    text = "".join(ch if ch.isprintable() else " " for ch in str(value)[:limit + 1])
    return text if len(text) <= limit else text[:limit] + "…"


def _result_hash(value):
    if not isinstance(value, str) or not _SHA.fullmatch(value) or value != value.lower():
        raise ValueError("The transfer did not return an exact verified digest.")
    return value


def _count(value):
    if type(value) is not int or value < 0:
        raise ValueError("The transfer did not return valid verified counts.")
    return value


def _project(action, result):
    if (not isinstance(result, dict) or result.get("integrity") != "verified"
            or result.get("kind") != "relaymap_review_transfer"
            or not isinstance(result.get("counts"), dict)):
        raise ValueError("No verified project transfer was returned.")
    counts = result["counts"]
    recorded, held = _count(counts.get("recorded")), _count(counts.get("needs_review"))
    entries, byte_count = _count(result.get("entries")), _count(result.get("bytes"))
    index_sha = _result_hash(result.get("index_sha256"))
    arc = _result_hash(result.get("archive_sha256"))
    anchors = result.get("anchors")
    if not isinstance(anchors, dict):
        raise ValueError("The transfer did not return verified source anchors.")
    source_hashes = {
        "review": _result_hash(anchors.get("review")),
        "current": _result_hash(anchors.get("current")),
        "baseline": _result_hash(anchors["baseline"]) if anchors.get("baseline") is not None else None,
    }
    if action.mode == _PACK:
        if source_hashes != {"review": action.review_sha, "current": action.current_sha, "baseline": action.baseline_sha}:
            raise ValueError("Verified source digests do not match the supplied pins.")
        archive_sha = arc
        heading = "Private ZIP created and verified"
        target = action.archive
    elif action.mode == _OPEN:
        archive_sha = arc
        if archive_sha != action.archive_sha:
            raise ValueError("Verified archive digest does not match the supplied pin.")
        if action.index_sha is not None and index_sha != action.index_sha:
            raise ValueError("Verified project index does not match the supplied pin.")
        heading = "Project reopened and verified"
        target = action.output
    else:
        raise ValueError("Choose Create private ZIP or Reopen ZIP.")
    source_pins = [
        f"{title} SHA-256 in index: {source_hashes[key]}"
        for key, title in (("review", "Review"), ("current", "Selected snapshot"), ("baseline", "Baseline snapshot"))
        if source_hashes[key] is not None
    ]
    lines = [
        heading,
        f"Output: {_printable(target, 660)}",
        f"Review questions: {recorded:,} recorded · {held:,} need review",
        f"Verified project contents: {entries:,} entries · {byte_count:,} bytes",
        "",
        f"Archive SHA-256: {archive_sha}",
        f"Project index SHA-256: {index_sha}",
        *(("Matched the independently supplied project index.",) if action.index_sha is not None else ()),
        *source_pins,
        "",
        "Keep an independent copy of these digests. The archive pin is for opening the ZIP. "
        "The project index pin is for checking the relocated folder.",
        "Verified transfer does not change the result of held questions or confirm live network behavior.",
        "No files were sent or opened in a browser.",
    ]
    return _Success(heading, "\n".join(lines))


def _run_action(action):
    from .project_transfer import build_project_transfer, reopen_project_transfer

    if action.mode == _PACK:
        result = build_project_transfer(
            action.review, action.current, action.archive, expected_review=action.review_sha,
            expected_current=action.current_sha, baseline=action.baseline,
            expected_baseline=action.baseline_sha,
        )
    elif action.mode == _OPEN:
        result = reopen_project_transfer(action.archive, action.output, expected_archive=action.archive_sha,
                                         expected_index=action.index_sha)
    else:
        raise ValueError("Choose Create private ZIP or Reopen ZIP.")
    return _project(action, result)


def _worker(action, events):
    try:
        reply = _run_action(action)
    except FileExistsError:
        reply = _Failure("That archive or project folder already exists. Choose a new name; never overwrite it here.")
    except FileNotFoundError:
        reply = _Failure("A required local input was not found. Check the original folders and files.")
    except ValueError as exc:
        message = _printable(exc, 320)
        if message in ("unsafe_local_folder", "unsafe_local_file", "local_file_changed"):
            message = "A selected input or destination is not a stable ordinary local path."
        reply = _Failure(message)
    except OSError:
        reply = _Failure("A local file could not be read, written or checked. Check the chosen paths and available space.")
    except Exception:
        reply = _Failure("The local transfer did not finish. No verified result is displayed.")
    events.put(reply)


class _TransferPanel:
    def __init__(self, owner, tk, ttk, dialogs):
        self.tk, self.dialogs = tk, dialogs
        self.window = win = tk.Toplevel(owner)
        self.prior_grab = win.grab_current()
        win.withdraw()
        win.title("RelayMap | Private saved evidence transfer")
        win.transient(owner)
        win.minsize(590, 465)
        win.geometry(f"{min(880, win.winfo_screenwidth() - 60)}x{min(690, win.winfo_screenheight() - 90)}")
        win.bind("<Control-Return>", self._start)
        win.bind("<Escape>", self.close)
        win.bind("<Destroy>", self._destroyed, add="+")
        win.protocol("WM_DELETE_WINDOW", self.close)

        body = ttk.Frame(win, padding=12)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(6, weight=1)
        ttk.Label(body, text="Private saved evidence transfer", font=("TkDefaultFont", 14, "bold")).grid(row=0, sticky="w")
        self.warning = ttk.Label(body, text=_WARNING, wraplength=780, justify="left")
        self.warning.grid(row=1, sticky="ew", pady=(4, 8))
        self.mode = tk.StringVar(master=win, value=_PACK)
        self.controls = []
        modebar = ttk.Frame(body)
        modebar.grid(row=2, sticky="ew")
        for key, label in ((_PACK, "Create private ZIP"), (_OPEN, "Reopen ZIP into new folder")):
            pick = ttk.Radiobutton(modebar, text=label, variable=self.mode, value=key, command=self._mode_changed)
            pick.pack(side="left", padx=(0, 13))
            self.controls.append(pick)
        self.explainer = tk.StringVar(master=win)
        self.guide = ttk.Label(body, textvariable=self.explainer, wraplength=780, justify="left")
        self.guide.grid(row=3, sticky="ew", pady=(4, 4))

        fields = ttk.Frame(body)
        fields.grid(row=4, sticky="ew")
        fields.columnconfigure(1, weight=1)
        self.values, self.rows, self.editors = {}, {}, {}
        for row, (key, label, picker, modes) in enumerate(_FIELDS):
            self.values[key] = variable = tk.StringVar(master=win)
            title = ttk.Label(fields, text=label)
            entry = ttk.Entry(fields, textvariable=variable)
            title.grid(row=row, column=0, sticky="w", padx=(0, 7), pady=2)
            entry.grid(row=row, column=1, sticky="ew", pady=2)
            cells = [title, entry]
            self.controls.append(entry)
            if picker:
                button = ttk.Button(fields, text="Choose…",
                                    command=lambda k=key, p=picker, name=label: self._choose(k, p, name))
                button.grid(row=row, column=2, sticky="ew", padx=(6, 0))
                cells.append(button)
                self.controls.append(button)
            self.rows[key], self.editors[key] = (modes, cells), entry

        row = ttk.Frame(body)
        row.grid(row=5, sticky="ew", pady=(7, 6))
        self.run = ttk.Button(row, text="Create verified ZIP", command=self._start)
        self.run.pack(side="left")
        self.controls.append(self.run)
        ttk.Label(row, text="Ctrl+Enter runs · select digest text to copy it").pack(side="left", padx=8)
        self.close_button = ttk.Button(row, text="Close", command=self.close)
        self.close_button.pack(side="right")
        results = ttk.LabelFrame(body, text="Verified result", padding=6)
        results.grid(row=6, sticky="nsew")
        self.details = tk.Text(results, wrap="word", height=7, width=50, state="disabled", takefocus=True)
        scroll = ttk.Scrollbar(results, orient="vertical", command=self.details.yview)
        self.details.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.details.pack(side="left", fill="both", expand=True)
        self.status = tk.StringVar(master=win, value=_EMPTY)
        self.note = ttk.Label(body, textvariable=self.status, wraplength=780, justify="left")
        self.note.grid(row=7, sticky="ew", pady=(7, 0))

        self.events = SimpleQueue()
        self.busy, self.poll, self.result = False, None, None
        self._mode_changed()
        for var in self.values.values():
            var.trace_add("write", self._changed)
        win.bind("<Configure>", self._resize, add="+")
        win.deiconify()
        win.update_idletasks()
        win.grab_set()
        self.editors["review"].focus_set()

    def _resize(self, event):
        if event.widget is self.window:
            width = max(260, event.width - 34)
            for label in (self.warning, self.guide, self.note):
                label.configure(wraplength=width)

    def _choose(self, key, picker, title):
        if self.busy:
            return
        if picker == "folder":
            chosen = self.dialogs.askdirectory(parent=self.window, title=title, mustexist=True)
        elif picker == "newzip":
            chosen = self.dialogs.asksaveasfilename(parent=self.window, title=title, confirmoverwrite=False,
                                                    defaultextension=".zip", filetypes=(("ZIP archives", "*.zip"),))
        else:
            chosen = self.dialogs.askopenfilename(parent=self.window, title=title, filetypes=(("ZIP archives", "*.zip"),))
        if chosen:
            self.values[key].set(chosen)

    def _mode_changed(self):
        mode = self.mode.get()
        for modes, controls in self.rows.values():
            for control in controls:
                control.grid() if mode in modes else control.grid_remove()
        make = mode == _PACK
        self.run.configure(text="Create verified ZIP" if make else "Verify and reopen ZIP")
        self.explainer.set(
            "Select the original review and matching snapshots. Supply independently kept pins. Choose a new private ZIP on a local volume that supports hard links."
            if make else ("Supply the independently kept archive pin. If you kept the original project index pin, "
                          "enter it too. Select an existing local parent and a new project folder name.")
        )
        self._clear()
        self.status.set(_EMPTY)

    def _show(self, content):
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        self.details.insert("1.0", content)
        self.details.configure(state="disabled")
        self.details.yview_moveto(0)

    def _clear(self):
        self.result = None
        self._show(_EMPTY)

    def _changed(self, *_):
        if self.result is not None:
            self._clear()
            self.status.set("Inputs changed. Run again before relying on this selection.")

    def _start(self, _event=None):
        if self.busy:
            return "break"
        self._clear()
        try:
            action = _make_action(self.mode.get(), {k: var.get() for k, var in self.values.items()})
        except ValueError as exc:
            self.status.set(str(exc))
            return "break"
        self.busy = True
        for control in (*self.controls, self.close_button):
            control.state(("disabled",))
        self.status.set("Checking the selected local inputs and preparing the new destination. Wait for verification.")
        try:
            Thread(target=_worker, args=(action, self.events), daemon=True, name="RelayMap local project transfer").start()
        except RuntimeError:
            self._unlock()
            self.status.set("Could not start the local transfer.")
            return "break"
        self.poll = self.window.after(60, self._collect)
        return "break"

    def _unlock(self):
        self.busy = False
        for control in (*self.controls, self.close_button):
            control.state(("!disabled",))

    def _collect(self):
        self.poll = None
        try:
            output = self.events.get_nowait()
        except Empty:
            self.poll = self.window.after(60, self._collect)
            return
        self._unlock()
        if isinstance(output, _Failure):
            self.status.set(output.message)
            self._show("No verified result. If a new output remains, do not use it until independently verified. "
                       "An interrupted or failed transfer can leave incomplete output.")
            self.run.focus_set()
            return
        self.result = output
        self._show(output.detail)
        self.status.set(output.heading)
        self.details.focus_set()

    def _destroyed(self, event):
        if event.widget is self.window and self.poll is not None:
            self.window.after_cancel(self.poll)
            self.poll = None

    def close(self, _event=None):
        if self.busy:
            self.status.set("The local transfer is still running. Wait for verification before closing.")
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


def open_project_transfer(parent):
    """Open or reuse the modal; no snapshot, review or archive is read on open."""
    import tkinter as tk
    from tkinter import filedialog, ttk

    owner = parent.winfo_toplevel()
    prior = getattr(owner, "_relaymap_transfer_panel", None)
    if prior is not None and prior.window.winfo_exists():
        prior.window.lift()
        prior.window.focus_set()
        return prior.window
    panel = _TransferPanel(owner, tk, ttk, filedialog)
    owner._relaymap_transfer_panel = panel
    return panel.window
