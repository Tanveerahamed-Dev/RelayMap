"""App-owned read-only review of one pinned saved topology projection."""

from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from queue import Empty, SimpleQueue
import re
from threading import Thread

from .saved_topology_entry import build_saved_topology
from .saved_topology_report import _ADDRESS, _KEY, _PORT, _explain, _proto, _reason_codes, _validate

_TITLE = "Saved topology evidence"
_EMPTY = "No verified topology. Select the original local review, snapshot, and independently kept SHA-256 values."
_SCOPE = (
    "Read only: saved evidence from selected pairs, not physical wiring or live reachability. "
    "This panel does not send traffic, write files, or open a browser."
)
_FIELDS = (
    ("review", "Saved evidence review folder", "Choose review…"),
    ("review_sha", "Review SHA-256", None),
    ("run", "Selected snapshot folder", "Choose snapshot…"),
    ("run_sha", "Snapshot SHA-256", None),
    ("baseline", "Original baseline (if used)", "Choose baseline…"),
    ("baseline_sha", "Baseline SHA-256 (if used)", None),
)
_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII | re.IGNORECASE)
_RUN = re.compile(r"[0-9a-f]{32}", re.ASCII)
_CODE = re.compile(r"[a-z][a-z0-9_]{0,119}", re.ASCII)
_URI = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_DRIVE = re.compile(r"^[A-Za-z]:[/\\]")
_STATES = {
    "drawable": "Two current reciprocal details",
    "evidence_only": "Saved evidence only",
    "needs_review": "Needs review",
    "not_selected": "Outside topology selection",
}
_SOURCE_KIND = {
    "files": "Imported saved files", "toolkit": "Imported toolkit captures",
    "ssh": "Saved SSH collection", "network": "Saved network collection", "recovery": "Recovered saved input",
}
_BASIS = {
    "current": "Current in the selected saved run (not live)", "retained": "Retained from an earlier run",
    "continued": "Continued earlier input", "recovery": "Recovered saved input",
    "controller": "Controller projection, not direct detail",
}
_PROOF = {
    "raw_detailed": "Qualified raw detail", "native_only": "Native result row only",
    "legacy_native": "Legacy native observation", "legacy_summary": "Legacy summary observation",
}
_DATASETS = {"lldp": "LLDP detail", "lldp_summary": "LLDP summary", "cdp": "CDP detail"}
_LINE_ROLE = {
    "local_line": "Local port ID", "remote_line": "Remote port ID", "name_line": "Reported name",
    "address_line": "Saved address field (value not shown)", "management_line": "Explicit management match (value not shown)",
}


@dataclass(frozen=True)
class _Action:
    review: Path
    run: Path
    review_sha: str
    run_sha: str
    baseline: Path | None
    baseline_sha: str | None


@dataclass(frozen=True)
class _Question:
    order: int
    title: str
    pair: str
    state: str
    details: str


@dataclass(frozen=True)
class _View:
    heading: str
    questions: tuple[_Question, ...]
    limits: str


@dataclass(frozen=True)
class _Failure:
    text: str


def _path(raw, name):
    if not raw:
        raise ValueError(f"Choose {name}.")
    if (len(raw) > 2048 or raw.startswith(("//", "\\\\")) or (_URI.match(raw) and not _DRIVE.match(raw))
            or any(ord(c) < 32 or c == '"' for c in raw)
            or ".." in PureWindowsPath(raw).parts or ".." in Path(raw).parts):
        raise ValueError(f"Choose an ordinary local folder for {name}, not a URL or network share.")
    return Path(raw)


def _pin(value, title):
    if not _SHA.fullmatch(value):
        raise ValueError(f"{title} needs 64 hexadecimal characters from your independent record.")
    return value.lower()


def _make_action(fields):
    vals = {key: fields.get(key, "").strip() for key, *_ in _FIELDS}
    if bool(vals["baseline"]) != bool(vals["baseline_sha"]):
        raise ValueError("Choose both the original baseline folder and its SHA-256, or leave both blank.")
    return _Action(_path(vals["review"], "the saved evidence review"), _path(vals["run"], "the selected snapshot"),
                   _pin(vals["review_sha"], "Review SHA-256"), _pin(vals["run_sha"], "Snapshot SHA-256"),
                   _path(vals["baseline"], "the original baseline") if vals["baseline"] else None,
                   _pin(vals["baseline_sha"], "Baseline SHA-256") if vals["baseline_sha"] else None)


def _match(pattern, item):
    return isinstance(item, str) and pattern.fullmatch(item) is not None


def _ordinal(item):
    return type(item) is int and 1 <= item <= 1 << 31


def _label(item):
    if not _match(_KEY, item) or ":" in item or _ADDRESS.search(item):
        return "Label withheld"
    return item


def _named(table, key, missing=None):
    return table.get(key, missing) if isinstance(key, str) else missing


def _receipt(ref, i, aliases):
    if not isinstance(ref, dict):
        return []
    owner, peer = ref.get("device"), ref.get("peer")
    role = _named({"forward": "First selected side", "reverse": "Second selected side"}, ref.get("direction"), "Saved source")
    result = ["", f"Locator {i} · {role}"]
    for key, table, prefix in (("proof", _PROOF, "Receipt proof"), ("basis", _BASIS, "Evidence origin"),
                               ("dataset", _DATASETS, "Saved dataset")):
        val = _named(table, ref.get(key))
        if val:
            result.append(f"  {prefix}: {val}")
    if isinstance(owner, str) and owner in aliases:
        result.append(f"  Selected device: {aliases[owner]} ({_label(owner)})")
    if isinstance(peer, str) and peer in aliases and ref.get("proof") == "raw_detailed":
        result.append(f"  Selected peer: {aliases[peer]} ({_label(peer)})")
        for key, label in (("local_port", "Exact local port label"), ("remote_port", "Exact reported peer port label")):
            val = ref.get(key)
            if _match(_PORT, val):
                result.append(f"  {label}: {val}")
    for key, label in (("row", "One-based native result row"),
                       ("observation", "One-based saved observation position")):
        if _ordinal(ref.get(key)):
            result.append(f"  {label}: {ref[key]}")
    raw = ref.get("raw_lines")
    if isinstance(raw, dict) and ref.get("proof") == "raw_detailed":
        for key, label in _LINE_ROLE.items():
            if _ordinal(raw.get(key)):
                result.append(f"  Physical line in saved response · {label}: {raw[key]}")
    for key, label, regex in (("sha256", "Saved response SHA-256", _SHA), ("origin_snapshot", "Source run ID", _RUN),
                              ("origin_snapshot_sha256", "Earlier origin snapshot SHA-256", _SHA)):
        if _match(regex, ref.get(key)):
            result.append(f"  {label}: {ref[key]}")
    return result if len(result) > 2 else []


def _conflicts(row, aliases, indexed):
    results = []
    locators = row["conflict_witnesses"]
    if locators:
        results += ["", "Conflicting current source claims. The pair is not drawn."]
    for i, item in enumerate(locators[:4], 1):
        if not isinstance(item, dict):
            continue
        qid, name, peer = (item.get(key) for key in ("question_id", "device", "peer"))
        if (not _match(_KEY, qid) or qid not in indexed or not isinstance(name, str) or name not in aliases
                or not isinstance(peer, str) or peer not in aliases or not _match(_PORT, item.get("port"))
                or not _match(_PORT, item.get("peer_port")) or not _ordinal(item.get("row"))
                or not _match(_SHA, item.get("sha256"))):
            continue
        results += [f"  Claim {i} · source question Q{indexed[qid][0]}",
                    f"    {aliases[name]} {item['port']} names {aliases[peer]} {item['peer_port']}",
                    f"    One-based native row {item['row']} · response SHA-256 {item['sha256']}"]
    if len(locators) > 4 or row["conflict_witnesses_truncated"]:
        results.append("  Additional conflict locators are in the full saved projection.")
    return results


def _question(row, number, edges, indexed, aliases):
    title = f"Q{number} · {_label(row['id'])}"
    disposition = _STATES[row["status"]]
    if row["status"] == "not_selected":
        pair = "No topology pair selected"
    else:
        left, right = (_label(row[key]) for key in ("source", "target"))
        pair = f"{left}  /  {right}"
    protocol = _proto(row["kind"])
    lines = [title, disposition, _explain(row), "", f"Requested pair: {pair}"]
    if protocol:
        lines.append(f"Reviewed source protocol: {protocol}")
    elif row["kind"] == "adjacency":
        lines.append("Reviewed source: saved adjacency, not a substitute for reciprocal detailed receipts.")
    if _match(_CODE, row.get("saved_qualification")):
        lines.append("Original review qualification: " + row["saved_qualification"].replace("_", " "))
    if _match(_CODE, row.get("source_status")):
        lines.append("Saved source result: " + row["source_status"].replace("_", " "))
    if type(row.get("selected_hop_count")) is int:
        lines.append(f"Saved projection entries for this selection: {row['selected_hop_count']}")
    reasons = _reason_codes(row)
    if reasons:
        lines += ["", "Reason codes:", *["  • " + reason for reason in reasons]]
    if row["status"] == "drawable":
        edge = edges[row["edge_id"]]
        ports = {node["device"]: node["port"] for node in edge["endpoints"]}
        lines += ["", "Qualified exact saved port pair:",
                  *[f"  {aliases[name]} ({_label(name)}): {ports[name]}" for name in (row["source"], row["target"])]]
        other = [indexed[qid][0] for qid in edge["question_ids"] if qid != row["id"]]
        if other:
            lines.append("Same saved port pair also reviewed by: " + ", ".join(f"Q{i}" for i in other) + ".")
    elif row.get("observed_edge") is not None:
        lines += ["", "The candidate observation remains visible below if qualified as an individual locator; it is not a drawn edge."]
    locators = row["locators"]
    evidence = [line for i, ref in enumerate(locators[:8], 1) for line in _receipt(ref, i, aliases)]
    if evidence:
        lines += ["", "Saved evidence locators:", *evidence]
    else:
        lines += ["", "No saved detail locators are shown for this selection."]
    if len(locators) > 8 or row["locators_truncated"]:
        lines.append("Additional locators are in the full saved projection, subject to its original review bound.")
    lines += _conflicts(row, aliases, indexed)
    return _Question(number, title, pair, disposition, "\n".join(lines))


def _project(result, action):
    run, before, selected, index, edges, aliases = _validate(result)
    if (result["review_sha256"] != action.review_sha or run[1] != action.run_sha
            or (before[1] if before else None) != action.baseline_sha):
        raise ValueError("saved topology result does not match the selected pins")
    counts = result["counts"]
    heading = (f'{counts["questions"]} reviewed questions · {counts["drawable_edges"]} qualifying saved pairs · '
               f'{counts["evidence_only"]} evidence only · {counts["needs_review"]} need review · '
               f'{counts["not_selected"]} outside topology')
    questions = tuple(_question(row, i, edges, index, aliases) for i, row in enumerate(selected, 1))
    fields = [
        "Exact saved inputs (checked)", "",
        f"Saved review SHA-256: {action.review_sha}",
        f"Saved review request SHA-256: {result['request_sha256']}",
        f"Selected snapshot ID: {run[0]}",
        f"Selected snapshot SHA-256: {run[1]}",
        f"Selected snapshot source: {_named(_SOURCE_KIND, run[2], 'Other saved source')}",
    ]
    if before:
        fields.extend((f"Original baseline ID: {before[0]}", f"Original baseline SHA-256: {before[1]}",
                       "The baseline is part of the original verified review, not a current reciprocal source."))
    else:
        fields.append("Original baseline: Not used by this review.")
    fields += [
        "", "Limits",
        "These are selected saved questions; missing or withheld does not mean no link.",
        "Two current saved details do not establish physical identity, cable location, topology completeness, "
        "port health, reachability, actual forwarding or delivery.",
        "Current means current in the selected saved run, not current network state.",
        "Keep this view private. Reviewed device and port labels may identify your network.",
    ]
    if any(len(row.details) > 24 << 10 for row in questions):
        raise ValueError("saved topology detail exceeds its view bound")
    return _View(heading, questions, "\n".join(fields))


_KNOWN_ERROR = {
    "saved review digest mismatch": "Review SHA-256 did not match the selected saved review.",
    "verified saved review digest mismatch": "Review SHA-256 did not match the selected saved review.",
    "expected run digest differs from saved review": "Snapshot SHA-256 did not match the original review input.",
    "expected baseline digest differs from saved review": "Baseline SHA-256 did not match the original review input.",
    "snapshot digest mismatch": "A snapshot SHA-256 did not match the exact selected snapshot bytes.",
    "supply the same baseline input as the original review": (
        "Choose the same original baseline used by the review. Leave both fields blank if no baseline was used."
    ),
    "unsafe_local_folder": "A selected input is not an ordinary local folder.",
    "unsafe_local_file": "A selected input is not an ordinary local file.",
    "local_file_changed": "A saved input changed during the check. Recheck it and its independently kept SHA-256.",
}


def _worker(action, queue):
    try:
        output = _project(build_saved_topology(
            action.review, action.run, expected_review=action.review_sha, expected=action.run_sha,
            before=action.baseline, before_expected=action.baseline_sha, report=None,
        ), action)
    except FileNotFoundError:
        output = _Failure("A selected saved file or folder was not found. Check the choices.")
    except ValueError as exc:
        output = _Failure(_KNOWN_ERROR.get(str(exc), "The selected saved topology inputs did not verify. "
                                            "Check the original folders and separately kept SHA-256 values. No evidence is shown."))
    except OSError:
        output = _Failure("A selected saved input could not be read. Check local access permissions.")
    except Exception:
        output = _Failure("The saved topology review could not finish. No evidence is shown.")
    queue.put(output)


class _Cycle:
    """The UI can display only the returned projection of unchanged explicit inputs."""

    def __init__(self):
        self.busy = False
        self.changed = False
        self.view = None

    def begin(self, fields):
        if self.busy:
            return None
        self.view = None
        action = _make_action(fields)
        self.busy, self.changed = True, False
        return action

    def edit(self):
        self.view = None
        self.changed = self.busy

    def finish(self, result):
        if not self.busy:
            return None, None
        self.view = None
        self.busy = False
        if self.changed:
            return None, "Inputs changed during the read. Run the exact new selection."
        if isinstance(result, _Failure):
            return None, result.text
        if (not isinstance(result, _View) or not isinstance(result.heading, str) or not isinstance(result.limits, str)
                or not isinstance(result.questions, tuple) or not 1 <= len(result.questions) <= 24
                or any(not isinstance(q, _Question) or type(q.order) is not int or q.order != i
                       or any(not isinstance(value, str) for value in (q.title, q.pair, q.state, q.details))
                       for i, q in enumerate(result.questions, 1))):
            return None, "The saved topology did not return valid display evidence."
        self.view = result
        return result, result.heading


class _TopologyPanel:
    def __init__(self, owner, tk, ttk, dialogs):
        self.owner, self.tk, self.ttk, self.dialogs = owner, tk, ttk, dialogs
        self.cycle, self.queue, self.poll = _Cycle(), SimpleQueue(), None
        self.previous_focus, self.previous_grab = owner.focus_get(), owner.grab_current()
        self.window = win = tk.Toplevel(owner)
        win.withdraw()
        win.title("RelayMap | " + _TITLE)
        win.transient(owner)
        win.minsize(570, 510)
        win.geometry(f"{min(865, win.winfo_screenwidth() - 55)}x{min(730, win.winfo_screenheight() - 70)}")
        win.protocol("WM_DELETE_WINDOW", self.close)
        win.bind("<Escape>", self.close)
        win.bind("<Control-Return>", self.start)
        win.bind("<Destroy>", self._destroyed, add="+")
        body = ttk.Frame(win, padding=11)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(5, weight=1)
        ttk.Label(body, text=_TITLE, font=("TkDefaultFont", 14, "bold")).grid(row=0, sticky="w")
        self.scope = ttk.Label(body, text=_SCOPE, justify="left", wraplength=780)
        self.scope.grid(row=1, sticky="ew", pady=(3, 7))
        fields = ttk.LabelFrame(body, text="Original local inputs and independently kept SHA-256", padding=6)
        fields.grid(row=2, sticky="ew")
        fields.columnconfigure(1, weight=1)
        self.fields, self.controls = {}, []
        for n, (key, title, pick) in enumerate(_FIELDS):
            var = self.fields[key] = tk.StringVar(master=win)
            entry = ttk.Entry(fields, textvariable=var)
            label = ttk.Label(fields, text=title)
            label.grid(row=n, column=0, sticky="w", padx=(0, 7), pady=1)
            label.bind("<Button-1>", lambda _event, field=entry: field.focus_set())
            entry.grid(row=n, column=1, sticky="ew", pady=1)
            self.controls.append(entry)
            if n == 0:
                self.first = entry
            if pick:
                button = ttk.Button(fields, text=pick, command=lambda k=key, t=title: self._choose(k, t))
                button.grid(row=n, column=2, sticky="ew", padx=(6, 0))
                self.controls.append(button)
        actions = ttk.Frame(body)
        actions.grid(row=3, sticky="ew", pady=(7, 3))
        self.run = ttk.Button(actions, text="Read selected topology", command=self.start)
        self.run.pack(side="left")
        ttk.Label(actions, text="Ctrl+Enter runs; Ctrl+Tab switches tabs.").pack(side="left", padx=7)
        close_button = ttk.Button(actions, text="Close", command=self.close)
        close_button.pack(side="right")
        self.controls.extend((self.run, close_button))
        self.status = tk.StringVar(master=win, value=_EMPTY)
        self.status_label = ttk.Label(body, textvariable=self.status, justify="left", wraplength=780)
        self.status_label.grid(row=4, sticky="ew", pady=(0, 5))
        self.book = ttk.Notebook(body, takefocus=True)
        self.book.grid(row=5, sticky="nsew")
        self.book.enable_traversal()
        main = ttk.Frame(self.book, padding=6)
        self.book.add(main, text="Selected questions")
        main.columnconfigure(0, weight=1)
        main.rowconfigure(3, weight=1)
        ttk.Label(main, text="All reviewed questions in input order. Press Enter on a question for its receipts.").grid(
            row=0, sticky="w")
        listing = ttk.Frame(main)
        listing.grid(row=1, sticky="nsew", pady=(5, 5))
        listing.columnconfigure(0, weight=1)
        listing.rowconfigure(0, weight=1)
        self.tree = ttk.Treeview(listing, columns=("question", "pair", "state"), show="headings", height=6,
                                 selectmode="browse", takefocus=True)
        for key, title, width, minimum in (
            ("question", "Question ID", 180, 118), ("pair", "Selected saved pair", 280, 120), ("state", "Saved status", 210, 160),
        ):
            self.tree.heading(key, text=title)
            self.tree.column(key, width=width, minwidth=minimum, stretch=True)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vertical = ttk.Scrollbar(listing, orient="vertical", command=self.tree.yview, takefocus=False)
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal = ttk.Scrollbar(listing, orient="horizontal", command=self.tree.xview, takefocus=False)
        horizontal.grid(row=1, column=0, sticky="ew")
        self.tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        self.detail_label = tk.StringVar(master=win, value="Selected question receipts")
        ttk.Label(main, textvariable=self.detail_label).grid(row=2, sticky="w")
        detail_frame = ttk.Frame(main)
        detail_frame.grid(row=3, sticky="nsew", pady=(3, 0))
        self.detail = self._text(detail_frame)
        self.tree.bind("<<TreeviewSelect>>", self._selected)
        self.tree.bind("<Return>", self._focus_detail)
        self.tree.bind("<Double-Button-1>", self._focus_on_row)
        pin_tab = ttk.Frame(self.book, padding=6)
        self.book.add(pin_tab, text="Exact pins and limits")
        self.pins = self._text(pin_tab)
        self._clear()
        for var in self.fields.values():
            var.trace_add("write", self._edited)
        win.bind("<Configure>", self._resize, add="+")
        win.deiconify()
        win.update_idletasks()
        win.grab_set()
        self.first.focus_set()

    def _text(self, frame):
        out = self.tk.Text(frame, wrap="word", width=47, height=7, takefocus=True, state="disabled")
        scroll = self.ttk.Scrollbar(frame, orient="vertical", command=out.yview, takefocus=False)
        out.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        out.pack(side="left", fill="both", expand=True)
        for key, back in (("<Tab>", False), ("<Shift-Tab>", True), ("<ISO_Left_Tab>", True)):
            out.bind(key, lambda event, reverse=back: self._traverse(event, reverse))
        out.bind("<Control-a>", self._select_all)
        return out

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

    @staticmethod
    def _set_body(text, value):
        text.configure(state="normal")
        text.delete("1.0", "end")
        text.insert("1.0", value)
        text.configure(state="disabled")
        text.yview_moveto(0)

    def _resize(self, event):
        if event.widget is self.window:
            for label in (self.scope, self.status_label):
                label.configure(wraplength=max(280, event.width - 34))

    def _choose(self, key, title):
        if self.cycle.busy:
            return
        selected = self.dialogs.askdirectory(parent=self.window, title=title, mustexist=True)
        if selected:
            self.fields[key].set(selected)

    def _clear(self):
        items = self.tree.get_children()
        if items:
            self.tree.delete(*items)
        self.detail_label.set("Selected question receipts")
        self._set_body(self.detail, _EMPTY)
        self._set_body(self.pins, _EMPTY)

    def _lock(self, busy):
        for control in self.controls:
            control.state(("disabled" if busy else "!disabled",))

    def _edited(self, *_):
        prior = self.cycle.view is not None
        self.cycle.edit()
        if prior:
            self._clear()
        if not self.cycle.busy:
            self.status.set("Inputs changed. Read the exact new selection to show evidence.")

    def _selected(self, _event=None):
        view = self.cycle.view
        selected = self.tree.selection()
        if view is None or not selected or not selected[0].startswith("question-"):
            return False
        suffix = selected[0].removeprefix("question-")
        if not suffix.isascii() or not suffix.isdecimal() or not 1 <= int(suffix) <= len(view.questions):
            return False
        question = view.questions[int(suffix) - 1]
        self.detail_label.set(question.title + " receipts")
        self._set_body(self.detail, question.details)
        return True

    def _focus_detail(self, _event=None):
        if self._selected():
            self.detail.focus_set()
        return "break"

    def _focus_on_row(self, event):
        if self.tree.identify_row(event.y) in self.tree.selection():
            return self._focus_detail(event)
        return None

    def start(self, _event=None):
        if self.cycle.busy:
            return "break"
        self._clear()
        try:
            action = self.cycle.begin({key: value.get() for key, value in self.fields.items()})
        except ValueError as exc:
            self.status.set(str(exc))
            return "break"
        self._lock(True)
        self.status.set("Verifying the original local inputs. Nothing is being written.")
        try:
            Thread(target=_worker, args=(action, self.queue), daemon=True, name="RelayMap saved topology").start()
        except RuntimeError:
            self._finish(_Failure("Could not start the local read. No evidence is shown."))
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
        view, status = self.cycle.finish(result)
        self._lock(False)
        if status is None:
            return
        self.status.set(status)
        if view is None:
            self._clear()
            self.run.focus_set()
            return
        for question in view.questions:
            self.tree.insert("", "end", iid=f"question-{question.order}",
                             values=(question.title, question.pair, question.state))
        self._set_body(self.pins, view.limits)
        self.book.select(0)
        self.tree.selection_set("question-1")
        self.tree.focus("question-1")
        self.tree.focus_set()
        self._selected()

    def _destroyed(self, event):
        if event.widget is self.window:
            if self.poll is not None:
                self.window.after_cancel(self.poll)
                self.poll = None
            if getattr(self.owner, "_relaymap_saved_topology", None) is self:
                del self.owner._relaymap_saved_topology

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


def open_saved_topology(parent):
    """Open or reuse one owned panel without starting a source read."""
    import tkinter as tk
    from tkinter import filedialog, ttk

    owner = parent.winfo_toplevel()
    existing = getattr(owner, "_relaymap_saved_topology", None)
    if existing is not None and existing.window.winfo_exists():
        existing.window.lift()
        if not existing.cycle.busy:
            (existing.tree if existing.cycle.view else existing.first).focus_set()
        return existing.window
    window = _TopologyPanel(owner, tk, ttk, filedialog)
    owner._relaymap_saved_topology = window
    return window.window
