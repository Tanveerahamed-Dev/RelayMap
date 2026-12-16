"""Explicit foreground check of two RelayMap desktop sessions on local synthetic files.

Call run_probe() once from a fresh CLI process on its main thread. Pass only on
status == "passed". A local Tk display is necessary. The GUI stages name actions
actually observed; headless controller tests cannot stand in for them. This does
not attest visual quality, operator privileges, signing or network behavior.
"""

from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
from queue import Empty
import re
import sys
from tempfile import TemporaryDirectory
from threading import current_thread, main_thread
from time import monotonic
from zipfile import ZipFile

_ROWS = (
    ("local-address", "Recorded"),
    ("recorded-neighbor", "Recorded"),
    ("saved-office-route", "Needs review"),
    ("separate-return", "Needs review"),
    ("local-arp-and-fdb", "Recorded"),
    ("changes", "Needs review"),
)
_COUNTS = {"recorded": 3, "needs_review": 3}


class _Unavailable(Exception):
    pass


class _Failure(Exception):
    pass


def _check(condition, reason):
    if not condition:
        raise _Failure(reason)


def _digest(path):
    return sha256(path.read_bytes()).hexdigest()


def _tree(home):
    return {p.relative_to(home): None if p.is_dir() else (_digest(p), p.stat().st_mtime_ns)
            for p in home.rglob("*")}


def _fixture(home):
    """Use only the included two offline reply sets. Read back both saved files."""
    from .engine import Files, encode, run
    from .inventory import inventory, read_file, read_json
    from .workspace import lab_assets

    with lab_assets() as assets:
        fleet = inventory(read_json(assets / "inventory.json"))
        (home / "questions.json").write_bytes(read_file(assets / "evidence-review.json", 1 << 20))
        pins = {}
        for role, stage in (("baseline", "before"), ("current", "after")):
            saved = run(fleet, Files(assets / stage), home / role)
            pins[role] = sha256(encode(saved)).hexdigest()
            _check(pins[role] == _digest(home / role / "snapshot.json"), "snapshot_pin")
    return pins


def _preflight():
    if current_thread() is not main_thread():
        raise _Unavailable("main_thread_required")
    if sys.platform not in ("darwin", "win32"):
        display = os.environ.get("DISPLAY", "")
        if not re.fullmatch(r"(?:unix/?)?:[0-9]+(?:\.[0-9]+)?", display):
            raise _Unavailable("local_tk_display_required")
    from .storage import local_folder
    # Reject a redirected temp setting before creating a probe directory.
    parent = next((os.environ[k] for k in ("TMPDIR", "TEMP", "TMP") if os.environ.get(k)), None)
    if os.name == "nt" and not parent:
        raise _Unavailable("local_temp_required")
    return local_folder(Path(parent or "/tmp"), strict=True)


def _open_root():
    try:
        import tkinter as tk
        import tkinter.ttk
    except ImportError:
        raise _Unavailable("tk_not_installed") from None
    if getattr(tk, "_default_root", None) is not None:
        raise _Unavailable("fresh_process_required")

    class ProbeRoot(tk.Tk):
        def readprofile(self, *args):
            # Do not load optional user profile scripts during an offline check.
            pass

    try:
        return ProbeRoot()
    except (tk.TclError, RuntimeError):
        raise _Unavailable("tk_display_unavailable") from None


def _wait(root, ready, seconds=60):
    """Use Tk's event loop, including the real worker's scheduled queue poll."""
    finished = False
    deadline = monotonic() + seconds

    def tick():
        nonlocal finished
        if not root.callback_failed and monotonic() < deadline:
            finished = bool(ready())
            if not finished:
                root.after(20, tick)
                return
        root.quit()

    root.after(10, tick)
    root.mainloop()
    _check(not root.callback_failed, "tk_callback_failed")
    _check(finished, "tk_interrupted_or_timeout")


def _drain(root, receipt):
    """An interrupted panel may still have a worker writing to its synthetic directory."""
    for name in ("_relaymap_evidence_panel", "_relaymap_transfer_panel"):
        panel = getattr(root, name, None)
        if panel is not None and panel.busy:
            # Each panel publishes exactly one terminal item after its file work.
            # Never race cleanup with an unfinished worker or wait without a bound.
            receipt["temporary_fixture"] = "retained_pending_worker"
            try:
                panel.events.get(timeout=1)
            except Empty:
                return
            del receipt["temporary_fixture"]


@contextmanager
def _scratch(receipt):
    temporary = TemporaryDirectory(prefix="RM-GUI-", dir=_preflight(), delete=False)
    try:
        yield Path(temporary.name)
    finally:
        if "temporary_fixture" not in receipt:
            temporary.cleanup()


@contextmanager
def _desktop(receipt):
    from .desktop import Desktop

    root = _open_root()

    def callback_error(*_):
        root.callback_failed = True
        root.quit()

    try:
        root.callback_failed = False
        root.report_callback_exception = callback_error
        app = Desktop(root)
        _wait(root, lambda: root.winfo_viewable() and app.evidence_review_button.winfo_viewable()
              and app.project_transfer_button.winfo_viewable(), 10)
        system = str(root.tk.call("tk", "windowingsystem"))
        _check(system in ("win32", "x11", "aqua"), "unknown_tk_backend")
        receipt.update(tk_backend=system, tk_version=str(root.tk.call("package", "provide", "Tk")),
                       windows_tk=sys.platform == "win32" and system == "win32")
        yield app
    finally:
        try:
            _drain(root, receipt)
        finally:
            root.destroy()
    _check("temporary_fixture" not in receipt, "worker_incomplete")
    _check(not root.callback_failed, "tk_callback_failed")


def _panel(app, mode):
    review = mode in ("create_review", "verify_review")
    button = app.evidence_review_button if review else app.project_transfer_button
    button.invoke()
    root = app.root
    panel = root._relaymap_evidence_panel if review else root._relaymap_transfer_panel
    _wait(root, lambda: panel.window.winfo_viewable() and panel.run.winfo_viewable(), 10)
    _check(panel.window.master is root and root.grab_current() is panel.window, "modal_owner")
    controls = panel.inputs if review else panel.controls
    selection, action = {
        "create_review": ("create", "Create review"), "verify_review": ("verify", "Verify review"),
        "create_zip": ("create", "Create verified ZIP"), "open_zip": ("reopen", "Verify and reopen ZIP"),
    }[mode]
    radio, = [c for c in controls if c.winfo_class() == "TRadiobutton" and str(c.cget("value")) == selection]
    radio.invoke()
    _check(panel.mode.get() == selection and str(panel.run.cget("text")) == action, "wrong_action")
    return panel


def _submit(panel, fields, *, refusal=False):
    root = panel.window.master
    _wait(root, lambda: all(panel.editors[key].winfo_viewable() for key in fields), 10)
    for key, value in fields.items():
        editor = panel.editors[key]
        editor.delete(0, "end")
        editor.insert(0, str(value))
        _check(editor.get() == str(value), "field_not_applied")
    _check(panel.result is None, "stale_result")
    panel.run.invoke()
    _check(panel.busy and panel.run.instate(("disabled",)), "worker_not_started")
    _wait(root, lambda: not panel.busy)
    _check(panel.poll is None and panel.run.instate(("!disabled",)), "worker_not_released")
    _check((panel.result is None) == refusal, "unexpected_worker_result")


def _close(panel):
    panel.close_button.invoke()
    _check(not panel.window.winfo_exists(), "modal_not_closed")


def _review(panel, folders, pins, *, create=False):
    form = {k: folders / k for k in ("current", "baseline")}
    form.update({name + "_sha": digest for name, digest in pins.items()})
    if create:
        form.update(request=folders / "questions.json", output_parent=folders, output_name="review")
    else:
        form.update(review=folders / "review")
    _submit(panel, form)
    review = folders / "review"
    actual = _digest(review / "review.json")
    checks = "selected snapshot, baseline" + ("" if create else ", saved review")
    _check(panel.result.sha256 == actual and f"Review SHA-256: {actual}" in panel.status.get()
           and f"Independent digest checks: {checks}." in panel.status.get()
           and (create or actual == pins["review"]) and panel.result.pins == (True, True, not create),
           "review_pin")
    if create:
        _check(_digest(review / "request.json") == _digest(form["request"]), "changed_questions")
    _check(panel.counts.get() == "Integrity verified · 3 recorded · 3 need review", "review_counts")
    rows = tuple((panel.tree.item(k, "text"), panel.tree.set(k, "state")) for k in panel.tree.get_children())
    _check(rows == _ROWS, "review_rows")
    panel.tree.selection_set("2")
    panel.tree.see("2")
    _wait(panel.window.master, lambda: "no_captured_match" in panel.details.get("1.0", "end"), 10)
    _check("Next recheck:" in panel.details.get("1.0", "end"), "missing_held_detail")
    _close(panel)
    return actual


def _transfer_result(panel, pins, archive_pin, index_pin, heading):
    body = panel.details.get("1.0", "end-1c")
    required = (f"Archive SHA-256: {archive_pin}", f"Project index SHA-256: {index_pin}",
                f"Review SHA-256 in index: {pins['review']}",
                f"Selected snapshot SHA-256 in index: {pins['current']}",
                f"Baseline snapshot SHA-256 in index: {pins['baseline']}",
                "Review questions: 3 recorded · 3 need review")
    _check(heading == panel.status.get() and all(line in body.splitlines() for line in required),
           "transfer_display")
    _close(panel)


def _read_back(folder, pins, index_pin):
    from .project_transfer import verify_project_transfer

    check = verify_project_transfer(folder, expected_index=index_pin)
    _check(check["integrity"] == "verified" and check["counts"] == _COUNTS and check["anchors"] == pins
           and _digest(folder / "project.json") == index_pin and Path(check["report"]) == folder / "review/index.html",
           "moved_project")


def _exercise(home, receipt):
    stages = receipt["stages"]
    original = home / "Original"
    original.mkdir()
    archive, restored, moved = home / "Private review.zip", home / "Restored", home / "Moved review"
    # Retain the destroyed first owner on this thread until both sessions finish.
    with _desktop(receipt) as first:
        stages.append("desktop_mapped")
        pins = _fixture(original)
        pins["review"] = _review(_panel(first, "create_review"), original, pins, create=True)
        stages.append("review_created_and_closed")
        inventory = _tree(original)
        transfer = _panel(first, "create_zip")
        _submit(transfer, {**{k: original / k for k in pins}, **{k + "_sha": v for k, v in pins.items()},
                           "archive_out": archive})
        archive_pin = _digest(archive)
        with ZipFile(archive) as zipped:
            raw = zipped.read("project.json")
            index_pin = sha256(raw).hexdigest()
            _check(zipped.testzip() is None and json.loads(raw)["anchors"] == pins
                   and len({archive_pin, index_pin, *pins.values()}) == 5, "archive_pins")
        _transfer_result(transfer, pins, archive_pin, index_pin, "Private ZIP created and verified")
        stages.append("zip_created_and_closed")
    stages.append("desktop_closed")
    with _desktop(receipt) as app:
        stages.append("new_desktop_mapped")
        transfer = _panel(app, "open_zip")
        _submit(transfer, {"archive_in": archive, "archive_sha": index_pin,
                           "output_parent": home, "output_name": restored.name}, refusal=True)
        _check(not restored.exists() and "archive digest mismatch" in transfer.status.get(),
               "wrong_archive_pin_accepted")
        stages.append("swapped_archive_pin_rejected")
        _submit(transfer, {"archive_sha": archive_pin})
        _transfer_result(transfer, pins, archive_pin, index_pin, "Project reopened and verified")
        stages.append("zip_reopened_and_closed")
        restored.rename(moved)
        replay = _tree(moved)
        _read_back(moved, pins, index_pin)
        _review(_panel(app, "verify_review"), moved, pins)
        _check(replay == _tree(moved) and inventory == _tree(original) and _digest(archive) == archive_pin,
               "replay_modified_evidence")
        stages.append("moved_review_verified_and_closed")
    stages.append("second_desktop_closed")
    receipt.update(counts=dict(_COUNTS), pins={**pins, "archive": archive_pin, "index": index_pin})


def run_probe():
    """Return a JSON-safe receipt. No substitute success when Tk cannot run."""
    receipt = {"status": "failed", "platform": sys.platform, "windows_tk": False, "stages": [],
               "scope": "Requires two Tk owners in one process. Synthetic files; no live or visual validation."}
    try:
        with _scratch(receipt) as home:
            _exercise(home, receipt)
            _check(len(receipt["stages"]) == 9 and receipt["stages"][-1] == "second_desktop_closed"
                   and receipt.get("counts") == _COUNTS and len(receipt.get("pins", {})) == 5,
                   "incomplete_observations")
    except _Unavailable as exc:
        if receipt["stages"]:
            receipt["reason"] = "second_desktop_unavailable"
        else:
            receipt.update(status="unavailable", reason=str(exc))
    except _Failure as exc:
        receipt["reason"] = str(exc)
    except Exception as exc:
        # Do not echo temporary paths, exception text, or input contents to the console.
        receipt.update(reason="probe_error", error_type=type(exc).__name__)
    else:
        receipt["status"] = "passed"
    return receipt
