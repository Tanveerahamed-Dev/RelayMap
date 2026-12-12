"""Review scope before token entry. Local files and demonstrations use no network."""

import gc
import queue
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import catalyst_contract as api
from relaymap import catalyst_desktop as pane
from relaymap import desktop
from relaymap.engine import encode, verify
from relaymap.inventory import read_json
from tests.catalyst_samples import (
    HERE,
    LOOPBACK,
    MARKER,
    ORDER,
    PLAN,
    SCOPE,
    pages,
    server,
)
from tests.test_vendor_api import make_cert


class ControllerWorker(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.events = queue.Queue()
        self.stop = threading.Event()
        self.scope = self.base / "scope.json"

    def dispatch(self, **kwargs):
        desktop.worker(self.events, self.stop, **kwargs)
        results = []
        while not self.events.empty():
            results.append(self.events.get_nowait())
        return results

    def test_demo_and_files_use_no_credentials_or_sockets(self):
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            for mode in (pane.DEMO, pane.FILES):
                request = (
                    desktop.CATALYST,
                    mode,
                    str(PLAN),
                    str(HERE),
                    str(self.base),
                    "",
                )
                events = self.dispatch(request=request)
                self.assertEqual(events[-1][0], "verified", events)
                self.assertEqual(events[-1][1][1:], (7, 7))
                self.assertIn(("catalyst_summary", (10, 4, None, True)), events)
                self.assertEqual(
                    [v[0] for k, v in events if k == "dashboard_progress"],
                    list(range(1, 11)),
                )
                self.assertNotIn("review", dict(events))
                self.assertEqual(verify(events[-1][1][0])["source"], "catalyst_files")

    def test_documentation_and_incomplete_scopes_never_reach_approval(self):
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            for config in (str(PLAN), ""):
                result = self.dispatch(
                    request=(
                        desktop.CATALYST,
                        pane.LIVE,
                        config,
                        "",
                        str(self.base),
                        "",
                    )
                )
                self.assertEqual([k for k, _ in result], ["error"])
            with self.assertRaises(ValueError):
                pane.prepare(pane.FILES, self.base / "out", str(PLAN))
            with self.assertRaises(ValueError):
                pane.prepare(pane.LIVE, self.base / "out", str(PLAN))
            self.assertFalse(any(self.base.iterdir()))

    def test_reviewed_target_and_caps_do_not_change_when_scope_file_is_replaced(self):
        context, ca = make_cert(self.base)
        example = pages()
        with server(context, lambda i, _: example[ORDER[i][1]]) as (port, calls):
            selected = replace(SCOPE, controller=LOOPBACK, port=port)
            pane.save(selected, self.scope)
            events = self.dispatch(
                request=(
                    desktop.CATALYST,
                    pane.LIVE,
                    str(self.scope),
                    "",
                    str(self.base),
                    str(ca),
                )
            )
            self.assertEqual([k for k, _ in events], ["review"])
            choice = events[0][1]
            self.assertFalse(calls)
            self.assertFalse(choice.output.exists())
            self.assertEqual(choice.pin, api.plan(selected)["plan_sha256"])
            details = desktop.preview(choice)
            for label in (
                choice.pin,
                LOOPBACK,
                str(port),
                choice.ca_sha256,
                "10 GET",
                *api.PATHS.values(),
            ):
                self.assertIn(label, details)
            self.assertNotIn(MARKER, details)
            self.scope.write_bytes(encode(SCOPE.record()))
            actual = self.dispatch(plan=choice, credentials=(MARKER,))
            self.assertEqual(actual[-1][0], "verified", actual)
            self.assertNotIn(MARKER, repr(actual))
            self.assertEqual(len(calls), 10)
            self.assertEqual(verify(choice.output)["scope"], selected.record())

    def test_trust_change_digest_mismatch_or_stop_cannot_make_first_request(self):
        _, ca = make_cert(self.base)
        selected = replace(SCOPE, controller=LOOPBACK)
        pane.save(selected, self.scope)
        choice = pane.prepare(pane.LIVE, self.base / "out", str(self.scope), ca=str(ca))
        with patch("socket.socket", side_effect=AssertionError("no connection")):
            self.assertEqual(
                self.dispatch(
                    plan=replace(choice, pin="1" * 64), credentials=(MARKER,)
                )[0][0],
                "error",
            )
            self.assertEqual(
                self.dispatch(plan=choice, credentials=None)[0][0], "error"
            )
            make_cert(self.base)
            event = self.dispatch(plan=choice, credentials=(MARKER,))
            self.assertEqual(event[0][0], "error")
            self.assertNotIn(MARKER, repr(event))
            self.stop.set()
            self.assertEqual(
                self.dispatch(plan=choice, credentials=(MARKER,))[0][0], "error"
            )
        self.assertFalse(choice.output.exists())

    def test_no_overwrite_or_non_json_plan(self):
        file = pane.save(SCOPE, self.scope)
        with self.assertRaises(FileExistsError):
            pane.save(replace(SCOPE, port=8443), file)
        self.assertEqual(read_json(file), SCOPE.record())
        with self.assertRaises(ValueError):
            pane.save(SCOPE, self.base / "other.txt")


@unittest.skipUnless(desktop.tk, "Tk unavailable")
class ControllerDesktop(unittest.TestCase):
    def setUp(self):
        self.root = desktop.tk.Tk()
        self.root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(self.root.destroy)
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("offline only"))
        )

    def walk(self, widget):
        for child in widget.winfo_children():
            yield child
            yield from self.walk(child)

    def test_three_modes_prepare_the_right_request_and_do_not_share_manager_paths(self):
        app = desktop.Desktop(self.root)
        self.assertIn(desktop.CATALYST, app.tabs)
        app.values["out"].set(str(self.base))
        app.values["manager_scope"].set("other-plan")
        app.values["catalyst_scope"].set(str(PLAN))
        app.values["catalyst_folder"].set(str(HERE))
        for mode, title in (
            (pane.DEMO, "Run example"),
            (pane.FILES, "Import offline"),
            (pane.LIVE, "Review Catalyst plan"),
        ):
            app.catalyst_kind.set(mode)
            app.select(desktop.CATALYST)
            self.assertTrue(app.catalyst_picker.grid_info())
            self.assertFalse(app.manager_picker.grid_info())
            self.assertEqual(app.action.cget("text"), title)
            self.assertIn("Catalyst", app.edit.cget("text"))
            with patch.object(app, "launch") as launch:
                app.start()
                values = launch.call_args.kwargs["request"]
                self.assertEqual(values[:2], (desktop.CATALYST, mode))
                self.assertEqual(values[2:4], (str(PLAN), str(HERE)))
                self.assertNotIn("other-plan", values)
            self.assertTrue(app.catalyst_picker.instate(["disabled"]))
            app.finish("Stopped")
            self.assertTrue(app.catalyst_picker.instate(["readonly"]))
            self.assertEqual(app.action.cget("text"), title)
        app.select(desktop.MANAGER)
        self.assertFalse(app.catalyst_picker.grid_info())
        self.assertEqual(app.values["manager_scope"].get(), "other-plan")
        self.assertTrue(app.manager_picker.grid_info())

    def test_editor_persists_validated_scope_and_stays_in_file_mode(self):
        app = desktop.Desktop(self.root)
        app.select(desktop.CATALYST)
        dest = self.base / "saved.json"

        def edit(win):
            win.withdraw()
            items = list(self.walk(win))
            fields = [w for w in items if w.winfo_class() == "TEntry"]
            self.assertEqual(len(fields), 5)
            for field, value in zip(
                fields,
                (
                    SCOPE.controller,
                    SCOPE.port,
                    SCOPE.page_size,
                    SCOPE.max_devices,
                    SCOPE.max_interfaces,
                ),
                strict=True,
            ):
                field.delete(0, "end")
                field.insert(0, str(value))
            next(w for w in items if w.winfo_class() == "TCheckbutton").invoke()
            next(
                w
                for w in items
                if w.winfo_class() == "TButton" and w.cget("text") == "Save new plan…"
            ).invoke()

        with (
            patch.object(self.root, "wait_window", side_effect=edit),
            patch("tkinter.filedialog.asksaveasfilename", return_value=str(dest)),
        ):
            app.edit_devices()
        self.assertEqual(read_json(dest), SCOPE.record())
        self.assertEqual(app.catalyst_kind.get(), pane.FILES)
        self.assertEqual(app.values["catalyst_scope"].get(), str(dest))

    def test_small_windows_scroll_to_recovery_without_moving_the_capture_form(self):
        app = desktop.Desktop(self.root)
        self.root.geometry("860x480+0+0")
        self.root.attributes("-alpha", 0.0)
        self.root.deiconify()
        self.root.update()
        canvas = app.rail_canvas
        self.assertLess(
            canvas.winfo_height(), int(float(canvas.cget("scrollregion").split()[-1]))
        )
        last = app.tabs[desktop.RECOVER]
        last.event_generate("<FocusIn>")
        self.root.update()
        self.assertGreater(canvas.yview()[0], 0)
        self.assertLessEqual(
            last.winfo_rooty() + last.winfo_height(),
            canvas.winfo_rooty() + canvas.winfo_height() + 2,
        )
        app.select(desktop.CATALYST)
        self.root.update()
        self.assertLessEqual(
            app.action.winfo_rooty() + app.action.winfo_height(),
            self.root.winfo_rooty() + self.root.winfo_height(),
        )
