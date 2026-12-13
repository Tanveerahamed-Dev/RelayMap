"""Offline Tk tests for selected-source launch and paired verification."""

import json
import threading
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import batch, batch_plan, desktop
from relaymap import batch_desktop as bd
from tests import catalyst_samples as controller
from tests.test_batch_desktop import WindowBase
from tests.test_batch_repeat import cut_short, single


class RepeatWindow(WindowBase):
    def mode(self, kind):
        self.app.batch_kind.set(kind)
        self.app.select(bd.NAME)
        self.root.update()
        self.assertEqual(self.app.action.cget("text"), bd.ACTION[kind])

    def launch(self, kind):
        self.mode(kind)
        self.app.start()
        self.finish()

    def prepare(self):
        cfg = self.home / "local.batch.json"
        cfg.write_text(
            json.dumps({"parallel": 2, "jobs": [single("Left"), single("Right")]}),
            encoding="utf-8",
        )
        path = self.home / "before"
        earlier = batch.collect(batch_plan.load(cfg), path)
        self.app.values["batch_plan"].set(str(cfg))
        self.app.values["batch_folder"].set(str(path))
        self.app.values["batch_digest"].set(earlier["sha256"])
        return path, earlier

    def test_example_populates_next_selection_and_both_receipts(self):
        self.launch(bd.REPEAT_DEMO)
        self.assertEqual(self.open.call_count, 1)
        selected = Path(self.app.values["batch_folder"].get())
        earlier = Path(self.app.values["batch_previous"].get())
        self.assertEqual(selected.name, "selected")
        self.assertEqual(earlier.name, "before")
        self.assertEqual(
            Path(self.app.values["batch_plan"].get()),
            selected.parent / "example.batch.json",
        )
        self.assertEqual(set(self.app.batch_frames), {1, 2})
        self.assertIn("2/2 sources", self.app.status.cget("text"))
        self.assertTrue(self.app.batch_position.winfo_ismapped())
        self.launch(bd.VERIFY_PAIR)
        self.assertIn("Parent checked", self.app.status.cget("text"))
        self.assertEqual(self.open.call_count, 2)
        self.app.values["batch_previous"].set(str(selected))
        self.launch(bd.VERIFY_PAIR)
        self.assertEqual(self.open.call_count, 2)
        self.assertNotIn("Parent checked", self.app.status.cget("text"))
        self.assertEqual(len(list(self.home.iterdir())), 1)

    def test_review_only_the_requested_job_and_never_automatically_open_credentials(
        self,
    ):
        path, earlier = self.prepare()
        decisions = []

        def choose(parent, data):
            self.assertEqual(data["sha256"], earlier["sha256"])
            decisions.append("pick")
            return ("Right",)

        def approve(parent, plan):
            self.assertEqual([j.name for j in plan.items], ["Right"])
            self.assertEqual(
                plan.preview()["repeat"]["jobs"][0]["previous_position"], 2
            )
            decisions.append("review")
            return True

        with (
            patch.object(bd, "choose_sources", side_effect=choose),
            patch.object(bd, "approve", side_effect=approve),
            patch.object(bd, "credentials", side_effect=AssertionError("files only")),
        ):
            self.launch(bd.SELECT)
        self.assertEqual(decisions, ["pick", "review"])
        self.assertEqual(self.open.call_count, 1)
        self.assertEqual(set(self.app.batch_frames), {1})
        current = Path(self.app.values["batch_folder"].get())
        self.assertNotEqual(current, path)
        self.assertEqual(Path(self.app.values["batch_previous"].get()), path)
        result = batch.verify_batch(
            current, expected=self.app.values["batch_digest"].get(), parent=path
        )
        self.assertEqual([r["name"] for r in result["jobs"]], ["Right"])
        self.assertEqual(result["summary"]["devices"], 2)

    def test_cancel_and_wrong_previous_digest_do_not_create_work(self):
        original, _ = self.prepare()
        before = sorted(self.home.iterdir())
        with (
            patch.object(bd, "choose_sources", return_value=None) as chooser,
            patch.object(bd, "approve", return_value=None) as approve,
        ):
            self.launch(bd.SELECT)
            chooser.assert_called_once()
            approve.assert_not_called()
            self.assertIn("Cancelled", self.app.status.cget("text"))
            chooser.return_value = ("Left",)
            self.launch(bd.SELECT)
            approve.assert_called_once()
            self.app.values["batch_digest"].set("f" * 64)
            self.launch(bd.SELECT)
            self.assertEqual(chooser.call_count, 2)
            self.assertNotIn(str(original), self.app.status.cget("text"))
        self.open.assert_not_called()
        self.assertEqual(before, sorted(self.home.iterdir()))

    def test_recovered_inputs_are_requested_only_for_their_own_views(self):
        path, earlier = self.prepare()
        first = self.home / "stopped-before"
        cut_short(path, first, 1)
        folder = self.home / "old-view"
        recovered = batch.recover(first, folder, plan_digest=earlier["plan_sha256"])
        self.app.values["batch_folder"].set(str(folder))
        self.app.values["batch_digest"].set(recovered["sha256"])
        with (
            patch.object(
                desktop.filedialog, "askdirectory", return_value=str(first)
            ) as dialog,
            patch.object(bd, "choose_sources", return_value=("Right",)),
            patch.object(bd, "approve", return_value=True),
        ):
            self.launch(bd.SELECT)
            dialog.assert_called_once()
        current = Path(self.app.values["batch_folder"].get())
        result = batch.verify_batch(current, parent=folder, parent_source=first)
        self.assertEqual(result["repeat"]["jobs"][0]["state"], "missing")
        child = self.home / "stopped-repeat"
        cut_short(current, child, 1)
        view = self.home / "child-view"
        new = batch.recover(child, view, plan_digest=result["plan_sha256"])
        self.app.values["batch_folder"].set(str(view))
        self.app.values["batch_digest"].set(new["sha256"])
        with patch.object(
            desktop.filedialog, "askdirectory", side_effect=[str(child), str(first)]
        ) as ask:
            self.launch(bd.VERIFY_PAIR)
            self.assertEqual(ask.call_count, 2)
        self.assertIn("Parent checked", self.app.status.cget("text"))
        self.assertEqual(self.open.call_count, 2)

    def test_source_browser_completes_without_dispatch_and_leaves_the_parent_selected(
        self,
    ):
        path, before = self.prepare()
        with (
            patch.object(bd, "choose_sources", return_value=("Right",)),
            patch.object(bd, "approve", return_value=bd.EXPLAIN),
            patch.object(
                bd, "credentials", side_effect=AssertionError("no credentials")
            ),
            patch.object(batch, "collect", side_effect=AssertionError("no dispatch")),
        ):
            self.launch(bd.SELECT)
        self.assertEqual(self.open.call_count, 1)
        self.assertEqual(self.app.values["batch_folder"].get(), str(path))
        self.assertEqual(self.app.values["batch_digest"].get(), before["sha256"])
        self.assertIn("No connections", self.app.status.cget("text"))
        (folder,) = self.home.glob("RelayMap-*")
        data = json.loads((folder / "sources.json").read_bytes())
        self.assertEqual(len(data["plan"]["groups"]), 2)
        self.assertEqual(data["plan"]["devices"], 2)
        self.assertFalse((folder / "runs").exists())

    def test_live_review_source_button_does_not_grant_collection_access(self):
        scope = replace(controller.SCOPE, controller=controller.LOOPBACK)
        local = self.home / "scope.json"
        local.write_text(json.dumps(scope.record()), "utf-8")
        plan = batch_plan.compile_plan(
            {
                "parallel": 1,
                "jobs": [
                    {
                        "name": "Example",
                        "type": "catalyst",
                        "live": True,
                        "plan": local.name,
                    }
                ],
            },
            self.home,
        )

        def init(dialog, parent, title):
            desktop.tk.Toplevel.__init__(dialog, parent)
            dialog.withdraw()
            dialog.parent = parent
            frame = desktop.ttk.Frame(dialog)
            frame.pack()
            dialog.body(frame)
            dialog.buttonbox()
            self.assertFalse(dialog.validate())
            self.assertFalse(dialog.confirm.get())
            dialog.explain()

        with patch.object(desktop.simpledialog.Dialog, "__init__", init):
            self.assertEqual(bd.approve(self.root, plan), bd.EXPLAIN)
        self.open.assert_not_called()

    def test_picker_defaults_to_empty_and_preserves_position_order(self):
        jobs = [
            {
                "name": name,
                "type": "devices",
                "position": i,
                "state": state,
                "parsed": None if state == "missing" else 3,
                "table_records": 3,
                "live": i == 3,
            }
            for i, (name, state) in enumerate(
                (("First", "complete"), ("Middle", "review"), ("Last", "missing")), 1
            )
        ]

        def init(dialog, parent, title):
            desktop.tk.Toplevel.__init__(dialog, parent)
            dialog.withdraw()
            frame = desktop.ttk.Frame(dialog)
            frame.pack()
            dialog.body(frame)
            dialog.buttonbox()
            self.assertFalse(dialog.tree.selection())
            self.assertFalse(dialog.validate())
            dialog.review_jobs()
            self.assertEqual(
                [row["name"] for row in dialog.selected()], ["Middle", "Last"]
            )
            self.assertIn("1 live", dialog.msg.get())
            dialog.clear()
            self.assertFalse(dialog.selected())
            dialog.tree.selection_set("3", "1")
            self.assertTrue(dialog.validate())
            dialog.apply()
            dialog.destroy()

        with patch.object(desktop.simpledialog.Dialog, "__init__", init):
            self.assertEqual(
                bd.choose_sources(self.root, {"recovered": True, "jobs": jobs}),
                ("First", "Last"),
            )
        self.open.assert_not_called()

    def test_all_rechecks_happen_off_the_tk_thread_before_a_live_prompt(self):
        scope = replace(controller.SCOPE, controller=controller.LOOPBACK)
        local = self.home / "scope.json"
        local.write_text(json.dumps(scope.record()), encoding="utf8")
        cfg = self.home / "controller.json"
        cfg.write_text(
            json.dumps(
                {
                    "parallel": 1,
                    "jobs": [
                        {
                            "name": "Example",
                            "type": "catalyst",
                            "live": True,
                            "plan": local.name,
                        }
                    ],
                }
            ),
            encoding="utf8",
        )
        self.app.values["batch_plan"].set(str(cfg))
        checked = batch_plan.checked
        events = []

        def check(*args):
            self.assertIsNot(threading.current_thread(), threading.main_thread())
            events.append("recheck")
            return checked(*args)

        def cancel(parent, plan):
            self.assertIs(threading.current_thread(), threading.main_thread())
            events.append("cancel")

        with (
            patch.object(batch_plan, "checked", side_effect=check),
            patch.object(bd, "approve", return_value=True),
            patch.object(bd, "credentials", side_effect=cancel),
        ):
            self.launch(bd.RUN)
        self.assertEqual(events, ["recheck", "cancel"])
        self.assertIn("Cancelled", self.app.status.cget("text"))

        def change(parent, plan):
            local.write_bytes(local.read_bytes() + b"\n")
            return True

        with (
            patch.object(bd, "approve", side_effect=change),
            patch.object(bd, "credentials") as prompt,
        ):
            self.launch(bd.RUN)
            prompt.assert_not_called()
        self.assertIn("changed", self.app.status.cget("text"))
        self.open.assert_not_called()
        self.assertEqual(set(self.home.iterdir()), {cfg, local})
