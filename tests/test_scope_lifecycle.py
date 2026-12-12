"""Plan binding across disk, desktop, session scheduling, recovery and refresh."""

import copy
import gc
import queue
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from relaymap import collection_scope as filters
from relaymap import desktop, scheduling
from relaymap.editor import read_inventory
from relaymap.engine import Files, digest, encode, recover, run, verify
from relaymap.inventory import read_json
from relaymap.jobs import preview
from relaymap.limits_dialog import Draft as LimitDraft
from relaymap.refresh import assert_lineage
from relaymap.scope_dialog import Draft
from tests.test_collection_scope import (
    BORDER,
    CAPTURES,
    CONFIG,
    CORE,
    LAB_DEVICE,
    LIMITS,
    ONE,
    PLAN,
    POLICY,
    THREE,
    TWO,
    WHOLE,
)
from tests.test_scheduling import cli


def similar_plan():
    other = copy.deepcopy(POLICY)
    other["rules"][0]["name"] = "Same removals"
    return filters.prepare(WHOLE, other)


class ScopeLifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.enterClassContext(
            patch("socket.socket", side_effect=AssertionError("offline"))
        )
        cls.scoped = filters.prepare(WHOLE, POLICY)
        cls.path = base / "selected.json"
        filters.save(cls.scoped, cls.path)
        cls.proof = cls.scoped.receipt()["sha256"]
        cls.parent = base / "parent"
        cls.sample = run(
            cls.scoped, Files(CAPTURES), cls.parent, workers=4, limits=LIMITS
        )
        cls.anchor = digest(encode(cls.sample))

    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_preserve_original_site_and_account_ceilings(self):
        bound = scheduling.parse_limits(LIMITS, self.scoped)
        self.assertEqual(bound.per_account, 3)
        self.assertEqual(
            [(site.name, site.limit, site.devices) for site in bound.sites],
            [("Backbone", 2, (CORE, BORDER)), ("Access", 1, (ONE, TWO))],
        )
        self.assertEqual(scheduling.parse_limits(bound.record(), self.scoped), bound)
        self.assertEqual(self.sample["settings"]["limits"], bound.record())
        settings = LimitDraft(WHOLE)
        settings.load(LIMITS)
        self.assertEqual(settings.choice().bind(self.scoped, None)[1], bound)
        view = LimitDraft(self.scoped, settings.choice())
        self.assertEqual(view.choice().limits, bound)
        self.assertEqual(scheduling.summary(verify(self.parent))["processed"], 4)
        for option in ("remove", "typo", "duplicate", "limit"):
            wrong = copy.deepcopy(LIMITS)
            group = wrong["sites"][0]
            if option == "remove":
                group["devices"].remove(CORE)
            if option == "typo":
                group["devices"][-1] = "other-device"
            if option == "duplicate":
                group["devices"].append(ONE)
            if option == "limit":
                group["limit"] = 0
            with self.assertRaises(ValueError, msg=option):
                scheduling.parse_limits(wrong, self.scoped)

    def test_refresh_scope_receipt_and_retention(self):
        destination = self.base / "refresh"
        result = run(
            self.scoped,
            Files(CAPTURES),
            destination,
            refresh=self.parent,
            expected=self.anchor,
            selected=(CORE,),
        )
        self.assertEqual(result, verify(destination))
        self.assertEqual(result["collection_scope"], self.scoped.receipt())
        self.assertEqual(result["settings"], self.sample["settings"])
        self.assertEqual(len(result["refresh"]["retained"]), 3)
        assert_lineage(self.sample, result)
        view = preview(
            self.scoped, refresh=self.parent, selected=(CORE,), expected=self.anchor
        )
        self.assertEqual(view["collection_scope"]["sha256"], self.proof)
        self.assertEqual(sum(1 for d in view["devices"] if d["commands"]), 1)
        for devices in (similar_plan(), tuple(self.scoped)):
            with self.assertRaisesRegex(ValueError, "inventory differs"):
                run(
                    devices,
                    Files(CAPTURES),
                    self.base / "drift",
                    refresh=self.parent,
                    selected=(CORE,),
                )
        self.assertFalse((self.base / "drift").exists())
        altered = copy.deepcopy(result)
        altered["collection_scope"] = similar_plan().receipt()
        with self.assertRaisesRegex(ValueError, "parent"):
            assert_lineage(self.sample, altered)

    def test_recover_and_continue_requires_the_same_scope_even_with_identical_targets(
        self,
    ):
        class Cut(Files):
            def collect(self, device, limit, stop):
                if device.name == BORDER:
                    raise InterruptedError
                yield from super().collect(device, limit, stop)

        broken = self.base / "incomplete"
        with self.assertRaises(InterruptedError):
            run(self.scoped, Cut(CAPTURES), broken, workers=1, limits=LIMITS)
        saved = self.base / "recovery"
        data = recover(broken, saved)
        self.assertEqual(data, verify(saved))
        self.assertEqual(data["collection_scope"], self.scoped.receipt())
        review = preview(self.scoped, recovery=saved)
        self.assertEqual(review["collection_scope"]["sha256"], self.proof)
        for devices in (similar_plan(), tuple(self.scoped)):
            with self.assertRaisesRegex(ValueError, "inventory differs"):
                run(devices, Files(CAPTURES), self.base / "bad", resume=saved)
        new = self.base / "continued"
        record = run(
            self.scoped,
            Files(CAPTURES),
            new,
            resume=saved,
            expected=digest(encode(data)),
        )
        self.assertEqual(record, verify(new))
        self.assertEqual(record["collection_scope"], self.scoped.receipt())
        self.assertEqual(len(record["devices"]), 4)
        self.assertEqual(filters.decisions(record)["removed_selections"], 20)

    def test_replay_rejects_mask_or_inventory_rewrites(self):
        for kind in ("filter", "inventory", "unsupported", "unsafe_target"):
            dest = self.base / kind
            shutil.copytree(self.parent, dest)
            plan = read_json(dest / "plan.json")
            if kind == "filter":
                plan["collection_scope"]["filters"]["exclude"] = ["192.0.2.12"]
            if kind == "inventory":
                plan["inventory"][1]["datasets"].append("bgp")
            if kind == "unsupported":
                plan["versions"]["relaymap"] = "0.14.0"
            if kind == "unsafe_target":
                plan["collection_scope"]["source"][0]["password"] = "not-a-field"
            (dest / "plan.json").write_bytes(encode(plan))
            modified = {**self.sample, **plan}
            (dest / "snapshot.json").write_bytes(encode(modified))
            (dest / "snapshot.sha256").write_text(
                digest(encode(modified)) + "\n", "ascii"
            )
            with self.subTest(change=kind), self.assertRaises(ValueError):
                verify(dest, check_report=False)

    def test_save_no_overwrite_malformed_rules_and_expected_digest(self):
        dest = self.base / "scope.json"
        code, review = cli("scope", "preview", CONFIG, PLAN)
        self.assertEqual((code, len(review["devices"])), (0, 4))
        self.assertEqual(cli("scope", "save", CONFIG, PLAN, "--out", dest), (0, review))
        old = dest.read_bytes()
        self.assertEqual(cli("scope", "save", CONFIG, PLAN, "--out", dest), (1, None))
        self.assertEqual(dest.read_bytes(), old)
        self.assertEqual(
            cli("scope", "review", dest, "--expected", self.proof), (0, review)
        )
        self.assertEqual(
            cli("scope", "review", dest, "--expected", "0" * 64), (1, None)
        )
        self.assertEqual(cli("plan", CONFIG, "--scope-sha256", self.proof), (1, None))
        self.assertEqual(cli("scope", "preview", dest, PLAN), (1, None))
        self.assertEqual(
            cli("plan", dest, "--scope-sha256", self.proof)[1]["devices"],
            review["devices"],
        )
        self.assertEqual(
            cli("scope", "evidence", self.parent, "--expected", self.anchor)[1][
                "sha256"
            ],
            self.proof,
        )
        self.assertEqual(
            cli("scope", "evidence", self.parent, "--expected", "0" * 64), (1, None)
        )
        path = self.base / "dup.json"
        path.write_text('{"exclude":["192.0.2.11"],"exclude":["192.0.2.13"]}', "ascii")
        self.assertEqual(cli("scope", "preview", CONFIG, path), (1, None))
        for name in ("scope.csv", "NUL.json", "left:stream.json"):
            with self.assertRaises(ValueError):
                filters.save(self.scoped, self.base / name)
        self.assertEqual(
            {p.name for p in self.base.iterdir()}, {"scope.json", "dup.json"}
        )

    def test_cli_import_and_worker_share_the_same_plan(self):
        dest = self.base / "run"
        args = ("import", self.path, CAPTURES, "--out", dest, "--scope-sha256")
        self.assertEqual(cli(*args, "0" * 64), (1, None))
        self.assertFalse(dest.exists())
        rc, done = cli(*args, self.proof)
        self.assertEqual((rc, done["requested"], done["parsed"]), (0, 31, 31))
        self.assertEqual(done["collection_scope"]["sha256"], self.proof)
        self.assertEqual(
            cli("scope", "demo", "--out", self.base / "example")[1]["collection_scope"],
            done["collection_scope"],
        )
        plan = desktop.prepare(desktop.RAW, self.path, CAPTURES, self.base)
        self.assertIsInstance(plan.devices, filters.Selection)
        self.assertIn(self.proof, desktop.preview(plan))
        events = queue.Queue()
        desktop.worker(events, threading.Event(), plan=plan)
        kind, (target, parsed, asked) = list(events.queue)[-1]
        self.assertEqual((kind, parsed, asked), ("verified", 31, 31))
        self.assertEqual(verify(target)["collection_scope"], self.scoped.receipt())
        events = queue.Queue()
        desktop.worker(
            events, threading.Event(), request=(desktop.SCOPE, True, "", self.base)
        )
        self.assertEqual(list(events.queue)[-1][1][1:], (31, 31))

    def test_draft_blocks_source_or_rule_drift_and_preserves_original(self):
        src = self.base / "original.json"
        shutil.copyfile(CONFIG, src)
        draft = Draft(src)
        draft.allow = "192.0.2.0/24"
        draft.deny = "192.0.2.13"
        draft.add("Exclude lab", [LAB_DEVICE], [], True)
        first = draft.add("Remove ARP", [ONE, TWO], ["arp"], False)
        self.assertEqual(first.review()["active_selections"], 35)
        draft.deny = "192.0.2.12"
        out = self.base / "saved.json"
        with self.assertRaisesRegex(ValueError, "changed filters"):
            draft.save(out, first)
        current = draft.load(POLICY)
        self.assertEqual(current, self.scoped)
        shutil.copyfile(PLAN, src)
        with self.assertRaises(ValueError):
            draft.save(out, current)
        self.assertFalse(out.exists())
        with self.assertRaises(TypeError):
            Draft(self.path)
        with self.assertRaises(ValueError):
            draft.add("Bad", [], ["arp"], False)

    def test_review_plan_is_private_and_frozen_against_source_edits(self):
        old = self.base / "existing.json"
        shutil.copyfile(self.path, old)
        frozen = desktop.prepare(desktop.RAW, old, CAPTURES, self.base)
        shown = desktop.preview(frozen)
        self.assertIn("Excluded  " + LAB_DEVICE, shown)
        self.assertIn("Reduced  " + ONE, shown)
        old.write_bytes(similar_plan().document)
        self.assertEqual(desktop.preview(frozen), shown)
        self.assertNotEqual(read_inventory(old).receipt()["sha256"], self.proof)
        self.assertEqual(frozen.devices.receipt()["sha256"], self.proof)


@unittest.skipUnless(desktop.tk, "optional Tk")
class ScopeEditor(unittest.TestCase):
    def setUp(self):
        self.root = desktop.tk.Tk()
        self.root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(self.root.destroy)
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def walk(self, win):
        for node in win.winfo_children():
            yield node
            yield from self.walk(node)

    def test_saved_review_loads_for_offline_work(self):
        app = desktop.Desktop(self.root)
        app.select(desktop.SCOPE)
        self.assertTrue(app.scope_example.get())
        app.scope_toggle.invoke()
        app.values["inventory"].set(str(CONFIG))
        dest = self.base / "reviewed.json"

        def drive(win):
            win.withdraw()
            nodes = list(self.walk(win))
            buttons = {
                w.cget("text"): w for w in nodes if isinstance(w, desktop.ttk.Button)
            }
            save = buttons["Save new scope…"]
            self.assertTrue(save.instate(["disabled"]))
            buttons["Load filters…"].invoke()
            buttons["Review scope"].invoke()
            table = next(w for w in nodes if isinstance(w, desktop.ttk.Treeview))
            self.assertEqual(len(table.get_children()), 6)
            self.assertEqual(table.item("5", "values")[2], "excluded")
            self.assertFalse(save.instate(["disabled"]))
            save.invoke()

        with (
            patch.object(self.root, "wait_window", side_effect=drive),
            patch("tkinter.filedialog.askopenfilename", return_value=str(PLAN)),
            patch("tkinter.filedialog.asksaveasfilename", return_value=str(dest)),
        ):
            app.start()
        self.assertEqual(app.mode, desktop.RAW)
        self.assertEqual(app.values["inventory"].get(), str(dest))
        self.assertEqual(read_inventory(dest).review()["active_selections"], 31)

    def test_manual_rule_appears_in_preview_and_cannot_be_saved_after_edits(self):
        from relaymap.scope_dialog import choose

        dest = self.base / "mask.json"

        def drive(win):
            win.withdraw()
            nodes = list(self.walk(win))
            tasks = next(
                w
                for w in nodes
                if isinstance(w, desktop.tk.Listbox) and "arp" in w.get(0, "end")
            )
            buttons = {
                w.cget("text"): w for w in nodes if isinstance(w, desktop.ttk.Button)
            }
            buttons["All devices"].invoke()
            tasks.selection_set(tasks.get(0, "end").index("arp"))
            buttons["Review scope"].invoke()
            self.assertTrue(buttons["Save new scope…"].instate(["disabled"]))
            buttons["Add rule"].invoke()
            buttons["Review scope"].invoke()
            grid = next(w for w in nodes if isinstance(w, desktop.ttk.Treeview))
            self.assertEqual(grid.item("0", "values")[2:5], ("reduced", "11", "10"))
            self.assertTrue(buttons["Save new scope…"].instate(["!disabled"]))
            form = [w for w in nodes if isinstance(w, desktop.ttk.Entry)]
            form[1].insert(0, "192.0.2.13")
            self.assertTrue(buttons["Save new scope…"].instate(["disabled"]))
            buttons["Review scope"].invoke()
            buttons["Save new scope…"].invoke()

        with (
            patch.object(self.root, "wait_window", side_effect=drive),
            patch("tkinter.filedialog.asksaveasfilename", return_value=str(dest)),
        ):
            self.assertEqual(choose(self.root, CONFIG), dest)
        saved = read_inventory(dest)
        self.assertEqual(len(saved), 5)
        self.assertNotIn(THREE, {d.name for d in saved})
        self.assertTrue(all("arp" not in d.datasets for d in saved))


if __name__ == "__main__":
    unittest.main()
