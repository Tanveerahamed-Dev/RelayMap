"""Inventory, credentials and cancellation tests. Only disposable local identities are used."""

import gc
import io
import json
import os
import pickle
import queue
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop
from relaymap.accounts import (
    DEFAULT,
    KEY,
    PASSWORD,
    Bindings,
    Login,
    groups,
    uses_accounts,
)
from relaymap.analysis import compare
from relaymap.changes import changes
from relaymap.cli import main
from relaymap.connections import connections
from relaymap.editor import (
    InventoryBook,
    edit_inventory,
    read_inventory,
    save_inventory,
)
from relaymap.engine import SSH, BoundNetwork, Files, run, verify
from relaymap.inventory import Device, inventory, read_json
from relaymap.workspace import build_workspace
from tests.test_account_wire import PHRASE, SECRET, USER1, identity

DEMO = Path(__file__).resolve().parents[1] / "examples" / "accounts" / "inventory.json"
SAMPLES = DEMO.parents[1] / "routing" / "responses"


class BindingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.devices = read_inventory(DEMO)
        self.file = self.root / "inventory.json"
        self.dest = self.root / "new"
        self.pins = self.root / "pins"
        self.pins.write_bytes(b"# test only\n")
        self.enterContext(
            patch("socket.socket", side_effect=AssertionError("no connections allowed"))
        )
        self.enterContext(
            patch.object(
                desktop.webbrowser,
                "open_new_tab",
                side_effect=AssertionError("no browser"),
            )
        )

    def worker(self, **job):
        events = queue.Queue()
        desktop.worker(events, threading.Event(), **job)
        return list(events.queue)

    def test_account_selection_is_not_an_inline_credential_store(self):
        row = self.devices[0].record()
        for spec in (
            {"account": ""},
            {"account": "secret phrase"},
            {"account": None},
            {"account": "DEFAULT"},
            {"account": "../x"},
            {"account": "N" * 49},
            {"account": "\nname"},
            {"account": 123},
            {"auth_method": False},
            {"auth_method": "auto"},
            {"auth_method": ["password"]},
            {"password": "untrusted"},
            {"key_file": "file"},
            {"username": "untrusted"},
            {"passphrase": "test"},
            {"token": "test"},
            {"transport": "eapi", "platform": "arista_eos"},
        ):
            with self.subTest(field=list(spec)), self.assertRaises(ValueError):
                inventory({"devices": [{**row, **spec}]})
        for conflict in ({"auth_method": PASSWORD}, {"account": "campus"}):
            new = {**row, "name": "second", "host": "192.0.2.77", **conflict}
            with self.assertRaisesRegex(ValueError, "one exact spelling"):
                inventory({"devices": [row, new]})
            book = InventoryBook([row])
            with self.assertRaisesRegex(ValueError, "one exact spelling"):
                book.apply(new)

    def test_inventory_round_trip_and_default_compatibility(self):
        saved = save_inventory([d.record() for d in self.devices], self.file)
        self.assertEqual(read_inventory(saved), self.devices)
        self.assertTrue(uses_accounts(self.devices))
        rows = groups(self.devices)
        self.assertEqual(
            [(g.label, g.indices, g.method) for g in rows],
            [
                ("Campus", (0,), KEY),
                ("Gateways", (1, 2), PASSWORD),
                ("Branch", (3,), KEY),
            ],
        )
        self.assertEqual([g.label for g in groups(self.devices, {0, 3})], ["Gateways"])
        old = Device("a", "192.0.2.3", "cisco_ios", ("version",))
        self.assertFalse(uses_accounts([old]))
        self.assertEqual(old.account, DEFAULT)
        self.assertTrue({"account", "auth_method"}.isdisjoint(old.record()))
        csv = self.root / "example.csv"
        csv.write_text(
            "name,host,platform,datasets,account,auth_method\n"
            "a,192.0.2.3,cisco_ios,version,Campus,ssh_key\n"
        )
        self.assertEqual(
            read_inventory(csv), [replace(old, account="Campus", auth_method=KEY)]
        )

    def test_exact_groups_and_methods_before_any_output(self):
        d = replace(self.devices[0], auth_method=PASSWORD)
        for logins in (
            {},
            {"wrong": Login(USER1, SECRET)},
            {"Campus": Login(USER1, SECRET), "Other": Login(USER1, SECRET)},
            {"Campus": "bad"},
        ):
            with self.assertRaises(ValueError):
                BoundNetwork([d], logins, self.pins, 3)
            for login in logins.values():
                if isinstance(login, Login):
                    with self.assertRaises(ValueError):
                        login.value(PASSWORD, "ssh")
        one = Login(USER1, SECRET)
        with self.assertRaises(ValueError):
            BoundNetwork([self.devices[0]], {"Campus": one}, self.pins, 3)
        with self.assertRaisesRegex(ValueError, "explicit account"):
            run([d], SSH(USER1, SECRET, self.pins, 3), self.dest)
        self.assertFalse(self.dest.exists())

    def test_changed_device_or_reused_source_never_uses_a_binding(self):
        device = replace(self.devices[0], auth_method=PASSWORD)
        source = BoundNetwork([device], {"Campus": Login(USER1, SECRET)}, self.pins, 4)
        for change in (
            {"host": "192.0.2.20"},
            {"account": "East"},
            {"port": 2200},
            {"datasets": ("version",)},
        ):
            with self.assertRaises(ValueError):
                source.session(replace(device, **change), 1024)
        with self.assertRaisesRegex(ValueError, "differs"):
            run([replace(device, host="192.0.2.20")], source, self.dest)
        with self.assertRaisesRegex(ValueError, "no approved"):
            run([device], source, self.dest)
        self.assertFalse(self.dest.exists())

    def test_key_format_errors_do_not_expose_material_or_paths(self):
        path, _ = identity(self.root)
        alias = self.root / "nonprivate"
        for file, secret in ((path, SECRET), (path, ""), (alias, PHRASE)):
            with self.assertRaises(ValueError) as failure:
                Login(USER1, secret, key_file=file)
            self.assertIsNone(failure.exception.__context__)
            for value in (SECRET, PHRASE, str(self.root), path.name):
                self.assertNotIn(value, str(failure.exception))
        os.link(path, alias)
        with self.assertRaises(ValueError):
            Login(USER1, PHRASE, key_file=path)
        with self.assertRaises(ValueError):
            Login(USER1, PHRASE, key_file=alias)

    def test_credentials_are_not_serialized_and_unencrypted_local_key_is_explicit(self):
        file, _ = identity(self.root, password=None)
        key = Login(USER1, "", key_file=file)
        password = Login(USER1, SECRET)
        for item in (key, password):
            self.assertEqual(repr(item), "<Login redacted>")
            with self.assertRaises(TypeError):
                pickle.dumps(item)
            with self.assertRaises(TypeError):
                json.dumps(item)
        with self.assertRaises(ValueError):
            key.value(KEY, "nxapi")
        with self.assertRaises(ValueError):
            key.value(PASSWORD, "ssh")
        with self.assertRaises(ValueError):
            Login("user:name", SECRET).value(PASSWORD, "eapi")
        bindings = Bindings([self.devices[0]], {"Campus": key})
        bindings.close()
        with self.assertRaises(ValueError):
            key.value(KEY, "ssh")

    def test_routing_styles_and_prior_unassigned_reports_do_not_depend_on_grouping(
        self,
    ):
        plain = self.root / "routing"
        original = run(
            read_inventory(DEMO.parents[1] / "routing" / "inventory.json"),
            Files(SAMPLES),
            plain,
        )
        rendered = (plain / "report.html").read_text(encoding="utf8")
        self.assertIn("#scopeOptions", rendered)
        self.assertNotIn("Account assignments", rendered)
        scoped = run(self.devices, Files(SAMPLES), self.dest)
        self.assertEqual(verify(plain), original)
        self.assertIn(
            "#scopeOptions", (self.dest / "report.html").read_text(encoding="utf8")
        )
        self.assertEqual(
            {r["reason"] for r in compare(original, scoped)["not_comparable"]},
            {"account_assignment_changed"},
        )
        result = changes(original, scoped)
        self.assertIn("account_assignment_changed", result["caveats"])
        self.assertEqual(len(result["inventory"]), 4)
        self.assertEqual(result["datasets"], [])
        view = build_workspace(self.dest, self.root / "paired", before=plain)
        self.assertTrue(view["incomplete"])
        basic = replace(self.devices[0], datasets=("vrfs",))
        run([basic], Files(SAMPLES), self.root / "basic")
        text = (self.root / "basic" / "report.html").read_text(encoding="utf8")
        self.assertIn("Account assignments", text)
        self.assertNotIn("#scopeOptions", text)

    def test_import_is_local_even_with_key_and_password_bindings(self):
        with patch("getpass.getpass", side_effect=AssertionError("no prompts")):
            snap = run(self.devices, Files(SAMPLES), self.dest)
        self.assertEqual(snap, verify(self.dest))
        data = connections(snap)
        self.assertEqual((data["attempted"], data["authenticated"]), (0, 0))
        self.assertEqual([g["listed"] for g in data["accounts"]], [1, 2, 1])
        self.assertTrue(
            all(g["attempted"] == g["authenticated"] == 0 for g in data["accounts"])
        )
        with self.assertRaises(ValueError):
            # Planned account is part of evidence even on an offline capture.
            entry = self.dest / "journal" / "0.json"
            body = read_json(entry)
            body["account"] = "Other"
            entry.write_text(json.dumps(body), encoding="utf-8")
            verify(self.dest)

    def test_cli_does_not_offer_accidental_credential_reuse_or_fallback(self):
        with (
            patch(
                "getpass.getpass",
                side_effect=AssertionError("no secret should be requested"),
            ),
            patch("builtins.input", side_effect=AssertionError("no prompt")),
            redirect_stderr(io.StringIO()) as stderr,
        ):
            code = main(
                [
                    "collect",
                    str(DEMO),
                    "--known-hosts",
                    str(self.pins),
                    "--username",
                    USER1,
                    "--out",
                    str(self.dest),
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("omit --username", stderr.getvalue())
        self.assertNotIn(USER1, stderr.getvalue())
        self.assertFalse(self.dest.exists())

    def test_rejected_key_preflight_happens_before_session_creation_and_keeps_errors_private(
        self,
    ):
        key, _ = identity(self.root)
        with (
            patch("getpass.getpass", return_value=SECRET) as password,
            patch("builtins.input", side_effect=[USER1, str(key)]),
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()) as err,
        ):
            rc = main(
                [
                    "collect",
                    str(DEMO),
                    "--known-hosts",
                    str(self.pins),
                    "--out",
                    str(self.dest),
                ]
            )
        self.assertEqual(rc, 1)
        password.assert_called_once()
        self.assertFalse(self.dest.exists())
        for value in (USER1, str(key), SECRET, PHRASE):
            self.assertNotIn(value, out.getvalue() + err.getvalue())

    def test_preview_freezes_scope_while_expiring_logins_on_trust_error(self):
        config = save_inventory(
            [replace(self.devices[0], auth_method=PASSWORD).record()], self.file
        )
        events = self.worker(request=(desktop.LIVE, config, self.pins, self.root))
        self.assertEqual(events[-1][0], "review")
        plan = events[-1][1]
        self.assertIn("Account Campus", desktop.preview(plan))
        self.pins.write_text("changed", encoding="utf-8")
        login = Login(USER1, SECRET)
        failure = self.worker(plan=plan, credentials={"Campus": login})
        self.assertEqual(failure[-1][0], "error")
        self.assertNotIn(SECRET, repr(failure))
        self.assertFalse(plan.output.exists())
        with self.assertRaises(ValueError):
            login.value(PASSWORD, "ssh")

    @unittest.skipUnless(desktop.tk, "Tk unavailable")
    def test_hidden_group_prompts_mask_and_release_credentials_on_cancel(self):
        root = desktop.tk.Tk()
        root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)
        key, _ = identity(self.root)
        plan = desktop.prepare(desktop.LIVE, DEMO, self.pins, self.root)
        prepared = []

        def hidden(dialog, parent, title):
            desktop.tk.Toplevel.__init__(dialog, parent)
            dialog.withdraw()
            dialog.result = None
            frame = desktop.ttk.Frame(dialog)
            frame.pack()
            dialog.body(frame)
            dialog.buttonbox()
            self.assertEqual(dialog.secret.cget("show"), "*")
            self.assertFalse(dialog.validate())
            if dialog.sequence == 1:
                dialog.user.insert(0, USER1)
                dialog.key_path.set(str(key))
                dialog.secret.insert(0, PHRASE)
                self.assertTrue(dialog.validate())
                dialog.apply()
                self.assertEqual(dialog.secret.get(), "")
                self.assertEqual(dialog.key_path.get(), "")
                prepared.append(dialog.result)
            dialog.destroy()

        with patch("tkinter.simpledialog.Dialog.__init__", hidden):
            self.assertIsNone(desktop.approve(root, plan))
        self.assertEqual(len(prepared), 1)
        with self.assertRaises(ValueError):
            prepared[0].value(KEY, "ssh")
        self.assertFalse(plan.output.exists())

    @unittest.skipUnless(desktop.tk, "Tk unavailable")
    def test_hidden_editor_retains_accounts_during_approved_device_edit(self):
        root = desktop.tk.Tk()
        root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)

        def widgets(container):
            for item in container.winfo_children():
                yield item
                yield from widgets(item)

        def hidden(win):
            win.withdraw()
            root.update_idletasks()
            nodes = list(widgets(win))
            table = next(n for n in nodes if n.winfo_class() == "Treeview")
            table.selection_set("0")
            table.event_generate("<<TreeviewSelect>>")
            root.update()
            entries = [w for w in nodes if w.winfo_class() == "TEntry"]
            self.assertEqual(entries[-1].get(), "Campus")
            self.assertTrue(
                any(
                    n.winfo_class() == "TCombobox" and n.get() == "ssh_key"
                    for n in nodes
                )
            )
            entries[-1].delete(0, "end")
            entries[-1].insert(0, "Research")
            save = next(
                n
                for n in nodes
                if n.winfo_class() == "Button"
                and n.cget("text") == "Save new inventory"
            )
            save.invoke()

        with (
            patch.object(root, "wait_window", side_effect=hidden),
            patch("tkinter.filedialog.asksaveasfilename", return_value=str(self.file)),
        ):
            self.assertEqual(edit_inventory(root, str(DEMO)), self.file)
        result = read_inventory(self.file)
        self.assertEqual(result[0], replace(self.devices[0], account="Research"))
        self.assertEqual(result[1:], self.devices[1:])
