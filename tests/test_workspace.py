"""Operator and workspace acceptance tests using only simulated local inputs."""

import base64
import copy
import gc
import hashlib
import io
import json
import queue
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from relaymap import desktop
from relaymap.cli import main
from relaymap.editor import (
    InventoryBook,
    edit_inventory,
    read_inventory,
    save_inventory,
)
from relaymap.engine import verify
from relaymap.inventory import read_json
from relaymap.report import render, workspace
from relaymap.workspace import build_lab, build_workspace, verify_lab
from tests.test_report import Document


class WorkspaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.lab = cls.root / "change"
        with patch("socket.socket", side_effect=AssertionError("network")):
            cls.receipt = build_lab(cls.lab)
            cls.before = verify(cls.lab / "before")
            cls.after = verify(cls.lab / "after")
            cls.rules = read_json(cls.lab / "checks.json")

    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("not offline")))

    def test_two_distinct_runs_replay_and_joint_report(self):
        self.assertEqual(self.receipt, verify_lab(self.lab))
        self.assertEqual((self.receipt["parsed"], self.receipt["requested"]), (49, 51))
        self.assertEqual(self.receipt["checks"], {"pass": 3, "fail": 1, "unknown": 2})
        self.assertNotEqual(self.before["id"], self.after["id"])
        self.assertEqual(self.receipt["baseline"]["id"], self.before["id"])
        self.assertEqual(self.receipt["current"]["id"], self.after["id"])
        saved = (self.lab / "report.html").read_bytes()
        self.assertEqual(workspace(self.after, self.before, checks=self.rules).encode(), saved)
        inputs = [self.lab/"before"/"snapshot.sha256", self.lab/"after"/"snapshot.sha256"]
        previous = [p.read_bytes() for p in inputs]
        target = self.root / "new"
        proof = build_workspace(self.lab / "after", target, before=self.lab / "before", rules=self.lab / "checks.json")
        self.assertEqual(proof, self.receipt)
        self.assertEqual(previous, [p.read_bytes() for p in inputs])
        self.assertEqual((target / "report.html").read_bytes(), saved)
        with self.assertRaises(FileExistsError):
            build_workspace(self.lab / "after", target)

    def test_injected_markup_cannot_escape_data_or_add_a_network_request(self):
        hostile = '</sCrIpT><img src=x onerror="alert(1)">\x00<svg onload=alert(2)>'
        example = copy.deepcopy(self.after)
        example["devices"][0]["auth"] = "private-auth-input"
        example["devices"][0]["results"][0]["raw"] = b"private-wire-input"
        example["devices"][0]["results"][0]["rows"][0]["hostname"] = hostile
        rules = copy.deepcopy(self.rules)
        rules["checks"][0]["name"] = hostile
        markup = workspace(example, self.before, checks=rules)
        doc = Document(markup)
        self.assertEqual(len(doc.scripts), 2)
        self.assertNotIn("<", doc.scripts[0])
        self.assertNotIn("private-auth-input", markup)
        self.assertNotIn("private-wire-input", markup)
        model = json.loads(doc.scripts[0])
        self.assertEqual(model["runs"][1]["checks"]["checks"][0]["name"], hostile)
        self.assertEqual(model["runs"][1]["facts"]["devices"][0]["reported_names"][0], hostile)
        self.assertNotIn("img", {t for t, _ in doc.tags})
        self.assertNotRegex(doc.scripts[1], r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(")
        self.assertNotRegex(doc.scripts[1], r"fetch\(|XMLHttpRequest|WebSocket|sendBeacon|localStorage")
        self.assertIn("default-src 'none'", doc.policy)
        self.assertNotIn("unsafe", doc.policy)
        for kind, content in [("script", doc.scripts[1]), ("style", doc.styles[0])]:
            sha = base64.b64encode(hashlib.sha256(content.encode()).digest()).decode()
            self.assertIn(f"{kind}-src 'sha256-{sha}'", doc.policy)

    def test_workspace_model_matches_engine(self):
        doc = Document(render(self.after))
        model = json.loads(doc.scripts[0])
        self.assertIsNone(model["changes"])
        run, = model["runs"]
        self.assertEqual(len(run["facts"]["addresses"]), 8)
        self.assertEqual(run["connections"]["attempted"], 0)
        self.assertEqual(len(run["circuits"]), 5)
        self.assertEqual(sum(l["both_ends"] for l in run["circuits"]), 4)
        self.assertEqual(len(run["assurance"]["review"]), 3)
        self.assertEqual(len(run["assurance"]["gaps"]), 2)
        self.assertTrue(all("delivery" in r for d in run["devices"] for r in d["results"]))

    def test_equivalent_maps_render_same_bytes_without_reordering_native_columns(self):
        changed = json.loads(json.dumps(self.after, sort_keys=True))
        checks = json.loads(json.dumps(self.rules, sort_keys=True))
        self.assertEqual(workspace(changed, checks=checks), workspace(self.after, checks=self.rules))
        report = json.loads(Document(render(changed)).scripts[0])
        records = report["runs"][0]["devices"][0]["results"]
        table = next(r for r in records if r["dataset"] == "interfaces")
        self.assertEqual(table["columns"][:3], ["vrf", "interface", "ip_address"])

    def test_workspace_cli_status_and_regeneration(self):
        out = self.root / "cli"
        with redirect_stdout(io.StringIO()) as stream, redirect_stderr(io.StringIO()):
            rc = main(["workspace", str(self.lab/"after"), "--before", str(self.lab/"before"),
                       "--rules", str(self.lab/"checks.json"), "--out", str(out)])
        self.assertEqual(rc, 3)
        self.assertEqual(json.loads(stream.getvalue())["checks"]["fail"], 1)
        self.assertEqual((out/"report.html").read_bytes(), (self.lab/"report.html").read_bytes())

    def test_paired_reopen_requires_untampered_reports_and_comparisons(self):
        folder = self.root / "separate"
        build_lab(folder)
        for name in ("before/report.html", "after/raw/0-version.bin", "changes.json", "report.html",
                     "checks.json", "evaluations.json"):
            with self.subTest(name=name):
                p = folder / name
                original = p.read_bytes()
                p.write_bytes(original + b"x")
                try:
                    with self.assertRaises(ValueError):
                        verify_lab(folder)
                finally:
                    p.write_bytes(original)

    def test_gui_opens_only_the_verified_analysis(self):
        q = queue.Queue()
        stop = threading.Event()
        request = (desktop.ANALYZE, self.lab/"after", self.lab/"before", self.root, self.lab/"checks.json")
        desktop.worker(q, stop, request=request)
        event, info = list(q.queue)[-1]
        self.assertEqual(event, "verified")
        self.assertEqual(info[1:], (49, 51, True))
        self.assertEqual((info[0]/"report.html").read_bytes(), (self.lab/"report.html").read_bytes())
        desktop.worker(q, stop, existing=self.lab)
        self.assertEqual(list(q.queue)[-1], ("verified", (self.lab, 49, 51, True)))
        desktop.worker(q, stop, request=(desktop.LAB, "", "", self.root, ""))
        self.assertEqual(list(q.queue)[-1][0], "verified")


class EditorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.enterContext(patch("socket.socket", side_effect=AssertionError("not offline")))

    def test_csv_with_api_and_auto_round_trip(self):
        path = self.root / "devices.csv"
        path.write_text("name,host,platform,transport,datasets,seed,port\n"
                        "router,192.0.2.1,auto,ssh,version|interfaces|lldp,true,\n"
                        "switch,192.0.2.3,arista_eos,eapi,version|bgp,false,8443\n", encoding="utf-8-sig")
        rows = read_inventory(path)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].datasets, ("version", "interfaces", "lldp"))
        self.assertEqual(rows[1].port, 8443)
        destination = self.root / "inventory.json"
        book = InventoryBook([r.record() for r in rows])
        save_inventory(book.rows, destination)
        self.assertEqual(read_inventory(destination), rows)
        with self.assertRaises(FileExistsError):
            save_inventory(book.rows, destination)
        with redirect_stdout(io.StringIO()) as stream:
            self.assertEqual(main(["plan", str(path)]), 0)
        preview = json.loads(stream.getvalue())
        self.assertTrue(preview[0]["after_identification"])
        self.assertEqual(preview[1]["https_post"], "/command-api")

    def test_reject_unapproved_inputs_duplicates_and_unsaved_network(self):
        for content in ("name,host,platform,password\n", "name,host,platform,command\n",
                        "name,host,platform,host\n", "name,host,platform\nex,192.0.2.1,auto,extra\n",
                        "name,host,platform,port\nex,192.0.2.1,cisco_ios,1e3\n",
                        "name,host,platform,seed\nex,192.0.2.1,cisco_ios,yes\n",
                        "name,host,platform,datasets\nex,192.0.2.1,cisco_ios,../../test\n"):
            path = self.root / "source.csv"
            path.write_text(content, encoding="utf-8")
            with self.subTest(content=content), self.assertRaises(ValueError):
                read_inventory(path)
        book = InventoryBook()
        d = {"name": "A", "host": "192.0.2.1", "platform": "cisco_ios", "seed": False}
        book.apply(d)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            book.apply({**d, "name": "B"})
        with self.assertRaisesRegex(ValueError, "seed"):
            save_inventory(book.rows, self.root / "empty.json")
        book.apply({**d, "seed": True}, 0)
        self.assertTrue(book.rows[0]["seed"])

    def test_review_shows_all_branches_and_session_caveat(self):
        config = self.root/"network.json"
        save_inventory([{"name": "a", "host": "192.0.2.1", "platform": "auto"},
                        {"name": "b", "host": "192.0.2.2", "platform": "juniper_junos", "disable_paging": True},
                        {"name": "c", "host": "192.0.2.3", "platform": "cisco_nxos", "transport": "nxapi"}], config)
        pins = self.root/"pins"
        pins.write_bytes(b"# simulation only")
        plan = desktop.prepare(desktop.LIVE, config, pins, self.root)
        text = desktop.preview(plan)
        for name in ("cisco_nxos", "cisco_ios", "juniper_junos", "arista_eos"):
            self.assertIn("Only for " + name, text)
        self.assertIn("restart-on-upgrade", text)
        self.assertIn("HTTPS POST /ins", text)
        self.assertIn("7.0(3)I7(4)", text)
        self.assertFalse(plan.output.exists())

    @unittest.skipIf(desktop.tk is None, "optional Tk desktop")
    def test_offline_tk_editor_saves_pending_device_without_losing_it(self):
        root = desktop.tk.Tk()
        root.withdraw()
        self.addCleanup(gc.collect)
        self.addCleanup(root.destroy)
        output = self.root / "saved.json"

        def widgets(win):
            for child in win.winfo_children():
                yield child
                yield from widgets(child)

        def hidden(win):
            win.withdraw()
            root.update_idletasks()
            nodes = list(widgets(win))
            form = [w for w in nodes if w.winfo_class() == "TEntry"]
            form[0].insert(0, "demo-edge")
            form[1].insert(0, "192.0.2.5")
            save = next(w for w in nodes if w.winfo_class() == "Button" and w.cget("text") == "Save new inventory")
            save.invoke()

        with (
            patch.object(root, "wait_window", side_effect=hidden),
            patch("tkinter.filedialog.asksaveasfilename", return_value=str(output)),
        ):
            self.assertEqual(edit_inventory(root), output)
        self.assertEqual(read_inventory(output)[0].name, "demo-edge")
