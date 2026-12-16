"""A complete saved model retrieved from both journals remains historical."""

from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest import TestCase
from unittest.mock import patch

from relaymap.engine import Files, digest, encode, recover, run
from relaymap.inventory import inventory, read_json
from relaymap.paths import route_candidates
from relaymap.report import render
from relaymap.workspace import forwarding_assets
from tests.test_continued_comparisons import cli, pinned

DEST = "198.51.100.74"


class LegacyPureRecovery(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("Files only")))
        cls.enterClassContext(patch("socket.getaddrinfo", side_effect=AssertionError("no DNS")))
        cls.home = Path(cls.enterClassContext(TemporaryDirectory(prefix="Fictional pure RIB recovery ")))
        cls.inputs = cls.enterClassContext(forwarding_assets())/"path"
        cls.devices = inventory(read_json(cls.inputs/"inventory.json"))
        current = cls.home/"directly assigned"
        run(cls.devices, Files(cls.inputs/"responses"), current, workers=1)
        cls.current = pinned(current)
        cls.complete = cls.make(2)
        cls.incomplete = cls.make(1)
        parent, _, pin = cls.incomplete
        cls.nested = cls.make(2, name="continuation", resume=parent, expected=pin)

    @classmethod
    def make(cls, count, *, name=None, **options):
        cut, later = (cls.home/(label + (name or str(count))) for label in ("cut after ", "recovered "))
        stop = Event()

        def progress(index, _):
            if index == count - 1:
                stop.set()

        try:
            run(cls.devices, Files(cls.inputs/"responses"), cut,
                workers=1, stop=stop, progress=progress, **options)
        except InterruptedError:
            pass
        else:
            raise AssertionError("saved collection did not stop before publication")
        assert len(list((cut/"journal").glob("*.json"))) == count
        recover(cut, later)
        return pinned(later)

    def explain(self, saved, *, evidence=False, expected=None):
        root, _, pin = saved
        return cli("explain", root, "fabric-a", DEST, "--vrf", "default",
                   "--expected", pin if expected is None else expected, *(("--evidence",) if evidence else ()))

    def test_all_selected_recovery_roles_remain_visible_but_historical(self):
        choice = self.complete
        status, result, err = self.explain(choice)
        self.assertEqual((status, err), (2, ""))
        self.assertEqual({k: v for k, v in result.items() if k != "saved_authority"},
                         route_candidates(choice[1], "fabric-a", DEST, "default"))
        top = result["saved_authority"]
        self.assertEqual((top["status"], top["earlier_role_count"], top["source_mode"],
                          top["original_source"], top["recovered_from"]),
                         ("held_earlier_selected_roles", 3, "recovery", "files", choice[1]["recovered_from"]))
        selected = top["earlier_receipts"]
        self.assertEqual([(w["role"], w["receipt"]["device"], w["receipt"]["dataset"],
                           w["receipt"]["row"], w["step_number"], w["owner_number"]) for w in selected], [
                          ("routing_row", "fabric-a", "routes", 2, 1, None),
                          ("next_hop_owner", "fabric-b", "interfaces", 1, 1, 1),
                          ("routing_row", "fabric-b", "routes", 1, 2, None)])
        for witness in selected:
            receipt = witness["receipt"]
            self.assertEqual((receipt["basis"], receipt["binding"], receipt["origin_snapshot"],
                              receipt["origin_snapshot_sha256"], witness["origin_device_record_sha256"]),
                             ("recovery", "bound", choice[1]["id"], None, None))
            index = 0 if receipt["device"] == "fabric-a" else 1
            raw = choice[0]/"raw"/f"{index}-{receipt['dataset']}.bin"
            self.assertEqual(receipt["sha256"], digest(raw.read_bytes()))
        strict_code, strict, err = self.explain(choice, evidence=True)
        self.assertEqual((strict_code, strict["status"], err), (2, "inconclusive", ""))
        self.assertNotIn("saved_authority", strict)

    def test_incomplete_direct_invalid_pin_and_archival_render_stay_separate(self):
        for choice, expected in ((self.current, 0), (self.incomplete, 2)):
            code, result, err = self.explain(choice)
            self.assertEqual((code, err), (expected, ""))
            self.assertEqual(result, route_candidates(choice[1], "fabric-a", DEST, "default"))
        bad, result, err = self.explain(self.complete, expected=self.current[2])
        self.assertEqual((bad, result), (1, None))
        self.assertIn("digest", err)
        root, snapshot, pin = self.complete
        before = {p.relative_to(root): (p.stat().st_mtime_ns, digest(p.read_bytes()))
                  for p in root.rglob("*") if p.is_file()}
        replay, out, err = cli("replay", root, "--expected", pin)
        self.assertEqual((replay, out["sha256"], err), (2, pin, ""))
        self.assertEqual((root/"report.html").read_bytes(), render(snapshot).encode())
        self.assertEqual(before, {p.relative_to(root): (p.stat().st_mtime_ns, digest(p.read_bytes()))
                                  for p in root.rglob("*") if p.is_file()})


    def test_recovered_continuation_keeps_two_distinct_origin_planes(self):
        old_root, old, old_pin = self.incomplete
        root, snapshot, pin = self.nested
        interrupted = read_json(self.home/"cut after continuation"/"plan.json")
        record_pin = digest(encode(old["devices"][0]))
        self.assertEqual(snapshot["continuation"]["retained"], {"0": record_pin})
        self.assertEqual(snapshot["continuation"]["parent_sha256"], old_pin)
        self.assertEqual(snapshot["recovered_from"], interrupted["id"])
        self.assertEqual(len({interrupted["id"], snapshot["id"], old["id"]}), 3)
        self.assertFalse((self.home/"cut after continuation"/"snapshot.sha256").exists())
        raw = root/"raw"/"0-routes.bin"
        self.assertEqual(raw.read_bytes(), (old_root/"raw"/"0-routes.bin").read_bytes())
        code, reply, err = self.explain(self.nested)
        self.assertEqual((code,err), (2, ""))
        authority = reply.pop("saved_authority")
        self.assertEqual(reply, route_candidates(snapshot, "fabric-a", DEST, "default"))
        self.assertEqual((authority["source_mode"], authority["original_source"], authority["recovered_from"],
                          authority["earlier_role_count"], authority["earlier_receipts_truncated"]),
                         ("recovery", "files", interrupted["id"], 3, False))
        kept, owner, terminal = authority["earlier_receipts"]
        self.assertEqual((kept["role"], kept["step_number"], kept["owner_number"],
                          kept["origin_device_record_sha256"], kept["receipt"]["basis"],
                          kept["receipt"]["origin_snapshot"], kept["receipt"]["origin_snapshot_sha256"],
                          kept["receipt"]["device"], kept["receipt"]["dataset"], kept["receipt"]["row"],
                          kept["receipt"]["sha256"]),
                         ("routing_row", 1, None, record_pin, "continued", old["id"], old_pin,
                          "fabric-a", "routes", 2, digest(raw.read_bytes())))
        for witness,role,step,slot,dataset in ((owner,"next_hop_owner",1,1,"interfaces"),
                                                (terminal,"routing_row",2,None,"routes")):
            receipt = witness["receipt"]
            self.assertEqual((witness["role"],witness["step_number"],witness["owner_number"],
                              witness["origin_device_record_sha256"], receipt["basis"], receipt["origin_snapshot"],
                              receipt["origin_snapshot_sha256"], receipt["device"], receipt["dataset"],
                              receipt["row"], receipt["sha256"]),
                             (role,step,slot,None,"recovery",snapshot["id"],None,"fabric-b",dataset,1,
                              digest((root/"raw"/f"1-{dataset}.bin").read_bytes())))
        strict_code, strict, err = self.explain(self.nested, evidence=True)
        self.assertEqual((strict_code, strict["status"], err), (2, "inconclusive", ""))
        a,b = strict["branches"][0]["steps"]
        self.assertEqual([w["receipt"] for w in (kept,owner,terminal)],
                         [a["route_receipt"], a["owners"][0]["receipt"], b["route_receipt"]])
        self.assertNotIn("saved_authority", strict)
        rc, replay, err = cli("replay",root,"--expected",pin)
        self.assertEqual((rc,replay["sha256"],err),(2,pin,""))

    def test_recovered_continuation_wrong_scope_and_external_pin_do_not_select(self):
        root,snapshot,pin = self.nested
        code, reply, err = cli("explain",root,"fabric-a",DEST,"--vrf","blue","--expected",pin)
        self.assertEqual((code,err),(2,""))
        self.assertEqual(reply, route_candidates(snapshot,"fabric-a",DEST,"blue"))
        code, reply, err = self.explain(self.nested, expected=self.current[2])
        self.assertEqual((code,reply),(1,None))
        self.assertIn("digest",err)
