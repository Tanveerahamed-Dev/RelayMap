"""Finite actual saved role controls for the ordinary explain continuation gate."""

from dataclasses import replace
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from relaymap.engine import Files, digest, encode, recover, run
from relaymap.inventory import inventory, read_json
from relaymap.legacy_route_assignment import MAX_RECEIPTS, earlier_selected_roles
from relaymap.paths import route_candidates
from relaymap.refresh import context
from relaymap.report import render
from relaymap.workspace import forwarding_assets
from tests.test_continued_comparisons import cli, pinned

DEST = "198.51.100.74"


class LegacyRouteAssignment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("local Files only")))
        cls.enterClassContext(patch("socket.getaddrinfo", side_effect=AssertionError("no DNS")))
        cls.home = Path(cls.enterClassContext(TemporaryDirectory(prefix="Fictional RIB authority controls ")))
        example = cls.enterClassContext(forwarding_assets())/"path"
        cls.inputs = cls.home/"original synthetic replies"
        shutil.copytree(example/"responses", cls.inputs)
        cls.devices = inventory(read_json(example/"inventory.json"))
        cls.direct = cls.capture("both directly assigned", cls.devices)
        cls.source_carry, cls.source_recovery = cls.continue_with("carried source", cls.devices)
        cls.terminal_carry, cls.terminal_recovery = cls.continue_with(
            "carried owner and terminal", tuple(reversed(cls.devices)))
        cls.selective = cls.capture("pure selective", cls.devices, refresh=cls.direct[0],
                                    expected=cls.direct[2], selected=["fabric-a"])
        # A genuine recovered outsider echoes the selected terminal's raw
        # RIB exactly but cannot be the selected A→B next-hop owner.
        outsider = replace(cls.devices[1], name="observer", host="192.0.2.92", datasets=("routes",))
        (cls.inputs/"observer").mkdir()
        shutil.copyfile(cls.inputs/"fabric-b/routes.txt", cls.inputs/"observer/routes.txt")
        cls.unrelated, cls.unrelated_origin = cls.continue_with("same raw unrelated carry",
                                                               (outsider, *cls.devices))

    @classmethod
    def capture(cls, name, devices, **extras):
        folder = cls.home/name
        run(devices, Files(cls.inputs), folder, workers=1, **extras)
        return pinned(folder)

    @classmethod
    def continue_with(cls, label, devices):
        cut, earlier = (cls.home/(label+" "+role) for role in ("cut","recovery"))
        stop = Event()
        try:
            run(devices, Files(cls.inputs), cut, workers=1, stop=stop,
                progress=lambda *_: stop.set())
        except InterruptedError:
            pass
        else:
            raise AssertionError("fictional run did not interrupt after one committed journal")
        recover(cut, earlier)
        prior = pinned(earlier)
        replay = cls.capture(label + " continuation", devices, resume=earlier, expected=prior[2])
        assert set(replay[1]["continuation"]["retained"]) == {"0"}
        return replay, prior

    def explain(self, saved, *, vrf="default", hops=16, extra=(), expected=None):
        return cli("explain", saved[0], "fabric-a", DEST, "--vrf", vrf, "--max-hops", hops,
                   "--expected", saved[2] if expected is None else expected, *extra)

    def test_each_earlier_participating_role_preserves_original_model(self):
        for older, recovery, slots in (
            (self.source_carry, self.source_recovery, [("fabric-a","routes",2,"routing_row", 1)]),
            (self.terminal_carry, self.terminal_recovery, [
                ("fabric-b","interfaces",1,"next_hop_owner",1),
                ("fabric-b","routes",1,"routing_row",2),
            ]),
        ):
            with self.subTest(old=older[0].name):
                code, out, err = self.explain(older)
                self.assertEqual((code, err), (2, ""))
                self.assertEqual({k: v for k, v in out.items() if k != "saved_authority"},
                                 {**route_candidates(older[1],"fabric-a",DEST,"default"),**context(older[1])})
                role = out["saved_authority"]
                self.assertEqual(role["status"], "held_earlier_selected_roles")
                self.assertEqual(role["earlier_role_count"], len(slots))
                self.assertEqual(len(role["earlier_receipts"]), len(slots))
                self.assertEqual(out["destination"], DEST)
                self.assertEqual({step["vrf"] for step in out["branches"][0]["steps"]}, {"default"})
                for earlier, slot in zip(role["earlier_receipts"], slots, strict=True):
                    receipt = earlier["receipt"]
                    self.assertEqual((receipt["device"],receipt["dataset"],receipt["row"],
                                      earlier["role"],earlier["step_number"]), slot)
                    self.assertEqual((earlier["branch_number"],receipt["basis"],receipt["binding"]),
                                     (1,"continued","bound"))
                    self.assertEqual(receipt["origin_snapshot_sha256"], recovery[2])
                    self.assertEqual(earlier["origin_device_record_sha256"],
                                     digest(encode(recovery[1]["devices"][0])))
                    body = (recovery[0]/"raw"/("0-"+slot[1]+".bin")).read_bytes()
                    self.assertEqual(receipt["sha256"], digest(body))
                    self.assertEqual((older[0]/"raw"/("0-"+slot[1]+".bin")).read_bytes(), body)
                strict, output, err = self.explain(older, extra=("--evidence",))
                self.assertEqual((strict, output["status"], err), (2, "inconclusive", ""))
                self.assertNotIn("saved_authority", output)

    def test_unrelated_same_byte_earlier_record_does_not_hold_current_model(self):
        copied = (self.unrelated[0]/"raw/0-routes.bin").read_bytes()
        assigned = (self.unrelated[0]/"raw/2-routes.bin").read_bytes()
        self.assertEqual(copied, assigned)
        self.assertEqual(self.unrelated_origin[2], self.unrelated[1]["continuation"]["parent_sha256"])
        code, out, err = self.explain(self.unrelated)
        self.assertEqual((code, err), (0, ""))
        self.assertNotIn("saved_authority", out)
        self.assertEqual([step["device"] for step in out["branches"][0]["steps"]],
                         ["fabric-a", "fabric-b"])

    def test_modeled_receipt_count_is_bounded_without_dropping_the_hold(self):
        snapshot = self.source_carry[1]
        result = route_candidates(snapshot, "fabric-a", DEST, "default")
        branch, = result["branches"]
        repeated = {**result, "branches": [branch] * (MAX_RECEIPTS + 1)}
        held = earlier_selected_roles(snapshot, repeated)
        self.assertEqual((held["status"], held["earlier_role_count"], held["earlier_receipts_truncated"]),
                         ("held_earlier_selected_roles", MAX_RECEIPTS + 1, True))
        self.assertEqual(len(held["earlier_receipts"]), MAX_RECEIPTS)

    def test_other_legacy_holds_and_exact_report_bytes(self):
        for selected, expected in ((self.direct, 0),(self.selective, 2),(self.source_recovery, 2)):
            code, out, err = self.explain(selected)
            self.assertEqual((code, err), (expected, ""))
            self.assertEqual(out,{**route_candidates(selected[1],"fabric-a",DEST,"default"),
                                  **context(selected[1])})
        short, path, err = self.explain(self.source_carry, hops=1)
        self.assertEqual((short, err, path["branches"][0]["stop"]), (2,"","hop_limit"))
        self.assertNotIn("saved_authority", path)
        source, snap, pin = self.source_carry
        wrong, result, error = self.explain(self.source_carry, expected=self.source_recovery[2])
        self.assertEqual((wrong,result),(1,None))
        self.assertIn("digest",error)
        code, raw, err = cli("replay",source,"--expected",pin)
        self.assertEqual((code, raw["sha256"], err),(0,pin,""))
        self.assertEqual((source/"report.html").read_bytes(),render(snap).encode())


if __name__ == "__main__":
    unittest.main()
