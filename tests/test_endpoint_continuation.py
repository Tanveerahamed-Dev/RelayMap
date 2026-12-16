"""Pre-implementation acceptance draft for unscoped endpoint authority only."""

from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from threading import Event
from unittest import TestCase
from unittest.mock import patch

from relaymap.endpoint import locate
from relaymap.engine import Files, digest, encode, recover, run
from relaymap.inventory import inventory
from tests.test_continued_comparisons import LAB, cli, pinned

LOOKUP = "198.51.100.55"
NEXT = "198.51.100.56"
LITERAL = "0200.0000.0055"
FRESH = "192.0.2.1"


class EndpointContinuation(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("no sockets")))
        cls.enterClassContext(patch("socket.getaddrinfo", side_effect=AssertionError("no DNS")))
        cls.home = Path(cls.enterClassContext(TemporaryDirectory(prefix="Saved fictional endpoint age ")))
        cls.devices = inventory({"devices": [
            {"name": "core-01", "host": "192.0.2.1", "platform": "cisco_nxos",
             "datasets": ["arp", "mac", "ports"]},
            {"name": "floor-01", "host": "192.0.2.11", "platform": "cisco_ios",
             "datasets": ["arp", "mac", "ports"]},
        ]})
        cut, recovery = cls.home/"cut", cls.home/"earlier"
        stop = Event()
        try:
            run(cls.devices, Files(LAB/"before"), cut, workers=1, stop=stop,
                progress=lambda *_: stop.set())
        except InterruptedError:
            pass
        else:
            raise AssertionError("expected first complete Files transaction")
        recover(cut, recovery)
        cls.recovery = pinned(recovery)
        cls.direct = cls.make("direct", LAB/"after")
        cls.older = cls.make("original", LAB/"before")
        cls.continued = cls.make("continued", LAB/"after", resume=recovery, expected=cls.recovery[2])
        cls.selective = cls.make("selective", LAB/"after", refresh=cls.older[0], expected=cls.older[2],
                                 selected=["floor-01"])
        mixed = cls.home/"mixed saved replies"
        shutil.copytree(LAB/"after", mixed)
        floor_old = (LAB/"before/floor-01/mac.txt").read_bytes()
        body, = [line for line in floor_old.splitlines(keepends=True) if b"0200.0000.0055" in line]
        floor = mixed/"floor-01/mac.txt"
        assert body not in floor.read_bytes()
        floor.write_bytes(floor.read_bytes()+body)
        cls.old_arp_current_fdb = cls.make("earlier arp", mixed, resume=recovery, expected=cls.recovery[2])
        floor.write_bytes((LAB/"after/floor-01/mac.txt").read_bytes())
        arp = mixed/"floor-01/arp.txt"
        body, = [line for line in arp.read_bytes().splitlines(keepends=True) if b"192.0.2.11" in line]
        witness = body.replace(b"192.0.2.11   ", b"198.51.100.56").replace(b"0200.0000.0011", b"0200.0000.0055")
        assert len(witness) == len(body) and b"198.51.100.56" in witness
        arp.write_bytes(arp.read_bytes()+witness)
        cls.current_arp_old_fdb = cls.make("earlier fdb", mixed, resume=recovery, expected=cls.recovery[2])
        floor.unlink()
        cls.missing_fdb = cls.make("missing companion", mixed, resume=recovery, expected=cls.recovery[2])

    @classmethod
    def make(cls, name, folder, **options):
        out = cls.home/name
        run(cls.devices, Files(folder), out, workers=1, **options)
        return pinned(out)

    def locate_cli(self, saved, value, *, expected=None):
        path, _, pin = saved
        return cli("locate", path, value, "--expected", pin if expected is None else expected)

    def _proof(self, selected, role):
        path, _, _ = selected
        raw = "raw/0-" + role["dataset"] + ".bin"
        self.assertEqual(role["basis"], "continued")
        self.assertEqual(role["origin"], {"snapshot": self.recovery[1]["id"],
            "snapshot_sha256": self.recovery[2],
            "device_record_sha256": digest(encode(self.recovery[1]["devices"][0]))})
        self.assertGreaterEqual(role["row_number"], 1)
        self.assertEqual(role["sha256"], digest((path/raw).read_bytes()))
        self.assertEqual((path/raw).read_bytes(), (self.recovery[0]/raw).read_bytes())

    def test_current_direct_and_pure_selective_legacy_shapes(self):
        for saved, expected in ((self.older, 0), (self.direct, 0), (self.selective, 2), (self.recovery, 2)):
            code, output, err = self.locate_cli(saved, LOOKUP)
            self.assertEqual((code, err), (expected, ""))
            self.assertNotIn("basis", output["mac"][0])
        direct = self.locate_cli(self.direct, LOOKUP)[1]
        self.assertEqual(direct["mac"][0]["ports"], ["Eth1/2"])

    def test_copied_rows_not_a_new_observation(self):
        status, context, err = self.locate_cli(self.continued, LOOKUP)
        self.assertEqual((status, context["status"], err), (2, "partial", ""))
        self.assertEqual(context["mac"][0]["ports"], ["Eth1/1"])
        for key in ("arp", "mac", "port_context"):
            self._proof(self.continued, context[key][0])
        self.assertTrue(any(gap["reason"] == "earlier_or_recovered" for gap in context["coverage_gaps"]))

    def test_earlier_arp_only_does_not_make_a_current_association(self):
        status, result, err = self.locate_cli(self.old_arp_current_fdb, LOOKUP)
        self.assertEqual((status, result["status"], err), (2, "partial", ""))
        self._proof(self.old_arp_current_fdb, result["arp"][0])
        fresh, = [v for v in result["mac"] if v["device"] == "floor-01"]
        self.assertNotIn("basis", fresh)
        self.assertEqual(fresh["association_basis"], "earlier_arp_only")
        self.assertEqual(fresh["sha256"], digest((self.old_arp_current_fdb[0]/"raw/1-mac.bin").read_bytes()))
        _, literal, _ = self.locate_cli(self.old_arp_current_fdb, LITERAL)
        matched, = [v for v in literal["mac"] if v["device"] == "floor-01"]
        self.assertEqual(matched["relation"], "exact_mac")
        self.assertNotIn("association_basis", matched)
        self.assertNotIn("basis", matched)

    def test_current_arp_does_not_requalify_an_old_mac(self):
        status, result, err = self.locate_cli(self.current_arp_old_fdb, NEXT)
        self.assertEqual((status, result["status"], err), (2, "partial", ""))
        fresh, = result["arp"]
        self.assertEqual(fresh["device"], "floor-01")
        self.assertNotIn("basis", fresh)
        self.assertEqual(fresh["sha256"], digest((self.current_arp_old_fdb[0]/"raw/1-arp.bin").read_bytes()))
        historical, = result["mac"]
        self._proof(self.current_arp_old_fdb, historical)

    def test_a_missing_new_companion_is_not_recovered_from_an_earlier_record(self):
        code, result, err = self.locate_cli(self.missing_fdb, NEXT)
        self.assertEqual((code, result["status"], err), (2, "partial", ""))
        self.assertEqual({(x["device"], x["dataset"], x["reason"]) for x in result["coverage_gaps"]},
                         {("floor-01", "mac", "missing_capture"),
                          ("core-01", "mac", "earlier_or_recovered")})
        self._proof(self.missing_fdb, result["mac"][0])
        missing, = [row for row in result["coverage_gaps"] if row["reason"] == "missing_capture"]
        self.assertIsNone(missing["sha256"])
        self.assertNotIn("origin", missing)

    def test_unrelated_fresh_query_and_unknown_keep_independent_examples(self):
        matched, result, error = self.locate_cli(self.continued, FRESH)
        self.assertEqual((matched, result["status"], error), (0, "matched", ""))
        self.assertEqual([r["device"] for r in result["arp"]], ["floor-01"])
        self.assertEqual([r["device"] for r in result["mac"]], ["floor-01"])
        self.assertNotIn("association_basis", result["mac"][0])
        self.assertEqual(result, locate(self.continued[1], FRESH))
        missing, unseen, _ = self.locate_cli(self.continued, "192.0.2.200")
        self.assertEqual((missing, unseen["status"], unseen["coverage_gaps"]),
                         (2, "no_captured_match", []))

    def test_moved_and_wrong_pin_leave_original_files_unchanged(self):
        src = self.continued[0]
        expected = self.continued[2]
        def contents(path):
            return {p.relative_to(path).as_posix(): (p.stat().st_mtime_ns, digest(p.read_bytes()))
                    for p in path.rglob("*") if p.is_file()}
        before = contents(src)
        with TemporaryDirectory(prefix="Move saved fictional endpoint before use ") as folder:
            moved = Path(folder)/"Inside New Copy"
            shutil.copytree(src,moved)
            copy = pinned(moved)
            self.assertEqual(copy[2], expected)
            self.assertEqual(self.locate_cli(copy, LOOKUP), self.locate_cli(self.continued, LOOKUP))
            fail, payload, error = self.locate_cli(copy, LOOKUP, expected="0"*64)
            self.assertEqual((fail, payload), (1, None))
            self.assertIn("digest", error)
        self.assertEqual(before, contents(src))
