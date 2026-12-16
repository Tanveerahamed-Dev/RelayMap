"""Recovered RouterOS route results may be valid without being newly acquired."""

from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from relaymap.engine import Files, digest, recover, run
from relaymap.report import render
from relaymap.workspace import build_forwarding_path_demo
from tests.test_continued_comparisons import cli, pinned
from tests.test_routeros import A, FLEET, INPUT

DESTINATION = "203.0.113.140"


class RouterOSRecoveryAuthority(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("no sockets")))
        cls.enterClassContext(patch("socket.getaddrinfo", side_effect=AssertionError("no DNS")))
        cls.home = Path(cls.enterClassContext(TemporaryDirectory(prefix="Fictional saved RouterOS proof ")))
        devices = FLEET[:2]
        path = cls.home / "current saved Files"
        run(devices, Files(INPUT), path, workers=1)
        cls.current = pinned(path)
        cut = cls.home / "earlier interruption"
        stop = Event()
        try:
            run(devices, Files(INPUT), cut, workers=1, stop=stop, progress=lambda *_: stop.set())
        except InterruptedError:
            pass
        else:
            raise AssertionError("expected interruption after the first completed transaction")
        older = cls.home / "saved recovery"
        recover(cut, older)
        cls.recovered = pinned(older)
        later = cls.home / "completed saved continuation"
        run(devices, Files(INPUT), later, workers=1, resume=older, expected=cls.recovered[2])
        cls.continued = pinned(later)

    def lookup(self, saved, context, *, expected=None, address=DESTINATION):
        root, _, pin = saved
        extra = ("--context-row", context) if context is not None else ()
        return cli("routeros", "route", root, A, address, *extra,
                   "--expected", pin if expected is None else expected)

    def test_both_actual_contexts_retain_historical_native_roles_but_cannot_qualify(self):
        for context, row, size, blackhole in ((3, 3, 24, False), (4, 5, 25, True)):
            with self.subTest(context=context):
                direct_code, assigned, err = self.lookup(self.current, context)
                self.assertEqual((direct_code, err, assigned["transaction"]), (0, "", "selected"))
                prior_code, recovered, err = self.lookup(self.recovered, context)
                self.assertEqual((prior_code, err, recovered["status"], recovered["transaction"]),
                                 (2, "", "matched", "selected"))
                self.assertEqual(recovered["saved_authority"], {
                    "status": "historical_only", "basis": "recovered_only", "source_mode": "recovery",
                    "original_source": "files", "recovered_from": self.recovered[1]["recovered_from"]})
                match, = recovered["matches"]
                self.assertEqual((recovered["context_row"], match["row"], recovered["prefix_length"],
                                  match["blackhole"]), (context, row, size, blackhole))
                body = (self.recovered[0] / "raw/0-route_entries.bin").read_bytes()
                self.assertEqual((self.current[0] / "raw/0-route_entries.bin").read_bytes(), body)
                self.assertEqual(recovered["sha256"], digest(body))
                self.assertEqual({k: v for k, v in recovered.items()
                                  if k not in ("saved_authority", "snapshot", "matches")},
                                 {k: v for k, v in assigned.items()
                                  if k not in ("snapshot", "matches")})
                model = self.lookup(self.continued, context)
                self.assertEqual((model[0], model[2], model[1]["transaction"]), (2, "", "continued"))
                self.assertNotIn("saved_authority", assigned)
                self.assertNotIn("saved_authority", model[1])
                self.assertEqual(model[1]["sha256"], recovered["sha256"])
                self.assertEqual(({k: v for k, v in match.items() if k != "captured"}),
                                 {k: v for k, v in assigned["matches"][0].items() if k != "captured"})

    def test_context_rejection_and_wrong_valid_snapshot_pin_are_still_distinct(self):
        for context, why in ((None, "select_route_context"), (99, "context_row_not_found")):
            with self.subTest(context=context):
                for saved in (self.current, self.recovered, self.continued):
                    code, result, err = self.lookup(saved, context)
                    self.assertEqual((code, err, result["status"], result["reason"]),
                                     (2, "", "unknown", why))
                    self.assertNotIn("saved_authority", result)
        status, output, err = self.lookup(self.recovered, 4, expected=self.current[2])
        self.assertEqual((status, output), (1, None))
        self.assertIn("digest", err)
        for saved in (self.current, self.recovered, self.continued):
            code, no_match, err = self.lookup(saved, 3, address="198.51.100.5")
            self.assertEqual((code, err, no_match["reason"]), (2, "", "no_active_prefix_match"))
            self.assertNotIn("saved_authority", no_match)

    def test_generic_seal_and_strict_unrelated_saved_path_stay_separate(self):
        root, snapshot, pin = self.recovered
        def fingerprint():
            return {p.relative_to(root).as_posix(): (p.stat().st_mtime_ns, digest(p.read_bytes()))
                    for p in root.rglob("*") if p.is_file()}
        before = fingerprint()
        self.assertEqual(self.lookup(self.recovered, 4)[0], 2)
        replay, exact, err = cli("replay", root, "--expected", pin)
        self.assertEqual((replay, err, exact["sha256"]), (2, "", pin))
        self.assertEqual((root / "report.html").read_bytes(), render(snapshot).encode())
        self.assertEqual(fingerprint(), before)
        mimic = self.home / "separate synthetic directional evidence"
        build_forwarding_path_demo(mimic)
        other = pinned(mimic)
        rc, result, err = cli("forwarding", "path", mimic, "fabric-a", "198.51.100.74",
                              "--vrf", "default", "--select", "fabric-a=fib", "--select", "fabric-b=fib",
                              "--expected", other[2])
        self.assertEqual((rc, err, result["status"]), (0, "", "recorded_rib_fib_path"))


if __name__ == "__main__":
    unittest.main()
