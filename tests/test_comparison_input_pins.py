"""Role-specific external expectations for existing offline comparison commands."""

import io
import shutil
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import call, patch

from relaymap.cli import main
from relaymap.engine import Files, run, verify
from relaymap.inventory import inventory


LAB = Path(__file__).resolve().parents[1] / "examples" / "lab"
DEVICES = {"devices": [
    {"name": "core-01", "host": "192.0.2.1", "platform": "cisco_nxos", "datasets": ["bgp", "mac"]},
    {"name": "floor-01", "host": "192.0.2.11", "platform": "cisco_ios", "datasets": ["interfaces"]},
]}
VERBS = ("compare", "changes")


def cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main([str(value) for value in args])
    return code, out.getvalue(), err.getvalue()


def anchor(root):
    value = sha256((root / "snapshot.json").read_bytes()).hexdigest()
    if (root / "snapshot.sha256").read_bytes() != (value + "\n").encode("ascii"):
        raise AssertionError("saved capture and receipt differ")
    return value


def flags(before, after):
    return ("--before-expected", before, "--after-expected", after)


def fingerprint(root):
    return {
        p.relative_to(root): (p.stat().st_mode, p.stat().st_mtime_ns,
                              sha256(p.read_bytes()).hexdigest() if p.is_file() else None)
        for p in (root, *root.rglob("*"))
    }


class ComparisonInputPins(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(patch("socket.socket", side_effect=AssertionError("no sockets")))
        cls.enterClassContext(patch("socket.getaddrinfo", side_effect=AssertionError("no DNS")))
        cls.enterClassContext(patch("subprocess.Popen", side_effect=AssertionError("no child process")))
        cls.home = Path(cls.enterClassContext(TemporaryDirectory()))
        cls.inputs = cls.home / "original saved runs"
        cls.inputs.mkdir()
        cls.before = cls.inputs / "Before"
        cls.after = cls.inputs / "After"
        cls.sibling = cls.inputs / "Independently saved sibling"
        for path, phase in ((cls.before, "before"), (cls.after, "after"), (cls.sibling, "after")):
            run(inventory(DEVICES), Files(LAB / phase), path, workers=1)
        cls.before_pin, cls.after_pin, cls.sibling_pin = map(anchor, (cls.before, cls.after, cls.sibling))
        assert len({cls.before_pin, cls.after_pin, cls.sibling_pin}) == 3
        assert (cls.after / "raw" / "0-mac.bin").read_bytes() == (cls.sibling / "raw" / "0-mac.bin").read_bytes()

        stop = threading.Event()
        interrupted, recovery = cls.inputs / "interrupted", cls.inputs / "saved recovery"
        try:
            run(inventory(DEVICES), Files(LAB / "before"), interrupted, workers=1,
                stop=stop, progress=lambda *_: stop.set())
        except InterruptedError:
            pass
        else:
            raise AssertionError("fixture must stop after the first saved device")
        assert cli("recover", interrupted, "--out", recovery)[0] == 2
        cls.continued = cls.inputs / "Continued"
        run(inventory(DEVICES), Files(LAB / "after"), cls.continued, workers=1,
            resume=recovery, expected=anchor(recovery))
        cls.continued_pin = anchor(cls.continued)
        assert set(verify(cls.continued, expected=cls.continued_pin)["continuation"]["retained"]) == {"0"}
        cls.initial = fingerprint(cls.inputs)

    @classmethod
    def tearDownClass(cls):
        if fingerprint(cls.inputs) != cls.initial:
            raise AssertionError("checking the pair changed original artifacts")

    def test_current_pair_and_intentionally_reversed_or_repeated_keep_existing_results(self):
        pairs = (
            (self.before, self.after, self.before_pin, self.after_pin),
            (self.after, self.before, self.after_pin, self.before_pin),
            (self.before, self.before, self.before_pin, self.before_pin),
        )
        for verb in VERBS:
            for before, after, before_pin, after_pin in pairs:
                with self.subTest(verb=verb, first=before.name, last=after.name):
                    normal = cli(verb, before, after)
                    self.assertEqual((normal[0], normal[2]), (0, ""))
                    self.assertEqual(cli(verb, before, after, *flags(before_pin, after_pin)), normal)

    def test_role_crossing_and_distinct_same_raw_snapshot_refuse(self):
        for verb in VERBS:
            cases = (
                (self.before, self.after, self.after_pin, self.before_pin),
                (self.after, self.before, self.before_pin, self.after_pin),
                (self.sibling, self.after, self.before_pin, self.after_pin),
                (self.before, self.sibling, self.before_pin, self.after_pin),
                (self.before, self.after, self.before_pin, self.sibling_pin),
                (self.before, self.after, self.sibling_pin, self.after_pin),
            )
            for i, (before, after, bp, ap) in enumerate(cases, 1):
                with self.subTest(verb=verb, case=i):
                    code, out, err = cli(verb, before, after, *flags(bp, ap))
                    self.assertEqual((code, out), (1, ""))
                    self.assertIn("snapshot digest mismatch", err)

    def test_malformed_partial_or_duplicate_expectations_do_not_read_either_snapshot(self):
        malformed = ("", "0" * 63, "0" * 65, "g" * 64, "F" * 64, "f" * 64 + " ", "１" * 64)
        inputs = [
            (("--before-expected", self.before_pin), "once each"),
            (("--after-expected", self.after_pin), "once each"),
            ((*flags(self.before_pin, self.after_pin), "--before-expected", self.before_pin), "once each"),
            ((*flags(self.before_pin, self.after_pin), "--after-expected", self.sibling_pin), "once each"),
            ((*flags(self.before_pin, self.after_pin), "--before-expec", self.before_pin), "once each"),
        ]
        inputs.extend((flags(value, self.after_pin), "lowercase SHA-256") for value in malformed)
        inputs.extend((flags(self.before_pin, value), "lowercase SHA-256") for value in malformed)
        with patch("relaymap.cli.verify", side_effect=AssertionError("unexpected replay")) as reader:
            for verb in VERBS:
                for i, (opts, message) in enumerate(inputs, 1):
                    with self.subTest(verb=verb, item=i):
                        code, out, err = cli(verb, Path("unopened Before"), Path("unopened After"), *opts)
                        self.assertEqual((code, out), (1, ""))
                        self.assertIn(message, err)
            reader.assert_not_called()

    def test_after_mismatch_can_follow_successful_before_read(self):
        for verb in VERBS:
            with self.subTest(verb=verb), patch("relaymap.cli.verify", wraps=verify) as reader:
                code, out, err = cli(verb, self.before, self.sibling, *flags(self.before_pin, self.after_pin))
                self.assertEqual((code, out), (1, ""))
                self.assertIn("snapshot digest mismatch", err)
                self.assertEqual(reader.call_args_list, [
                    call(self.before, expected=self.before_pin),
                    call(self.sibling, expected=self.after_pin),
                ])

    def test_relocation_and_existing_continuation_hold_preserve_json_and_pin(self):
        with TemporaryDirectory() as work:
            into = Path(work)
            current = into / "Úplne snapshots Before"
            copied = into / "Moved continued 先"
            shutil.copytree(self.after, current)
            shutil.copytree(self.continued, copied)
            before = fingerprint(into)
            for verb in VERBS:
                with self.subTest(verb=verb):
                    normal = cli(verb, self.after, self.continued)
                    self.assertEqual((normal[0], normal[2]), (2, ""))
                    self.assertIn("continued_evidence", normal[1])
                    self.assertEqual(cli(verb, current, copied, *flags(self.after_pin, self.continued_pin)), normal)
            self.assertEqual(fingerprint(into), before)

    def test_matching_manifest_pin_does_not_skip_replay(self):
        with TemporaryDirectory() as work:
            copied = Path(work) / "Damaged disposable After"
            shutil.copytree(self.after, copied)
            raw = copied / "raw" / "0-mac.bin"
            original = raw.read_bytes()
            raw.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            self.assertEqual(anchor(copied), self.after_pin)
            before = fingerprint(copied)
            for verb in VERBS:
                with self.subTest(verb=verb):
                    code, out, err = cli(verb, self.before, copied, *flags(self.before_pin, self.after_pin))
                    self.assertEqual((code, out), (1, ""))
                    self.assertIn("RelayMap error", err)
            self.assertEqual(fingerprint(copied), before)
