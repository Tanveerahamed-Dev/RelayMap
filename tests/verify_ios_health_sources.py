"""Optional, offline checks against pinned public Git objects.

Read immutable files without executing upstream code. Run from the source
checkout as described in docs/ios-health.md. Requires PyYAML.
"""

import argparse
import ast
import hashlib
import subprocess
import unittest
from collections import Counter
from pathlib import Path

import yaml

from relaymap import ios_health as health

GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
NTC = "e60dae39a28d148253e751176bd3ff15e35bfd56"
# OS, example group and stem, first line of selected body (one-based),
# original input blob and expected result blob.
GENIE_SAMPLES = (
    (
        "iosxe",
        "ShowMemoryStatistics",
        "golden_output",
        1,
        "14eb6dc5c6d9610edc6d51be34cb559fa3da0e3d",
        "3c63e5a5931abfa8f9140182f6120fa52318be7b",
    ),
    (
        "iosxe",
        "ShowMemoryStatistics",
        "golden_output1",
        1,
        "14eb6dc5c6d9610edc6d51be34cb559fa3da0e3d",
        "3c63e5a5931abfa8f9140182f6120fa52318be7b",
    ),
    (
        "ios",
        "ShowNtpAssociations",
        "golden_output_2",
        4,
        "99896dd3c5ce5e71f3588b6806aa1d41b6f199e3",
        "772288ed30193ceceb1359751e851669cf84531d",
    ),
    (
        "ios",
        "ShowNtpAssociations",
        "golden_output_3",
        4,
        "fd29ce30d81025fb79daee58523f89388582872e",
        "bce0d94dddb4618f43f34e2e4e2c29b2e6a861e8",
    ),
    (
        "ios",
        "ShowNtpAssociations",
        "golden_output_1",
        4,
        "149156fb2e12c550d9a6d9f7d6d008c055827185",
        "bea0e0c9c56dde2e970b001a4cc6dabf8a2620fc",
    ),
    (
        "iosxe",
        "ShowNtpAssociations",
        "golden_output_1",
        4,
        "1be73018c4bfe60846a83b32ae7e60738dad03c4",
        "bf1794b1b98dab807e9fea4804bdcc9ab5223508",
    ),
    (
        "ios",
        "ShowClock",
        "golden_output",
        5,
        "9ace7e3b72d0dd36ab77a837405fc53dbca77f0b",
        "60d973f2ff7c2796eba7a45b93011a3113276180",
    ),
    (
        "iosxe",
        "ShowClock",
        "golden_output",
        5,
        "9ace7e3b72d0dd36ab77a837405fc53dbca77f0b",
        "60d973f2ff7c2796eba7a45b93011a3113276180",
    ),
    (
        "iosxe",
        "ShowClock",
        "golden_output1",
        2,
        "ce1623814c701424b69647826b5ee7146b3ca36a",
        "e7083cd9fd58afd20780e22835998befb1536434",
    ),
    (
        "iosxe",
        "ShowClock",
        "golden_output2",
        2,
        "4c1b9b69df52c59786a114de0b89343c0898c13a",
        "552c24f9c3146b949c3c87ce697c294384c0db91",
    ),
)
NTC_SAMPLES = (
    (
        "",
        "8be6973244397f1b067e8afee05b10c2151bd1c7",
        "eae6a5fb0400014d8b3eabc639bd729d130bb42a",
    ),
    (
        "_2",
        "9e3ba6f361bb727b592361ebcc282ac2274532e1",
        "eae6a5fb0400014d8b3eabc639bd729d130bb42a",
    ),
)
KINDS = {
    "ShowMemoryStatistics": "memory",
    "ShowNtpAssociations": "ntp",
    "ShowClock": "clock",
}


def git_file(repo, revision, name):
    return subprocess.check_output(
        [
            "git",
            "--no-lazy-fetch",
            "-C",
            str(repo),
            "cat-file",
            "blob",
            revision + ":" + name,
        ]
    )


def _blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def _expected(raw):
    # The caller checks both blob IDs first. Only a single literal assignment
    # is accepted, without loading the supplier's modules or test machinery.
    (statement,) = ast.parse(raw).body
    if not isinstance(statement, ast.Assign):
        raise TypeError("expected a literal assignment")
    return ast.literal_eval(statement.value)


def verify(ntc_read, genie_read):
    checks = unittest.TestCase()
    counts = Counter()
    observed = set()

    def parsed(dataset, content):
        rows = health.parse(dataset, content)
        checks.assertEqual(len(rows), len(health.annotations(dataset, content, rows)))
        for other in health.COMMANDS:
            if other != dataset:
                with checks.assertRaises(ValueError):
                    health.parse(other, content)
                counts["wrong selections refused"] += 1
        counts[dataset + " rows"] += len(rows)
        return rows

    for suffix, src_hash, yaml_hash in NTC_SAMPLES:
        stem = "tests/cisco_ios/show_clock/cisco_ios_show_clock" + suffix
        raw = ntc_read(stem + ".raw")
        expected = ntc_read(stem + ".yml")
        checks.assertEqual((_blob(raw), _blob(expected)), (src_hash, yaml_hash))
        checks.assertEqual(
            parsed("clock", raw.decode()), yaml.safe_load(expected)["parsed_sample"]
        )
        counts["NTC files"] += 1
    for os_name, group, name, first, src_hash, desired_hash in GENIE_SAMPLES:
        path = f"src/genie/libs/parser/{os_name}/tests/{group}/cli/equal/{name}"
        raw = genie_read(path + "_output.txt")
        expected = genie_read(path + "_expected.py")
        checks.assertEqual((_blob(raw), _blob(expected)), (src_hash, desired_hash))
        observed.add(src_hash)
        truth = _expected(expected)
        lines = raw.decode("utf8").splitlines()
        data = "\n".join(lines[first - 1 :])
        key = KINDS[group]
        if first > 1:
            counts["Genie excerpts"] += 1
            with checks.assertRaises(ValueError):
                health.parse(key, raw.decode())
        rows = parsed(key, data)
        if key == "memory":
            checks.assertEqual(len(rows), len(truth["name"]))
            for row in rows:
                expected_pool = truth["name"][row["name"].lower()]
                checks.assertEqual(
                    {k: v for k, v in row.items() if k != "name"},
                    {k: str(v) for k, v in expected_pool.items()},
                )
        elif key == "clock":
            truth["dayweek"] = truth.pop("day_of_week")
            checks.assertEqual(rows, [truth])
        else:
            # Keep every source occurrence, including duplicates. Genie
            # groups peers by remote address and changes the final label.
            body = [s.split() for s in data.splitlines() if s.strip()][1:-1]
            checks.assertEqual(len(body), len(rows))
            checks.assertEqual({r["remote"] for r in rows}, set(truth["peer"]))
            for fields, row in zip(body, rows, strict=True):
                checks.assertEqual(
                    fields[0], row["mode_code"] + row["configured"] + row["remote"]
                )
                checks.assertEqual(
                    fields[1:], [row[c] for c in health.COLUMNS["ntp"][3:]]
                )
                checks.assertEqual(row["disp"], fields[-1])
                checks.assertNotIn("jitter", row)
                ref = truth["peer"][row["remote"]]["local_mode"]["client"]
                for col in (
                    "stratum",
                    "receive_time",
                    "poll",
                    "reach",
                    "refid",
                    "remote",
                ):
                    checks.assertEqual(row[col], str(ref[col]))
                for col in ("delay", "offset"):
                    checks.assertEqual(float(row[col]), ref[col])
        counts["Genie files"] += 1
    counts["unique Genie inputs"] = len(observed)
    checks.assertEqual(
        dict(counts),
        {
            "NTC files": 2,
            "Genie files": 10,
            "Genie excerpts": 8,
            "unique Genie inputs": 8,
            "memory rows": 4,
            "ntp rows": 12,
            "clock rows": 6,
            "wrong selections refused": 24,
        },
    )
    return dict(counts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("ntc", type=Path)
    parser.add_argument("genie", type=Path)
    args = parser.parse_args()
    print(
        verify(
            lambda p: git_file(args.ntc, NTC, p),
            lambda p: git_file(args.genie, GENIE, p),
        )
    )
