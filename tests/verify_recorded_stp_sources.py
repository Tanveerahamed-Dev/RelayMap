"""Verify archived IOS summary rows from pinned Genie data without importing it."""

import argparse
import ast
import hashlib
import re
import subprocess
import unittest
from collections import Counter
from pathlib import Path

from relaymap import recorded_stp as stp

GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
# Each test pairs the full raw input with its independently checked expected blob.
CASES = (
    (
        "ios",
        "golden_output_1",
        "6f801ecf7eff543b514e80c27cd6b797030696e8",
        "86c950fbfaaa82f9e9013344b9adb307129c7287",
    ),
    (
        "ios",
        "golden_output_ios",
        "c0465f645c6e15d3044af0d198d3fcb6422063b5",
        "c6f4164ae3a612ed6952caffecb86635f56fcbc7",
    ),
    (
        "ios",
        "golden_output_mstp",
        "d1c172c1ce35c18cb31adf242e32a827e06a1d07",
        "a614d8c43b227994ba1392742bcdbf99fe5d4468",
    ),
    (
        "ios",
        "golden_output_mstp_single_mst",
        "7222ba816fb69cfee73aec295f2051b41572192b",
        "fb83179934ad6068f1cbe98f15f4dc6cddda3861",
    ),
    (
        "ios",
        "golden_output_pvst",
        "790279a823ba13f96b4d4283a00f7beee2b2e0db",
        "8f8b67e7c5ada3c130fcef5982cb42fa5309287e",
    ),
    (
        "ios",
        "golden_output_rpvst",
        "adb7f6f91114797a602273116f7bc24a82f43bb0",
        "4e4d23783f83a1d5fe49e7b02148d70e0ef260e0",
    ),
    (
        "iosxe",
        "golden_output_1",
        "6f801ecf7eff543b514e80c27cd6b797030696e8",
        "86c950fbfaaa82f9e9013344b9adb307129c7287",
    ),
    (
        "iosxe",
        "golden_output_2",
        "6b5604ffd94ad307ce097eeff604770b39f1ea4e",
        "6745b4683ca605ccb8e88088d2ce4fecbba997da",
    ),
    (
        "iosxe",
        "golden_output_3",
        "36108cabcc73337c79259a6b831abcb1a33d4a4f",
        "448e53986c11bc07c65edf65160c80ab1b6ea7f6",
    ),
    (
        "iosxe",
        "golden_output_4",
        "0f3bc8a9ff0d314140801137707808895dc4f784",
        "bde512635565e632d794e2e534c6cd2b16c75846",
    ),
    (
        "iosxe",
        "golden_output_mstp",
        "d1c172c1ce35c18cb31adf242e32a827e06a1d07",
        "a614d8c43b227994ba1392742bcdbf99fe5d4468",
    ),
    (
        "iosxe",
        "golden_output_mstp_single_mst",
        "7222ba816fb69cfee73aec295f2051b41572192b",
        "fb83179934ad6068f1cbe98f15f4dc6cddda3861",
    ),
    (
        "iosxe",
        "golden_output_pvst",
        "790279a823ba13f96b4d4283a00f7beee2b2e0db",
        "8f8b67e7c5ada3c130fcef5982cb42fa5309287e",
    ),
    (
        "iosxe",
        "golden_output_rpvst",
        "adb7f6f91114797a602273116f7bc24a82f43bb0",
        "4e4d23783f83a1d5fe49e7b02148d70e0ef260e0",
    ),
)
TOTALS = ("blockings", "listenings", "learnings", "forwardings", "stp_actives")


def _digest(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def verify(read):
    check = unittest.TestCase()
    sources = set()
    counts = Counter()
    for platform, name, input_pin, output_pin in CASES:
        directory = (
            f"src/genie/libs/parser/{platform}/tests/ShowSpanningTreeSummary/cli/equal/"
        )
        raw = read(directory + name + "_output.txt")
        expected = read(directory + name + "_expected.py")
        check.assertEqual((_digest(raw), _digest(expected)), (input_pin, output_pin))
        (assignment,) = ast.parse(expected).body
        check.assertIsInstance(assignment, ast.Assign)
        (target,) = assignment.targets
        check.assertIsInstance(target, ast.Name)
        check.assertEqual(target.id, "expected_output")
        example = ast.literal_eval(assignment.value)
        sources.add(input_pin)
        counts["input paths"] += 1
        # The transport has already confirmed the echoed command before
        # presenting the body. Four public inputs include that exact line.
        parts = raw.splitlines(keepends=True)
        index = next(i for i, s in enumerate(parts) if s.strip())
        if parts[index].strip() == b"show spanning-tree summary":
            counts["separate echoes"] += 1
            raw = b"".join(parts[index + 1 :])
        rows = stp.parse(raw)
        labels = stp.annotations(raw, rows)
        check.assertEqual(len(labels), len(rows))
        totals = example["total_statistics"]
        # The expected dictionary is not guaranteed to use the printed order.
        displayed = re.findall(rb"^((?:VLAN|MST)[0-9]+) +[0-9]+ +", raw, re.MULTILINE)
        check.assertEqual([row["id"].encode() for row in rows], displayed)
        if rows:
            ((mode, instances),) = example["mode"].items()
            check.assertEqual({row["id"] for row in rows}, set(instances))
            check.assertEqual(len(rows), len(instances))
            unit = "num_of_msts" if mode == "mst" else "num_of_vlans"
            check.assertEqual(len(rows), totals[unit])
            check.assertEqual(
                {item["mode"].replace("-", "_") for item in labels}, {mode}
            )
            with check.assertRaises(ValueError):
                stp.empty_summary(raw)
            for row in rows:
                check.assertEqual(tuple(row), stp.COLUMNS)
                check.assertEqual(
                    {k: int(row[k]) for k in stp.COLUMNS[1:]}, instances[row["id"]]
                )
                counts["instances"] += 1
                counts["cells"] += len(row)
        else:
            check.assertFalse(example.get("mode"))
            check.assertEqual(
                stp.empty_summary(raw), {"state": "explicit_zero", "mode": None}
            )
            counts["explicit zeros"] += 1
        for field, total in zip(stp.COLUMNS[1:], TOTALS, strict=True):
            check.assertEqual(sum(int(row[field]) for row in rows), totals[total])
            counts["footer cells"] += 1
        for wrong in (raw + raw, raw.rstrip().rsplit(b"\n", 1)[0]):
            with check.assertRaises(ValueError):
                stp.parse(wrong)
            counts["invalid displays refused"] += 1
    counts["distinct input blobs"] = len(sources)
    check.assertEqual(
        dict(counts),
        {
            "input paths": 14,
            "distinct input blobs": 9,
            "separate echoes": 4,
            "instances": 133,
            "cells": 798,
            "explicit zeros": 1,
            "footer cells": 70,
            "invalid displays refused": 28,
        },
    )
    return dict(counts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("genie", type=Path)
    args = parser.parse_args()
    print(
        verify(
            lambda p: subprocess.check_output(
                [
                    "git",
                    "--no-lazy-fetch",
                    "-C",
                    str(args.genie),
                    "cat-file",
                    "blob",
                    GENIE + ":" + p,
                ]
            )
        )
    )
