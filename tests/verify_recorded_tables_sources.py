"""Check offline table readers against public NTC blobs without network access.

Run with an existing ntc-templates checkout at the pinned commit. The source
dictionary is read only from that commit. Unsupported displays stay withheld.
"""

import argparse
import hashlib
import re
import subprocess
import unittest
from importlib.resources import files
from pathlib import Path

import yaml

from relaymap import recorded_tables as saved

REVISION = "e60dae39a28d148253e751176bd3ff15e35bfd56"
TEMPLATES = {
    saved.MAP: "2fb9c084121ad39f48003ec5310d74173909cf47",
    saved.STANDBY: "08d0e4d4d16b82c278e5aa30b01309ac5ad2c25c",
}
CASES = (
    (
        saved.MAP,
        "",
        "276a5617b8c267ce268eb1e223fe8c30fcb13b41",
        "8a84c5ad06894047ac09921809fca95f44bfee3e",
    ),
    (
        saved.STANDBY,
        "",
        "01380776bbc8522e46ecd5dff975084f5823377d",
        "fea56ab65d11cd4400312ddac8c80c5006ee7586",
    ),
    (
        saved.STANDBY,
        "1",
        "d376da00d11fa287c9b9881720152c301bade697",
        "3201caa99a29074388024baf18a288b497b1f5af",
    ),
    (
        saved.STANDBY,
        "2",
        "624a48d58e3f0f56659f14a62c23915187df040c",
        "85c96441515c961221db6eb8373bce0d23b35425",
    ),
    (
        saved.STANDBY,
        "3",
        "d2d6b3d66e1fefafaa0cf654d0865b41c084a6e4",
        "93a0428302d3cbe825f2ed891e96c046a5fde116",
    ),
)


def _object(repo, path, expected):
    body = subprocess.check_output(
        [
            "git",
            "--no-lazy-fetch",
            "-C",
            str(repo),
            "cat-file",
            "blob",
            REVISION + ":" + path,
        ]
    )
    pin = hashlib.sha1(b"blob " + str(len(body)).encode() + b"\0" + body).hexdigest()
    if pin != expected:
        raise ValueError("public file identity changed")
    return body


def verify(repo):
    checks = unittest.TestCase()
    for key, identity in TEMPLATES.items():
        name = saved.TEMPLATES[key]
        raw = _object(repo, "ntc_templates/templates/" + name, identity)
        checks.assertTrue(
            files("ntc_templates").joinpath("templates", name).read_bytes() == raw
        )
    corrections = []
    accepted = held = records = 0
    for key, suffix, input_id, expected_id in CASES:
        stem = saved.TEMPLATES[key].removeprefix("cisco_ios_").removesuffix(".textfsm")
        base = f"tests/cisco_ios/{stem}/cisco_ios_{stem}{suffix}"
        raw = _object(repo, base + ".raw", input_id)
        expected = _object(repo, base + ".yml", expected_id)
        other = saved.MAP if key == saved.STANDBY else saved.STANDBY
        with checks.assertRaises(ValueError):
            saved.parse(other, raw)
        if key == saved.STANDBY and suffix in ("1", "2"):
            # Never pass an unsupported authentication form to another reader.
            with checks.assertRaisesRegex(ValueError, "^unsupported_context$"):
                saved.parse(key, raw)
            held += 1
            continue
        rows = saved.parse(key, raw)
        notes = saved.annotations(key, raw, rows)
        prior = yaml.safe_load(expected)["parsed_sample"]
        checks.assertEqual(len(notes), len(rows))
        if key == saved.STANDBY:
            counts = re.findall(
                rb"^ +([0-9]+) state changes?, last state change ", raw, re.MULTILINE
            )
            checks.assertEqual(len(rows), len(counts))
        for pos, (record, reference) in enumerate(zip(rows, prior, strict=True), 1):
            checks.assertNotIn("authentication", record)
            target = {
                name: "\n".join(value) if isinstance(value, list) else str(value)
                for name, value in reference.items()
                if name != "authentication"
            }
            if key == saved.STANDBY:
                actual = counts[pos - 1].decode()
                if target["state_changes"] != actual:
                    corrections.append((suffix, pos, target["state_changes"], actual))
                    target["state_changes"] = actual
            checks.assertEqual(record, target)
            records += 1
        accepted += 1
    checks.assertEqual((accepted, held, records), (3, 2, 7))
    checks.assertEqual(corrections, [("3", 2, "4", "14"), ("3", 3, "1", "11")])
    print("Two pinned templates, five response and expectation pairs.")
    print(
        "Seven verified rows, two source digit restorations and two complete responses withheld."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("repository", type=Path)
    verify(parser.parse_args().repository)
