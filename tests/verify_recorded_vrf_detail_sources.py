"""Check pinned public display evidence offline. No upstream module is imported."""

import argparse
import ast
import hashlib
import subprocess
import unittest
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch

import yaml

from relaymap import recorded_vrf_detail as detail
from relaymap.catalog import COMMANDS, parse
from relaymap.profiles import resources

IOS = "cisco_ios"
NTC = "e60dae39a28d148253e751176bd3ff15e35bfd56"
GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
GUIDE = "6d96d75eca7f340023da74a838382a7f6934798112950f57b06c43eabbfa5479"
GENIE_FILES = {
    ("ios", "golden_output"): (
        "18bd8d5a9df53e5b26e1151de3af2b72ea1b83f5",
        "39bd90d109461e34a8d34314ba015fbf91d97881",
    ),
    ("iosxe", "golden_output2"): (
        "3bb31b357b4155ab40e09d3d8ffa75cd56adf9a6",
        "91b8bb6f9bf02efba5b521f5531c4cfc5f35e749",
    ),
    ("iosxe", "golden_output_5"): (
        "f14ebf00936ed97ae7be945f93102dc7700ae456",
        "973c29e588a0cdbc716e681bb7e2fc9217b91cf4",
    ),
}


def pinned(data, expected):
    tag = b"blob " + str(len(data)).encode() + b"\0"
    if hashlib.sha1(tag + data).hexdigest() != expected:
        raise ValueError("public blob changed")
    return data


def verify_ntc(repo, checks):
    def load(path, expected):
        raw = subprocess.check_output(
            [
                "git",
                "--no-lazy-fetch",
                "-C",
                str(repo),
                "cat-file",
                "blob",
                NTC + ":" + path,
            ]
        )
        return pinned(raw, expected)

    checks.assertEqual(COMMANDS[IOS]["vrfs"], "show vrf detail")
    checks.assertEqual(resources(IOS, "vrfs"), (detail._TEMPLATE,))
    template = load(
        "ntc_templates/templates/" + detail._TEMPLATE,
        "04ae7203688e569a55308b3f6513259871770ab1",
    )
    checks.assertEqual(hashlib.sha256(template).hexdigest(), detail._PIN)
    checks.assertEqual(
        files("ntc_templates").joinpath("templates", detail._TEMPLATE).read_bytes(),
        template,
    )
    prefix = "tests/cisco_ios/show_vrf_detail/cisco_ios_show_vrf_detail"
    source = load(prefix + ".raw", "eef42cd8cab8532d82f967a3503e425e944adde9")
    answer = load(prefix + ".yml", "6f06e9f4a160e32aa69eddceabe5255b81daf30b")
    original = parse(IOS, "vrfs", source)
    checks.assertEqual(original, yaml.safe_load(answer)["parsed_sample"])
    checks.assertEqual(len(original), 3)
    checks.assertEqual(detail.resolve(IOS, source, original), (original, None))


def verify_genie(root, checks):
    for (platform, name), (source_pin, answer_pin) in GENIE_FILES.items():
        folder = root / platform / "tests" / "ShowVrfDetail" / "cli" / "equal"
        with (folder / (name + "_output.txt")).open("rb") as stream:
            data = pinned(stream.read(65537), source_pin)
        with (folder / (name + "_expected.py")).open("rb") as stream:
            source = pinned(stream.read(65537), answer_pin)
        (entry,) = ast.parse(source).body
        checks.assertIsInstance(entry, ast.Assign)
        projection = ast.literal_eval(entry.value)
        if platform == "ios":
            # Preserve the upstream complete-input refusal. Only the first
            # physically delimited section is passed separately as a control.
            with checks.assertRaisesRegex(ValueError, "^unrecognized_output$"):
                parse(IOS, "vrfs", data)
            section = data.partition(b"\n\n")[0]
            original = parse(IOS, "vrfs", section)
            checks.assertEqual(original[0]["interfaces"], [])
            rows, proof = detail.resolve(IOS, section, original)
            (row,) = rows
            expected = projection[row["vrf"]]
            checks.assertEqual(row["rd"], expected["route_distinguisher"])
            checks.assertEqual(proof["added_interfaces"], 2)
            checks.assertEqual(len(proof["cells"]), 1)
            checked = section.splitlines()[proof["cells"][0]["line"] - 1]
            checks.assertEqual(row["interfaces"], checked.decode("ascii").split())
            checks.assertEqual(
                [
                    port.replace("Lo", "Loopback").replace("Gi", "GigabitEthernet")
                    for port in row["interfaces"]
                ],
                expected["interfaces"],
            )
            for key in ("rt_export", "rt_import"):
                checks.assertEqual(
                    row[key],
                    [
                        rt
                        for af in expected["address_family"].values()
                        for rt, item in af["route_targets"].items()
                        if item["rt_type"] == "both"
                    ],
                )
            continue
        # Independent direction checks on two layouts outside the recovery
        # grammar. Neither of these public inputs should receive a correction.
        (vrf,) = projection.values()
        expected = vrf["address_family"]["ipv4 unicast"]["route_targets"]
        lines = [line.strip() for line in data.decode("ascii").splitlines()]
        for direction in ("export", "import"):
            index = lines.index(direction.title() + " VPN route-target communities")
            words = lines[index + 1].split()
            checks.assertGreater(len(words), 1)
            checks.assertCountEqual(
                [w.removeprefix("RT:") for w in words],
                [
                    rt
                    for rt, values in expected.items()
                    if values["rt_type"] in (direction, "both")
                ],
            )
        if name == "golden_output2":
            with checks.assertRaisesRegex(ValueError, "^unrecognized_output$"):
                parse(IOS, "vrfs", data)
        else:
            original = parse(IOS, "vrfs", data)
            checks.assertEqual(original[0]["rt_import"], [])
            checks.assertEqual(original[0]["rt_export"], [])
            with checks.assertRaisesRegex(ValueError, "^vrf_detail_loss_unconfirmed$"):
                detail.resolve(IOS, data, original)


def verify(repo, parser, guide):
    checks = unittest.TestCase()
    with guide.open("rb") as stream:
        checks.assertEqual(hashlib.file_digest(stream, "sha256").hexdigest(), GUIDE)
    with patch("socket.socket", side_effect=AssertionError("offline")):
        verify_ntc(repo, checks)
        verify_genie(parser, checks)
    print(
        "Verified Cisco guide bytes, pinned NTC template and three original NTC rows."
    )
    print(
        "Verified three Genie pairs and two restored labels in one isolated IOS section."
    )
    print("All three complete Genie inputs remain outside the recovery grammar.")


if __name__ == "__main__":
    options = argparse.ArgumentParser()
    options.add_argument("ntc", type=Path)
    options.add_argument("genie_parser_directory", type=Path)
    options.add_argument("cisco_guide", type=Path)
    args = options.parse_args()
    verify(args.ntc, args.genie_parser_directory, args.cisco_guide)
