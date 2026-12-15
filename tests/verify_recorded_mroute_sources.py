"""Verify full upstream displays by pinned blob identity and explicit scope.

No devices or networks are contacted. Optional Genie material is parsed as
literal data. Never import expected Python modules from an external checkout.
"""

import argparse
import ast
import hashlib
import subprocess
import unittest
from importlib.resources import files
from pathlib import Path

import yaml

from relaymap import recorded_mroute as saved
from relaymap.operation_sources import catalog

NTC = "e60dae39a28d148253e751176bd3ff15e35bfd56"
GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
NTC_PAIRS = {
    1: (
        "6126f39b01b32f728e06fcb59570ce17ea733575",
        "14679a29f63ba7a627b82ea7a74b5e52878c8365",
    ),
    2: (
        "a33f7ff5cce45e05e74500060959c9732cf7cc3f",
        "e77add67ed71d9de4a37a20dc77d758cd9be56b1",
    ),
    3: (
        "59a65bae886275da74dacb90bbaedb5065cacab4",
        "bca5ae398a96aa1c7081780bdf977ae8d0faa48b",
    ),
}
GENIE_PAIRS = {
    2: (
        "d02f79bdd64eea75e5a33c51aa47351ca62c9e33",
        "9771c7a9b26bb44394f16d881455fb929bb5ac89",
    ),
    12: (
        "e141815c18cfbce774dfc6c7b91035cdb284ab59",
        "7d12ebc495dec18c83a5c9ea387d7b1c264d11ca",
    ),
}


def _pinned(data, expected):
    actual = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
    if actual != expected:
        raise ValueError("public source identity mismatch")
    return data


def _ntc(repo, path, expected):
    data = subprocess.check_output(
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
    return _pinned(data, expected)


def _genie(directory, case):
    raw, reference = GENIE_PAIRS[case]
    base = f"golden_output{case}"
    data = _pinned((directory / (base + "_output.txt")).read_bytes(), raw)
    source = _pinned((directory / (base + "_expected.py")).read_bytes(), reference)
    (definition,) = ast.parse(source).body
    if not isinstance(definition, ast.Assign):
        raise TypeError("unexpected public Genie literal")
    projection = ast.literal_eval(definition.value)
    # The external fixture supplies its own VRF. The transcript alone cannot.
    (vrf,) = projection["vrf"].values()
    groups = vrf["address_family"]["ipv4"]["multicast_group"]
    return data, {
        (src, group): entry
        for group, info in groups.items()
        for src, entry in info["source_address"].items()
    }


def verify_ntc(repo):
    checks = unittest.TestCase()
    pin = "bc313a0198bbeeffd78fdfd5dccbe34ffa90e911"
    data = _ntc(repo, "ntc_templates/templates/" + saved.TEMPLATE, pin)
    checks.assertTrue(
        files("ntc_templates").joinpath("templates", saved.TEMPLATE).read_bytes()
        == data
    )
    raw_fields = tuple(
        line.split()[-2].lower()
        for line in data.decode("ascii").splitlines()
        if line.startswith("Value ")
    )
    checks.assertEqual(raw_fields, saved.COLUMNS)
    fingerprint = hashlib.sha256(b"show ip mroute").hexdigest()
    index = catalog()
    for family, location in (("cisco@ios", 115), ("cisco@ios-xe", 128)):
        candidates = index["family_positions"][family]["cli"]
        (record,) = [r for r in candidates if r["sha256"] == fingerprint]
        checks.assertEqual(record["rows"], [location])
        checks.assertFalse(saved.identify(family, "show ip mroute"))
    total = 0
    for case, (raw, expected) in NTC_PAIRS.items():
        path = f"tests/cisco_ios/show_ip_mroute/cisco_ios_show_ip_mroute{case}"
        body = _ntc(repo, path + ".raw", raw)
        sample = yaml.safe_load(_ntc(repo, path + ".yml", expected))["parsed_sample"]
        with checks.assertRaisesRegex(ValueError, "^unsupported_control$"):
            saved.parse(body.replace(b"\n", b"\r\r\r\n", 1))
        if case == 2:
            checks.assertEqual(sample, [])
            with checks.assertRaisesRegex(
                ValueError, "^multicast_forwarding_disabled$"
            ):
                saved.parse(body)
            with checks.assertRaisesRegex(ValueError, "^multicast_header_only$"):
                saved.parse(body.partition(b"\n")[2])
            continue
        converted = [
            {k: "\n".join(v) if isinstance(v, list) else v for k, v in r.items()}
            for r in sample
        ]
        actual = saved.parse(body)
        checks.assertEqual(actual, converted)
        notes = saved.annotations(body, actual)
        for row, note in zip(actual, notes, strict=True):
            checks.assertEqual(
                note["state"],
                "outgoing_list" if row["outgoing_interface"] else "null_outgoing_list",
            )
        checks.assertEqual(saved.parse(body.replace(b"\n", b"\r\n")), converted)
        with checks.assertRaisesRegex(ValueError, "^multicast_projection_mismatch$"):
            saved.annotations(body, [])
        total += len(actual)
    checks.assertEqual(total, 7)
    print(
        "Pinned NTC template and three input pairs, seven rows and one explicit disabled response."
    )


def verify_genie(directory):
    checks = unittest.TestCase()
    body, expected = _genie(directory, 2)
    actual = saved.parse(body)
    checks.assertEqual(len(actual), 3)
    checks.assertEqual(len(expected), 3)
    for row in actual:
        item = expected.pop((row["multicast_source_ip"], row["multicast_group_ip"]))
        checks.assertEqual(row["up_time"], item["uptime"])
        checks.assertEqual(row["expiration_time"], item["expire"])
        checks.assertEqual(row["rendezvous_point"], item.get("rp", ""))
        checks.assertEqual(row["flags"], item["flags"])
        checks.assertEqual(row["reverse_path_forwarding_neighbour_ip"], item["rpf_nbr"])
        checks.assertEqual(row["registering"].lower(), item.get("rpf_info", ""))
        incoming = list(item.get("incoming_interface_list", {}))
        checks.assertEqual(
            [] if row["incoming_interface"] == "Null" else [row["incoming_interface"]],
            incoming,
        )
        outgoing = item.get("outgoing_interface_list", {})
        checks.assertEqual(row["outgoing_interface"].splitlines(), list(outgoing))
        for source, target in (
            ("forward_mode", "state_mode"),
            ("outgoing_multicast_up_time", "uptime"),
            ("outgoing_multicast_expiration_time", "expire"),
        ):
            checks.assertEqual(
                row[source].lower().splitlines(), [v[target] for v in outgoing.values()]
            )
    checks.assertFalse(expected)
    extra, expected = _genie(directory, 12)
    # A public appearance of the mixed state validates its spelling. This
    # extended display also has outgoing flags outside the supported layout.
    checks.assertEqual(extra.count(b", Forward/Sparse-Dense,"), 2)
    checks.assertEqual(
        [
            entry["state_mode"]
            for record in expected.values()
            for entry in record["outgoing_interface_list"].values()
        ],
        ["forward/sparse-dense"] * 2,
    )
    with checks.assertRaises(ValueError):
        saved.parse(extra)
    print(
        "Two pinned Genie input pairs, three rows checked and one extended display withheld."
    )


if __name__ == "__main__":
    options = argparse.ArgumentParser()
    options.add_argument("ntc", type=Path)
    options.add_argument(
        "--genie-fixtures",
        type=Path,
        help="Pinned IOS XE ShowIpMroute/cli/equal directory",
    )
    args = options.parse_args()
    verify_ntc(args.ntc)
    if args.genie_fixtures:
        verify_genie(args.genie_fixtures)
