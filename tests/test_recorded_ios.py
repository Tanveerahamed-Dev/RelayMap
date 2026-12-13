"""Exercise exact archive roles. Extra pinned public-body checks run as a module."""

import argparse
import ast
import hashlib
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from relaymap import recorded_ios
from relaymap.catalog import COMMANDS, parse
from relaymap.operation_sources import catalog

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
IOS = "cisco_ios"
ALIAS = recorded_ios.ALIAS
SOURCE = recorded_ios.SOURCE
ROLES = dict(recorded_ios._BINDINGS.values())


def captured(path):
    return (EXAMPLES / path).read_bytes()


def verify(key, body):
    rows = parse(IOS, key, body)
    rows = recorded_ios.resolve(IOS, key, ROLES[key], body, rows)
    recorded_ios.validate(IOS, key, ROLES[key], body, rows)
    return rows


class Recorded(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError("offline")))
        self.enterContext(
            patch("getpass.getpass", side_effect=AssertionError("offline"))
        )

    def test_registered_set_is_strictly_separate_from_the_live_catalog(self):
        self.assertEqual(len(recorded_ios._BINDINGS), 8)
        self.assertEqual(
            {k for k, v in ROLES.items() if v == ALIAS},
            {"arp", "cdp", "interface_detail", "routes", "route_summary", "vlans"},
        )
        self.assertEqual(
            {k for k, v in ROLES.items() if v == SOURCE},
            {"disabled_ports", "switchports"},
        )
        for digest in recorded_ios._BINDINGS:
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
        for family in ("cisco@ios", "cisco@ios-xe", "cisco@nx-os", None):
            for name in [
                *COMMANDS[IOS].values(),
                *COMMANDS["cisco_nxos"].values(),
                None,
                b"",
                "",
                " " * 1025,
            ]:
                self.assertIsNone(recorded_ios.classify(family, name))

    def test_public_unfiltered_singular_forms_are_not_registered_as_aliases(self):
        source = catalog()
        for key, positions in (
            ("switchports", ([95, 219], [99, 230])),
            ("disabled_ports", ([60], [62])),
        ):
            # The same singular spellings already have public Nexus bindings.
            # They supply reference strings only. IOS readers remain separate.
            name = COMMANDS["cisco_nxos"][key]
            self.assertNotEqual(name, COMMANDS[IOS][key])
            sha = hashlib.sha256(name.encode("ascii")).hexdigest()
            for family, refs in zip(
                ("cisco@ios", "cisco@ios-xe"), positions, strict=True
            ):
                [entry] = [
                    e
                    for e in source["family_positions"][family]["cli"]
                    if e["sha256"] == sha
                ]
                self.assertEqual(entry["rows"], refs)
                self.assertIsNone(recorded_ios.classify(family, name))

    def test_known_arp_and_vlan_bodies_match_all_native_rows(self):
        for key in ("arp", "vlans"):
            original = captured("demo/responses/floor-01/" + key + ".txt")
            rows = verify(key, original)
            self.assertTrue(rows)
            with self.assertRaisesRegex(ValueError, "recorded_cell_mismatch"):
                recorded_ios.validate(IOS, key, ALIAS, original, rows + rows)
            with self.assertRaises(ValueError):
                verify(key, original + b"\n" + original)
            with self.assertRaises(ValueError):
                verify(key, original.split(b"\n", 1)[1])

    def test_verified_port_display_and_mismatched_forms(self):
        original = captured("campus-access/responses/floor-01/disabled_ports.txt")
        rows = verify("disabled_ports", original)
        for profile, dataset, form in (
            ("cisco_nxos", "disabled_ports", SOURCE),
            (IOS, "disabled_ports", ALIAS),
            (IOS, "routes", SOURCE),
            (IOS, "version", ALIAS),
            (IOS, "disabled_ports", "exact"),
        ):
            with (
                self.subTest(profile=profile, dataset=dataset, form=form),
                self.assertRaisesRegex(ValueError, "unconfirmed_recorded_role"),
            ):
                recorded_ios.validate(profile, dataset, form, original, rows)
        with self.assertRaises(ValueError):
            verify("switchports", original)

    def test_incomplete_or_different_displays_do_not_prove_an_alias(self):
        for key, path, reason in (
            (
                "switchports",
                "switching/responses/core-01/switchports.txt",
                "recorded_incomplete_section",
            ),
            ("cdp", "wireless/responses/campus-air/cdp.txt", "recorded_count_mismatch"),
            (
                "routes",
                "forwarding/responses/edge/routes.txt",
                "recorded_shape_unconfirmed",
            ),
            (
                "route_summary",
                "route-limits/responses/edge-01/route_summary.BLUE.txt",
                "recorded_scope_unconfirmed",
            ),
        ):
            raw = captured(path)
            with self.subTest(key=key):
                self.assertTrue(parse(IOS, key, raw))
                with self.assertRaisesRegex(ValueError, reason):
                    verify(key, raw)

    def test_archive_arp_values_need_a_reviewed_age_and_encapsulation(self):
        original = captured("demo/responses/floor-01/arp.txt")
        self.assertEqual(len(verify("arp", original)), 2)
        for old, new in ((b"  9  ", b"  garbage  "), (b"ARPA", b"unknown")):
            with self.subTest(field=old):
                damaged = original.replace(old, new)
                self.assertNotEqual(damaged, original)
                with self.assertRaises(ValueError):
                    verify("arp", damaged)

    def test_vlan_range_status_and_repeated_port_fail_despite_parsable_tokens(self):
        original = captured("demo/responses/floor-01/vlans.txt")
        self.assertEqual(len(verify("vlans", original)), 3)
        for old, new in (
            (b"20   Office", b"5555 Office"),
            (b"1    default", b"0    default"),
            (b"20   Office", b"010  Office"),
            (b"active", b"bogus "),
            (b"Gi1/0/2", b"Gi1/0/2, Gi1/0/2"),
            (b"Gi1/0/2", b"Gi1/0/2, gi1/0/2"),
        ):
            with self.subTest(change=new):
                damaged = original.replace(old, new)
                self.assertNotEqual(damaged, original)
                with self.assertRaises(ValueError):
                    verify("vlans", damaged)

    def test_route_labels_cannot_hide_in_the_legend(self):
        named = captured("routing/responses/edge/routes.BLUE.txt")
        heading, control = named.split(b"\n", 1)
        self.assertEqual(len(verify("routes", control)), 2)
        for foreign in (
            b"  VRF: RED",
            b"  vRf name : BLUE",
            b"   " + heading.lower(),
            b"  Irrelevant table fragment",
        ):
            with self.subTest(label=foreign), self.assertRaises(ValueError):
                verify(
                    "routes",
                    control.replace(b"\nGateway", b"\n" + foreign + b"\nGateway"),
                )

    def test_unrelated_subnet_group_and_repeated_prefix_are_withheld(self):
        control = captured("routing/responses/edge/routes.BLUE.txt").split(b"\n", 1)[1]
        self.assertEqual(len(verify("routes", control)), 2)
        duplicate = control + control.splitlines(keepends=True)[-1]
        # Deliberate corruption. The two documentation prefixes do not belong
        # to the major network on the injected heading, even though counts fit.
        unrelated = control.split(b"\nB*")[0] + (
            b"\n      172.16.0.0/24 is subnetted, 2 subnets\n"
            b"C        192.0.2.0 is directly connected, Ethernet0/0\n"
            b"C        198.51.100.0 is directly connected, Ethernet0/1\n"
        )
        for damaged in (duplicate, unrelated):
            with self.assertRaisesRegex(ValueError, "recorded_route_count_mismatch"):
                verify("routes", damaged)

    def test_alignment_cannot_bypass_lost_boundaries_or_wrong_input_rows(self):
        raw = captured("demo/responses/floor-01/vlans.txt")
        original = parse(IOS, "vlans", raw)
        self.assertEqual(
            recorded_ios.resolve(IOS, "vlans", ALIAS, raw, original), original
        )
        with self.assertRaises(ValueError):
            recorded_ios.resolve(IOS, "vlans", ALIAS, raw, original[:-1])
        for value in (
            raw.replace(b"Name ", b"Name"),
            raw.replace(b"Office ", b" Office"),
            raw.replace(b"Gi1/0/2", b" Gi1/0/2"),
        ):
            with self.assertRaises(ValueError):
                verify("vlans", value)

    def test_missing_body_and_rows_do_not_claim_a_table(self):
        for key, form in ROLES.items():
            for body, rows in ((b"", []), (None, None), (b"", [{}])):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    recorded_ios.validate(IOS, key, form, body, rows)


GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
GENIE_ROLE = {
    "ShowCdpNeighborsDetail": "cdp",
    "ShowIpRoute": "routes",
    "ShowInterfacesSwitchport": "switchports",
    "ShowInterfacesStatusErrDisabled": "disabled_ports",
}
GENIE_FILES = {
    "ShowCdpNeighborsDetail": (
        ("device_output_11_output.txt", "b944102e9dcbb5bd9fe40735ca4ab4dcbb10643a"),
        ("device_output_12_output.txt", "d8826d2822b2d04437209c589e7fbe56a6ba106f"),
        ("device_output_1_output.txt", "0e43098310827bfccc75eda81e2d020c769f4738"),
        ("device_output_2_output.txt", "f68a3028ba11850f5c34b512a822d32ea97287d3"),
        ("device_output_3_output.txt", "9af06715caf5c65224a5cec66db4c3ab19b2b9a6"),
        ("device_output_5_output.txt", "6126378c95c65fbe4ebe5b991f443c9b3f21da5a"),
        ("device_output_6_output.txt", "4ea5995b9705044225fffbf7213a377ad459218e"),
        ("device_output_7_output.txt", "ec7ac39ce79141941b5bb79a5810a2cbb70f4c95"),
        ("device_output_8_output.txt", "6d8bf70aa547351b62aec621074b6fb1a510078c"),
        ("device_output_9_output.txt", "cd87f8bc465b0cc1346bd308ce583c26b1cc8e34"),
    ),
    "ShowIpRoute": (
        (".golden_output10_output.txt", "70124bf1ef1e8e2bb48351aa18ab9b4df145d6f6"),
        ("golden_output11_output.txt", "11babe90a22f71079e4a6ef457888dd71e78995d"),
        ("golden_output12_output.txt", "210f4eaa6fd3070390bde6b74f10130d5af57cd8"),
        ("golden_output13_output.txt", "e7562fa6adf46319211dea361247e2021539c17c"),
        ("golden_output1_output.txt", "512d220138f98bfafda79ed0a6ae127274f5d514"),
        ("golden_output4_output.txt", "f78fdee59a89667da922e81721360e9a480067be"),
        ("golden_output6_output.txt", "95035c1122749a7cfaf35cbc709afa028ad1948a"),
        ("golden_output7_output.txt", "c85a43d1db88ef75b3ccf1d325941b0a179f2689"),
        ("golden_output8_output.txt", "56c85b4d6c66107dafd677c13b6d8e059f14b55f"),
    ),
    "ShowInterfacesSwitchport": (
        ("golden_output6_output.txt", "95308f0dda39e22a7c68b38aa9d11fdee032d431"),
        ("golden_output_2_output.txt", "75c685fda47feed04abf001467993cc8287e8b01"),
        ("golden_output_4_output.txt", "eafcd5c09826e84ec21aae321a7b22cd0bd87e2e"),
        ("golden_output_5_output.txt", "a7844b6580d6eacfa2ce424fda9289437f77a388"),
        ("golden_output_output.txt", "919509809c85cecbfb37fce05316e4c0b5695a19"),
    ),
    "ShowInterfacesStatusErrDisabled": (
        ("golden_output_1_output.txt", "a26803d473cabf6076290c55c2f101b457898e75"),
        ("golden_output_output.txt", "f8b3ba6830ebf70322bc819637f69bbe9f7472aa"),
    ),
}


def check_other_roles(key, raw):
    for other in ROLES.keys() - {key}:
        try:
            verify(other, raw)
        except ValueError:
            continue
        raise AssertionError((key, other))


def check_vlan_excerpt(genie):
    def pinned(name, digest):
        path = genie / "ShowVlan/cli/equal" / name
        assert path.is_file() and not path.is_symlink() and path.stat().st_size <= 65536
        raw = path.read_bytes()
        blob = b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
        assert hashlib.sha1(blob, usedforsecurity=False).hexdigest() == digest
        return raw

    original = pinned(
        "golden_output_vlan_4_output.txt", "7ce69039e7c1cbdde1c31166daf0d6b0a8444972"
    )
    source = pinned(
        "golden_output_vlan_4_expected.py", "238a0c0645b55d7d3c2d7dea083c5b9468f7d368"
    )
    (item,) = ast.parse(source).body
    assert isinstance(item, ast.Assign)
    expected = ast.literal_eval(item.value)["vlans"]
    # The complete ShowVlan file contains additional tables. Test only the
    # first table as a separate reference for cells and wrapped ports.
    excerpt = b"".join(original.splitlines(keepends=True)[1:8])
    assert (
        hashlib.sha256(excerpt).hexdigest()
        == "9738c47113b185f5c61c2910828ac2b732dca905a1997cad66f30c14cbd81627"
    )
    with unittest.TestCase().assertRaises(ValueError):
        verify("vlans", original)
    native = parse(IOS, "vlans", excerpt)
    corrected = verify("vlans", excerpt)
    assert len(corrected) == len(expected) == 4 and all(
        r != v for r, v in zip(native, corrected, strict=True)
    )
    with unittest.TestCase().assertRaises(ValueError):
        recorded_ios.validate(IOS, "vlans", ALIAS, excerpt, native)
    for row in corrected:
        ref = expected[row["vlan_id"]]
        assert row["vlan_name"] == ref["name"] and row["status"] == ref["state"]
        # This public expected file spells out the Gi prefix. Retain the
        # displayed short spelling in the actual archive result.
        assert [
            "GigabitEthernet" + p[2:] for p in row["interfaces"] if p.startswith("Gi")
        ] == ref.get("interfaces", [])
        assert len(row["interfaces"]) == len(ref.get("interfaces", []))
    check_other_roles("vlans", excerpt)
    print(
        "Independent VLAN excerpt matched all four multiword names, statuses and port lists."
    )


def check_public(ntc, genie):
    from tests.test_profiles import COMMIT, _objects

    totals = Counter()
    passed = Counter()
    for (profile, key), path, raw, _ in _objects(ntc):
        if profile != IOS or key not in ROLES:
            continue
        # Verify the original selection first, even for a form that will be held.
        assert parse(IOS, key, raw)
        check_other_roles(key, raw)
        totals["ntc"] += 1
        try:
            tested = verify(key, raw)
        except ValueError:
            continue
        passed["ntc", key] += 1
        totals["rows"] += len(tested)
    assert totals["ntc"] == 27
    assert {k[1]: n for k, n in passed.items()} == {
        "arp": 1,
        "disabled_ports": 1,
        "interface_detail": 3,
        "route_summary": 2,
        "switchports": 8,
    }
    print("NTC", COMMIT, "15 complete inputs accepted of 27,", totals["rows"], "rows.")
    for folder, pairs in GENIE_FILES.items():
        key = GENIE_ROLE[folder]
        for name, expected in pairs:
            path = genie / folder / "cli/equal" / name
            assert (
                path.is_file()
                and not path.is_symlink()
                and path.stat().st_size <= 65536
            )
            raw = path.read_bytes()
            git_data = b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
            assert hashlib.sha1(git_data, usedforsecurity=False).hexdigest() == expected
            totals["genie"] += 1
            check_other_roles(key, raw)
            if folder == "ShowIpRoute" and name == "golden_output4_output.txt":
                # Separate test of the body after the known public command echo.
                # Never remove a line to make a failed archive frame succeed.
                first, echo, *following = raw.splitlines(keepends=True)
                assert not first.strip() and echo.strip().endswith(
                    COMMANDS[IOS][key].encode()
                )
                body = b"".join(following)
                assert len(verify(key, body)) == 17
                check_other_roles(key, body)
                totals["excerpt"] += 1
            try:
                role = verify(key, raw)
            except ValueError:
                continue
            passed["genie", key] += 1
            totals["genie_rows"] += len(role)
    assert totals["genie"] == 26 and totals["excerpt"] == 1
    assert {k[1]: n for k, n in passed.items() if k[0] == "genie"} == {
        "cdp": 7,
        "switchports": 1,
    }
    assert totals["genie_rows"] == 16
    print(
        "Genie",
        GENIE,
        "8 complete inputs accepted of 26, 16 rows. One separate 17-row route excerpt.",
    )
    check_vlan_excerpt(genie)
    print(
        (totals["genie"] + totals["ntc"] + totals["excerpt"] + 1) * (len(ROLES) - 1),
        "other dataset selections refused.",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ntc", type=Path, required=True)
    parser.add_argument("--genie", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Run with assertions enabled.")
    with patch("socket.socket", side_effect=AssertionError("offline")):
        check_public(args.ntc, args.genie)
