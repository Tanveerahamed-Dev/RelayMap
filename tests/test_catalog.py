"""Parser checks. Use python -m tests.test_catalog <NTC clone> for the corpus check.

Short test excerpts adapted from networktocode/ntc-templates at COMMIT below.
The selected transcripts have been shortened, with example addresses and names.
See third_party/ntc-templates/{NOTICE,LICENSE} and docs/catalog.md for sources.
"""

import io
import os
import re
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from relaymap.catalog import _TEMPLATE, CATALOG, _template, parse

COMMIT = "e60dae39a28d148253e751176bd3ff15e35bfd56"
IOS = b"""Cisco IOS XE Software, Version 16.09.03
Cisco IOS Software [Fuji], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 16.9.3, RELEASE SOFTWARE (fc2)
floor01 uptime is 2 days, 9 hours, 55 minutes
"""
NX = b"""Cisco Nexus Operating System (NX-OS) Software
  NXOS: version 6.1(2)I3(1)
  cisco Nexus9000 C9396PX Chassis
  Device name: core01
"""
EOS = b"""Arista vEOS
Software image version: 4.14.7M
Uptime:                 1 hour and 5 minutes
Total memory:           2028860 kB
Free memory:            301240 kB
"""
JUNOS = b"Hostname: lab\nModel: mx240\nJunos: 13.3R1.4\n"
JUNOS_LLDP = b"""Local Interface    Parent Interface    Chassis Id          Port info          System Name
ge-0/0/1           -                   02:00:00:00:00:01   ge-0/0/1           vmx2
"""
EOS_LLDP = b"""Interface Ethernet1 detected 1 LLDP neighbors:

  Neighbor 0200.0000.0001/"Ethernet1", age 12 seconds
  - Chassis ID type: MAC address (4)
    Chassis ID     : 0200.0000.0001
  - Port ID type: Interface name (5)
    Port ID     : "Ethernet1"
  - System Name: "spine2.example"
  - Management Address Subtype: Ethernet
    Management Address        : 0200.0000.0001
"""
NX_ARP = b"""Address         Age       MAC Address     Interface
192.0.2.2       00:00:57  0200.0000.0002  Ethernet1/41
"""
EOS_MAC = b"""Vlan    mac Address       Type        Ports      Moves   Last Move
----    -----------       ----        -----      -----   ---------
   3    0200.0000.0003    STATIC      Et7
"""


class CatalogTests(unittest.TestCase):
    def test_every_command_has_a_source_in_the_catalog(self):
        doc = (Path(__file__).resolve().parents[1] / "docs" / "catalog.md").read_text(encoding="utf-8")
        refs = set(re.findall(r"^\[([\w-]+)\]: https://", doc, re.MULTILINE))
        documented = {}
        for line in doc.splitlines():
            if line.startswith("| Dataset |"):
                platforms = re.findall(r"`(\w+)`", line)
                documented.update({platform: {} for platform in platforms})
            elif line.startswith("| ") and "`show " in line:
                dataset, left, right, source = [c.strip() for c in line.strip("|").split("|")]
                links = re.findall(r"\]\[([\w-]+)\]", source)
                self.assertTrue(links and set(links) <= refs, line)
                for platform, command in zip(platforms, (left, right), strict=True):
                    if command.startswith("`"):
                        documented[platform][dataset] = command.strip("`")
        self.assertEqual(documented, CATALOG)

    def test_profiles_resolve_to_packaged_templates(self):
        self.assertEqual(sum(map(len, CATALOG.values())), 38)
        with patch.dict(os.environ, NTC_TEMPLATES_DIR="not-a-search-path"):
            for platform, commands in CATALOG.items():
                for dataset, command in commands.items():
                    with self.subTest(platform=platform, dataset=dataset):
                        self.assertRegex(command, r"^show [a-z -]+$")
                        self.assertIn("Value ", _template(platform, dataset))
                        with self.assertRaisesRegex(ValueError, "^(unrecognized|incomplete)_output$"):
                            parse(platform, dataset, b"no structure")

    def test_version_keys_and_cross_platform_rejection(self):
        cases = {
            "cisco_ios": (IOS, "version", "16.9.3"),
            "cisco_nxos": (NX, "os", "6.1(2)I3(1)"),
            "arista_eos": (EOS, "image", "4.14.7M"),
            "juniper_junos": (JUNOS, "junos_version", "13.3R1.4"),
        }
        for platform, (data, key, expected) in cases.items():
            rows = parse(platform, "version", data.replace(b"\n", b"\r\r\n"))
            self.assertEqual(rows[0][key], expected)
            for other in cases:
                if platform != other:
                    with self.assertRaises(ValueError):
                        parse(other, "version", data)
            with self.assertRaises(ValueError):
                parse(platform, "version", data * 2)

    def test_conflicting_or_unavailable_evidence(self):
        for platform, dataset, body, code in [
            ("unknown", "version", NX, "unsupported_platform"),
            ("juniper_junos", "routes", JUNOS, "unsupported_dataset"),
            ("cisco_ios", "version", b" \n", "empty_output"),
            ("cisco_ios", "version", IOS + b"\xff", "invalid_encoding"),
            ("cisco_ios", "version", IOS + b"--More--", "pager"),
            ("cisco_ios", "version", IOS + b"% Invalid input detected", "command_rejected"),
            ("cisco_ios", "version", IOS + b"\x00", "unsupported_control"),
            ("cisco_ios", "version", IOS + b"x" * 4097, "line_too_long"),
            ("cisco_ios", "version", IOS + NX, "ambiguous_output"),
        ]:
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, f"^{code}$"):
                parse(platform, dataset, body)

    def test_arp_counter_and_addresses(self):
        self.assertEqual(parse("cisco_nxos", "arp", NX_ARP)[0]["ip_address"], "192.0.2.2")
        with self.assertRaisesRegex(ValueError, "^incomplete_output$"):
            parse("cisco_nxos", "arp", b"Total number of entries: 22\n" + NX_ARP)
        with self.assertRaisesRegex(ValueError, "^invalid_value$"):
            parse("cisco_nxos", "arp", NX_ARP.replace(b"192.", b"999."))

    def test_mac_is_hex(self):
        self.assertEqual(parse("arista_eos", "mac", EOS_MAC)[0]["destination_port"], ["Et7"])
        with self.assertRaisesRegex(ValueError, "^invalid_value$"):
            parse("arista_eos", "mac", EOS_MAC.replace(b"0200", b"jenn"))

    def test_lldp_preserves_protocol_specific_fields(self):
        eos = parse("arista_eos", "lldp", EOS_LLDP)[0]
        self.assertEqual(eos["mgmt_address"], "0200.0000.0001")
        with self.assertRaisesRegex(ValueError, "^incomplete_output$"):
            parse("arista_eos", "lldp", EOS_LLDP.replace(b"1 LLDP", b"2 LLDP"))
        junos = parse("juniper_junos", "lldp", JUNOS_LLDP)[0]
        self.assertNotIn("mgmt_address", junos)
        self.assertEqual(junos["local_interface"], "ge-0/0/1")
        with self.assertRaisesRegex(ValueError, "^ambiguous_output$"):
            parse("juniper_junos", "lldp", JUNOS_LLDP.replace(b"vmx2", b"two names"))

    def test_concurrent_records_do_not_leak(self):
        def read(n):
            data = JUNOS.replace(b"lab", str(n).encode())
            return parse("juniper_junos", "version", data)[0]["hostname"]

        with ThreadPoolExecutor(4) as pool:
            self.assertEqual(list(pool.map(read, range(30))), list(map(str, range(30))))


# These upstream samples are intentionally refused. See docs/catalog.md.
_REFUSALS = {
    "cisco_ios_show_mac-address-table13.raw": "incomplete_output",
    "cisco_nxos_show_ip_interface_brief_vrf_all_01.raw": "incomplete_output",
    "cisco_nxos_show_ip_arp.raw": "incomplete_output",
    "cisco_nxos_show_ip_route_vrf2.raw": "incomplete_output",
    "cisco_nxos_show_ip_route_vrf4.raw": "invalid_value",
    "arista_eos_show_mac_address-table.raw": "invalid_value",
    "juniper_junos_show_version_ex.raw": "ambiguous_output",
    "juniper_junos_show_version_srx_cluster.raw": "ambiguous_output",
    "juniper_junos_show_version_vmhost.raw": "incomplete_output",
    "juniper_junos_show_interfaces_irb.raw": "invalid_value",
}


def verify_corpus(repo):
    """Compare the installed templates and parser output to pinned upstream Git blobs."""
    import yaml  # Optional test dependency. No YAML input in the application.

    def git(*command, data=None):
        return subprocess.check_output(
            ["git", "--no-lazy-fetch", "-C", str(repo), *command], input=data,
        )

    keys = {}
    for platform, commands in CATALOG.items():
        for dataset, command in commands.items():
            stem = _TEMPLATE.get((platform, dataset), command.replace(" ", "_"))
            keys[f"tests/{platform}/{stem}"] = (platform, dataset)
    tree = git("ls-tree", "-r", "--name-only", COMMIT, "--", *keys).decode().splitlines()
    samples = [path for path in tree if path.endswith(".raw")]
    template_paths = {
        f"ntc_templates/templates/{key.split('/')[1]}_{key.split('/')[2]}.textfsm": pair
        for key, pair in keys.items()
    }
    requested = [*template_paths, *samples, *(p[:-4] + ".yml" for p in samples)]
    batch = "".join(f"{COMMIT}:{p}\n" for p in requested).encode()
    stream = io.BytesIO(git("cat-file", "--batch", data=batch))
    blobs = {}
    test = unittest.TestCase()
    for path in requested:
        _, typ, length = stream.readline().split()
        test.assertEqual(typ, b"blob", path)
        blobs[path] = stream.read(int(length))
        test.assertEqual(stream.read(1), b"\n")
    for path, pair in template_paths.items():
        test.assertEqual(blobs[path].decode(), _template(*pair), path)
    accepted, refused, crossed, covered = 0, 0, 0, set()
    for path in samples:
        folder, name = path.rsplit("/", 1)
        pair = keys[folder]
        body = blobs[path]
        expected = yaml.safe_load(blobs[path[:-4] + ".yml"])["parsed_sample"]
        for other in CATALOG[pair[0]]:
            if other != pair[1]:
                with test.assertRaises(ValueError, msg=f"{path} accepted as {other}"):
                    parse(pair[0], other, body)
                crossed += 1
        if name in _REFUSALS:
            with test.assertRaisesRegex(ValueError, f"^{_REFUSALS[name]}$", msg=path):
                parse(*pair, body)
            refused += 1
            # The only full examples in these two folders contain contradictions.
            # Test a separate header and first record excerpt against row one.
            if name == "cisco_nxos_show_ip_arp.raw":
                lines = body.splitlines()
                start = next(i for i, line in enumerate(lines) if line.startswith(b"Address "))
                excerpt = b"\n".join(lines[start:start + 2])
            elif name == "arista_eos_show_mac_address-table.raw":
                excerpt = b"\n".join(body.splitlines()[:6])
            else:
                continue
            test.assertEqual(parse(*pair, excerpt), expected[:1], path)
        else:
            test.assertEqual(parse(*pair, body), expected, path)
            accepted += 1
        covered.add(pair)
    test.assertEqual((accepted, refused, len(covered)), (118, 10, 38))
    print(f"{accepted} full YAML matches, {refused} expected refusals, 2 additional excerpt checks.")
    print(f"{crossed} wrong dataset selections refused.")
    print(f"{len(covered)} platform/dataset pairs covered. All templates match {COMMIT}.")


if __name__ == "__main__":
    if len(sys.argv) == 2 and Path(sys.argv[1]).is_dir():
        verify_corpus(Path(sys.argv[1]))
    else:
        unittest.main()
