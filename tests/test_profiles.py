"""Profile contract and optional qualification with pinned public fixtures.

See docs/profiles.md. The corpus runner reads existing Git objects only and the
optional SSH harness binds exclusively to loopback using ephemeral keys.
"""

import argparse
import io
import re
import subprocess
import tempfile
import unittest
from importlib.resources import files
from pathlib import Path
from unittest.mock import patch

import textfsm

from relaymap.catalog import (
    CATALOG,
    COMMANDS,
    DEFAULT_DATASETS,
    all_templates,
    parse,
    template_files,
)
from relaymap.engine import SSH, Network, run, verify
from relaymap.inventory import Device, inventory
from relaymap.profiles import EXTENDED, SIGNATURES
from tests.test_catalog import _REFUSALS, COMMIT
from tests.test_transport import PROMPT, LocalShell
from tests.test_vendor_api import (
    PASSWORD,
    USER,
    encoded,
    eos_reply,
    loopback,
    make_cert,
    nx_reply,
    target,
)

ROOT = Path(__file__).resolve().parents[1]
REFUSED = {
    **_REFUSALS,
    # A header without a confirmed IP layout or a standalone VRF title
    # cannot establish the contents of a complete table.
    "cisco_ios_show_ip_interface2.raw":"interface_layout_unconfirmed",
    "cisco_ios_show_ip_interface4.raw":"interface_layout_unconfirmed",
    "cisco_ios_show_ip_interface8.raw":"interface_layout_unconfirmed",
    "cisco_ios_show_ip_vrf_interfaces_empty.raw":"unrecognized_output",
    # Disabled CEF, inconsistent advertised totals, noncanonical prefixes
    # and two empty trailing slot sections all withhold the entire table.
    "show_ip_cef_disabled.raw": "command_rejected",
    "show_ip_cef_detail_c2800_v1.raw":"incomplete_output",
    "show_ip_cef_detail_c2800_v2.raw":"incomplete_output",
    "show_ip_cef_detail_c2900_v1.raw":"incomplete_output",
    "show_ip_cef_detail_c3750.raw":"incomplete_output",
    "show_ip_cef_detail_c3850_v1.raw":"incomplete_output",
    "cisco_nxos_show_forwarding_ipv4_route.raw":"invalid_value",
    "cisco_nxos_show_forwarding_adjacency_3.raw":"incomplete_output",
    # Detailed single-prefix views and concatenated scopes cannot stand
    # in for the single reviewed XR table. Two include native refusal lines.
    "cisco_xr_show_ip_route_qaud_zero.raw": "unrecognized_output",
    "cisco_xr_show_ip_route_vrf.raw": "command_rejected",
    "cisco_xr_show_ip_route_vrf_all.raw": "command_rejected",
    "cisco_wlc_ssh_show_ap_summary_2500.raw":"ambiguous_ap_columns",
    "cisco_wlc_ssh_show_ap_summary_C9800.raw":"unsupported_controller_format",
    "alcatel_aos_show_mac-address-table_R6.raw":"incomplete_output",
    "cisco_ios_show_power_inline_6807-XL.raw": "feature_unavailable",
    "cisco_ios_show_power_inline_6880-X.raw": "unrecognized_output",
    "arista_eos_show_port-channel_summary_none.raw": "unrecognized_output",
    "huawei_vrp_display_eth-trunk2.raw": "unrecognized_output",
    "cisco_nxos_show_port-channel_summary.raw": "incomplete_output",
    "huawei_vrp_display_vlan.raw": "incomplete_output",
    "huawei_vrp_display_ip_routing-table_verbose_ipv41.raw": "incomplete_output",
    "cisco_asa_show_route.raw": "invalid_value",
    "paloalto_panos_show_arp_all.raw": "incomplete_output",
    "paloalto_panos_show_routing_route.raw": "incomplete_output",
    "show_mac-address-table.raw": "incomplete_output",
}
# Zero-based, exclusive upper bounds. Each is a separate contiguous excerpt,
# compared only with the first expected row. Never replace the full-input checks.
EXCERPTS = {
    "arista_eos_show_mac_address-table.raw": (0, 6),
    "show_mac-address-table.raw": (3, 6),
    "paloalto_panos_show_arp_all.raw": (7, 10),
    "paloalto_panos_show_routing_route.raw": (0, 8),
}
# Unmodified public fixtures, one-based source line, VLAN ID, and literal
# continuation of the two observed columns. The original YAML stops at each
# first line. Keep the direct upstream check and independently verify suffixes.
CONTINUATIONS = {
    "cisco_s300_show_vlan_1.raw": [
        (4, "1", "", "gi1,gi4,Po1-8"), (7, "223", "", "gi1-4"),
        (9, "402", "me1", ""), (12, "3131", "me2", "gi1-4"), (15, "3133", "me3", ""),
    ],
    "cisco_s300_show_vlan_2.raw": [
        (6, "1", "", "fa17-18,fa20"), (9, "402", "me1", ""),
        (12, "3131", "me2", "gi1-4"), (15, "3133", "me3", ""),
    ],
}


def complete_s300(name, raw, expected):
    """Test-only comparator for the two pinned S300 outputs, never a live parser."""
    check = unittest.TestCase()
    library = files("ntc_templates") / "templates"
    resource, = template_files("cisco_s300", "vlans")
    rule = textfsm.TextFSM(io.StringIO((library / resource).read_text(encoding="utf-8")))
    text = raw.decode("ascii")
    observed = [{k.lower(): v for k, v in row.items()} for row in rule.ParseTextToDicts(text)]
    check.assertEqual(observed, expected, name)
    lines = text.splitlines()
    full = [row.copy() for row in expected]
    check.assertEqual([i for i, line in enumerate(lines, 1) if line.startswith("     ")],
                      [i for i, *_ in CONTINUATIONS[name]])
    for line, ident, suffix, ports in CONTINUATIONS[name]:
        check.assertEqual(lines[line-2].split()[0], ident)
        check.assertEqual(lines[line-1], ("     " + suffix.ljust(18) + ports).rstrip())
        record, = [r for r in full if r["vlan_id"] == ident]
        if suffix:
            check.assertEqual(len(record["vlan_name"]), 17)
            record["vlan_name"] += suffix
        if ports:
            check.assertTrue(record["interfaces"].endswith(","))
            record["interfaces"] += ports
    return full


class Profiles(unittest.TestCase):
    def test_default_scope_and_no_catalog_collisions(self):
        self.assertEqual(len(COMMANDS), 22)
        self.assertEqual(sum(map(len, COMMANDS.values())), 245)
        self.assertEqual(len(all_templates()), 250)
        for p, choices in COMMANDS.items():
            with self.subTest(platform=p):
                self.assertEqual(len(choices), len(set(choices.values())))
                self.assertEqual(set(EXTENDED[p]), set(SIGNATURES[p]))
                self.assertFalse(set(EXTENDED[p]) & set(CATALOG.get(p, {})))
                device = inventory({"devices": [{"name": "example", "platform": p, "host": "192.0.2.1"}]})[0]
                self.assertEqual(device.datasets, DEFAULT_DATASETS[p])
                if p in CATALOG:
                    self.assertEqual(device.commands, CATALOG[p])
                if p=="mikrotik_routeros":
                    self.assertEqual(len(choices),15)
                    for c in choices.values():
                        self.assertRegex(c,r"^/(?:interface|system|ip|ipv6|routing)(?: [a-z-]+){0,2} print(?: detail| terse without-paging| without-paging)?$")
                else:
                    self.assertTrue(all(c.startswith(("show ", "display ", "get ")) for c in choices.values()))

    def test_every_added_command_has_an_explicit_reference(self):
        text = (ROOT / "docs/profiles.md").read_text("utf-8")
        sections = re.split(r"^## " + chr(96) + r"(\w+)" + chr(96) + "$", text, flags=re.MULTILINE)
        documented = {}
        for name, section in zip(sections[1::2], sections[2::2], strict=True):
            documented[name] = {}
            for line in section.splitlines():
                if not line.startswith("| " + chr(96)):
                    continue
                key, cmd, url = [s.strip(" " + chr(96)) for s in line.strip("|").split("|")]
                if name=="mikrotik_routeros":
                    self.assertRegex(url,r"\(https://manual\.mikrotik\.com/docs/cli-reference/[a-z0-9/-]+/\)")
                    self.assertIn("https://github.com/networktocode/ntc-templates/blob/"+COMMIT+"/ntc_templates/templates/index#L",url)
                else:
                    self.assertRegex(url, r"\(https://(?:www\.(?:cisco|juniper|arista)\.(?:com|net)|matrix\.ipfabric\.io)/")
                self.assertNotIn(key, documented[name])
                documented[name][key] = cmd
        self.assertEqual(documented, EXTENDED)

    def test_every_rule_has_real_header_fields_and_nonempty_input_gate(self):
        lib = files("ntc_templates") / "templates"
        for platform, entries in EXTENDED.items():
            for key in entries:
                with self.subTest(platform=platform, dataset=key):
                    names = template_files(platform, key)
                    declared = set()
                    for name in names:
                        self.assertRegex(name, r"^[a-z0-9_-]+\.textfsm$")
                        rule = textfsm.TextFSM(io.StringIO((lib / name).read_text("utf-8")))
                        declared.update(col.lower() for col in rule.header)
                    required = SIGNATURES[platform][key][1].split()
                    self.assertTrue(set(required) <= declared)
                    with self.assertRaisesRegex(ValueError, "^empty_output$"):
                        parse(platform, key, b"")
                    with self.assertRaisesRegex(ValueError, "^unrecognized_output$"):
                        parse(platform, key, b"no structured table")
                    with self.assertRaisesRegex(ValueError, "^command_rejected$"):
                        parse(platform, key, b"% Invalid input detected")
                    with self.assertRaisesRegex(ValueError, "^pager$"):
                        parse(platform, key, b"--More--")


def _objects(repo):
    def git(*args, data=None):
        return subprocess.check_output(["git", "--no-lazy-fetch", "-C", str(repo), *args], input=data)

    mapping = {}
    for platform, commands in COMMANDS.items():
        for key in commands:
            primary = template_files(platform, key)[0]
            stem = primary.removeprefix(platform + "_").removesuffix(".textfsm")
            mapping[f"tests/{platform}/{stem}"] = platform, key
    paths = git("ls-tree", "-r", "--name-only", COMMIT, "--", *mapping).decode().splitlines()
    raw = [p for p in paths if p.endswith(".raw")]
    requested = [*("ntc_templates/templates/" + name for name in all_templates()),
                 *raw, *(p[:-4] + ".yml" for p in raw)]
    batch = "".join(f"{COMMIT}:{p}\n" for p in requested).encode()
    stream = io.BytesIO(git("cat-file", "--batch", data=batch))
    blobs = {}
    checks = unittest.TestCase()
    for path in requested:
        _, kind, length = stream.readline().split()
        checks.assertEqual(kind, b"blob", path)
        blobs[path] = stream.read(int(length))
        checks.assertEqual(stream.read(1), b"\n")
    lib = files("ntc_templates") / "templates"
    for name in all_templates():
        checks.assertEqual((lib / name).read_bytes(), blobs["ntc_templates/templates/" + name], name)
    for path in raw:
        yield mapping[path.rsplit("/", 1)[0]], path, blobs[path], blobs[path[:-4] + ".yml"]


def verify_all(repo, wire=False):
    import yaml

    checks = unittest.TestCase()
    accepted = refused = crossed = excerpts = 0
    restored = 0
    wrapped = set()
    selected = {}
    rejections = set()
    for pair, path, raw, expected_yaml in _objects(repo):
        platform, key = pair
        name = path.rsplit("/", 1)[1]
        expected = yaml.safe_load(expected_yaml)["parsed_sample"]
        for other in COMMANDS[platform]:
            if key == other:
                continue
            with checks.assertRaises(ValueError, msg=f"{path} accepted as {other}"):
                parse(platform, other, raw)
            crossed += 1
        if name in REFUSED:
            with checks.assertRaisesRegex(ValueError, f"^{REFUSED[name]}$", msg=path):
                parse(platform, key, raw)
            rejected = name in rejections
            checks.assertFalse(rejected, "ambiguous refusal fixture name")
            rejections.add(name)
            refused += 1
            lines = raw.splitlines()
            if name == "cisco_nxos_show_ip_arp.raw":
                start = next(i for i, line in enumerate(lines) if line.startswith(b"Address "))
                stop = start + 2
            elif name in EXCERPTS:
                start, stop = EXCERPTS[name]
            else:
                continue
            raw, expected = b"\n".join(lines[start:stop]), expected[:1]
            excerpts += 1
        elif name=="mikrotik_routeros_interface_print_detail_01.raw":
            from tests.verify_routeros import numbered_interface
            checks.assertEqual(pair,("mikrotik_routeros","interfaces"))
            expected=numbered_interface(raw,expected)
            restored+=1
        elif name in CONTINUATIONS:
            checks.assertEqual(pair, ("cisco_s300", "vlans"))
            expected = complete_s300(name, raw, expected)
            wrapped.add(name)
        else:
            accepted += 1
        checks.assertEqual(parse(platform, key, raw), expected, path)
        selected.setdefault(pair, (raw, expected))
    checks.assertEqual(rejections, set(REFUSED))
    checks.assertEqual(wrapped, set(CONTINUATIONS))
    checks.assertEqual((accepted, len(wrapped), restored, refused, excerpts, crossed, len(selected)), (594, 2, 1, 39, 5, 11304, 245))
    print(f"{accepted} full YAML matches, {len(wrapped)} full wrapped tables with verified suffixes, "
          f"{restored} independently restored interface case, {refused} expected refusals, {excerpts} separate excerpt checks.")
    print(f"{crossed} wrong dataset selections refused. {len(selected)} combinations. {len(all_templates())} templates.")
    if wire:
        verify_transport(selected)
        verify_https(selected)


def verify_https(selected):
    checks = unittest.TestCase()
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        server, ca = make_cert(base)
        for platform, transport in (("cisco_nxos", "nxapi"), ("arista_eos", "eapi")):
            commands = COMMANDS[platform]
            replies = {cmd: selected[platform, key][0].decode("utf-8") for key, cmd in commands.items()}

            def respond(packet, protocol=transport, data=replies):
                if protocol == "nxapi":
                    cmd = packet["ins_api"]["input"]
                    return 200, "text/json", encoded(nx_reply(data[cmd], cmd))
                cmd, = packet["params"]["cmds"]
                return 200, "application/json", encoded(eos_reply(data[cmd], packet["id"]))

            with loopback(server, respond) as (port, requests):
                device = target(port, platform, transport, tuple(commands))
                snap = run([device], Network(USER, PASSWORD, None, 6, ca_file=ca), base / platform)
            checks.assertEqual(len(requests), len(commands))
            checks.assertTrue(all(r[1] for r in requests))
            checks.assertEqual(verify(base / platform), snap)
            for row in snap["devices"][0]["results"]:
                checks.assertEqual(row["status"], "ok", f"{platform} {row['dataset']} {row['error']}")
                checks.assertEqual(row["rows"], selected[platform, row["dataset"]][1])
            print(f"{transport}: {len(commands)} commands over simulated HTTPS with matching rows.", flush=True)


def verify_transport(selected):
    checks = unittest.TestCase()
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        for platform, commands in COMMANDS.items():
            replies = {cmd: selected[platform, key][0] for key, cmd in commands.items()}
            prompt = {"cisco_wlc_ssh": b"(Cisco Controller) > ", "aruba_os": b"(host) [mynode] # ",
                      "mikrotik_routeros": b"[operator@simulation] > ",
                      "extreme_exos": b"* laboratory.1 > "}.get(platform, PROMPT)
            if platform == "extreme_exos":
                def numbered(raw, number):
                    def send(channel):
                        channel.sendall(raw + b"\r\n* laboratory.%d > " % number)
                    return send
                replies = {cmd: numbered(raw, number) for number, (cmd, raw) in enumerate(replies.items(), 2)}
            with patch("tests.test_transport.PROMPT", prompt), LocalShell(replies) as server:
                server.write_pins(base / "pins")
                device = Device("synthetic", "127.0.0.1", platform, tuple(commands), server.port)
                source = SSH(server.username, server.password, base / "pins", 8)
                snap = run([device], source, base / platform)
                record = snap["devices"][0]
                # A session failure can prevent the final command from being
                # sent. Keep structured diagnostics after temp cleanup.
                diagnostics = [(r["dataset"], r["delivery"], r["error"], r["elapsed_ms"])
                               for r in record["results"]]
                checks.assertEqual(server.auth_attempts, ["password"], f"{platform} {diagnostics}")
                checks.assertEqual(server.commands, list(replies), f"{platform} {diagnostics}")
            checks.assertEqual(snap, verify(base / platform))
            rows = 0
            for result in snap["devices"][0]["results"]:
                key = result["dataset"]
                checks.assertEqual(result["status"], "ok", f"{platform} {key} {result['error']}")
                checks.assertEqual(result["rows"], selected[platform, key][1], f"{platform} {key}")
                rows += len(result["rows"])
            print(f"{platform}: {len(commands)} commands, {rows} matching rows over loopback SSH.", flush=True)


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("repository", type=Path)
    args.add_argument("--wire", action="store_true")
    opts = args.parse_args()
    verify_all(opts.repository, opts.wire)
