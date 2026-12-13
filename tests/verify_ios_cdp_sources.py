"""Reproduce the IOS CDP comparison using two independent public repositories.

Read only the specified fixture directories. Git object ids identify exact blobs.
No device I/O, external imports from either repository, or Git commands.
See docs/discovery.md for pinned commits and directory paths.
"""

import argparse
import ast
import hashlib
from pathlib import Path
from unittest.mock import patch

import yaml

from relaymap import ios_cdp
from relaymap.catalog import parse
from relaymap.discovery import Eligibility
from relaymap.inventory import inventory
from relaymap.topology import links

NTC = "e60dae39a28d148253e751176bd3ff15e35bfd56"
GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
NTC_FILES = (
    (
        "cisco_ios_show_cdp_neighbors_detail.raw",
        "cisco_ios_show_cdp_neighbors_detail.yml",
        "999ab0245d07d8ef51176ff51b934e876fafccab",
        "6157e3b909ef82ada9b1a8ffad834a8d4c2216c3",
    ),
    (
        "cisco_ios_show_cdp_neighbors_detail2.raw",
        "cisco_ios_show_cdp_neighbors_detail2.yml",
        "20e1024af89f2b61dc3746d3d084e60236b8201b",
        "9414b680f1ab0d30b842b0a63df9f90f6ecdd66d",
    ),
)
GENIE_FILES = (
    (
        "device_output_11_output.txt",
        "device_output_11_expected.py",
        "b944102e9dcbb5bd9fe40735ca4ab4dcbb10643a",
        "0668c54a22fc17c30e1d4edc2efba3be0bfc28d0",
    ),
    (
        "device_output_12_output.txt",
        "device_output_12_expected.py",
        "d8826d2822b2d04437209c589e7fbe56a6ba106f",
        "55c6d0d1d6542f2c28cba3545b1280fe97ed84a4",
    ),
    (
        "device_output_1_output.txt",
        "device_output_1_expected.py",
        "0e43098310827bfccc75eda81e2d020c769f4738",
        "ff7ffe59756259344968bd39161a04253479e446",
    ),
    (
        "device_output_2_output.txt",
        "device_output_2_expected.py",
        "f68a3028ba11850f5c34b512a822d32ea97287d3",
        "0325aff6f743d9658fd6ec619a8302e3d42228a4",
    ),
    (
        "device_output_3_output.txt",
        "device_output_3_expected.py",
        "9af06715caf5c65224a5cec66db4c3ab19b2b9a6",
        "490fc38066c8ca36c2ddd38fc4c9d7d95c6e3fcf",
    ),
    (
        "device_output_5_output.txt",
        "device_output_5_expected.py",
        "6126378c95c65fbe4ebe5b991f443c9b3f21da5a",
        "dab500d4faf0bdcf83d988c841f765dd38a31ae6",
    ),
    (
        "device_output_6_output.txt",
        "device_output_6_expected.py",
        "4ea5995b9705044225fffbf7213a377ad459218e",
        "e67f0b0cd69fca81568647325c4db51ecc0d66db",
    ),
    (
        "device_output_7_output.txt",
        "device_output_7_expected.py",
        "ec7ac39ce79141941b5bb79a5810a2cbb70f4c95",
        "645a391b330cdea2d3b393dcf8e5bed8b8a570e8",
    ),
    (
        "device_output_8_output.txt",
        "device_output_8_expected.py",
        "6d8bf70aa547351b62aec621074b6fb1a510078c",
        "077e8b50dce461650a8b57e23f899061caa3f1d9",
    ),
    (
        "device_output_9_output.txt",
        "device_output_9_expected.py",
        "cd87f8bc465b0cc1346bd308ce583c26b1cc8e34",
        "e0d4d7225aa72a4c081b6dfd916534005cee3acb",
    ),
)


VARIANTS = (
    (
        ios_cdp.XR,
        "cisco_xr_show_cdp_neighbors_detail.raw",
        "cisco_xr_show_cdp_neighbors_detail.yml",
        "94655dbbc1796f6a551b1300b87fd567d1b2a60a",
        "b06f904e7f48e1486146f3b9408d4522b76fd6d7",
    ),
    (
        ios_cdp.WLC,
        "cisco_wlc_ssh_show_cdp_neighbors_detail.raw",
        "cisco_wlc_ssh_show_cdp_neighbors_detail.yml",
        "2ca67fbee3104240725fd2f95e84f4a907321f4f",
        "c8435df52618d722dd2d87bfdcc9ba312c499537",
    ),
    (
        ios_cdp.XR,
        "golden_output_1_output.txt",
        "golden_output_1_expected.py",
        "5a835ff2075f905a0523b6c64b6dfaa77263f219",
        "7e2e7ee1b4904798489a3dd22c8a5c2b746cb474",
    ),
    (
        ios_cdp.XR,
        "golden_output_2_output.txt",
        "golden_output_2_expected.py",
        "ebf2ad2fb45c378dcb8b0ed6e11dc092eacfbd3f",
        "6e164e65bd4e14b449c747a4cafe7fa54c9bb675",
    ),
)


def read(root, name, expected):
    file = root / name
    assert not file.is_symlink() and file.stat().st_size <= 65536, name
    body = file.read_bytes()
    identity = b"blob " + str(len(body)).encode() + b"\0" + body
    assert hashlib.sha1(identity, usedforsecurity=False).hexdigest() == expected, name
    return body


def reference(raw):
    # A single data assignment. Never import or execute the expected Python.
    (statement,) = ast.parse(raw).body
    assert isinstance(statement, ast.Assign)
    return ast.literal_eval(statement.value)


def check(rows, body, explicit, *, platform=ios_cdp.PROFILE):
    candidates = {row["mgmt_address"] for row in rows if row["mgmt_address"]}
    expected = {value for values in explicit for value in values}
    assert expected <= candidates
    seed = {
        "name": "origin",
        "host": "192.0.2.253",
        "platform": platform,
        "datasets": ["cdp"],
    }
    targets = [
        {
            "name": f"listed-{i}",
            "host": host,
            "platform": ios_cdp.PROFILE,
            "seed": False,
            "datasets": ["version"],
        }
        for i, host in enumerate(sorted(candidates))
    ]
    devices = inventory({"devices": [seed, *targets]})
    table = {
        "dataset": "cdp",
        "sha256": hashlib.sha256(body).hexdigest(),
        "rows": rows,
        "status": "ok",
        "cdp_context": ios_cdp.context(body, rows, platform=platform),
    }
    origin = {**seed, "results": [table], "depth": 0}
    policy = Eligibility(devices)
    approved = {
        ref["row"]: address
        for address, ref in policy.decisions(origin)
        if not ref["conflict"]
    }
    outputs = links([origin, *[{**target, "results": []} for target in targets]])
    assert policy.accepted(origin) == expected
    for number, (role, link) in enumerate(zip(explicit, outputs, strict=True), 1):
        assert len(role) <= 1
        wanted = next(iter(role), None)
        assert approved.get(number) == wanted == link["address"]
        proof = table["cdp_context"][number - 1]
        if wanted:
            line = body.splitlines()[proof["management_line"] - 1].decode()
            assert line.strip() == "IP address: " + wanted
    return sum(bool(r["mgmt_address"]) for r in rows), len(approved)


def verify(ntc, genie):
    total = native = matching = 0
    refused = []
    for i, (name, model, sha, ref) in enumerate(NTC_FILES):
        body = read(ntc, name, sha)
        rows = parse(ios_cdp.PROFILE, "cdp", body)
        assert rows == yaml.safe_load(read(ntc, model, ref))["parsed_sample"]
        # Only the first management section in each NTC file has an IP.
        line = (21, 23)[i]
        assert body.splitlines()[line - 2].rstrip() == b"Management address(es):"
        address = body.splitlines()[line - 1].split()[-1].decode()
        assert len(rows) == (4, 1)[i]
        explicit = [{address}] + [set() for _ in rows[1:]]
        count, eligible = check(rows, body, explicit)
        total += len(rows)
        native += count
        matching += eligible
    assert (total, native, matching) == (5, 4, 2)
    print(
        "NTC",
        NTC,
        "2 files, 5 full rows matched, 4 entry IPv4 values, 2 explicit management IPv4 values.",
    )
    for name, model, sha, ref in GENIE_FILES:
        body = read(genie, name, sha)
        expected = reference(read(genie, model, ref))
        entries = list(expected["index"].values())
        assert len(entries) == expected["total_entries_displayed"]
        try:
            rows = parse(ios_cdp.PROFILE, "cdp", body)
        except ValueError as error:
            refused.append((name, str(error), len(entries)))
            continue
        for source, row in zip(entries, rows, strict=True):
            assert source["device_id"] == row["neighbor_name"]
            assert (
                not row["mgmt_address"]
                or row["mgmt_address"] in source["entry_addresses"]
            )
        count, eligible = check(
            rows, body, [entry["management_addresses"] for entry in entries]
        )
        total += len(rows)
        native += count
        matching += eligible
    assert refused == [("device_output_11_output.txt", "ambiguous_output", 5)]
    assert (total, native, matching) == (21, 19, 11)
    print(
        "Genie",
        GENIE,
        "9 files accepted, 16 neighbors checked. One five-neighbor layout refused.",
    )
    print(
        "Combined",
        total,
        "accepted rows,",
        native,
        "entry IPv4 observations,",
        matching,
        "eligible management observations.",
    )
    print(
        "All eight entry-only IPv4 observations withheld. No unlisted targets or connections."
    )


def verify_entry_only(ntc_xr, ntc_wlc, genie_xr):
    totals = {ios_cdp.XR: 0, ios_cdp.WLC: 0}
    folders = (ntc_xr, ntc_wlc, genie_xr, genie_xr)
    for root, case in zip(folders, VARIANTS, strict=True):
        platform, name, model, response_id, expected_id = case
        body = read(root, name, response_id)
        expected = read(root, model, expected_id)
        rows = parse(platform, "cdp", body)
        if model.endswith(".yml"):
            assert rows == yaml.safe_load(expected)["parsed_sample"]
        else:
            entries = reference(expected)["index"].values()
            for row, entry in zip(rows, entries, strict=True):
                assert row["chassis_id"] == entry["device_id"]
                assert row["mgmt_address"] in entry["entry_addresses"]
        lines = body.splitlines()
        assert not any(
            line.strip().lower().startswith((b"management address", b"mgmt address"))
            for line in lines
        )
        contexts = ios_cdp.context(body, rows, platform=platform)
        label = "IPv4 address: " if platform == ios_cdp.XR else "IP address: "
        for native, role in zip(rows, contexts, strict=True):
            assert role["state"] == "entry_only"
            address_line = role["entry_line"]
            assert lines[address_line - 2].strip() == b"Entry address(es):"
            assert (
                lines[address_line - 1].decode().strip()
                == label + native["mgmt_address"]
            )
        observed, allowed = check(rows, body, [set() for _ in rows], platform=platform)
        assert observed == len(rows) and allowed == 0
        totals[platform] += observed
    assert totals == {ios_cdp.XR: 26, ios_cdp.WLC: 3}
    print(
        "26 IOS XR and 3 AireOS CDP entry observations retained. Zero eligible management addresses."
    )


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--ntc", type=Path, required=True)
    args.add_argument("--genie", type=Path, required=True)
    args.add_argument("--ntc-xr", type=Path)
    args.add_argument("--ntc-wlc", type=Path)
    args.add_argument("--genie-xr", type=Path)
    options = args.parse_args()
    variants = (options.ntc_xr, options.ntc_wlc, options.genie_xr)
    if any(variants) and not all(variants):
        args.error("supply all three IOS XR and AireOS fixture directories together")
    if not __debug__:
        raise SystemExit(
            "Run without optimization so all source assertions are checked."
        )
    with patch("socket.socket", side_effect=AssertionError("offline")) as sock:
        verify(options.ntc, options.genie)
        if all(variants):
            verify_entry_only(*variants)
        assert not sock.call_count


if __name__ == "__main__":
    main()
