"""Pinned Junos inventory references. Only local public files are read.

Usage and source links are in docs/junos-inventory.md. The two HTML inputs
may also be the exact, separately verified nine-line text extracts.
"""

import argparse
import ast
import hashlib
import html
import re
from pathlib import Path
from unittest.mock import patch

import yaml

from relaymap import facts
from relaymap.catalog import parse, profile_commands
from relaymap.checks import columns

PROFILE = "juniper_junos"
KEY = "inventory"
VENDOR = "427ffbad1dcdda11a80f980b5d4cc095c356cbed240bac5f17232f9208032ecb"
MIST = "aa3f41710a2d3474ed117dc9dfb8bfa1f10d41a2a9d78f49a79f2dc2a7ce9589"
NTC = "e60dae39a28d148253e751176bd3ff15e35bfd56"
GENIE = "909afaccc19c9bcfd02de49d6fafd2e831a9631f"
NTC_FILES = (
    (
        "juniper_junos_show_chassis_hardware.raw",
        "fb2503dc2bef2ec4c303d09454100288c767da8a",
        "juniper_junos_show_chassis_hardware.yml",
        "d6e5a7afafc9914ceb9f417596c5f340c6b2d94d",
    ),
    (
        "juniper_junos_show_chassis_hardware1.raw",
        "3970faadaa83a34b7cff1cc837aad3b16e6ee322",
        "juniper_junos_show_chassis_hardware1.yml",
        "208554cab86abbe92395404fd5b212e5e4f8d127",
    ),
    (
        "juniper_junos_show_chassis_hardware2.raw",
        "653bb22762dbe8eaf8b5b0b4bda4de9f85cca208",
        "juniper_junos_show_chassis_hardware2.yml",
        "1a802a584c2581b36c811aaa51687962b0b79318",
    ),
    (
        "juniper_junos_show_chassis_hardware3.raw",
        "56ed5e83d6976a7223ac6452cb9429f754bdf255",
        "juniper_junos_show_chassis_hardware3.yml",
        "d83277f5e2ddf23e22a1e31ce3c1d2f512bb3e66",
    ),
    (
        "juniper_junos_show_chassis_hardware4.raw",
        "f420cb3516d7e28078991784cba438b2bb98e110",
        "juniper_junos_show_chassis_hardware4.yml",
        "e1c073fe4cbdf9b3d04ecb556cc92f56bec8c41c",
    ),
    (
        "juniper_junos_show_chassis_hardware_add_fpc_info.raw",
        "861a22c39aefb8d49c0189953c645712e8218301",
        "juniper_junos_show_chassis_hardware_add_fpc_info.yml",
        "e69819718fbea8f7a8dc905e109cd88be6258c05",
    ),
    (
        "juniper_junos_show_chassis_hardware_dac_no_revision.raw",
        "a8779b4f58767e08e0a56f4078fea5a6f313bf89",
        "juniper_junos_show_chassis_hardware_dac_no_revision.yml",
        "cc47cb66abb2436a45722a2a26366fd69238cfa6",
    ),
)
GENIE_FILES = (
    (
        "golden_output_1_output.txt",
        "36dc26237bd8c373d7d3accd1703b3156739a222",
        "golden_output_1_expected.py",
        "f194f99e0174c819379ad3622c24d158bcb16c5d",
    ),
    (
        "golden_output_output.txt",
        "1fb8ca12b72106fbd8b5ab412a5572f7c709c7ac",
        "golden_output_expected.py",
        "38ed83437ff457bb03d1d6212e570e6be0e4bec0",
    ),
)


def read(path, limit):
    assert path.is_file() and not path.is_symlink() and path.stat().st_size <= limit
    data = path.read_bytes()
    assert len(data) <= limit
    return data


def vendor_section(path, expected):
    original = read(path, 8 << 20)
    if hashlib.sha256(original).hexdigest() == expected:
        return original
    blocks = []
    for block in re.findall(
        r"<pre[^>]*>(.*?)</pre>", original.decode("utf-8"), re.DOTALL | re.IGNORECASE
    ):
        if "VSRX DPDK GE" not in block:
            continue
        unwrapped = html.unescape(re.sub(r"<[^>]+>", "", block)).replace("\xa0", " ")
        lines = unwrapped.splitlines()
        start = lines.index("Hardware inventory:")
        selected = lines[start : start + 9]
        assert len(selected) == 9 and selected[-1].strip() == "Power Supply 0"
        blocks.append(("\n".join(selected) + "\n").encode("utf-8"))
    (response,) = blocks
    assert hashlib.sha256(response).hexdigest() == expected
    return response


def pinned(path, expected):
    data = read(path, 128 << 10)
    blob = b"blob " + str(len(data)).encode("ascii") + b"\0" + data
    assert hashlib.sha1(blob, usedforsecurity=False).hexdigest() == expected
    return data


def refused(raw, key=KEY):
    try:
        parse(PROFILE, key, raw)
    except ValueError:
        return
    raise AssertionError("unreviewed display accepted")


def check_sources(args):
    formatted = vendor_section(args.juniper, VENDOR)
    titles = formatted.splitlines()[1]
    assert [
        titles.index(k)
        for k in (b"Item", b"Version", b"Part number", b"Serial number", b"Description")
    ] == [0, 17, 26, 39, 57]
    compact = vendor_section(args.mist, MIST)
    # The Mist article collapses all column whitespace. Its published label
    # order is checked separately. Never accept compact text as a CLI capture.
    refused(compact)
    lines = compact.decode("ascii").splitlines()
    ch, serial, model = lines[2].split()
    marker = lines[6].split()
    assert marker == ["FPC", "0", "BUILTIN", "BUILTIN", "FPC"]
    aligned = formatted.decode("ascii").splitlines()
    aligned[2] = f"{ch:<39}{serial:<18}{model}"
    aligned[5] = f"{'Routing Engine':<57}" + lines[5].removeprefix("Routing Engine ")
    aligned[6] = f"{'FPC 0':<26}{marker[2]:<13}{marker[3]:<18}{marker[4]}"
    assert [" ".join(row.split()) for row in aligned] == lines
    simulation = ("\n".join(aligned) + "\n").encode("ascii")
    keys = columns(PROFILE, KEY)
    wrong = 0
    for raw in (formatted, simulation):
        rows = parse(PROFILE, KEY, raw)
        assert (
            len(rows) == 5
            and len(keys) == 69
            and all(tuple(r) == tuple(keys) for r in rows)
        )
        original = [line.split() for line in raw.decode("ascii").splitlines()]
        fpc = original[6]
        assert rows[0]["chassis_serial_number"] == original[2][1]
        assert rows[0]["chassis_description"] == original[2][2]
        assert rows[1]["re_description"] == " ".join(original[5][2:])
        assert rows[2]["fpc_number"] == fpc[1] and rows[2]["fpc_description"] == fpc[-1]
        assert [
            v for v in (rows[2]["fpc_part"], rows[2]["fpc_serial_number"]) if v
        ] == fpc[2:-1]
        assert rows[3]["pic_number"] == original[7][1]
        assert rows[3]["pic_description"] == " ".join(original[7][2:])
        assert rows[4]["ps_number"] == original[8][2]
        assert sum(bool(v) for r in rows for v in r.values()) == 8 + len(fpc[2:-1])
        for key in profile_commands(PROFILE):
            if key != KEY:
                refused(raw, key)
                wrong += 1
    print(
        "Printed Juniper sample and aligned Mist simulation passed. Compressed text withheld.",
        wrong,
        "other Junos selections refused.",
    )
    records = 0
    excluded = set()
    for name, raw_ref, model, expected_ref in NTC_FILES:
        raw = pinned(args.ntc / name, raw_ref)
        expected = yaml.safe_load(pinned(args.ntc / model, expected_ref))[
            "parsed_sample"
        ]
        rows = parse(PROFILE, KEY, raw)
        assert rows == expected
        (chassis,) = [
            line
            for line in raw.decode("utf8").splitlines()
            if line.startswith("Chassis ")
        ]
        reported = chassis[39:57].strip()
        description = chassis[57:].strip()
        assert reported and description
        native = rows[0]["chassis_serial_number"]
        if reported != native:
            assert description == native + " " + rows[0]["chassis_description"]
            excluded.add(description)
        wanted = [native] if reported == native else []
        device = {
            "platform": PROFILE,
            "name": "test",
            "host": "192.0.2.1",
            "results": [
                {
                    "dataset": KEY,
                    "status": "ok",
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "rows": rows,
                }
            ],
        }
        assert facts.identity(device)["serials"] == wanted
        assert [
            s
            for c in facts.components(device)
            if c["label"] == "chassis"
            for s in c["serials"]
        ] == wanted
        assert rows == expected
        records += len(rows)
    assert records == 131
    assert excluded == {"JNP204 [MX204]", "Virtual Chassis"}
    print(
        "Five supported chassis serials retained. Two description fragments excluded from identity and component serials."
    )
    print("NTC", NTC, "all 131 rows across seven exact public displays unchanged.")
    for name, raw_ref, model, expected_ref in GENIE_FILES:
        raw = pinned(args.genie / name, raw_ref)
        (statement,) = ast.parse(pinned(args.genie / model, expected_ref)).body
        assert isinstance(statement, ast.Assign)
        data = ast.literal_eval(statement.value)["chassis-inventory"]["chassis"]
        assert data["chassis-module"] and data["name"] == "Chassis"
        refused(raw)
    print("Genie", GENIE, "two different hardware layouts remain unsupported.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for item in ("ntc", "genie", "juniper", "mist"):
        cli.add_argument("--" + item, type=Path, required=True)
    args = cli.parse_args()
    if not __debug__:
        raise SystemExit("Run with assertions enabled.")
    with patch("socket.socket", side_effect=AssertionError("offline")) as sockets:
        check_sources(args)
        assert not sockets.call_count


if __name__ == "__main__":
    main()
