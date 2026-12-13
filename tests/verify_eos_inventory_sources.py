"""Offline qualification against independent later Arista EOS inventory inputs.

Read only the named public raw/YAML pairs. The installed NTC resources stay
pinned. No parser source from the comparison repository is used.
"""

import argparse
import hashlib
from pathlib import Path

import yaml

from relaymap.catalog import parse

REVISION = "5fe5569a3022ccae08d0656d9b8782ee248084aa"
# SHA-256 of each input and its expected YAML in tests/arista_eos/show_inventory.
PINS = {
    2: (
        "aba5e3f472686d64b7f98fa1da0fcfe09950b5de074b80a5f83659eafdb45b2e",
        "8b38e16281ad3aa3d411480f313f94cd9f3a44a724d3bfb69304bf8ccfa193e1",
    ),
    3: (
        "8c327fc1809c07ba036a2534f3ef35027993306c45c0334a6981a628c38109f3",
        "a59d147cfc113912ca8ace6d6499c0e992af4edb499c4a4c7ada4be7e42210a0",
    ),
    4: (
        "67dcc5a2e5ca1a67ea6f2ef45b765582c7e26618f1f32f889fbad86e0064b816",
        "a6a7addd2229af954236c8f2917f36136e0c82a7bf363b7cd5d1ec220c7949a3",
    ),
    5: (
        "6ec6666b6b8d84f4ac07809bad8590ce64710d80477c8ab3fe8e0ab1a1f4e5a1",
        "771ad3ca2e6b9a38bc7d005e7f799eac30a23651d55e4ea4e009ff8582dc0038",
    ),
    6: (
        "fe41e5684fb880f4a5bfa275bfc7c9a4a8f99838240be5817250a701eb39b435",
        "6f3911d7f9da2c25345c7b11a65ed7af48ce9209a692083c04a19d8361463ce2",
    ),
    7: (
        "61e43759b778cc5011f33586d885ab9bac8f86b86df9dcade15dd484fc877deb",
        "834406cad870e6c6d578f743d82d495c005443b25be6c96ab7279a95b1f8c1e5",
    ),
    8: (
        "18623916a45f56806b35842de3adfa65bdc7330a7ec6781b0900dbc82fb9d4c5",
        "aa510ba427f179006630fdd3fd006a188b3185a72ab0084d98d690c4ffc4da5a",
    ),
    9: (
        "37ca7d98cced8b7e5218b0af0270567bcedbdd57ec5751d6b98af6d402dcf3a5",
        "c0dd09e6a7cf5bab38cc0d3d73bd39cad19239944551f02b349e9cf397ed8dc6",
    ),
    10: (
        "a4e0cfa63dc1781d3a2f5f008daaa0cb863fc36bb66765d91b0b6095e9cda9c2",
        "cc5acca146bd7049deddbe99613e9e87e018adb122c5058dfc03e34bbf6ab759",
    ),
}


def data(root, case):
    name = f"arista_eos_show_inventory{case}"
    values = []
    for suffix, sha in zip((".raw", ".yml"), PINS[case], strict=True):
        body = (root / (name + suffix)).read_bytes()
        assert hashlib.sha256(body).hexdigest() == sha, (case, suffix)
        values.append(body)
    return values[0], yaml.safe_load(values[1])["parsed_sample"]


def _parse(body):
    return parse("arista_eos", "inventory", body)


def refuse(raw):
    try:
        _parse(raw)
    except ValueError:
        return
    raise AssertionError("altered source accepted")


def verify(root):
    total = negatives = 0
    for number in PINS:
        raw, expected = data(root, number)
        if number == 2:
            # Preserve this upstream expectation as-is. Its capture has
            # contradictory totals and must not become an accepted subset.
            assert len(expected) == 12
            assert b"System has 4 fan modules" in raw
            fans = raw.split(b"System has 4 fan modules")[1].split(
                b"System has 53 ports"
            )[0]
            assert len(fans.strip().splitlines()[2:]) == 1
            assert [(r["descr"], r["port"]) for r in expected[4:6]] == [
                ("Management", "1"),
                ("Switched", "54"),
            ]
            assert sum(int(r["port"]) for r in expected[4:6]) == 55
            refuse(raw)
            print("Inventory 2 withheld. One of four fans listed, 55 versus 53 ports.")
            continue
        rows = _parse(raw)
        assert rows == expected, (number, len(rows), len(expected))
        assert all(set(r) == {"port", "pid", "sn", "descr", "vid"} for r in rows)
        assert rows == _parse(raw.replace(b"\n", b"\r\n"))
        assert rows == _parse(raw.replace(b"\n", b"\r\r\n"))
        total += len(rows)
        # Do not let a broken fixed-width table fall back to a partial read.
        lines = raw.splitlines(keepends=True)
        for index, line in enumerate(lines):
            if line.rstrip() == b"System has precision clock":
                # A separate optional capability notice has no projected row.
                assert _parse(b"".join(lines[:index] + lines[index + 1 :])) == rows
                refuse(raw.replace(line, line.rstrip() + b" unexpected\n"))
                negatives += 1
                continue
            if line.startswith((b"  --", b"System has ")):
                refuse(b"".join(lines[:index] + lines[index + 1 :]))
                negatives += 1
        for other in (
            "version",
            "arp",
            "mac",
            "interfaces",
            "lldp",
            "ports",
            "vlans",
            "routes",
            "hostname",
        ):
            try:
                parse("arista_eos", other, raw)
            except ValueError:
                negatives += 1
            else:
                raise AssertionError(
                    (number, other, "unrelated reader accepted the output")
                )
        print(f"Inventory {number}  {len(rows)} rows match all five expected columns.")
    assert total == 161 and set(PINS) == set(range(2, 11))
    print(
        f"{total} rows matched in order. {negatives} altered inputs or wrong selections refused."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Use normal assertions.")
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "directory",
        type=Path,
        help="Unmodified upstream show_inventory fixture directory",
    )
    verify(parser.parse_args().directory)
