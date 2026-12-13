"""Audit Cisco forwarding spellings, original displays, and saved table boundaries offline."""

import argparse
import hashlib
import html
import ipaddress
import re
from collections import Counter
from pathlib import Path

import yaml

from relaymap import forwarding_tables as table
from relaymap.catalog import command_for, parse
from relaymap.checks import columns
from tests.test_profiles import _objects
from tests.verify_operation_sources import Matrix

PAGES = {
    "cef-example": "0b65c1f1c4aa9f3e7657be5309e41b5ee301154d3002b7bb2c03718b43755ede",
    "cef-reference": "df20ca9ed0fbbfdb85456a0d04c9205d4d6dc49cc4e608fb2e5de29053c72c51",
    "n3k-route": "3c6784f2b83ca65aca8e8c60db4ff16f7b09c788247ddab4078240f2286a82e1",
    "n3600-route": "17c3c23354ee4b86932867336916f4288934986d3769571cb27615ddf08e34aa",
    "n9k-routing": "4d3847584b019525ba4d0ee6c85f1fece8e9a29e85aaffb0d618ab73c3b61ddf",
    "n9k-reference": "54b49242608103d9ccdaa9c10a2ce67c1112febe5622b19dcdb9ef679d7c5560",
}
ROOT = Path(__file__).resolve().parents[1]


def references(folder, matrix):
    views = {}
    for name, pin in PAGES.items():
        body = (folder / (name + ".html")).read_bytes()
        assert hashlib.sha256(body).hexdigest() == pin, name
        flat = re.sub("<[^>]*>", " ", body.decode("utf8"))
        views[name] = " ".join(html.unescape(flat).split())
    ios = command_for(table.IOS, table.FIB)
    detail = command_for(table.IOS, table.DETAIL)
    nx = command_for(table.NX, table.FIB)
    adj = command_for(table.NX, table.ADJ)
    assert "Router# " + ios + " Prefix Next Hop Interface" in views["cef-example"]
    assert detail + " Displays a detailed summary of the FIB." in views["cef-reference"]
    for name in ("n3k-route", "n3600-route"):
        assert "switch# " + nx + " Displays the route table for IPv4." in views[name]
    assert adj + " Displays the adjacency table on a module." in views["n9k-routing"]
    assert adj + " show forwarding [ vrf" in views["n9k-reference"]
    import json

    data = json.loads((ROOT / "relaymap/source-index.json").read_bytes())
    selected = [r for r in data["fixed"] if table.has(r["profile"], r["dataset"])]
    assert len(selected) == 4 and sum(len(r["fields"]) for r in selected) == 19
    assert all(r["index_full_match"] and not r["default"] for r in selected)
    for r in selected:
        profile, key = r["profile"], r["dataset"]
        assert r["command"] == command_for(profile, key)
        assert list(columns(profile, key)) == r["fields"]
        matches = []
        for family, meta in data["families"].items():
            if meta["profile"] != profile:
                continue
            filename = meta["url"].split("/")[-1] + ".html"
            page = Matrix()
            page.feed((matrix / filename).read_text("utf8"))
            page.close()
            hits = [
                n
                for n, (text, kinds) in enumerate(page.rows, 1)
                if text == r["command"] and "CLI" in kinds
            ]
            if hits:
                matches.append({"family": family, "rows": hits})
        assert matches == r["matrix"]
        assert bool(matches) == (key == table.DETAIL)
    print(
        "Four optional literal commands, six official pages and 19 table-specific NTC fields verified. Only the detailed request matched the family matrix."
    )


def simple(lines, platform):
    paths = []
    seen = False
    for line in lines:
        if line.startswith("Prefix"):
            seen = True
            continue
        if not seen or not line.strip() or line.startswith("-"):
            continue
        values = line.split()
        if line[0].isspace():
            assert paths
        else:
            prefix = values.pop(0).removeprefix("*")
            ipaddress.IPv4Network(prefix)
            paths.append((prefix, [], [], line.startswith("*")))
        if values[:2] == ["no", "route"]:
            values = ["no route", *values[2:]]
        assert len(values) in (1, 2)
        paths[-1][1].append(values[0])
        if len(values) == 2:
            paths[-1][2].append(values[-1])
    return paths


def refused(name, key, raw, expected):
    lines = raw.decode().splitlines()
    if name == "show_ip_cef_disabled.raw":
        assert not expected and raw.strip() == b"%IPv4 CEF not running"
        return "command_rejected"
    if key == table.DETAIL:
        totals = [
            line.split()[0]
            for line in lines
            if re.match(r"^\s*[0-9]+ (prefixes \(|routes, )", line)
        ]
        assert len(totals) == 1
        headings = [line for line in lines if re.match(r"^\d+(?:\.\d+){3}/\d+,", line)]
        assert len(headings) == len(expected)
        if int(totals[0]) != len(headings):
            print(name, "printed", totals[0], "included", len(headings))
            return "incomplete_output"
    if name == "cisco_nxos_show_forwarding_ipv4_route.raw":
        invalid = []
        for number, row in enumerate(expected, 1):
            try:
                ipaddress.IPv4Network((row["ip_address"], int(row["prefix_length"])))
            except ValueError:
                loose = ipaddress.IPv4Network(
                    (row["ip_address"], int(row["prefix_length"])), strict=False
                )
                assert str(loose.network_address) != row["ip_address"]
                invalid.append(number)
        assert len(invalid) == 3
        print("Three source prefixes with nonzero host bits at", invalid)
        return "invalid_value"
    if name == "cisco_nxos_show_forwarding_adjacency_3.raw":
        headings = [
            (n, line.split()[-1])
            for n, line in enumerate(lines)
            if line.startswith("slot")
        ]
        assert [v for _, v in headings] == ["1", "2", "5", "6"]
        assert not any(re.search(r"\d+\.", s) for s in lines[headings[2][0] :])
        assert len(expected) == 32 and {r["slot"] for r in expected} == {"1", "2"}
        print("Two populated and two header-only slots. Whole capture withheld.")
        return "incomplete_output"
    return None


def check_accepted(p, k, raw, rows):
    lines = raw.decode().splitlines()
    if k == table.FIB:
        observed = simple(lines, p)
        for row, (network, hop, ports, mark) in zip(rows, observed, strict=True):
            assert row["ip_address"] + "/" + row["prefix_length"] == network
            assert row["nexthop"] == hop and row["interface"] == ports
            if p == table.IOS:
                assert not mark
    elif k == table.DETAIL:
        pairs = []
        for line in lines:
            if line[:1].isdigit():
                pairs.append((line.split(",", 1)[0], []))
            elif (
                pairs
                and line.strip()
                and not line.strip().startswith("Special source:")
            ):
                pairs[-1][1].append(line.strip())
        assert len(pairs) == 8
        for r, (network, action) in zip(rows, pairs, strict=True):
            assert r["ip_address"] + "/" + r["prefix_length"] == network
            assert r["nexthop"] == action and not r["interface"]
    else:
        triples = [s.split() for s in lines if s[:1].isdigit()]
        for r, values in zip(rows, triples, strict=True):
            assert values == [r["nexthop"], r["rewrite"], r["interface"]]
            assert not any(r[k] for k in ("slot", "origin_as", "peer_as", "neighbor"))


def audit(official, ntc, matrix):
    references(official, matrix)
    counts = Counter()
    rows = 0
    seen = set()
    for (p, k), path, raw, y in _objects(ntc):
        if not table.has(p, k):
            continue
        expected = yaml.safe_load(y)["parsed_sample"]
        failure = refused(Path(path).name, k, raw, expected)
        if failure:
            try:
                parse(p, k, raw)
            except ValueError as error:
                assert str(error) == failure, (path, error)
            else:
                raise AssertionError(path)
            counts["refused"] += 1
            continue
        values = parse(p, k, raw)
        assert values == expected
        check_accepted(p, k, raw, values)
        seen.add((p, k))
        counts["matched"] += 1
        rows += len(values)
    assert counts == {"matched": 10, "refused": 8} and rows == 210 and len(seen) == 4
    print(
        "18 complete published inputs. Ten exact matches including all 210 expected rows. Eight whole-file refusals."
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions before running this check")
    parser = argparse.ArgumentParser(description=__doc__)
    for label in ("official", "ntc", "matrix"):
        parser.add_argument(label, type=Path)
    args = parser.parse_args()
    audit(args.official, args.ntc, args.matrix)
