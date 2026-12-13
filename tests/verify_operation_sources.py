"""Rebuild the public collection evidence index offline.

No network access. Only static public matrices, pinned NTC objects and reviewed
source citations are read. Never include network responses from a work folder.
"""

import argparse
import hashlib
import io
import json
import re
import subprocess
from collections import Counter, defaultdict
from html.parser import HTMLParser
from importlib.resources import files
from pathlib import Path
from urllib.parse import urlsplit

import textfsm
import yaml
from textfsm import clitable

from relaymap import (
    access_tables,
    ios_health,
    junos_tables,
    route_limits,
    scopes,
    tree_scopes,
    vedge_tables,
)
from relaymap import apic_contract as apic
from relaymap import catalyst_contract as center
from relaymap import manager_contract as manager
from relaymap import meraki_contract as dashboard
from relaymap.catalog import (
    COMMANDS,
    DEFAULT_DATASETS,
    command_for,
    parse,
    template_files,
)
from relaymap.checks import columns
from relaymap.inventory import API_PROFILES, PAGING
from relaymap.vendor_api import ENDPOINTS
from tests.test_catalog import COMMIT
from tests.test_profiles import (
    CONTINUATIONS,
    EXCERPTS,
    REFUSED,
    _objects,
    complete_s300,
)
from tests.verify_routeros import OMISSION, numbered_interface

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
MATRIX = "https://matrix.ipfabric.io/8.2.0/family/"
PUBLIC = ROOT / "relaymap" / "source-index.json"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (
        json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        + "\n"
    ).encode()


def guide(name):
    return (DOCS / (name + ".md")).read_text("utf-8")


def citations(text):
    return [
        {"label": label, "url": target}
        for label, target in re.findall(r"\[([^\]\n]+)\]\((https://[^)\n]+)\)", text)
    ]


class Matrix(HTMLParser):
    """Read exact table-cell text and separate transport badges from notes."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.rows = []
        self.row = None
        self.cell = None
        self.badges = None
        self.badge = None
        self.title = ""
        self.in_title = False
        self.collect = False
        self.found = False

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self.in_title = True
        elif tag == "tr":
            assert self.row is None
            self.row = []
            self.badges = []
        elif tag in {"th", "td"}:
            assert self.row is not None and self.cell is None
            self.cell = ""
        elif (
            tag == "span"
            and self.row is not None
            and len(self.row) == 2
            and "transport-badge" in dict(attrs).get("class", "").split()
        ):
            self.badge = ""

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        elif tag in {"th", "td"}:
            self.row.append(self.cell.strip())
            self.cell = None
        elif tag == "tr":
            if self.row == ["TASK", "COMMAND", "TRANSPORT", "NOTES"]:
                assert not self.found
                self.found = self.collect = True
            elif self.collect:
                assert len(self.row) == 4
                self.rows.append((self.row[1], self.badges))
            self.row = None
        elif tag == "span" and self.badge is not None:
            self.badges.append(self.badge.strip())
            self.badge = None
        elif tag == "table":
            self.collect = False

    def handle_data(self, data):
        if self.in_title:
            self.title += data
        if self.cell is not None:
            self.cell += data
        if self.badge is not None:
            self.badge += data


def families(directory):
    by_profile = defaultdict(list)
    sources = {}
    for line in guide("reference").splitlines():
        if not line.startswith("| `") or MATRIX not in line:
            continue
        profile = line.split("`")[1]
        assert profile in COMMANDS
        for link in citations(line):
            family, url = link["label"], link["url"]
            assert re.fullmatch(re.escape(MATRIX) + r"\d{9}", url)
            path = directory / (url.rsplit("/", 1)[-1] + ".html")
            raw = path.read_bytes()
            assert len(raw) <= 3 << 20 and family not in sources
            view = Matrix()
            view.feed(raw.decode("utf8"))
            view.close()
            assert (
                view.found
                and view.title == family + " — IP Fabric Feature Matrix v8.2.0"
            )
            assert len(view.rows) > 0 and len(view.rows) == raw.count(b"<tr>") - 1
            sources[family] = {
                "profile": profile,
                "url": url,
                "rows": len(view.rows),
                "table_sha256": sha(canonical(view.rows)),
            }
            by_profile[profile].append((family, view.rows))
    assert set(by_profile) == set(COMMANDS) and len(sources) == 23
    return sources, by_profile


def group_positions(view):
    """Bind row numbers, equality and notation without copying unmatched source text."""
    groups = {}
    for profile in sorted(view):
        for family, rows in view[profile]:
            by_text = defaultdict(list)
            api_only = []
            dual = []
            for position, (literal, kinds) in enumerate(rows, 1):
                assert literal and kinds in (["CLI"], ["API"], ["CLI", "API"])
                if "CLI" in kinds:
                    by_text[literal].append(position)
                    if "API" in kinds:
                        dual.append(position)
                else:
                    api_only.append(position)
            groups[family] = {
                "api_only": api_only,
                "dual": dual,
                "cli": [
                    {
                        "rows": matches,
                        "sha256": sha(literal.encode("utf8")),
                        "angle": bool(re.search(r"<[^<>]+>", literal)),
                        "square": bool(re.search(r"\[[^]]+\]", literal)),
                    }
                    for literal, matches in by_text.items()
                ],
            }
    assert len(groups) == 23
    assert sum(len(g["cli"]) for g in groups.values()) == 1719
    assert sum(len(g["dual"]) for g in groups.values()) == 36
    assert sum(len(g["api_only"]) for g in groups.values()) == 178
    return groups


def fixed_references():
    """The original guide has two profiles on each row. Check each link's owner."""
    base = guide("catalog")
    references = {}
    shortcuts = dict(re.findall(r"^\[([^\]]+)\]: (https://\S+)$", base, re.MULTILINE))
    owners = {
        "cisco_ios": {"ios", "xe", "version", "interfaces", "vlans", "routing", "mac"},
        "cisco_nxos": {"nx", "nxi", "nxv", "nxc", "nxl", "nxmac", "nxroutes"},
        "arista_eos": {"eos", "eosversion", "eoslldp"},
        "juniper_junos": {"junos", "jversion", "jint", "jlldp", "jvlan"},
    }
    profile_names = None
    for line in base.splitlines():
        if line.startswith("| Dataset |"):
            profile_names = re.findall("`([a-z_0-9]+)`", line)
            assert len(profile_names) == 2
        elif profile_names and line.startswith("| ") and not line.startswith("| ---"):
            parts = [word.strip() for word in line.strip("|").split("|")]
            if len(parts) != 4:
                continue
            for offset, profile in enumerate(profile_names, 1):
                if not parts[offset].startswith("`"):
                    continue
                key = parts[0]
                assert parts[offset] == "`" + COMMANDS[profile][key] + "`"
                links = [
                    {"label": title, "url": shortcuts[tag]}
                    for title, tag in re.findall(r"\[([^\]]+)\]\[([^\]]+)\]", parts[3])
                    if tag in owners[profile]
                ]
                assert links and (profile, key) not in references
                references[profile, key] = links
        elif not line.startswith("|"):
            profile_names = None
    assert len(references) == 38
    profile = None
    for line in guide("profiles").splitlines():
        if line.startswith("## "):
            m = re.fullmatch(r"## `(\w+)`", line)
            profile = m[1] if m else None
        elif profile and line.startswith("| `"):
            key, literal, links = [
                val.strip(" `") for val in line.strip("|").split("|")
            ]
            assert COMMANDS[profile][key] == literal
            evidence = citations(links)
            assert evidence and (profile, key) not in references
            references[profile, key] = evidence
    assert set(references) == {(p, k) for p, t in COMMANDS.items() for k in t}
    return references


def provenance(platform, key, view, pattern, refs, library, source_lines):
    literal = COMMANDS[platform][key]
    templates = template_files(platform, key)
    selection = pattern.index.GetRowMatch({"Platform": platform, "Command": literal})
    assert selection
    chosen = pattern.index.index[selection]["Template"]
    assert chosen.split(":") == list(templates)
    command_rule = pattern.index.compiled[selection]["Command"]
    assert command_rule.match(literal)
    full = command_rule.fullmatch(literal) is not None
    (line,) = [
        n for n, row in enumerate(source_lines, 1) if row.startswith(chosen + ",")
    ]
    exact = []
    for family, rows in view[platform]:
        matches = [
            position
            for position, (value, kinds) in enumerate(rows, 1)
            if value == literal and "CLI" in kinds
        ]
        if matches:
            exact.append({"family": family, "rows": matches})
    entries = []
    for name in templates:
        body = (library / name).read_bytes()
        parsed = textfsm.TextFSM(io.StringIO(body.decode("utf-8")))
        entries.append(
            {
                "name": name,
                "sha256": sha(body),
                "declarations": [
                    {"name": c, "line": n}
                    for n, line in enumerate(body.decode().splitlines(), 1)
                    if line.startswith("Value ")
                    for c in parsed.header
                    if re.match(r"^Value\s+(?:\S+\s+)?" + re.escape(c) + r"\s+\(", line)
                ],
                "fields": [c.lower() for c in parsed.header],
            }
        )
        assert [d["name"] for d in entries[-1]["declarations"]] == parsed.header, name
    extra = (
        list(vedge_tables.EXTRA)
        if (platform, key) == (vedge_tables.PROFILE, "control_connections")
        else []
    )
    actual = list(columns(platform, key))
    assert (
        list(dict.fromkeys([col for row in entries for col in row["fields"]] + extra))
        == actual
    )
    links = list(refs[platform, key])
    if extra:
        links += named("vedge", "Cisco operational command reference")
    return {
        "profile": platform,
        "dataset": key,
        "command": literal,
        "references": links,
        "default": key in DEFAULT_DATASETS[platform],
        "matrix": exact,
        "index_line": line,
        "index_full_match": full,
        **(
            {"compact_fields": list(access_tables.COMPACT)}
            if (platform, key) == (access_tables.IOS, access_tables.APS)
            else {}
        ),
        "templates": entries,
        "fields": actual,
        "extra_fields": extra,
        "fixtures": [],
    }


def attach_cases(repository, entries):
    """The unmodified input and all returned fields have to agree before an exact label."""
    groups = Counter()
    for pair, path, raw, label in _objects(repository):
        name = Path(path).name
        original = yaml.safe_load(label)["parsed_sample"]
        native = original
        example = {
            "input": path,
            "raw_sha256": sha(raw),
            "yaml_sha256": sha(label),
            "rows": None,
        }
        if name in REFUSED:
            try:
                parse(*pair, raw)
            except ValueError as error:
                assert str(error) == REFUSED[name], path
                example.update(outcome="refused", reason=str(error))
            else:
                raise AssertionError("unexpected success " + path)
            if name == "cisco_nxos_show_ip_arp.raw" or name in EXCERPTS:
                lines = raw.splitlines()
                if name in EXCERPTS:
                    start, end = EXCERPTS[name]
                else:
                    start = next(
                        i for i, l in enumerate(lines) if l.startswith(b"Address ")
                    )
                    end = start + 2
                snippet = b"\n".join(lines[start:end])
                assert parse(*pair, snippet) == native[:1]
                example["excerpt"] = [start + 1, end]
                groups["excerpts"] += 1
        else:
            outcome = "exact"
            if name == OMISSION:
                native = numbered_interface(raw, original)
                outcome = "restored"
            elif name in CONTINUATIONS:
                native = complete_s300(name, raw, original)
                outcome = "wrapped"
            observed = parse(*pair, raw)
            assert observed == native and observed, path
            example.update(outcome=outcome, rows=len(observed))
        groups[example["outcome"]] += 1
        entries[pair]["fixtures"].append(example)
    assert groups == {
        "exact": 594,
        "refused": 39,
        "excerpts": 5,
        "restored": 1,
        "wrapped": 2,
    }, groups
    assert all(entry["fixtures"] for entry in entries.values())
    return dict(groups)


def named(doc, *labels):
    candidates = citations(guide(doc))
    found = []
    for label in labels:
        (link,) = [r for r in candidates if r["label"] == label]
        found.append(link)
    return found


def paths(rule):
    """Keep every property component verbatim. Skip array indices and dynamic object keys."""
    if isinstance(rule, list):
        assert len(rule) == 1
        return paths(rule[0])
    if not isinstance(rule, dict):
        return [[]]
    return [[name, *suffix] for name, part in rule.items() for suffix in paths(part)]


def controllers():
    items = []
    for operation, path in dashboard.PATHS.items():
        links = named(
            "meraki"
            if operation not in dashboard.network.PATHS
            else "dashboard-network",
            operation,
        )
        assert links[0]["url"].startswith(
            "https://github.com/meraki/openapi/blob/fb8015cc0f90d2c687af9ff0a7b2d13a672a4db6/openapi/spec3.json#L"
        )
        fields = paths(dashboard.FIELDS[operation])
        if operation == dashboard.NEIGHBORS:
            fields.extend(
                [["ports", *suffix] for suffix in paths(dashboard.PORT_OBSERVATION)]
            )
        items.append(
            {
                "profile": dashboard.PROFILE,
                "dataset": dashboard.DATASETS[operation],
                "operation": operation,
                "method": "GET",
                "path": dashboard.ROOT + path,
                "references": links,
                "scope": dashboard.OAUTH_SCOPES[operation],
                "query": ["networkIds[]", "perPage", "startingAfter"]
                if operation in dashboard.PAGED
                else [],
                "fields": fields,
            }
        )
    for key, fields in manager.PROPERTIES.items():
        (row,) = [
            r
            for r in guide("manager").splitlines()
            if r.startswith("| " + chr(96) + key + chr(96) + " |")
        ]
        path = manager.PATHS.get(key)
        assert path in row if path else key == manager.HISTORY and "Export only" in row
        assert str(len(fields)) == row.split("|")[3].strip()
        links = citations(row) + named(
            "manager", "pinned Cisco DevNet example", "sample_sdwan_export.json"
        )
        if path:
            links += named(
                "manager", "DevNet model reader", "operational monitoring reference"
            )
        items.append(
            {
                "profile": manager.PROFILE,
                "dataset": key,
                "method": "GET" if path else None,
                "path": path,
                "references": links,
                "query": ["deviceId"] if key in manager.INDIVIDUAL else [],
                "fields": [["data", f] if path else [f] for f in fields],
            }
        )
    for key, path in center.PATHS.items():
        (line,) = [
            s
            for s in guide("catalyst-center").splitlines()
            if s.startswith("| ") and "| " + chr(96) + path + chr(96) + " |" in s
        ]
        links = citations(line)
        assert len(links) == 4
        fields = [["version"], ["response"]]
        if key in center.COUNT_KEYS:
            fields.extend([["response", v] for v in center.FIELDS[key]])
        elif key == "topology":
            fields.append(["response", "id"])
            for label in ("nodes", "links"):
                fields.extend([["response", label, v] for v in center.FIELDS[label]])
        else:
            assert key in center.COUNT_KEYS.values()
        items.append(
            {
                "profile": center.PROFILE,
                "dataset": key,
                "method": "GET",
                "path": path,
                "sdk": links[0]["label"],
                "references": links,
                "query": ["offset", "limit"] if key in center.COUNT_KEYS else [],
                "fields": fields,
            }
        )
    assert len(items) == 27 and sum(i["method"] == "GET" for i in items) == 26
    for key, properties in apic.FIELDS.items():
        path = apic.PATHS.get(key)
        (line,) = [
            s
            for s in guide("apic").splitlines()
            if s.startswith("| " + chr(96) + key + chr(96) + " |")
        ]
        assert line.split("|")[2].strip().strip(chr(96)) == (path or apic.PARENT[key])
        assert [
            v.strip().strip(chr(96)) for v in line.split("|")[3].split(",")
        ] == properties
        links = named("apic", "synthetic ACI example", "REST API guide")
        if path:
            links += named("apic", "request construction")
            links += (
                named("apic", "tenant list request")
                if key == "fvTenant"
                else named("apic", "class reader", "class selection")
            )
        prefix = [key, "attributes"]
        owner = key
        while owner in apic.PARENT:
            owner = apic.PARENT[owner]
            prefix = [owner, "children", *prefix]
        items.append(
            {
                "profile": apic.PROFILE,
                "dataset": key,
                "method": "GET" if path else None,
                "path": path,
                "references": links,
                "query": [],
                "fields": [["imdata", *prefix, attr] for attr in properties],
            }
        )
    assert len(items) == 57 and sum(i["method"] == "GET" for i in items) == 37
    assert len({(i["profile"], i["dataset"]) for i in items}) == len(items)
    return items


def adapters():
    result = []
    for key, (path, media) in ENDPOINTS.items():
        label = {"eapi": "Arista EOS", "nxapi": "Cisco Nexus"}[key]
        rows = [
            r
            for r in guide("vendor-api").splitlines()
            if r.startswith("| " + label + " | ")
        ]
        assert len(rows) == 2 and path in rows[0]
        links = citations("\n".join(rows))
        # Only the shape of the published writer is indexed. No credentials or payloads.
        from relaymap.vendor_api import request_body

        body = json.loads(
            request_body(key, "version", "0" * 32 if key == "eapi" else None)
        )
        result.append(
            {
                "profile": API_PROFILES[key],
                "dataset": key,
                "method": "POST",
                "path": path,
                "media": media,
                "references": links,
                "fields": paths(body),
            }
        )
    for profile, literal in PAGING.items():
        label = {
            "cisco_ios": "IOS and IOS XE",
            "cisco_nxos": "NX-OS",
            "arista_eos": "EOS",
            "juniper_junos": "Junos",
        }[profile]
        (row,) = [
            r
            for r in guide("sessions").splitlines()
            if r.startswith("| " + label + " | ")
        ]
        assert chr(96) + literal + chr(96) in row
        result.append(
            {
                "profile": profile,
                "dataset": "disable_paging",
                "command": literal,
                "references": citations(row),
            }
        )
    return result


def selectors():
    """Use only worked examples. Operators supply the actual reviewed names or numbers."""
    items = []

    def include(profile, key, source, kind, links):
        fields = list(columns(profile, key))
        if source:
            assert template_files(profile, key) == template_files(*source)
            assert fields == list(columns(*source))
        else:
            assert not template_files(profile, key)
        items.append(
            {
                "profile": profile,
                "dataset": key,
                "example": command_for(profile, key),
                "kind": kind,
                "parser": list(source) if source else None,
                "fields": fields,
                "references": links,
            }
        )

    for profile in scopes.PROFILES:
        (row,) = [
            r
            for r in guide("routing-scopes").splitlines()
            if r.startswith("| " + chr(96) + profile + chr(96) + " |")
        ]
        include(profile, "routes.BLUE", (profile, "routes"), "vrf", citations(row))
    (sentence,) = [
        line
        for line in guide("vlan-queries").splitlines()
        if line.startswith("[Catalyst IOS XE 17.9]")
    ]
    ios, nx, example, layout = citations(sentence)
    for profile in tree_scopes.PROFILES:
        links = [ios, layout] if profile == "cisco_ios" else [nx, example, layout]
        include(profile, "stp.10", ("cisco_ios", "stp"), "vlan", links)
    for profile in route_limits.SUPPORTED:
        (row,) = [
            r
            for r in guide("route-limits").splitlines()
            if r.startswith("| ") and "(" + chr(96) + profile + chr(96) + ")" in r
        ]
        source = (
            (profile, route_limits.SUMMARY) if profile == route_limits.IOS else None
        )
        other = {
            route_limits.NX: "NX-OS expected output",
            route_limits.XR: "XR expected output",
            route_limits.IOS: "paired IOS inputs",
        }
        links = citations(row) + named("route-limits", other[profile])
        for key in (
            ("route_summary",)
            if profile == route_limits.XR
            else ("route_summary", "route_summary.BLUE")
        ):
            assert (
                chr(96) + command_for(profile, key).replace("BLUE", "NAME") + chr(96)
                in row
            )
            include(profile, key, source, "summary", links)
    assert len(items) == 11
    return items


def native_readers(views):
    def records(reader, document, allowed):
        profile = reader.PROFILE
        entries = []
        for key, literal in reader.COMMANDS.items():
            (text,) = [
                line
                for line in guide(document).splitlines()
                if line.startswith("| " + chr(96) + key + chr(96) + " |")
            ]
            assert text.split("|")[2].strip() == chr(96) + literal + chr(96)
            refs = citations(text)
            assert refs and all(r["url"].startswith(allowed) for r in refs)
            if reader is ios_health:
                assert any(
                    "/CiscoTestAutomation/genieparser/blob/" in r["url"] for r in refs
                )
                assert any(r["url"].startswith("https://www.cisco.com/") for r in refs)
                assert literal not in COMMANDS[profile].values()
            exact = []
            for family, rows in views[profile]:
                positions = [
                    i
                    for i, (value, types) in enumerate(rows, 1)
                    if value == literal and "CLI" in types
                ]
                if positions:
                    exact.append({"family": family, "rows": positions})
            assert exact
            entries.append(
                {
                    "profile": profile,
                    "dataset": key,
                    "command": literal,
                    "default": False,
                    "fields": list(columns(profile, key)),
                    "matrix": exact,
                    "references": refs,
                }
            )
        return entries

    profile = junos_tables.PROFILE
    templates = "https://github.com/networktocode/ntc-templates/"
    entries = records(
        junos_tables, "junos-chassis", ("https://www.juniper.net/", templates)
    )
    assert len(entries) == 4 and sum(len(r["fields"]) for r in entries) == 35
    assert (
        len(
            {
                r["command"]
                for r in entries
                if r["command"] not in COMMANDS[profile].values()
            }
        )
        == 3
    )
    health = records(
        ios_health,
        "ios-health",
        (
            "https://www.cisco.com/",
            "https://github.com/CiscoTestAutomation/genieparser/",
            templates,
        ),
    )
    assert len(health) == 3 and sum(len(r["fields"]) for r in health) == 24
    assert all(
        {x["family"] for x in r["matrix"]} == {"cisco@ios", "cisco@ios-xe"}
        for r in health
    )
    return entries + health


def make(repo, directory):
    sources, views = families(directory)
    refs = fixed_references()
    library = files("ntc_templates") / "templates"
    source = subprocess.check_output(
        [
            "git",
            "--no-lazy-fetch",
            "-C",
            str(repo),
            "cat-file",
            "blob",
            COMMIT + ":ntc_templates/templates/index",
        ]
    )
    assert source == (library / "index").read_bytes()
    lines = source.decode("utf8").splitlines()
    pattern = clitable.CliTable("index", str(library))
    entries = {
        (p, k): provenance(p, k, views, pattern, refs, library, lines)
        for p, t in COMMANDS.items()
        for k in t
    }
    groups = attach_cases(repo, entries)
    items = list(entries.values())
    assert {
        (r["profile"], r["dataset"]) for r in items if not r["index_full_match"]
    } == {
        ("cisco_ios", "vlans"),
        ("cisco_ios", "mac"),
        ("cisco_nxos", "vlans"),
        ("juniper_junos", "inventory"),
    }
    assert set(access_tables.COMPACT) <= set(
        entries[access_tables.IOS, access_tables.APS]["fields"]
    )
    assert sum(bool(x["matrix"]) for x in items) == 189
    assert len({t["name"] for x in items for t in x["templates"]}) == 250
    assert len({f["input"] for x in items for f in x["fixtures"]}) == 636
    assert sum(len(x["fields"]) for x in items) == 2560
    index = {
        "ntc": COMMIT,
        "index_sha256": sha(source),
        "families": sources,
        "family_positions": group_positions(views),
        "fixtures": groups,
        "fixed": items,
        "native": native_readers(views),
        "controller": controllers(),
        "transport": adapters(),
        "selection": selectors(),
    }
    for record in (
        items
        + index["native"]
        + index["controller"]
        + index["transport"]
        + index["selection"]
    ):
        assert record["references"]
        for ref in record["references"]:
            url = urlsplit(ref["url"])
            assert url.scheme == "https" and url.netloc in {
                "github.com",
                "developer.cisco.com",
                "manual.mikrotik.com",
                "matrix.ipfabric.io",
                "www.arista.com",
                "www.cisco.com",
                "www.juniper.net",
            }
            assert url.path.startswith("/") and not re.search(
                r"[\s\\<>]", ref["url"]
            ), ref
    return (
        json.dumps(index, ensure_ascii=True, indent=2, sort_keys=True) + "\n"
    ).encode()


def main():
    if not __debug__:
        raise SystemExit("Run this verifier with assertions enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "ntc",
        type=Path,
        help="Local NTC Templates Git repository including the pinned commit",
    )
    parser.add_argument(
        "matrix",
        type=Path,
        help="Directory of 23 unmodified family pages, named by numeric ID with .html extension",
    )
    parser.add_argument(
        "--write",
        type=Path,
        help="Create a separate candidate index. Existing files cannot be replaced.",
    )
    args = parser.parse_args()
    raw = make(args.ntc, args.matrix)
    if args.write:
        with args.write.open("xb") as output:
            output.write(raw)
        print("New candidate only. Review before use.")
    else:
        assert PUBLIC.read_bytes() == raw, (
            "The source index does not match. Inspect a new --write candidate."
        )
        from relaymap.operation_sources import catalog

        assert catalog() == json.loads(raw)
        print("Packaged index and every source binding match.")
    print("245 fixed CLI bindings, 250 NTC templates, 2560 field bindings, 636 inputs.")
    print(
        "3 optional IOS health readers, 24 columns, each command on both IOS family pages."
    )
    print(
        "4 optional Junos readers with 35 output columns. Three additional literal operations and one alternate version reader."
    )
    print(
        "189 exact CLI matches in the corresponding 8.2.0 family pages. 56 without an exact match."
    )
    print(
        "37 GETs, 20 export-only selections, two POST transports, four session settings and eleven selector examples."
    )
    print(sha(raw), len(raw), "bytes")


if __name__ == "__main__":
    main()
