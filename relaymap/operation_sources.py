"""Offline collection evidence. Only the collector's code defines executable requests."""

import base64
import csv
import hashlib
import io
import json
from importlib.resources import files

from . import __version__, matrix_coverage, route_limits, source_plan
from . import apic_contract as apic
from . import catalyst_contract as center
from . import manager_contract as manager
from . import meraki_contract as dashboard
from .catalog import COMMANDS, DEFAULT_DATASETS, NATIVE, command_for, template_files
from .checks import columns
from .engine import encode, write
from .inventory import API_PROFILES, PAGING
from .storage import create_local_folder, local_folder, local_read
from .vendor_api import ENDPOINTS

INDEX_SHA256 = "b8f300c0f1d94c2795f2cd8f6afb5918b0e082d13843a2be0a14567254b1abc2"
SECTIONS = ("fixed", "native", "controller", "transport", "selection")
RECEIPT = "source-receipt.json"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def _require(ok):
    if not ok:
        raise ValueError("collection evidence differs from the installed catalog")


def entries(data):
    return {
        source_plan.entry_id(section, row["profile"], row["dataset"]): row
        for section in SECTIONS
        for row in data[section]
    }


def _properties(schema):
    if isinstance(schema, list):
        return _properties(schema[0])
    if isinstance(schema, dict):
        return [
            [field, *parts]
            for field, child in schema.items()
            for parts in _properties(child)
        ]
    return [[]]


def _controllers(data):
    live = {
        (dashboard.PROFILE, dashboard.DATASETS[op]): dashboard.ROOT + path
        for op, path in dashboard.PATHS.items()
    }
    live.update({(manager.PROFILE, k): v for k, v in manager.PATHS.items()})
    live.update({(center.PROFILE, k): v for k, v in center.PATHS.items()})
    live.update({(apic.PROFILE, k): v for k, v in apic.PATHS.items()})
    exported = [r for r in data["controller"] if r["method"] is None]
    _require(
        len(exported) == len(apic.PARENT) + 1
        and all(r["path"] is None for r in exported)
        and {(r["profile"], r["dataset"]) for r in exported}
        == {
            (manager.PROFILE, manager.HISTORY),
            *((apic.PROFILE, key) for key in apic.PARENT),
        }
        and len(data["controller"]) == len(live) + len(exported)
    )
    _require(
        live
        == {
            (r["profile"], r["dataset"]): r["path"]
            for r in data["controller"]
            if r["method"] == "GET"
        }
    )
    for r in data["controller"]:
        key = r["dataset"]
        if r["profile"] == dashboard.PROFILE:
            op = r["operation"]
            _require(
                key == dashboard.DATASETS[op]
                and r["scope"] == dashboard.OAUTH_SCOPES[op]
            )
            expected = _properties(dashboard.FIELDS[op])
            if op == dashboard.NEIGHBORS:
                expected.extend(
                    [
                        ["ports", *path]
                        for path in _properties(dashboard.PORT_OBSERVATION)
                    ]
                )
            _require(expected == r["fields"])
        elif r["profile"] == manager.PROFILE:
            _require([p[-1] for p in r["fields"]] == manager.PROPERTIES[key])
        elif r["profile"] == apic.PROFILE:
            path = [key, "attributes"]
            while path[0] in apic.PARENT:
                path = [apic.PARENT[path[0]], "children", *path]
            _require(
                r["fields"] == [["imdata", *path, f] for f in apic.FIELDS[key]]
                and not r["query"]
            )
        elif key in center.COUNT_KEYS:
            _require([p[-1] for p in r["fields"] if len(p) > 1] == center.FIELDS[key])
        elif key == "topology":
            for label in ("nodes", "links"):
                _require(
                    [p[-1] for p in r["fields"] if len(p) == 3 and p[1] == label]
                    == center.FIELDS[label]
                )


def catalog():
    """Read afresh so changed resources cannot hide behind a previous report."""
    raw = files("relaymap").joinpath("source-index.json").read_bytes()
    _require(sha(raw) == INDEX_SHA256)
    data = json.loads(raw)
    _require(len(entries(data)) == sum(len(data[s]) for s in SECTIONS))
    fixed = {(r["profile"], r["dataset"]): r["command"] for r in data["fixed"]}
    _require(fixed == {(p, k): v for p, t in COMMANDS.items() for k, v in t.items()})
    local = data["native"]
    _require(
        {(r["profile"], r["dataset"]): r["command"] for r in local}
        == {(p, k): v for p, t in NATIVE.items() for k, v in t.items()}
    )
    _require(
        all(
            r["command"] == command_for(r["profile"], r["dataset"])
            and r["fields"] == list(columns(r["profile"], r["dataset"]))
            and r["default"] is False
            and r["matrix"]
            for r in local
        )
    )
    library = files("ntc_templates").joinpath("templates")
    for r in data["fixed"]:
        p, k = r["profile"], r["dataset"]
        _require(r["default"] == (k in DEFAULT_DATASETS[p]))
        _require([t["name"] for t in r["templates"]] == list(template_files(p, k)))
        for t in r["templates"]:
            _require(sha(library.joinpath(t["name"]).read_bytes()) == t["sha256"])
        _require(r["fields"] == list(columns(p, k)))
    for r in data["selection"]:
        p, k = r["profile"], r["dataset"]
        _require(
            command_for(p, k) == r["example"] and list(columns(p, k)) == r["fields"]
        )
        if source := r["parser"]:
            _require(template_files(p, k) == template_files(*source))
        else:
            _require(route_limits.special(p, k) and not template_files(p, k))
    _require(
        {r["profile"]: r["command"] for r in data["transport"] if "command" in r}
        == PAGING
    )
    _require(
        {
            r["dataset"]: (r["path"], r["media"])
            for r in data["transport"]
            if r.get("method") == "POST"
        }
        == ENDPOINTS
    )
    _require(
        {
            r["dataset"]: r["profile"]
            for r in data["transport"]
            if r.get("method") == "POST"
        }
        == API_PROFILES
    )
    _controllers(data)
    fixtures = [f for row in data["fixed"] for f in row["fixtures"]]
    counts = {
        key: sum(f["outcome"] == key for f in fixtures)
        for key in ("exact", "refused", "restored", "wrapped")
    }
    counts["excerpts"] = sum("excerpt" in f for f in fixtures)
    _require(
        counts == data["fixtures"]
        and sum(counts.values()) - counts["excerpts"] == len(fixtures)
    )
    return data


def lookup(profile, key=None):
    data = catalog()
    chosen = {
        k: r
        for k, r in entries(data).items()
        if r["profile"] == profile and (key is None or key == r["dataset"])
    }
    if not chosen:
        raise ValueError(
            "unknown source selection, use an exact profile and catalog key"
        )
    return {
        "index_sha256": INDEX_SHA256,
        "ntc": data["ntc"],
        "families": {
            n: s for n, s in data["families"].items() if s["profile"] == profile
        },
        "entries": chosen,
    }


def _csv(data):
    """One cross-reference per field binding or operation with no fields."""
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(
        (
            "section",
            "profile",
            "dataset",
            "command_or_path",
            "matrix_cli",
            "ntc_index_match",
            "ntc_index_line",
            "field_parts",
            "references",
        )
    )
    for section in SECTIONS:
        for r in data[section]:
            hit = (
                "exact"
                if r.get("matrix")
                else "no exact row"
                if section == "fixed"
                else ""
            )
            for field in r.get("fields") or [[]]:
                parts = [field] if isinstance(field, str) else field
                cells = [
                    section,
                    r["profile"],
                    r["dataset"],
                    r.get("command") or r.get("example") or r.get("path") or "",
                    hit,
                    ("full" if r.get("index_full_match") else "prefix")
                    if section == "fixed"
                    else "",
                    str(r.get("index_line", "")),
                    json.dumps(parts, ensure_ascii=True),
                    " ".join(s["url"] for s in r["references"]),
                ]
                if any(v.lstrip().startswith(("=", "+", "-", "@")) for v in cells):
                    raise ValueError("unexpected formula-like cell in source index")
                writer.writerow(cells)
    return buf.getvalue().encode("utf-8-sig")


def _asset(name):
    return (
        files("relaymap")
        .joinpath("ui", name)
        .read_bytes()
        .decode("utf8")
        .replace("\r\n", "\n")
    )


def _hash(text):
    return (
        "'sha256-"
        + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()
        + "'"
    )


def _html(raw):
    text = (
        raw.decode("ascii")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )
    style, script = _asset("sources.css"), _asset("sources.js")
    policy = (
        "default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; connect-src 'none'; "
        "script-src "
        + _hash(script)
        + " "
        + _hash(text)
        + "; style-src "
        + _hash(style)
    )
    return (
        _asset("sources.html")
        .replace("{{CSP}}", policy)
        .replace("{{CSS}}", style)
        .replace("{{JS}}", script)
        .replace("{{DATA}}", text)
    ).encode()


def _bundle(plan):
    data = catalog()
    selection = source_plan.read_plan(plan)
    source_plan.check(selection, entries(data))
    overview = {
        "version": __version__,
        "index_sha256": INDEX_SHA256,
        "profiles": len(COMMANDS),
        "fixed": len(data["fixed"]),
        "native": len(data["native"]),
        "native_exact": sum(bool(r["matrix"]) for r in data["native"]),
        "exact": sum(bool(r["matrix"]) for r in data["fixed"]),
        "get": sum(r["method"] == "GET" for r in data["controller"]),
        "plan_sha256": selection["sha256"] if selection else None,
        "groups": len(selection["groups"]) if selection else 0,
    }
    coverage = matrix_coverage.audit(data)
    overview["coverage"] = coverage["summary"]
    raw = encode({"overview": overview, "catalog": data, "plan": selection})
    result = {
        "sources.json": raw,
        "fields.csv": _csv(data),
        "report.html": _html(raw),
        "coverage.html": matrix_coverage.render(coverage, INDEX_SHA256),
        "coverage.csv": matrix_coverage.export(coverage),
    }
    receipt = encode(
        {
            "overview": overview,
            "files": {
                name: {"sha256": sha(b), "bytes": len(b)} for name, b in result.items()
            },
        }
    )
    result[RECEIPT] = receipt
    result["sources.sha256"] = (sha(receipt) + "\n").encode("ascii")
    return result, {**overview, "sha256": sha(receipt)}


def _check(folder, items):
    if {p.name for p in folder.iterdir()} != set(items):
        raise ValueError("missing or unexpected source report file")
    for name, body in items.items():
        if local_read(folder / name, len(body), expected=len(body)) != body:
            raise ValueError(
                "source report changed or needs its original plan and version"
            )


def build(out, plan=None, *, stop=None):
    items, info = _bundle(plan)
    if stop is not None and stop.is_set():
        raise InterruptedError
    folder = create_local_folder(out)
    for name, body in items.items():
        write(folder / name, body)
    _check(folder, items)
    return info


def verify(out, plan=None, *, expected=None):
    items, info = _bundle(plan)
    if expected is not None and expected != info["sha256"]:
        raise ValueError(
            "source report digest does not match this catalog, plan and version"
        )
    _check(local_folder(out), items)
    return info
