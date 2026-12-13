"""Compare exact published CLI text per family without enabling a new operation."""

import csv
import hashlib
import io
import json
import re
from collections import Counter, defaultdict

from .source_plan import entry_id


def _check(value):
    if not value:
        raise ValueError("inconsistent family evidence")


def _rows(values, size, *, required=False):
    _check(type(values) is list and (values or not required))
    _check(all(type(v) is int and 1 <= v <= size for v in values))
    _check(values == sorted(set(values)))
    return set(values)


def _summary(data, family, operations):
    record = data["families"][family]
    size = record["rows"]
    _check(type(size) is int and size > 0)
    positions = data["family_positions"][family]
    _check(set(positions) == {"api_only", "dual", "cli"})
    api = _rows(positions["api_only"], size)
    both = _rows(positions["dual"], size)
    _check(not both & api)
    occupied = set(api)
    definitions = defaultdict(list)
    for section, entry in operations:
        matches = {m["family"]: m["rows"] for m in entry["matrix"]}
        _check(len(matches) == len(entry["matrix"]))
        group = hashlib.sha256(entry["command"].encode("utf8")).hexdigest()
        definitions[group].append((section, entry, matches.get(family)))
    groups = []
    hashes = set()
    matched = hits = marked = 0
    for claim in positions["cli"]:
        _check(set(claim) == {"rows", "angle", "square", "sha256"})
        numbers = _rows(claim["rows"], size, required=True)
        _check(not numbers & occupied)
        occupied.update(numbers)
        identity = claim["sha256"]
        _check(re.fullmatch("[0-9a-f]{64}", identity) and identity not in hashes)
        hashes.add(identity)
        _check(type(claim["angle"]) is bool and type(claim["square"]) is bool)
        marked += int(claim["angle"] or claim["square"])
        bindings = []
        for section, entry, reference in definitions.get(identity, ()):
            _check(reference == claim["rows"])
            bindings.append(
                {
                    "id": entry_id(section, entry["profile"], entry["dataset"]),
                    "dataset": entry["dataset"],
                    "command": entry["command"],
                }
            )
        if bindings:
            matched += 1
            hits += len(numbers)
        groups.append({**claim, "bindings": bindings})
    _check(occupied == set(range(1, size + 1)))
    _check(
        all(
            positions is None
            for key, alts in definitions.items()
            if key not in hashes
            for section, row, positions in alts
        )
    )
    counts = {
        "published_rows": size,
        "cli_rows": size - len(api),
        "api_only_rows": len(api),
        "dual_rows": len(both),
        "matching_rows": hits,
        "distinct_cli": len(groups),
        "repeated_rows": size - len(api) - len(groups),
        "marked_texts": marked,
        "exact_texts": matched,
        "without_exact_text": len(groups) - matched,
    }
    return {
        "family": family,
        "profile": record["profile"],
        "url": record["url"],
        "table_sha256": record["table_sha256"],
        "counts": counts,
        "api_only": positions["api_only"],
        "dual": positions["dual"],
        "groups": groups,
    }


def audit(data):
    """Count a duplicate command once inside its family, including alternative readers."""
    try:
        _check(set(data["family_positions"]) == set(data["families"]))
        by_profile = defaultdict(list)
        commands = set()
        covered = set()
        for section in ("fixed", "native"):
            for entry in data[section]:
                profile = entry["profile"]
                identity = profile, entry["command"]
                commands.add(identity)
                if entry["matrix"]:
                    covered.add(identity)
                _check(
                    all(
                        data["families"][m["family"]]["profile"] == profile
                        for m in entry["matrix"]
                    )
                )
                by_profile[profile].append((section, entry))
        _check(
            {record["profile"] for record in data["families"].values()}
            == set(by_profile)
        )
        families = []
        total = Counter()
        for family, record in sorted(data["families"].items()):
            view = _summary(data, family, by_profile[record["profile"]])
            total.update(view["counts"])
            families.append(view)
        return {
            "reference": "IP Fabric Feature Matrix 8.2.0",
            "summary": {
                **total,
                "families": len(families),
                "profiles": len(by_profile),
                "choices": sum(len(records) for records in by_profile.values()),
                "profile_commands": len(commands),
                "matched_profile_commands": len(covered),
            },
            "families": families,
        }
    except (LookupError, TypeError, AttributeError, OverflowError):
        raise ValueError("invalid family evidence") from None


def lookup(data, *, family=None, position=None):
    report = audit(data)
    if family is None:
        if position is not None:
            raise ValueError("choose a family for a row lookup")
        return {
            **report,
            "families": [
                {k: v for k, v in f.items() if k not in ("dual", "groups", "api_only")}
                for f in report["families"]
            ],
        }
    view = next((item for item in report["families"] if item["family"] == family), None)
    if view is None:
        raise ValueError("choose an exact family name from sources coverage")
    if position is None:
        return {"reference": report["reference"], **view}
    if (
        type(position) is not int
        or not 1 <= position <= view["counts"]["published_rows"]
    ):
        raise ValueError("choose a one-based command table row from this family")
    slot = next((g for g in view["groups"] if position in g["rows"]), None)
    mode = "api_only" if slot is None else "dual" if position in view["dual"] else "cli"
    return {
        "reference": report["reference"],
        "family": family,
        "url": view["url"],
        "row": position,
        "transport": mode,
        "group": slot,
    }


def export(report):
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    fields = tuple(report["families"][0]["counts"])
    writer.writerow(("family", "profile", *fields, "url", "table_sha256"))
    for row in report["families"]:
        values = [
            row["family"],
            row["profile"],
            *(row["counts"][k] for k in fields),
            row["url"],
            row["table_sha256"],
        ]
        _check(
            not any(
                str(value).lstrip().startswith(("=", "+", "-", "@")) for value in values
            )
        )
        writer.writerow(values)
    return stream.getvalue().encode("utf-8-sig")


def render(report, index_digest):
    from .operation_sources import _asset, _hash

    raw = json.dumps(
        {"index_sha256": index_digest, **report},
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    )
    raw = raw.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    style, script = _asset("matrix.css"), _asset("matrix.js")
    csp = (
        "default-src 'none'; base-uri 'none'; object-src 'none'; form-action 'none'; connect-src 'none'; "
        "script-src " + _hash(script) + " " + _hash(raw) + "; style-src " + _hash(style)
    )
    return (
        _asset("matrix.html")
        .replace("{{CSP}}", csp)
        .replace("{{CSS}}", style)
        .replace("{{JS}}", script)
        .replace("{{DATA}}", raw)
    ).encode("utf8")
