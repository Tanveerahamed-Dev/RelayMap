"""A self-contained private view. Results use the same positions as the review."""

import csv
import io
import json

from .operation_sources import _asset, _hash
from .site_jobs import checksum, encode


def export(doc, results):
    keys = (
        "original_position",
        "position",
        "name",
        "profile",
        "dataset",
        "role",
        "reasons",
        "prior_status",
        "prior_error",
        "prior_command",
        "prior_sha256",
    )
    if results:
        keys += (
            "outcome",
            "current_profile",
            "profile_changed",
            "current_status",
            "current_error",
            "delivery",
            "rows",
            "current_sha256",
        )
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(keys)
    for i, row in enumerate(doc["tables"]):
        data = {**row, "reasons": " ".join(row["reasons"])}
        if results:
            data.update(results["tables"][i])
        record = [data.get(k) for k in keys]
        if any(
            isinstance(v, str) and v.lstrip().startswith(("+", "-", "@", "="))
            for v in record
        ):
            raise ValueError("invalid follow-up export field")
        writer.writerow(record)
    return stream.getvalue().encode("utf-8-sig")


def render(doc, results):
    raw = json.dumps(
        {"plan": doc, "selection_sha256": checksum(encode(doc)), "results": results},
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    raw = raw.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    script = _asset("gaps.js")
    css = _asset("gaps.css")
    policy = (
        "default-src 'none'; base-uri 'none'; object-src 'none'; form-action 'none'; connect-src 'none'; "
        "script-src " + _hash(raw) + " " + _hash(script) + "; style-src " + _hash(css)
    )
    return (
        _asset("gaps.html")
        .replace("{{POLICY}}", policy)
        .replace("{{CSS}}", css)
        .replace("{{SCRIPT}}", script)
        .replace("{{DATA}}", raw)
    ).encode("utf8")
