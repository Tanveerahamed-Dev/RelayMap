"""Private mixed-run view containing only source summaries and local links."""

import csv
import io
import json

from .batch_plan import LABELS
from .operation_sources import _asset, _hash


def export(data):
    fields = (
        "position",
        "name",
        "type",
        "mode",
        "live",
        "dispatch",
        "state",
        "devices",
        "table_records",
        "parsed",
        "receipts",
        "stored_replies",
        "findings",
        "attempts",
        "authenticated",
        "started",
        "finished",
        "snapshot",
        "snapshot_sha256",
    )
    file = io.StringIO(newline="")
    writer = csv.writer(file)
    writer.writerow(fields)
    for row in data["jobs"]:
        cells = [row.get(k) for k in fields]
        if any(
            isinstance(s, str) and s.lstrip().startswith(("=", "+", "-", "@"))
            for s in cells
        ):
            raise ValueError("invalid batch export field")
        writer.writerow(cells)
    return file.getvalue().encode("utf-8-sig")


def render(data):
    raw = json.dumps(
        {**data, "labels": LABELS},
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    raw = raw.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    script, style = _asset("batch.js"), _asset("batch.css")
    policy = (
        "default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; connect-src 'none'; "
        "script-src " + _hash(script) + " " + _hash(raw) + "; style-src " + _hash(style)
    )
    return (
        _asset("batch.html")
        .replace("{{CSP}}", policy)
        .replace("{{CSS}}", style)
        .replace("{{SCRIPT}}", script)
        .replace("{{DATA}}", raw)
    ).encode()
