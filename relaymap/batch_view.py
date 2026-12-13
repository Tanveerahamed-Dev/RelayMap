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
    if data.get("repeat"):
        fields += (
            "previous_position",
            "original_position",
            "previous_state",
            "previous_devices",
            "previous_parsed",
            "previous_table_records",
            "previous_findings",
            "previous_snapshot_sha256",
            "export_changed",
            "comparison_basis",
            "new_gap",
            "now_accepted",
            "still_unavailable",
        )
    file = io.StringIO(newline="")
    writer = csv.writer(file)
    writer.writerow(fields)
    for n, row in enumerate(data["jobs"]):
        if previous := data.get("repeat"):
            old = previous["jobs"][n]
            comparison = row.get("table_comparison", {})
            row = {
                **row,
                "comparison_basis": comparison.get("basis"),
                **comparison.get("counts", {}),
                **{
                    k: old[k]
                    for k in (
                        "previous_position",
                        "original_position",
                        "export_changed",
                    )
                },
                **{
                    "previous_" + k: old[k]
                    for k in (
                        "state",
                        "devices",
                        "parsed",
                        "table_records",
                        "findings",
                        "snapshot_sha256",
                    )
                },
            }
        cells = [row.get(k) for k in fields]
        if any(
            isinstance(s, str) and s.lstrip().startswith(("=", "+", "-", "@"))
            for s in cells
        ):
            raise ValueError("invalid batch export field")
        writer.writerow(cells)
    return file.getvalue().encode("utf-8-sig")


# The receipt covers the label map, including sources absent from the job.
# Adding a source must leave previously sealed HTML byte-identical.
_LABELS_029 = {
    "devices": "Devices",
    "toolkit": "Cisco toolkit",
    "dashboard": "Dashboard",
    "manager": "SD-WAN Manager",
    "manager_export": "Manager export",
    "catalyst": "Catalyst Center",
}


def render(data):
    labels = _LABELS_029 if data.get("collector") == "0.29.0" else LABELS
    raw = json.dumps(
        {**data, "labels": labels},
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    raw = raw.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    script, style = _asset("batch.js"), _asset("batch.css")
    if "repeat" in data:
        script += "\n" + _asset("batch-repeat.js")
        style += "\n" + _asset("batch-repeat.css")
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
