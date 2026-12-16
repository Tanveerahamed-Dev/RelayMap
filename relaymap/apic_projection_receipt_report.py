"""Private static HTML for one typed saved APIC projection receipt."""

import base64
from hashlib import sha256
from html import escape
import re

from . import apic_contract as _apic
from .apic_capture import PROJECTION_LIMIT
from .apic_input import LOCAL_ERRORS


_HASH = re.compile(r"[0-9a-f]{64}", re.ASCII)
_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_ERRORS = _apic.ERRORS | LOCAL_ERRORS
_SOURCE = {
    None: "No qualifying saved APIC source",
    _apic.EXPORT: "Saved APIC export",
    _apic.FILES: "Saved APIC class files",
    _apic.LIVE: "Saved controller session (outside this offline inspection)",
    "recovery": "Recovered run (outside this offline inspection)",
}
_STATUS = {
    "bound_original_projection": ("Original bytes and stored projection match", "status-bound"),
    "projected_receipt_only": ("Stored projection receipt only", "status-projection"),
    "held": ("Needs review", "status-held"),
}
_REASON = {
    "requires_direct_offline_apic": "This selection needs a sealed direct offline APIC import.",
    "receipt_outside_plan": "The exact selected receipt number is outside the saved plan.",
    "receipt_not_reached": "The saved run did not reach the exact selected plan slot.",
    "receipt_rejected": "The saved collector rejected this input. No projection is established.",
    "object_outside_capture": "The requested global object number is outside this saved capture.",
    "object_outside_selected_receipt": "That global object number is not in the selected receipt. "
                                       "No nearby object was substituted.",
    "original_not_supplied": "The selected journal and projection agree. No original input was supplied for comparison.",
    "original_and_projection_match": "The selected original independently matches the saved input and canonical projection.",
}
_OUTCOME = {
    "accepted_projection": "Accepted stored projection",
    "verified_empty": "Accepted empty saved class file",
    "accepted_export_without_objects": "Export projection accepted with no retained objects",
    "rejected": "Rejected saved input",
}
_ORIGINAL = {
    "matched_original": "Exact input digest and regenerated projection match",
    "not_supplied": "Original input not supplied",
    "not_compared": "Original requested, but not compared",
}
_COVERAGE = {
    "observed": "Objects observed in this saved projection",
    "not_observed_in_export": "Class not observed in this export",
    "verified_empty": "Verified empty saved class file",
}
_ANCHOR = {
    "capture_plan": "Initial journal capture-plan SHA-256",
    "receipt": "Previous journal-link SHA-256",
}
_LOCAL_NOTES = {"missing_input": "Selected input was missing in the saved run.",
                "unreadable_input": "Selected input was unreadable in the saved run."}
_OBJECT_HOLDS = {"object_outside_capture", "object_outside_selected_receipt"}
_TOP_KEYS = {"schema", "kind", "status", "reason", "selection", "run", "receipt",
             "object", "original", "statement_scope"}
_RUN_KEYS = {"snapshot", "snapshot_sha256", "source", "contract", "scope_plan_sha256",
             "capture_plan_sha256", "chain_tail_sha256", "incomplete", "halt"}
_RUN_PINS = ("scope_plan_sha256", "capture_plan_sha256", "chain_tail_sha256")
_RECEIPT_KEYS = {"number", "receipt_sha256", "previous_receipt_sha256", "previous_anchor",
                 "envelope_file_sha256", "class", "error", "outcome", "input_sha256",
                 "projection_sha256", "projection_bytes", "stored_objects", "input_objects",
                 "omitted_objects", "sample", "class_coverage"}
_PROJECTION_KEYS = {"input_sha256", "projection_sha256", "projection_bytes", "stored_objects",
                    "input_objects", "omitted_objects", "sample", "class_coverage"}


def _require(ok):
    if not ok:
        raise ValueError("invalid typed APIC projection receipt")


def _shape(value, keys):
    _require(type(value) is dict and value.keys() == keys)


def _token(value, tokens):
    return type(value) is str and value in tokens


def _fits(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _int(value, maximum, minimum=1):
    return type(value) is int and minimum <= value <= maximum


def _validate_run(run, unsupported):
    _shape(run, _RUN_KEYS)
    _require(_fits(_HASH, run["snapshot_sha256"])
             and (run["source"] is None or _token(run["source"], _SOURCE))
             and (run["snapshot"] is None or _fits(_ID, run["snapshot"]))
             and (run["contract"] is None
                  or type(run["contract"]) is int and run["contract"] == _apic.CONTRACT))
    if unsupported:
        _require(all(run[k] is None for k in (*_RUN_PINS, "incomplete", "halt")))
        return
    _require(run["source"] in (_apic.EXPORT, _apic.FILES)
             and _fits(_ID, run["snapshot"]) and run["contract"] == _apic.CONTRACT
             and all(_fits(_HASH, run[k]) for k in _RUN_PINS)
             and type(run["incomplete"]) is bool
             and (run["halt"] is None or run["incomplete"] and _token(run["halt"], _ERRORS)))


def _validate_coverage(receipt, export):
    rows, total, kind = receipt["class_coverage"], receipt["stored_objects"], receipt["class"]
    order = tuple(_apic.FIELDS) if export else (kind,)
    _require(type(rows) is list and len(rows) == len(order))
    confirmed = 0
    for expected, row in zip(order, rows, strict=True):
        _shape(row, {"class", "state", "objects"})
        state, count = row["state"], row["objects"]
        _require(row["class"] == expected and _token(state, _COVERAGE))
        if state == "observed":
            _require(_int(count, _apic.MAX_ROWS))
            confirmed += count
        elif state == "verified_empty":
            _require(not export and type(count) is int and count == 0 and total == 0)
        else:
            _require(export and count is None)
    _require(confirmed == total)
    if export and total:
        nodes = rows[0]
        _require(nodes["class"] == _apic.NODES and _int(nodes["objects"], _apic.MAX_NODES))


def _validate_receipt(receipt, run, selection):
    _shape(receipt, _RECEIPT_KEYS)
    number, kind = receipt["number"], receipt["class"]
    first = selection["receipt_number"] == 1
    export = run["source"] == _apic.EXPORT
    _require(_int(number, len(_apic.ROOTS)) and number == selection["receipt_number"]
             and (number == 1 and kind is None if export else _token(kind, _apic.ROOTS))
             and kind == selection["planned_class"] and _token(receipt["outcome"], _OUTCOME)
             and all(_fits(_HASH, receipt[key]) for key in
                     ("receipt_sha256", "previous_receipt_sha256", "envelope_file_sha256"))
             and receipt["previous_anchor"] == ("capture_plan" if first else "receipt")
             and (not first or receipt["previous_receipt_sha256"] == run["capture_plan_sha256"]))
    if receipt["outcome"] == "rejected":
        _require(_token(receipt["error"], _ERRORS) and receipt["error"] == run["halt"]
                 and run["incomplete"] is True
                 and all(receipt[k] is None for k in _PROJECTION_KEYS))
        return
    _require(receipt["error"] is None and _fits(_HASH, receipt["input_sha256"])
             and _fits(_HASH, receipt["projection_sha256"])
             and _int(receipt["projection_bytes"], PROJECTION_LIMIT)
             and _int(receipt["stored_objects"], _apic.MAX_ROWS, 0)
             and _int(receipt["input_objects"], _apic.MAX_ROWS, 0)
             and _int(receipt["omitted_objects"], _apic.CAPTURE_LIMIT, 0)
             and type(receipt["sample"]) is bool
             and receipt["sample"] == (export and receipt["input_sha256"] == _apic.DEMO)
             and (not receipt["sample"] or receipt["projection_sha256"] == _apic.DEMO_PROJECTION))
    count = receipt["stored_objects"]
    expected = ("accepted_projection" if count else
                "accepted_export_without_objects" if export else "verified_empty")
    _require(receipt["outcome"] == expected)
    if not export:
        _require(receipt["input_objects"] == count and receipt["omitted_objects"] == 0
                 and (count > 0 or kind != _apic.NODES))
    _validate_coverage(receipt, export)


def _validate_object(obj, selection, receipt):
    _shape(obj, {"number", "projection_number", "class", "schema_parent", "source_position", "present_fields"})
    kind = obj["class"]
    _require(receipt["outcome"] == "accepted_projection"
             and _token(kind, _apic.FIELDS)
             and _int(obj["number"], _apic.MAX_ROWS) and obj["number"] == selection["object_number"]
             and _int(obj["projection_number"], receipt["stored_objects"])
             and obj["projection_number"] <= obj["number"]
             and obj["schema_parent"] == _apic.PARENT.get(kind))
    fields, pos = obj["present_fields"], obj["source_position"]
    keys = _apic.FIELDS[kind]
    parent, depth = kind, 1
    while parent in _apic.PARENT:
        parent = _apic.PARENT[parent]
        depth += 1
    _require(type(pos) is list and 1 <= len(pos) == depth <= _apic.MAX_DEPTH
             and all(_int(n, _apic.CAPTURE_LIMIT) for n in pos)
             and pos[0] <= receipt["input_objects"]
             and type(fields) is list and 1 <= len(fields) <= len(keys)
             and all(_token(field, keys) for field in fields)
             and fields == [name for name in keys if name in fields]
             and ("rn" if kind in _apic.PARENT else "dn") in fields
             and (kind != _apic.NODES or all(name in fields for name in ("id", "name", "role"))))
    coverage = next((r for r in receipt["class_coverage"] if r["class"] == kind), None)
    _require(coverage is not None and coverage["state"] == "observed")
    if receipt["class"] is not None:
        _require(kind == receipt["class"] and obj["projection_number"] == pos[0])
    else:
        _require(obj["projection_number"] == obj["number"])


def _validate(result):
    _shape(result, _TOP_KEYS)
    status, reason, scope = result["status"], result["reason"], result["statement_scope"]
    _require(type(result["schema"]) is int and result["schema"] == 1
             and result["kind"] == "apic_projection_receipt" and _token(status, _STATUS)
             and _token(reason, _REASON) and type(scope) is str and 1 <= len(scope) <= 1024)
    # The producer's explanatory text is intentionally not rendered. All
    # displayed labels and claims come from this report's fixed vocabulary.
    selection, run, receipt, original, obj = (result[k] for k in
        ("selection", "run", "receipt", "original", "object"))
    _shape(selection, {"receipt_number", "object_number", "planned_class"})
    number, object_number, planned = (selection[k] for k in ("receipt_number", "object_number", "planned_class"))
    _require(_int(number, len(_apic.ROOTS))
             and (object_number is None or _int(object_number, _apic.MAX_ROWS))
             and (planned is None or _token(planned, _apic.ROOTS)))
    unsupported = reason == "requires_direct_offline_apic"
    _validate_run(run, unsupported)
    _shape(original, {"status", "bytes"})
    original_status = original["status"]
    _require(_token(original_status, _ORIGINAL)
             and (_int(original["bytes"], _apic.CAPTURE_LIMIT) if original_status == "matched_original"
                  else original["bytes"] is None))
    if receipt is None:
        _require(status == "held" and obj is None and original_status != "matched_original")
        if unsupported or reason == "receipt_outside_plan":
            _require(planned is None and (not (reason == "receipt_outside_plan" and run["source"] == _apic.EXPORT)
                                          or number > 1))
        else:
            _require(reason == "receipt_not_reached" and run["source"] == _apic.FILES
                     and planned is not None and run["halt"] is not None)
        return selection, run, receipt, original, obj
    _require(not unsupported)
    _validate_receipt(receipt, run, selection)
    if receipt["outcome"] == "rejected":
        _require(status == "held" and reason == "receipt_rejected" and obj is None
                 and original_status != "matched_original")
    else:
        _require(original_status != "not_compared")
        if status == "held":
            _require(reason in _OBJECT_HOLDS and object_number is not None and obj is None)
        else:
            bound = status == "bound_original_projection"
            _require(reason == ("original_and_projection_match" if bound else "original_not_supplied")
                     and original_status == ("matched_original" if bound else "not_supplied")
                     and ((obj is None) == (object_number is None)))
            if obj is not None:
                _validate_object(obj, selection, receipt)
    return selection, run, receipt, original, obj


_STYLE = """
:root{color-scheme:light;--ink:#193644;--navy:#123447;--muted:#48606b;--sheet:#fff;--ground:#edf4f6;
--edge:#c7d9df;--focus:#9a420d;--accent:#087167}*{box-sizing:border-box}
body{margin:0;background:var(--ground);color:var(--ink);font:1rem/1.58 system-ui,"Segoe UI",sans-serif}
header{padding:1.7rem 1rem;background:var(--navy);color:#fff}header>div,main,footer{max-width:63rem;margin:auto}
h1,h2,h3{line-height:1.16;margin:.25rem 0 .55rem}h1{font-size:clamp(2rem,5vw,3.25rem)}
h2{font-size:clamp(1.25rem,3vw,1.65rem)}h3{font-size:1.04rem}header p{color:#e5f1f5;max-width:48rem}
main,footer{padding:.8rem 1rem 1.4rem}section,.card{background:var(--sheet);padding:.85rem 1rem;margin:.78rem 0;
border:1px solid var(--edge);border-radius:.65rem;min-width:0}section{border-top:.26rem solid var(--accent)}
.kicker{color:#a9eee2;font:.81rem/1.3 ui-monospace,monospace;letter-spacing:.04em}
p{margin:.45rem 0 .62rem}.muted,small,footer{color:var(--muted)}
nav ul{padding:0;list-style:none;display:flex;flex-wrap:wrap;gap:.3rem 1.25rem}a,summary{color:#075f56}
summary{cursor:pointer;font-weight:640}a:focus-visible,summary:focus-visible,[tabindex]:focus-visible{
outline:3px solid var(--focus);outline-offset:3px}.skip:not(:focus){position:absolute;width:1px;height:1px;
overflow:hidden;clip-path:inset(50%)}.skip:focus{position:absolute;z-index:1;padding:.35rem;background:white}
dl{display:grid;grid-template-columns:minmax(12rem,auto) minmax(0,1fr);gap:.18rem .8rem;margin:.4rem 0 .8rem}
dt{font-weight:650}dd{margin:0;overflow-wrap:anywhere;word-break:normal}
code{font:.9em/1.35 Consolas,ui-monospace,monospace;overflow-wrap:anywhere}
details{padding:.45rem .7rem;border:1px solid var(--edge);border-radius:.4rem;margin:.5rem 0}
table{border-collapse:collapse;width:100%;font-size:.94rem}caption{text-align:left;color:var(--muted);padding:.45rem 0}
th,td{text-align:left;border-bottom:1px solid var(--edge);padding:.4rem .35rem;vertical-align:top;overflow-wrap:anywhere}
ul.field-keys{display:flex;flex-wrap:wrap;gap:.35rem .7rem;list-style:none;padding:0}
.field-keys li{background:#edf6f5;border:1px solid #d2e5e2;border-radius:.4rem;padding:.18rem .42rem}
.card{border-left:.3rem solid #286b61}.status-held{border-left-color:#925515}.status-projection{border-left-color:#64558a}
.note{padding:.45rem .65rem;border-left:.24rem solid #945915;background:#fff2dd;color:#553919}
@media(max-width:33rem){dl{grid-template-columns:1fr}dd{margin-bottom:.38rem}
section,.card{padding:.65rem .68rem}th,td{padding:.28rem .2rem;font-size:.9rem}}
@media print{header{background:white;color:black}header p,.kicker{color:black}nav,.skip{display:none}}
"""


def _code(value):
    return f"<code>{escape(str(value), quote=True)}</code>"


def _dl(items):
    return "<dl>" + "".join(f"<dt>{label}</dt><dd>{content}</dd>" for label, content in items) + "</dl>"


def _number(value):
    return "Not established" if value is None else f"{value:,}"


def _digest(value):
    return "Not established" if value is None else _code(value)


def _plan_label(run, selection):
    value = selection["planned_class"]
    if value is not None:
        return _code(value)
    if (run["source"] == _apic.EXPORT and run["capture_plan_sha256"] is not None
            and selection["receipt_number"] == 1):
        return "No individual class selected (export)"
    return "No qualifying planned class at this slot"


def _run_section(run, selection, receipt):
    values = (
        ("Saved run ID", "Not established" if run["snapshot"] is None else _code(run["snapshot"])),
        ("Independently supplied snapshot SHA-256", _digest(run["snapshot_sha256"])),
        ("Saved origin", _SOURCE[run["source"]]),
        ("APIC projection contract", _number(run["contract"])),
        ("Selected receipt number (one-based)", _number(selection["receipt_number"])),
        ("Planned class", _plan_label(run, selection)),
    )
    summary = _dl(values)
    if run["incomplete"] is None:
        return summary + "<p>No qualifying offline APIC journal or saved completion state.</p>"
    notice = ("<p class=\"note\">Saved run marked incomplete. This is separate from whether the selected "
              "receipt can be checked.</p>" if run["incomplete"] else
              "<p class=\"muted\">The saved run was not marked incomplete. This is not a completeness "
              "claim about the controller or network.</p>")
    if run["halt"] is not None:
        notice += _dl((("Saved run stop code", _code(run["halt"])),))
    pins = (
        ("Selection-plan SHA-256", _digest(run["scope_plan_sha256"])),
        ("Journal capture-plan SHA-256", _digest(run["capture_plan_sha256"])),
        ("Saved journal tail SHA-256", _digest(run["chain_tail_sha256"])),
    )
    if receipt is not None:
        pins += (
            ("Selected journal-link SHA-256", _digest(receipt["receipt_sha256"])),
            ("Exact saved envelope-file SHA-256", _digest(receipt["envelope_file_sha256"])),
            (_ANCHOR[receipt["previous_anchor"]], _digest(receipt["previous_receipt_sha256"])),
        )
    return (summary + notice + "<details open><summary>Separate SHA-256 receipts</summary>"
            + _dl(pins) + "</details>")


def _coverage(rows):
    if not rows:
        return ""
    table = "".join(
        f'<tr><th scope="row">{_code(item["class"])}</th><td>{_COVERAGE[item["state"]]}</td>'
        f'<td>{_number(item["objects"])}</td></tr>' for item in rows
    )
    return (
        "<details><summary>Saved class coverage for this receipt</summary>"
        "<table><caption>Accepted counts describe only this saved input. "
        "Not observed in an export is not a count of zero.</caption>"
        '<thead><tr><th scope="col">Schema class</th><th scope="col">Coverage state</th>'
        '<th scope="col">Stored objects</th></tr></thead>'
        f"<tbody>{table}</tbody></table></details>"
    )


def _show_original(original):
    record = (("Original bytes check", _ORIGINAL[original["status"]]),)
    if original["bytes"] is not None:
        record += (("Exact independently checked input bytes", _number(original["bytes"])),)
    return _dl(record)


def _projection_section(receipt, original):
    if receipt is None:
        return "<p>No stored projection at the selected slot is established.</p>" + _show_original(original)
    items = (
        ("Saved receipt outcome", _OUTCOME[receipt["outcome"]]),
        ("Saved input SHA-256", _digest(receipt["input_sha256"])),
        ("Stored canonical projection SHA-256", _digest(receipt["projection_sha256"])),
        ("Stored canonical projection bytes", _number(receipt["projection_bytes"])),
        ("Stored projection objects", _number(receipt["stored_objects"])),
        ("Input top-level imdata entries", _number(receipt["input_objects"])),
        ("Omitted entries noted by the saved projector", _number(receipt["omitted_objects"])),
    )
    if receipt["error"] is not None:
        items += (("Saved error code", _code(receipt["error"])),)
        if receipt["error"] in _LOCAL_NOTES:
            items += (("Saved input availability", _LOCAL_NOTES[receipt["error"]]),)
    if receipt["sample"] is True:
        items += (("Source classification", "Pinned fictional teaching sample"),)
    shown = _dl(items) + _show_original(original)
    return (shown + "<p class=\"muted\">Top-level input positions, retained nested objects and omission "
            "counts have different meanings. An omitted entry need not account for every descendant.</p>"
            + _coverage(receipt["class_coverage"]))


def _object_section(obj, selection, original):
    if obj is None:
        requested = selection["object_number"]
        if requested is None:
            return "<p>No individual projection object was requested.</p>"
        return ("<p>No object matching the exact selected ordinal qualifies for display.</p>"
                + _dl((("Requested global object number (one-based)", _number(requested)),)))
    coords = " / ".join([f"imdata entry {obj['source_position'][0]}",
                         *(f"child {n}" for n in obj["source_position"][1:])])
    parent = _code(obj["schema_parent"]) if obj["schema_parent"] is not None else "Root schema class"
    values = (
        ("Global saved-object number (one-based)", _number(obj["number"])),
        ("Receipt-local projected-object number (one-based)", _number(obj["projection_number"])),
        ("Schema class", _code(obj["class"])),
        ("Schema parent class", parent),
        ("Source object coordinates (one-based)", escape(coords)),
    )
    keys = "".join(f"<li>{_code(field)}</li>" for field in obj["present_fields"])
    source_note = ("The supplied original was independently reprojected." if original["status"] == "matched_original"
                   else "These positions are recorded in the stored projection; the original was not freshly checked.")
    return (_dl(values) + '<h3>Present admitted schema field names</h3><ul class="field-keys">'
            + keys + "</ul><p class=\"muted\">Coordinates are array positions, not raw line numbers. "
            + source_note + " Only field names are shown, never attribute values.</p>")


def render_apic_projection_receipt(result) -> bytes:
    """Render only the closed, typed receipt; no response, file or network access."""
    selection, run, receipt, original, obj = _validate(result)
    state, badge = _STATUS[result["status"]]
    reason = _REASON[result["reason"]]
    css_pin = base64.b64encode(sha256(_STYLE.encode()).digest()).decode("ascii")
    csp = ("default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; "
           "frame-src 'none'; " + f"style-src 'sha256-{css_pin}'")
    body = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<title>RelayMap | APIC projection receipt</title><style>{_STYLE}</style></head>
<body><a class="skip" href="#main">Skip to APIC projection receipt</a><header><div>
<p class="kicker">RELAYMAP · PRIVATE OFFLINE REPORT</p><h1>APIC projection receipt</h1>
<p>Trace one saved receipt from the verified journal to the stored object projection.
This report shows evidence positions and schema keys, not controller data values.</p></div></header>
<main id="main" tabindex="-1">
<nav aria-label="Receipt stages"><ul><li><a href="#run">Run and journal</a></li>
<li><a href="#projection">Projection and original input</a></li><li><a href="#object">Selected object</a></li></ul></nav>
<div class="card {badge}"><p><strong>{state}.</strong> {reason}</p></div>
<section id="run" aria-labelledby="run-title"><h2 id="run-title">1. Pinned run and journal</h2>
{_run_section(run, selection, receipt)}</section>
<section id="projection" aria-labelledby="projection-title"><h2 id="projection-title">2. Stored projection and original input</h2>
{_projection_section(receipt, original)}</section>
<section id="object" aria-labelledby="object-title"><h2 id="object-title">3. Selected object shape</h2>
{_object_section(obj, selection, original)}</section>
</main><footer><p>Private local receipt. Matching digests identify bytes, not their author, collection
coverage, live network state, policy enforcement or packet delivery.</p></footer></body></html>""".encode("utf-8")
    _require(len(body) <= 64 << 10)
    return body
