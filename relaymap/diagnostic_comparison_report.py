"""A private, script-free comparison of fixed conditions on two saved runs."""

from collections import Counter
from html import escape
import re

from .diagnostic_expectations import _FIELDS, validate_saved_conditions
from .engine import digest, encode

_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
_RUN = re.compile(r"[0-9a-f]{32}", re.ASCII)
_TOKEN = re.compile(r"[a-z][a-z0-9_]{0,94}", re.ASCII)
_DATASET = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,61}", re.ASCII)
_NET_LITERAL = re.compile(r"[0-9]{1,3}(?:[.][0-9]{1,3}){3}")
_SIDE_NAMES = {
    "met": "Met the reviewed condition", "mismatch": "Different from the reviewed value", "unknown": "Unknown",
}
_BASIS = {
    "recorded": "Recorded observation", "projection": "Projection of recorded fields",
    "modeled_only": "Independent model only",
}
_AVAILABLE = {
    "known_in_both": "Known on both sides", "known_only_before": "Known only before",
    "known_only_after": "Known only after", "known_in_neither": "Known on neither side",
}
_COMPARISONS = {
    "reported_value_comparison": "Compared reported values", "same_independent_acl_model": "Same independent model",
    "inconclusive": "Comparison unavailable",
}
_RELATIONS = {
    "same_recorded_value": "Same recorded value", "different_recorded_value": "Different recorded value",
    "same_modeled_decision": "Same modeled decision",
}
_STATUS = {
    "recorded_conditions_met": "All reviewed values met on this side",
    "recorded_condition_mismatch": "At least one reviewed value differs on this side",
    "insufficient_recorded_evidence": "At least one reviewed value is unknown on this side",
}
_FIELDS_UI = {
    "forward_rib": "Forward RIB", "return_rib": "Return RIB",
    "forward_fib": "Forward FIB", "return_fib": "Return FIB",
    "forward_rib_fib": "Forward RIB/FIB cross-check", "return_rib_fib": "Return RIB/FIB cross-check",
    "detailed_lldp": "Detailed LLDP pair", "forward_path_lldp": "Forward branch/LLDP cross-check",
    "forward_egress_port": "Forward egress/local-port cross-check", "port_status": "Printed port status",
    "vlan_membership": "Saved VLAN membership", "stp_state": "Printed STP state",
    "acl_decision": "Independent ACL decision",
}
_IDENTITY = {
    "reported_identity_matches": "Reported identity matched", "conflict": "Reported continuity conflict",
    "unconfirmed": "Reported continuity not confirmed",
}
_SOURCES = {
    "files": "Imported saved files", "toolkit": "Imported toolkit archive", "ssh": "Saved SSH collection",
    "network": "Saved network collection", "recovery": "Recovered evidence", "provider": "Imported provider",
}
_ACTION = {
    "same_snapshot_id": "Select two distinct saved runs.",
    "site_assignment_changed_or_unpaired": "Check whether both saved runs were assigned to the same reviewed site and method.",
    "acquisition_method_changed_or_unpaired": "Choose comparable saved runs collected or imported by the same reviewed method.",
    "requires_direct_schema3_both_runs": "Choose two direct, verified snapshots that support this comparison.",
    "literal_evidence_scope_or_path_changed": "Check the literal saved scope and contributing roles on both sides before comparing values.",
    "condition_locator_not_bound_to_supplied_run": "Check the required receipt against the independently kept run SHA-256.",
    "current_serial_identity_missing": "Check the current saved identity receipt on each contributing device.",
    "earlier_or_recovered_identity": "Check current identity receipts; an earlier receipt is not a substitute.",
    "serial_set_changed": "Check the saved identity receipts and reviewed device binding on both sides.",
    "device_binding_changed": "Check the saved device binding before attributing a change.",
    "account_assignment_changed": "Check the reviewed collection assignment on both sides.",
}
_VALUE = {"matched_recorded_observations": "Matched saved observations"}
_ROLE_LABEL = {
    "rib": "RIB row", "fib": "FIB row", "forward_rib": "Forward RIB row", "return_rib": "Return RIB row",
    "next_hop_owner": "Next-hop owner", "lldp_forward": "Forward LLDP row", "lldp_reverse": "Reverse LLDP row",
    "port_status": "Port-status row", "vlan_membership": "VLAN-membership source", "stp_state": "STP state row",
}
_STYLE = """
:root{color-scheme:light;--ink:#193647;--muted:#405965;--blue:#10364a;--teal:#0a6157;--line:#c8dce3;--bg:#eef5f7}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:1rem/1.5 system-ui,"Segoe UI",sans-serif}
header{padding:1.8rem 1rem;background:var(--blue);color:white}header>div,main,footer{max-width:69rem;margin:auto}
header p{color:#e2eff3;max-width:60rem}h1{margin:.3rem 0;font-size:clamp(2rem,5vw,3.25rem);line-height:1.04}
h2,h3,h4{line-height:1.17;margin:.16rem 0 .48rem}.kicker{color:#aff0dd;font:.78rem/1.2 ui-monospace,monospace}
main,footer{padding:.7rem 1rem 1.3rem}section{margin:1.35rem 0}.grid,.sides{
display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.66rem}.stats{display:grid;grid-template-columns:
repeat(auto-fit,minmax(min(100%,10rem),1fr));gap:.55rem}.stats strong{display:block;font-size:1.35rem}
article,.tile,.side{background:#fff;border:1px solid var(--line);padding:.7rem .8rem;border-radius:.52rem;min-width:0}
article{margin:.65rem 0}.side{background:#f5fafb;margin:0}.notice{padding:.65rem .8rem;border-left:.27rem solid #b27113;
background:#fff0d5;color:#51380e}.comparison{padding:.55rem .7rem;background:#eef8f5;margin-top:.7rem;border-radius:.4rem}
.comparison.unavailable,.side.unknown{background:#fff0d5;color:#51380e}.side.modeled_only{background:#eeeafd}
code{font: .94em/1.35 Consolas,ui-monospace,monospace;overflow-wrap:anywhere}dt{font-weight:690}dd{margin:0 0 .38rem}
dl{margin:.42rem 0}details{margin:.45rem 0;padding:.35rem .5rem;border:1px solid var(--line);border-radius:.4rem}
summary,a{color:var(--teal);text-underline-offset:.2em}summary{cursor:pointer;font-weight:680;overflow-wrap:anywhere}
a:focus-visible,summary:focus-visible,[tabindex]:focus-visible{outline:3px solid #9a4310;outline-offset:3px}
nav ul{display:flex;flex-wrap:wrap;gap:.35rem 1rem;list-style:none;padding:0}.muted,small,footer{color:var(--muted)}
.skip:not(:focus){position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.skip:focus{position:absolute;top:.5rem;left:.5rem;background:#fff;padding:.4rem;z-index:1}
@media(max-width:680px){.grid,.sides{grid-template-columns:1fr}.tile{padding:.5rem}.side{padding:.55rem}}
@media print{header{background:white;color:black}header p,.kicker{color:black}nav,.skip{display:none}}
"""


def _need(condition, message):
    if not condition:
        raise ValueError(message)


def _pin(x):
    return isinstance(x, str) and _SHA.fullmatch(x) is not None


def _ordinal(x):
    return type(x) is int and 1 <= x <= (1 << 40) - 1


def _safe_label(x):
    return escape(_NET_LITERAL.sub("[address hidden]", x), quote=True)


def _reason(x):
    return x if isinstance(x, str) and _TOKEN.fullmatch(x) else None


def _code(x):
    return f"<code>{escape(str(x), quote=True)}</code>"


def _dl(items):
    return "<dl>" + "".join(f"<dt>{label}</dt><dd>{value}</dd>" for label, value in items) + "</dl>"


def _counts_equal(actual, expected):
    return isinstance(actual, dict) and actual == expected and all(type(v) is int for v in actual.values())


def _side(row, clause, run_id, acl_pin):
    _need(isinstance(row, dict) and row.keys() == {"actual", "state", "basis", "reason", "locators"},
          "invalid before/after recorded condition")
    state, actual, basis = (row[k] for k in ("state", "actual", "basis"))
    locators, reason = row["locators"], row["reason"]
    _need(isinstance(state, str) and state in _SIDE_NAMES and isinstance(locators, list) and len(locators) <= 128,
          "invalid condition evidence state or locator list")
    if state == "unknown":
        _need(actual is None and basis is None and not locators and _reason(reason), "unknown is not an observed value")
        return False
    field = clause["field"]
    expected_basis = ("modeled_only" if field == "acl_decision" else "projection" if field == "vlan_membership"
                      else "recorded")
    _need(isinstance(actual, str) and actual in _FIELDS[field] and basis == expected_basis and locators
          and (state == "met") == (actual == clause["expected"])
          and (reason is None if state == "met" else reason == "qualified_observed_value_differs"),
          "condition value, basis and state must agree")
    for ref in locators:
        _need(isinstance(ref, dict) and _pin(ref.get("sha256")) and _reason(ref.get("role")),
              "unbound saved condition locator")
        if basis == "modeled_only":
            _need(len(locators) == 1 and ref["role"] == "independent_acl_definition" and ref["sha256"] == acl_pin,
                  "unbound separate ACL model locator")
        else:
            _need(ref.get("origin_snapshot") == run_id and _ordinal(ref.get("row"))
                  and isinstance(ref.get("device"), str) and isinstance(ref.get("dataset"), str),
                  "native locator belongs to a different saved input")
    return True


def _validate(result):
    _need(isinstance(result, dict) and type(result.get("schema")) is int and result["schema"] == 1
          and result.get("kind") == "diagnostic_condition_comparison"
          and result.get("status") in ("recorded_condition_comparison", "inconclusive")
          and type(result.get("diagnostic_schema")) is int and result["diagnostic_schema"] in (1, 2),
          "use internally built saved diagnostic comparison output")
    boundary = result.get("reason")
    _need((result["status"] == "inconclusive") == bool(_reason(boundary)) and (boundary is None or _reason(boundary)),
          "invalid saved comparison boundary")
    for key in ("diagnostic_request_sha256", "conditions_sha256"):
        _need(_pin(result.get(key)), "saved comparison requires the reviewed input pins")
    for key in ("conditions_file_sha256", "acl_display_sha256"):
        _need(result.get(key) is None or _pin(result[key]), "invalid optional reviewed input pin")
    rows = result.get("conditions")
    _need(isinstance(rows, list) and 1 <= len(rows) <= 24 and all(isinstance(x, dict) for x in rows),
          "use one to 24 ordered reviewed conditions")
    clauses = [{k: row.get(k) for k in ("id", "field", "expected")} for row in rows]
    reviewed = validate_saved_conditions({"schema": 1, "diagnostic_request_sha256": result["diagnostic_request_sha256"],
                                          "conditions": clauses})
    _need(digest(encode(reviewed)) == result["conditions_sha256"], "reviewed conditions digest does not match")
    side_counts = {"before": Counter(), "after": Counter()}
    for key in side_counts:
        side = result.get(key)
        _need(isinstance(side, dict) and isinstance(side.get("snapshot"), str) and _RUN.fullmatch(side["snapshot"])
              and _pin(side.get("snapshot_sha256")) and isinstance(side.get("snapshot_source"), str),
              "invalid separately pinned saved side")
    avail, comparisons, relations = Counter(), Counter(), Counter()
    for row, clause in zip(rows, clauses, strict=True):
        known = []
        for key, counts in side_counts.items():
            side = row.get(key)
            known.append(_side(side, clause, result[key]["snapshot"], result.get("acl_display_sha256")))
            counts[side["state"]] += 1
        availability = ("known_in_both" if all(known) else "known_only_before" if known[0]
                        else "known_only_after" if known[1] else "known_in_neither")
        _need(row.get("availability") == availability
              and row.get("state_transition") == row["before"]["state"] + "->" + row["after"]["state"],
              "condition availability or transition is inconsistent")
        compare = row.get("comparison")
        _need(isinstance(compare, dict) and isinstance(compare.get("status"), str) and compare["status"] in _COMPARISONS
              and isinstance(compare.get("devices"), list) and len(compare["devices"]) <= 256
              and all(isinstance(x, str) for x in compare["devices"]), "invalid recorded value comparison")
        status, relation, reason = (compare.get(k) for k in ("status", "value_relation", "reason"))
        if status == "inconclusive":
            _need(relation is None and _reason(reason), "unavailable is not a value change")
        else:
            a, b = row["before"], row["after"]
            _need(boundary is None and all(known) and reason is None and a["basis"] == b["basis"],
                  "comparison requires two qualified values in the same basis")
            if status == "same_independent_acl_model":
                _need(relation == "same_modeled_decision" and a["basis"] == "modeled_only"
                      and a["actual"] == b["actual"] and a["locators"] == b["locators"] and not compare["devices"],
                      "the same independent ACL model is not a device comparison")
            else:
                wanted = "same_recorded_value" if a["actual"] == b["actual"] else "different_recorded_value"
                _need(relation == wanted and a["basis"] != "modeled_only" and compare["devices"],
                      "recorded value comparison must not borrow model authority")
        avail[availability] += 1
        comparisons[status] += 1
        relations[relation] += 1
    counts = result.get("counts")
    _need(isinstance(counts, dict) and type(counts.get("conditions")) is int and counts["conditions"] == len(rows)
          and _counts_equal(counts.get("availability"), {k: avail[k] for k in _AVAILABLE})
          and _counts_equal(counts.get("comparisons"), {k: comparisons[k] for k in _COMPARISONS})
          and _counts_equal(counts.get("relations"), {k: relations[k] for k in _RELATIONS}),
          "saved comparison denominator or counts do not match the reviewed conditions")
    for key, values in side_counts.items():
        wanted = ("recorded_condition_mismatch" if values["mismatch"] else
                  "insufficient_recorded_evidence" if values["unknown"] else "recorded_conditions_met")
        _need(result[key].get("status") == wanted and _counts_equal(
            result[key].get("counts"), {"total": len(rows), **{k: values[k] for k in _SIDE_NAMES}}),
            "saved side counts do not match their recorded conditions")
    identity = result.get("continuity")
    _need(isinstance(identity, list) and len(identity) <= 1024 and all(
        isinstance(x, dict) and isinstance(x.get("device"), str) and isinstance(x.get("status"), str)
        and x["status"] in _IDENTITY for x in identity), "invalid reported continuity results")
    names = {x["device"]: x for x in identity}
    _need(len(names) == len(identity) and all(
        name in names and names[name]["status"] == "reported_identity_matches"
        for row in rows if row["comparison"]["status"] == "reported_value_comparison"
        for name in row["comparison"]["devices"]), "value comparison requires reported continuity proof")
    return rows, identity


def _note(reason):
    return '<p>Reason code: ' + _code(reason) + ".</p>" if _reason(reason) else ""


def _locator(ref, label, alias):
    role = _ROLE_LABEL.get(ref["role"], ref["role"].replace("_", " "))
    if ref["role"] == "independent_acl_definition":
        items = [("Separate ACL display SHA-256", _code(ref["sha256"]))]
        for key, title in (("sequence", "Reviewed ACL sequence"), ("line", "Physical line in separate ACL display")):
            if _ordinal(ref.get(key)):
                items.append((title, _code(ref[key])))
        return f"<details><summary>{label} · Independent ACL definition</summary>{_dl(items)}</details>"
    dataset = ref["dataset"]
    items = [
        ("Contributing device label", alias.get(ref["device"], "Not displayed")),
        ("Saved dataset", _code(dataset) if _DATASET.fullmatch(dataset) and not _NET_LITERAL.search(dataset) else "Not displayed"),
        ("One-based native result row", _code(ref["row"])), ("Saved response SHA-256", _code(ref["sha256"])),
    ]
    if _ordinal(ref.get("hop")):
        items.insert(2, ("One-based hop position", _code(ref["hop"])))
    raw = ref.get("raw_lines")
    if isinstance(raw, list):
        lines = ", ".join(str(n) for n in raw[:8] if _ordinal(n))
        if lines:
            items.append(("Physical lines in the saved response", _code(lines)))
    return f"<details><summary>{label} · {escape(role)}</summary>{_dl(items)}</details>"


def _observation(side, label, alias):
    actual, state, basis = (side[k] for k in ("actual", "state", "basis"))
    value = _VALUE.get(actual, actual)
    locators = side["locators"]
    loc = "".join(_locator(r, f"{label} locator {i}", alias) for i, r in enumerate(locators[:2], 1))
    if len(locators) > 2:
        loc += f"<small>Showing the first 2 of {len(locators)} locators in reviewed order.</small>"
    body = ("<p>No qualified value was available from this saved side. This is not a negative result.</p>"
            if state == "unknown" else _dl((("Qualified value", _code(value)), ("Basis", _BASIS[basis]))))
    return (f'<section class="side {state} {basis or ""}" data-side="{label.lower()}" data-state="{state}">'
            f'<h4>{label}: {_SIDE_NAMES[state]}</h4>{body}{_note(side["reason"])}{loc}</section>')


def _condition(row, index, aliases):
    compare = row["comparison"]
    status, relation, reason = (compare[k] for k in ("status", "value_relation", "reason"))
    valid_note = ""
    if relation:
        valid_note = f"<p><strong>{_RELATIONS[relation]}.</strong> " + (
            "This is the same reviewed model, not a difference in device policy." if relation == "same_modeled_decision"
            else "This compares only the qualified values at the reviewed scope; it does not establish a fault, recovery or cause."
        ) + "</p>"
    else:
        action = _ACTION.get(reason, "Check the required saved receipt on each held side; keep missing evidence separate from a change.")
        valid_note = f"<p>{action}</p>"
    devices = compare["devices"]
    n = min(len(devices), 6)
    participants = ", ".join(aliases[name] for name in devices[:n])
    if n:
        valid_note += f"<p>Contributing labels: {participants}" + (f" (showing {n} of {len(devices)})" if n < len(devices) else "") + ".</p>"
    return (f'<article id="condition-{index}" aria-labelledby="q-{index}"><h3 id="q-{index}">'
            f'{index}. {_safe_label(row["id"])} · {_FIELDS_UI[row["field"]]}</h3>'
            f'<p>Reviewed value: {_code(_VALUE.get(row["expected"],row["expected"]))}. '
            f'<strong>{_AVAILABLE[row["availability"]]}.</strong></p><div class="sides">'
            f'{_observation(row["before"],"Before",aliases)}{_observation(row["after"],"After",aliases)}</div>'
            f'<div data-comparison="{status}" class="comparison {"unavailable" if status == "inconclusive" else ""}">'
            f'<h4>{_COMPARISONS[status]}</h4>{_note(reason)}{valid_note}</div></article>')


def _run(side, title):
    stats = side["counts"]
    source = _SOURCES.get(side["snapshot_source"], "Other saved source")
    return (f'<div class="tile"><h3>{title}</h3><p>{_STATUS[side["status"]]}.</p>'
            f'<p>{stats["met"]} met · {stats["mismatch"]} different from reviewed value · {stats["unknown"]} unknown</p>'
            + _dl((("Saved run ID", _code(side["snapshot"])), ("Snapshot SHA-256", _code(side["snapshot_sha256"])),
                   ("Recorded source type", source))) + "</div>")


def _continuity(identity, aliases, before, after):
    if not identity:
        return "<p>No contributing reported device identity was evaluated in this comparison.</p>"
    groups = Counter(row["status"] for row in identity)
    stats = ", ".join(f'{count} {_IDENTITY[key].lower()}' for key, count in groups.items())
    blocks = []
    for row in identity[:16]:
        points = []
        for side, run in (("Before", before), ("After", after)):
            key = side.lower() + "_receipts"
            value = row.get(key)
            receipt = value[0] if isinstance(value, list) and value else None
            if not isinstance(receipt, dict) or not _pin(receipt.get("sha256")) or receipt.get("origin_snapshot") != run:
                continue
            if receipt.get("dataset") not in ("version", "inventory", "system") or not _ordinal(receipt.get("result_number")):
                continue
            points.append((side + " identity source",
                           f'{_code(receipt["dataset"])} · one-based dataset position {_code(receipt["result_number"])}'
                           f' · response SHA-256 {_code(receipt["sha256"])}'))
        body = _dl(points) if points else "<p>No representative current identity receipt shown.</p>"
        blocks.append(f'<details><summary>{aliases[row["device"]]}: {_IDENTITY[row["status"]]}</summary>'
                      f'{_note(row.get("reason"))}{body}</details>')
    more = f"<p>Showing up to 16 of {len(identity)} contributing labels.</p>" if len(identity) > 16 else ""
    return f"<p>{stats}.</p>" + "".join(blocks) + more


def render_diagnostic_comparison(result) -> bytes:
    """Render a closed comparison without exposing raw captures, addresses or identities."""
    rows, identity = _validate(result)
    # Keep exact device values in the local JSON only. Stable report-local labels
    # link receipts, contributing scopes and identity findings without names.
    device_names = sorted({x["device"] for x in identity} | {
        name for row in rows for name in row["comparison"]["devices"]
    } | {
        ref["device"] for row in rows for key in ("before", "after") for ref in row[key]["locators"]
        if row[key]["basis"] in ("recorded", "projection")
    })
    aliases = {x: f"Device {i:02}" for i, x in enumerate(device_names, 1)}
    counts = result["counts"]
    compare_n = counts["comparisons"]["reported_value_comparison"]
    modeled_n = counts["comparisons"]["same_independent_acl_model"]
    held_n = counts["comparisons"]["inconclusive"]
    availability = "".join(f'<div class="tile"><strong>{counts["availability"][k]}</strong>{label}</div>'
                           for k, label in _AVAILABLE.items())
    pins = _dl((
        ("Diagnostic schema", _code(result["diagnostic_schema"])),
        ("Exact diagnostic request SHA-256", _code(result["diagnostic_request_sha256"])),
        ("Canonical reviewed conditions SHA-256", _code(result["conditions_sha256"])),
        ("Exact conditions file SHA-256", _code(result["conditions_file_sha256"]) if result.get("conditions_file_sha256")
         else "Not supplied in this result"),
        ("Independent ACL display SHA-256", _code(result["acl_display_sha256"]) if result.get("acl_display_sha256")
         else "Not selected"),
    ))
    boundary = result["reason"]
    warning = ""
    if boundary:
        warning = ('<aside class="notice"><strong>Comparison held for this saved pair.</strong> '
                   'The individual observations are still shown.'
                   + _note(boundary) + f'<p>{_ACTION.get(boundary, "Check the two exact saved inputs and reviewed scope.")}</p></aside>')
    distribution = ""
    if result["before"]["counts"] == result["after"]["counts"] and counts["relations"]["different_recorded_value"]:
        distribution = ('<p class="notice"><strong>Same counts, different evidence.</strong> '
                        'The totals on the two sides match, but at least one reviewed value differs. Read the individual rows.</p>')
    report = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>RelayMap | Saved diagnostic condition comparison</title><style>{_STYLE}</style></head>
<body><a class="skip" href="#main">Skip to saved comparison</a><header><div>
<p class="kicker">RELAYMAP · PRIVATE OFFLINE REPORT</p><h1>Saved diagnostic condition comparison</h1>
<p><strong>No readiness or live reachability verdict.</strong> Before and after label the selected inputs, not proven order or current network state.</p>
</div></header><main id="main" tabindex="-1">
<nav aria-label="Report sections"><ul><li><a href="#overview">Overview</a></li><li><a href="#conditions">Reviewed conditions</a></li>
<li><a href="#identity">Reported continuity</a></li></ul></nav>
<section id="overview" aria-labelledby="overview-heading"><h2 id="overview-heading">1. What was available?</h2>{warning}
<p><strong>{counts["conditions"]} reviewed conditions.</strong> Every condition stays in the denominator, even if one or both values are unknown.</p>
<div class="stats" aria-label="Evidence availability">{availability}</div>
<p><strong>{compare_n}</strong> reported value comparisons · <strong>{modeled_n}</strong> same independent models ·
<strong>{held_n}</strong> comparisons unavailable. These are counts for the reviewed set, not success scores.</p>
<p>Within qualified reported value comparisons: {counts["relations"]["same_recorded_value"]} same and
{counts["relations"]["different_recorded_value"]} different.</p>
<div class="grid">{_run(result["before"],"Before")}{_run(result["after"],"After")}</div>{distribution}
<details><summary>Exact reviewed input pins</summary>{pins}</details></section>
<section id="conditions" aria-labelledby="conditions-heading"><h2 id="conditions-heading">2. Compare the reviewed conditions</h2>
<p>Read each saved side before reading its comparison. Missing evidence is not a changed value. A mismatch with a reviewed value is not an observed fault.</p>
{"".join(_condition(row, i, aliases) for i, row in enumerate(rows, 1))}</section>
<section id="identity" aria-labelledby="identity-heading"><h2 id="identity-heading">3. Reported device continuity</h2>
<p>Matching reported identity does not establish physical identity. Device labels in this report are aliases; keep the full verified local JSON to resolve them.</p>
{_continuity(identity, aliases, result["before"]["snapshot"], result["after"]["snapshot"])}</section>
</main><footer>Private local report. It does not establish a live forwarding, delivery or policy outcome, recovery, a fault, a cause, or readiness.</footer></body></html>""".encode("utf-8")
    _need(len(report) <= 128 << 10, "saved diagnostic comparison HTML exceeds its output limit")
    return report
