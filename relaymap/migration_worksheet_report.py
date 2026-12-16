"""Private read-only view of declared migration labels and independent saved facts."""

from collections import Counter
from html import escape

from .migration_worksheet_labels import display_migration_label, display_migration_port
import re

from .engine import digest, encode

_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
_RUN = re.compile(r"[0-9a-f]{32}", re.ASCII)
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", re.ASCII)
_DEVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", re.ASCII)
_PORT = re.compile(r"[A-Za-z][A-Za-z0-9/-]{0,63}", re.ASCII)
_SCOPE_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", re.ASCII)
_REASON = re.compile(r"[a-z][a-z0-9_]{0,119}", re.ASCII)
_PRINTED = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,27}", re.ASCII)
_STATUS = {"reviewed_fields_recorded": "Reviewed fields recorded", "needs_review": "Needs review"}
_ENDPOINT = {
    "recorded_source_learned_label": "Recorded source-local learned label",
    "not_selected": "No source endpoint observation selected",
    "needs_review": "Source endpoint evidence needs review",
}
_MAP = {
    "unique_declared_mapping": "One declared mapping in this plan",
    "duplicate_declared_mapping": "Duplicate declared mapping",
    "competing_declared_mapping": "Competing declared mappings",
    "same_declared_endpoint": "Source and target name the same declared endpoint",
}
_ROLES = {"source": "Source plan role", "target": "Target plan role", "source_endpoint": "Source-only endpoint evidence", "plan": "Declared plan"}
_METHOD = {"files": "Imported saved files", "toolkit": "Imported toolkit captures", "ssh": "Saved SSH collection",
           "network": "Saved network collection", "recovery": "Recovered saved input"}
_BASIS = {"current": "Current in this saved run, not live", "retained": "Retained earlier evidence",
          "continued": "Earlier continued evidence", "recovery": "Recovered saved input", "controller": "Controller projection",
          "unavailable": "No qualifying saved source"}
_FIELD_LINES = {"ports": ("header_line", "status_line"), "switchports": ("name_line", "mode_line",
                 "membership_line", "membership_end_line"), "arp": ("row_line",), "mac": ("row_line",)}
_SOURCE_NAMES = {"ports": "Saved port status table", "switchports": "Saved switchport display",
                 "arp": "Saved source ARP display", "mac": "Saved source MAC forwarding table"}
_LABELS = {
    "header_line": "Port status heading", "status_line": "Selected port status row", "name_line": "Selected switchport name",
    "mode_line": "Printed operational mode", "membership_line": "Selected VLAN evidence start",
    "membership_end_line": "Selected VLAN evidence end", "row_line": "Selected source observation",
}
_SCOPE = (
    "This is a review of declared labels and separate saved observations. It is not a cutover decision. "
    "Matching declared VLAN numbers or L2 labels do not establish equivalent L2 scope."
)
_NEXT = {
    "logical_interface_label_not_a_cable": "Check the exact physical chassis and member port in the reviewed plan. A logical interface is not a cable landing.",
    "duplicate_declared_mapping": "Compare the listed plan rows and remove the duplicate declaration from the plan before asking for a new review.",
    "competing_declared_mapping": "Reconcile the listed plan rows. Keep each approved intended cable label and physical landing separate.",
    "same_declared_endpoint": "Check the two declared endpoint roles. Do not treat a repeated label as a verified move.",
    "selected_vlan_unlisted_in_saved_field": "Check the selected VLAN against the exact saved field on this side. This does not show whether a frame passed.",
    "recorded_port_status_other_than_connected": "Read the exact saved status token. Do not treat it as current link health.",
    "exact_local_port_labels_do_not_correspond": "Check that both declared table labels refer to the same selected port on this side.",
    "earlier_or_recovered": "Check a current saved input for this selected role. An earlier table does not establish the value.",
    "exact_device_not_in_saved_snapshot": "Check the exact selected device label against this pinned saved run.",
    "learned_label_differs_from_declared_source_port": "Compare the observed source-local label with the declared source port; do not transfer it to the target.",
    "source_selected_vlan_not_listed": "Check the exact reported VLAN membership before using the source-local observation.",
    "requires_current_saved_nexus_source": "Check that the selected source has current supported Nexus endpoint receipts in this saved run.",
    "source_saved_port_fields_unqualified": "Check the saved source-only port and VLAN evidence independently.",
    "saved_port_vlan_fields_disagree": (
        "Read both saved replies using this role's port status and VLAN membership locators. "
        "Check the exact saved run, device, port and selected VLAN. The two printed fields do not establish live state or physical attachment."
    ),
    "source_saved_port_vlan_fields_disagree": (
        "Keep the source-only ARP and MAC observations separate. Check the two saved port and VLAN replies "
        "for the same source scope before qualifying the learned label. It does not identify a cable landing or a move."
    ),
}


def _need(condition, message):
    if not condition:
        raise ValueError(message)


def _fit(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _number(value):
    return type(value) is int and 1 <= value <= (1 << 31) - 1


def _code(value):
    return f"<code>{escape(str(value), quote=True)}</code>"


def _label(value):
    return escape(display_migration_label(value), quote=True)


def _port_label(value):
    return escape(display_migration_port(value), quote=True)


def _lookup(mapping, key, missing):
    return mapping.get(key, missing) if isinstance(key, str) else missing


def _dl(rows):
    return "<dl>" + "".join(f"<dt>{label}</dt><dd>{value}</dd>" for label, value in rows) + "</dl>"


def _check_receipt(ref, run, device, dataset, qualified):
    if ref is None and not qualified:
        return
    _need(isinstance(ref, dict) and ref.get("dataset") == dataset and ref.get("snapshot") == run
          and ref.get("device") == device and _fit(_RUN, ref.get("origin_snapshot"))
          and _fit(_SHA, ref.get("sha256")) and _number(ref.get("result_number")) and _number(ref.get("device_number"))
          and isinstance(ref.get("raw_lines"), dict) and isinstance(ref.get("basis"), str) and ref["basis"] in _BASIS,
          "invalid saved worksheet source locator")
    origin_pin = ref.get("origin_snapshot_sha256")
    _need((origin_pin is None or _fit(_SHA, origin_pin))
          and (ref["basis"] != "current" or (ref["origin_snapshot"] == run and origin_pin is None))
          and (ref["basis"] not in ("retained", "continued") or (ref["origin_snapshot"] != run and origin_pin is not None)),
          "saved worksheet locator has inconsistent origin")
    if qualified:
        lines = ref["raw_lines"]
        _need(ref.get("kind") == "raw_field_receipt" and ref["basis"] == "current" and _number(ref.get("row"))
              and lines.keys() == set(_FIELD_LINES[dataset]) and all(_number(x) for x in lines.values()),
              "recorded field needs a bound current physical-line receipt")
    else:
        _need(ref.get("kind") == "native_table_receipt" and ref.get("row") is None and ref["raw_lines"] == {},
              "an unknown field cannot claim a qualified raw receipt")


def _side(side, run):
    _need(isinstance(side, dict) and side.get("status") in ("recorded_fields", "needs_review"), "invalid worksheet side")
    choice = side.get("selection")
    _need(isinstance(choice, dict) and choice.keys() == {"device", "port", "switchport", "vlan", "l2_scope"}
          and _fit(_DEVICE, choice["device"]) and _fit(_PORT, choice["port"]) and _fit(_PORT, choice["switchport"])
          and type(choice["vlan"]) is int and 1 <= choice["vlan"] <= 4094 and _fit(_SCOPE_LABEL, choice["l2_scope"]),
          "invalid literal migration selection")
    reason = side.get("reason")
    _need((reason is None if side["status"] == "recorded_fields" else _fit(_REASON, reason)),
          "invalid worksheet side qualification")
    for key, dataset in (("port_status", "ports"), ("switchport_membership", "switchports")):
        fact = side.get(key)
        _need(isinstance(fact, dict) and fact.get("state") in ("recorded", "unknown"), "invalid worksheet fact state")
        detail, why = fact.get("value"), fact.get("reason")
        known = fact["state"] == "recorded"
        if known:
            _need(isinstance(detail, dict) and why is None, "recorded worksheet field lacks value")
            if key == "port_status":
                _need(_fit(_PRINTED, detail.get("status")), "invalid printed port status")
            else:
                _need(detail.get("membership") in ("listed", "unlisted")
                      and detail.get("mode") in ("access", "static access", "trunk")
                      and detail.get("source_field") in ("access_vlan", "trunking_vlans"),
                      "invalid recorded VLAN membership field")
        else:
            _need(detail is None and _fit(_REASON, why) and side["status"] != "recorded_fields",
                  "unknown worksheet field cannot supply a recorded value")
        _check_receipt(fact.get("receipt"), run, choice["device"], dataset, known)
    return choice


def _endpoint(row, source, run):
    ep = row.get("source_endpoint")
    _need(isinstance(ep, dict) and isinstance(ep.get("status"), str) and ep["status"] in _ENDPOINT,
          "missing independent source endpoint disposition")
    status, select, why = (ep.get(key) for key in ("status", "selection", "reason"))
    locators, candidate = ep.get("locators"), ep.get("observed_candidate")
    _need(isinstance(locators, list) and len(locators) <= 2 and (select is None) == (status == "not_selected")
          and (why is None if status != "needs_review" else _fit(_REASON, why)), "invalid source-only endpoint evidence")
    if select is not None:
        _need(isinstance(select, dict) and select.keys() == {"address", "arp_context"},
              "missing exact source-only endpoint selection")
    if candidate is not None:
        _need(isinstance(candidate, dict) and candidate.get("device") == source["device"]
              and candidate.get("vlan") == source["vlan"] and _fit(_PORT, candidate.get("port")) and len(locators) == 2
              and select is not None, "source candidate must have its separate location scope and two saved receipts")
        for dataset, ref in zip(("arp", "mac"), locators, strict=True):
            _check_receipt(ref, run, source["device"], dataset, True)
    else:
        _need(not locators and status != "recorded_source_learned_label", "recorded source candidate is absent")
    if status == "recorded_source_learned_label":
        selected = row["source"]
        membership = selected["switchport_membership"].get("value") or {}
        expected_kind = ("selected_trunk_local_learned_label" if membership.get("mode") == "trunk"
                         else "selected_access_local_learned_label")
        _need(candidate["port"] == source["port"] and ep.get("local_label_kind") == expected_kind
              and selected["status"] == "recorded_fields" and membership.get("membership") == "listed",
              "recorded learned label must match the exact current named source")
    return select


def _validate(result):
    _need(isinstance(result, dict) and type(result.get("schema")) is int and result["schema"] == 1
          and result.get("kind") == "saved_migration_worksheet" and isinstance(result.get("status"), str)
          and result["status"] in _STATUS and _fit(_SHA, result.get("plan_sha256"))
          and (result.get("plan_file_sha256") is None or _fit(_SHA, result["plan_file_sha256"])),
          "use the exact reviewed migration worksheet result")
    for key in ("source", "target"):
        side = result.get(key)
        _need(isinstance(side, dict) and _fit(_RUN, side.get("snapshot")) and _fit(_SHA, side.get("sha256"))
              and isinstance(side.get("method"), str), "invalid independently saved worksheet input")
    _need(result["source"]["snapshot"] != result["target"]["snapshot"]
          or result["source"]["sha256"] == result["target"]["sha256"],
          "one saved run identity cannot bind two different role snapshots")
    rows = result.get("rows")
    _need(isinstance(rows, list) and 1 <= len(rows) <= 24
          and all(isinstance(r, dict) and _fit(_ID, r.get("id")) for r in rows), "use 1 to 24 ordered declared rows")
    ids = {row["id"] for row in rows}
    _need(len({x.casefold() for x in ids}) == len(rows), "repeated worksheet row ID")
    run_a, run_b = result["source"]["snapshot"], result["target"]["snapshot"]
    declared, counts = [], Counter()
    for row in rows:
        a, b = _side(row.get("source"), run_a), _side(row.get("target"), run_b)
        endpoint = _endpoint(row, a, run_a)
        declared.append({"id": row["id"], "source": a, "target": b, "source_endpoint": endpoint})
        relation = {"scope_labels": "same_declared_label" if a["l2_scope"] == b["l2_scope"] else "different_declared_labels",
                    "vlan_numbers": "same_declared_vlan_number" if a["vlan"] == b["vlan"] else "different_declared_vlan_numbers",
                    "equivalence": "not_established"}
        _need(row.get("declared_relation") == relation, "declared VLAN or L2 labels cannot establish equivalent scope")
        mapping = row.get("mapping")
        _need(isinstance(mapping, dict) and isinstance(mapping.get("status"), str) and mapping["status"] in _MAP
              and isinstance(mapping.get("conflicting_row_ids"), list) and len(mapping["conflicting_row_ids"]) <= 23
              and all(_fit(_ID, x) and x in ids and x != row["id"] for x in mapping["conflicting_row_ids"]),
              "unknown referenced plan row")
        marks = row.get("review_marks")
        _need(isinstance(marks, list) and len(marks) <= 16 and all(isinstance(mark, dict)
              and isinstance(mark.get("side"), str) and mark["side"] in _ROLES
              and _fit(_REASON, mark.get("code")) and mark.get("effect") in ("hold", "observation") for mark in marks),
              "invalid typed worksheet review mark")
        held = any(mark["effect"] == "hold" for mark in marks)
        _need(row.get("status") == ("needs_review" if held else "reviewed_fields_recorded")
              and (held or (row["source"]["status"] == row["target"]["status"] == "recorded_fields"
                            and row["source_endpoint"]["status"] != "needs_review"
                            and mapping["status"] == "unique_declared_mapping"
                            and all(side["switchport_membership"]["value"]["membership"] == "listed"
                                    for side in (row["source"], row["target"])))),
              "held or unlisted evidence cannot be promoted")
        counts[row["status"]] += 1
        counts["mapping_conflicts"] += mapping["status"] != "unique_declared_mapping"
        counts[{"recorded_source_learned_label": "source_learned_labels", "not_selected": "source_endpoint_unselected",
                "needs_review": "source_endpoint_needs_review"}[row["source_endpoint"]["status"]]] += 1
    canonical = {"schema": 1, "source_snapshot_sha256": result["source"]["sha256"],
                 "target_snapshot_sha256": result["target"]["sha256"], "rows": declared}
    _need(digest(encode(canonical)) == result["plan_sha256"], "worksheet rows do not echo the pinned canonical plan")
    want = {"rows": len(rows), **{k: counts[k] for k in (*_STATUS, "mapping_conflicts", "source_learned_labels",
                                                       "source_endpoint_unselected", "source_endpoint_needs_review")}}
    actual = result.get("counts")
    _need(isinstance(actual, dict) and actual == want and all(type(v) is int for v in actual.values())
          and result["status"] == ("needs_review" if counts["needs_review"] else "reviewed_fields_recorded"),
          "worksheet denominator or reviewed states do not match")
    return rows

_STYLE = """
:root{color-scheme:light;--ink:#173749;--quiet:#415c69;--nav:#11384b;--teal:#095f54;--line:#c8dce2;--bg:#eef5f7}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:1rem/1.55 system-ui,"Segoe UI",sans-serif}
header{background:var(--nav);color:white;padding:1.75rem 1rem}header>div,main,footer{max-width:70rem;margin:auto}
header p{max-width:62rem;color:#e3eff2}.kicker{color:#a9eddf;font:.77rem/1.2 ui-monospace,monospace}
h1{margin:.28rem 0;line-height:1.06;font-size:clamp(2rem,5vw,3.1rem)}h2,h3,h4{line-height:1.19;margin:.25rem 0 .5rem}
main,footer{padding:.65rem 1rem 1.3rem}section{margin:1.25rem 0}article,.tile,.side{background:white;border:1px solid
var(--line);border-radius:.55rem;padding:.7rem .8rem;min-width:0}article{margin:.7rem 0}article:target{outline:2px solid var(--teal);outline-offset:2px}
.sides{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.65rem}.side{background:#f5fafb}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,9rem),1fr));gap:.5rem}.tile strong{display:block;font-size:1.3rem}
.notice{background:#fff1da;color:#4c3417;border-left:.24rem solid #a46415;padding:.55rem .7rem}
.badge{display:inline-block;background:#e1f3ee;padding:.16rem .44rem;border-radius:.35rem;color:#234d44;font-weight:680}
.badge.held{background:#ffecd9;color:#63390f}.endpoint{background:#f0f7f7;padding:.55rem .65rem;border-radius:.42rem}
.status-list a{font-weight:670}a,summary{color:var(--teal);text-underline-offset:.22em}
a:focus-visible,summary:focus-visible,[tabindex]:focus-visible{outline:3px solid #9a4300;outline-offset:3px}
.skip:not(:focus){position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.skip:focus{position:absolute;top:.5rem;left:.5rem;background:white;z-index:1;padding:.4rem}
nav ul{display:flex;flex-wrap:wrap;gap:.3rem 1rem;list-style:none;padding:0}dl{margin:.4rem 0}
dt{font-weight:690}dd{margin:0 0 .38rem}details{margin:.4rem 0;border:1px solid var(--line);padding:.36rem .5rem;border-radius:.4rem}
summary{cursor:pointer;font-weight:670;overflow-wrap:anywhere}code{font:.91em/1.35 Consolas,ui-monospace,monospace;overflow-wrap:anywhere}
.muted,small,footer{color:var(--quiet)}.check{margin:.35rem 0}
@media(max-width:680px){.sides{grid-template-columns:1fr}main,footer{padding-left:.75rem;padding-right:.75rem}}
@media print{header{background:white;color:black}header p,.kicker{color:black}nav,.skip{display:none}}
"""


def _receipt(ref, title):
    if ref is None:
        return ""
    dataset = ref["dataset"]
    pairs = [
        ("Saved source", _SOURCE_NAMES[dataset]),
        ("Basis", _lookup(_BASIS, ref["basis"], "Not shown")),
        ("One-based saved device position", _code(ref["device_number"])),
        ("One-based saved dataset position", _code(ref["result_number"])),
        ("Selected saved run ID", _code(ref["snapshot"])),
        ("Source run ID", _code(ref["origin_snapshot"])),
        ("Saved response SHA-256", _code(ref["sha256"])),
    ]
    if ref.get("origin_snapshot_sha256") is not None:
        pairs.append(("Earlier source snapshot SHA-256", _code(ref["origin_snapshot_sha256"])))
    if ref["kind"] == "raw_field_receipt":
        pairs.append(("One-based native result row", _code(ref["row"])))
        pairs.extend((f"Physical line in saved response: {_LABELS[k]}", _code(ref["raw_lines"][k]))
                     for k in _FIELD_LINES[dataset])
    else:
        pairs.append(("Qualification", "Saved table reference only. No exact value or physical line was qualified."))
    return f"<details><summary>{title}</summary>{_dl(pairs)}</details>"


def _field(side, key, title):
    fact = side[key]
    heading = "<h4>" + title + "</h4>"
    if fact["state"] == "unknown":
        details = f'<p><strong>Unknown.</strong> No qualified saved value. Reason: {_code(fact["reason"])}.</p>'
    elif key == "port_status":
        value = fact["value"]
        v = value.get("vlan_id")
        shown = [("Printed saved status", _code(value["status"]))]
        if (isinstance(v, str) and re.fullmatch(r"(?:[0-9]{1,4}|trunk|routed|monitor|--)", v)
                or type(v) is int and 1 <= v <= 4094):
            shown.append(("Printed VLAN column token", _code(v)))
        details = "<p><strong>Recorded field.</strong> Not current link health.</p>" + _dl(shown)
    else:
        value = fact["value"]
        field = "Access VLAN field" if value["source_field"] == "access_vlan" else "Printed trunk VLAN list"
        details = "<p><strong>Recorded field.</strong> Does not show whether a frame passed.</p>" + _dl((
            ("Selected VLAN in this field", _code(value["membership"])),
            ("Printed operational mode", _code(value["mode"])), ("Field tested", field),
        ))
    caption = (title + " source locator" if fact["state"] == "recorded" else title + " saved table reference")
    return heading + details + _receipt(fact.get("receipt"), caption)


def _full_side(row, role):
    side, title = row[role], _ROLES[role]
    selection = side["selection"]
    exact = _dl((
        ("Declared device label", _label(selection["device"])),
        ("Declared port-status label", _port_label(selection["port"])),
        ("Declared switchport label", _port_label(selection["switchport"])),
        ("Declared VLAN", _code(selection["vlan"])), ("Declared L2 scope label", _label(selection["l2_scope"])),
    ))
    reason = f'<p>Side reason: {_code(side["reason"])}.</p>' if side.get("reason") else ""
    note = "Selected saved fields recorded" if side["status"] == "recorded_fields" else "Selected side needs review"
    return (f'<div class="side" data-role="{role}"><h4>{title}</h4>{exact}<p><strong>{note}.</strong></p>{reason}'
            f'{_field(side,"port_status","Port status")}{_field(side,"switchport_membership","VLAN membership")}</div>')


def _endpoint_display(ep):
    state = ep["status"]
    content = f'<p><strong>{_ENDPOINT[state]}.</strong></p>'
    show = ep["observed_candidate"]
    if show is not None:
        label = ep.get("local_label_kind") if state == "recorded_source_learned_label" else None
        origin = ("A saved source-local trunk observation" if label == "selected_trunk_local_learned_label"
                  else "A saved source-local access-port observation" if label == "selected_access_local_learned_label"
                  else "A source-local candidate, not qualified for the reviewed source port"
                  if ep.get("reason") == "source_saved_port_vlan_fields_disagree"
                  else "A source-local candidate, not attached to the reviewed source role")
        content += (f'<p>{origin}: <strong>{_port_label(show["port"])}</strong>. The endpoint address and MAC are not displayed.</p>'
                    + "".join(_receipt(ref, f"Source-only locator {i}: {_SOURCE_NAMES[ref['dataset']]}")
                              for i, ref in enumerate(ep["locators"], 1)))
    if ep.get("reason") is not None:
        content += f'<p>Reason: {_code(ep["reason"])}.</p>'
    if state != "not_selected":
        content += ("<p>A source-local learned label does not identify a direct endpoint attachment or cable landing. "
                    "It supplies no target-port or endpoint-move evidence.</p>")
    return f'<div class="endpoint" data-endpoint="{state}"><h4>Independent source endpoint check</h4>{content}</div>'


def _marks(row):
    rows = []
    for mark in row["review_marks"]:
        side, code, effect = (mark[k] for k in ("side", "code", "effect"))
        next_check = _NEXT.get(code)
        if next_check is None:
            next_check = ("Check the source-only ARP and MAC table locators at the exact reviewed scope." if side == "source_endpoint"
                          else "Check the exact declared port label and the required saved field on this side.")
        title = "Check needed" if effect == "hold" else "Saved observation"
        rows.append(f'<li class="check"><strong>{title} · {_ROLES[side]}:</strong> {_code(code)}. {next_check}</li>')
    return ("<h4>What to check next</h4><ul>" + "".join(rows) + "</ul>" if rows else
            "<p>No hold was reported for these selected saved fields. This is not approval to make a change.</p>")


def _row(row, i, index):
    state = row["status"]
    scope, vlan = (row["declared_relation"][key] for key in ("scope_labels", "vlan_numbers"))
    scope_text = "The declared L2 labels match" if scope == "same_declared_label" else "The declared L2 labels differ"
    vlan_text = "the declared VLAN numbers match" if vlan == "same_declared_vlan_number" else "the declared VLAN numbers differ"
    mapping = row["mapping"]
    related = ", ".join(f'<a href="#row-{index[label]}">{_label(label)}</a>' for label in mapping["conflicting_row_ids"])
    text = f'<p><strong>{_MAP[mapping["status"]]}.</strong>' + (f" Related reviewed rows: {related}." if related else "") + "</p>"
    return (f'<article id="row-{i}" tabindex="-1" aria-labelledby="row-heading-{i}" data-state="{state}">'
            f'<h3 id="row-heading-{i}">{i}. Declared row {_label(row["id"])}</h3>'
            f'<p class="badge {"held" if state == "needs_review" else ""}">{_STATUS[state]}</p>{text}'
            f'<p>{scope_text} and {vlan_text}. Equivalent L2 scope is not established.</p>'
            f'<div class="sides">{_full_side(row, "source")}{_full_side(row, "target")}</div>'
            f'{_endpoint_display(row["source_endpoint"])}{_marks(row)}</article>')


def _run(value, label):
    return (f'<div class="tile"><h3>{label}</h3>' + _dl((
        ("Saved run ID", _code(value["snapshot"])), ("Snapshot SHA-256", _code(value["sha256"])),
        ("Saved acquisition type", _lookup(_METHOD, value["method"], "Other saved source")),
    )) + "</div>")


def render_migration_worksheet(result) -> bytes:
    """Render qualified saved facts without publishing or authorizing the migration."""
    rows = _validate(result)
    counts = result["counts"]
    index = {row["id"]: i for i, row in enumerate(rows, 1)}
    entries = "".join(f'<li><a href="#row-{i}">{_label(row["id"])}</a> · {_STATUS[row["status"]]}</li>'
                      for i, row in enumerate(rows, 1))
    cards = "".join(_row(row, i, index) for i, row in enumerate(rows, 1))
    cohort = (("reviewed_fields_recorded", "Reviewed fields recorded"), ("needs_review", "Need review"),
              ("mapping_conflicts", "Mapping conflicts"), ("source_learned_labels", "Source-local learned labels"),
              ("source_endpoint_needs_review", "Source endpoint checks held"), ("source_endpoint_unselected", "No source endpoint check"))
    stats = "".join(f'<div class="tile"><strong>{counts[key]}</strong>{label}</div>' for key, label in cohort)
    pins = _dl((("Canonical migration plan SHA-256", _code(result["plan_sha256"])),
                ("Exact migration plan file SHA-256", _code(result["plan_file_sha256"]) if result.get("plan_file_sha256")
                 else "Not supplied in this result")))
    body = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>RelayMap | Saved migration worksheet</title><style>{_STYLE}</style></head>
<body><a class="skip" href="#main">Skip to worksheet</a><header><div><div class="kicker">RELAYMAP · PRIVATE OFFLINE REPORT</div>
<h1>Saved migration worksheet</h1><p>{_SCOPE}</p></div></header>
<main id="main" tabindex="-1"><nav aria-label="Report sections"><ul><li><a href="#overview">Reviewed inputs</a></li>
<li><a href="#rows">All declared rows</a></li><li><a href="#limits">Limits</a></li></ul></nav>
<section id="overview" aria-labelledby="overview-heading"><h2 id="overview-heading">1. Exact reviewed inputs</h2>
<p><strong>{counts["rows"]} declared plan rows.</strong> Source and target are plan roles, not proven chronology or device identity.
These counts are for the reviewed set, not readiness scores.</p><div class="stats" aria-label="Worksheet counts">{stats}</div>
<div class="sides">{_run(result["source"],"Source run")}{_run(result["target"],"Target run")}</div>
<details><summary>Exact reviewed plan pins</summary>{pins}</details></section>
<section id="rows" aria-labelledby="rows-heading"><h2 id="rows-heading">2. All declared rows and their saved evidence</h2>
<p>Read the source and target independently. An unknown is not a negative result, and a printed observation is not a live check.</p>
<ol class="status-list">{entries}</ol>{cards}</section>
<section id="limits" aria-labelledby="limits-heading"><h2 id="limits-heading">3. Before you act</h2>
<p class="notice">Check the intended mapping, physical chassis and actual cable landing separately. Do not use this worksheet as a change approval.</p>
<p>No direct attachment, endpoint move, equivalent L2 scope, live link health, forwarding, delivery, outage or cause is established.
This report does not contain or export device configurations.</p></section></main>
<footer>Private local worksheet. Selected labels and evidence digests may identify your environment. Keep them private.</footer>
</body></html>""".encode("utf-8")
    _need(len(body) <= 192 << 10, "migration worksheet HTML exceeds its output limit")
    return body
