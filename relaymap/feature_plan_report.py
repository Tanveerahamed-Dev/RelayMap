"""Explain one pinned saved feature plan without changing selections or running commands."""

from html import escape
import re

from .catalog import COMMANDS, NATIVE

_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
_RUN = re.compile(r"[0-9a-f]{32}", re.ASCII)
_TOKEN = re.compile(r"[a-z][a-z0-9_]{0,95}", re.ASCII)
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", re.ASCII)
_SCOPE = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9_-]{0,31}|@unnamed)", re.ASCII)
_DATASET = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,40}(?:[.][A-Za-z0-9][A-Za-z0-9_-]{0,31})?", re.ASCII)
_IPV4 = re.compile(r"[0-9]{1,3}(?:[.][0-9]{1,3}){3}")

_GOAL = {"endpoint": "Endpoint inputs", "ipv4-rib": "IPv4 routing inputs"}
_REQUIRED = {
    "endpoint": ("address_resolution", "learned_forwarding"), "ipv4-rib": ("interface_context", "ipv4_rib"),
}
_ROLES = {
    "identification": "Identification", "prerequisite": "Prerequisite",
    "address_resolution": "Address resolution", "learned_forwarding": "Learned forwarding",
    "interface_context": "Interface context", "ipv4_rib": "IPv4 RIB",
}
_PLAN = {
    "approved": "Selected in the saved catalog plan", "guarded": "Selected with prerequisites",
    "conditional": "Conditional branch, not selected", "not_chosen": "Alternative not chosen",
    "not_planned": "Not in the saved plan",
}
_COVERAGE = {
    "parsed": "Accepted nonempty", "known_empty": "Accepted empty", "skipped": "Skipped",
    "missing": "Missing capture", "failed": "Failed", "not_recorded": "No saved result",
}
_SELECTION = {
    "declared": "Declared profile", "auto_selected": "Auto-selected by the accepted saved version gate",
    "confirmed": "Declared profile confirmed by the saved gate", "withheld": "Version gate held",
    "decision_not_retained": "Version response exists; decision not retained",
    "no_version_response": "No saved version response",
}
_FAMILY = {
    "observed": "Advisory family observed", "family_only": "Broad advisory family only",
    "profile_only": "Profile only; no qualified family label", "withheld": "Advisory family held",
}
_CLASS = {"accepted": "Accepted in this saved run", "withheld": "Held", "not_evaluated": "Not exercised"}
_DEP = {"version_profile": "Version profile gate", "named_vrf": "Named VRF prerequisite",
        "route_count": "Route-count prerequisite"}
_BASIS = {
    "current": "Current in the selected saved run, not live", "retained": "Retained earlier",
    "continued": "Earlier input from a continued run", "recovery": "Recovered saved input",
}
_SOURCE = {"files": "Imported saved files", "toolkit": "Imported toolkit captures",
           "ssh": "Saved SSH collection", "network": "Saved network collection", "recovery": "Recovered saved inputs"}
_SCOPE_STATE = {
    "base_table_no_vrf_selected": "Base table only; no VRF label requested",
    "withheld": "Requested literal scope not qualified", "recorded_scope": "Exact requested scope recorded",
}
_NEXT = {
    "requires_direct_schema3": "Check one compatible direct saved snapshot. Do not substitute controller output for a direct device profile.",
    "required_profile_decision_not_accepted": "Check the separately saved version response and its required profile decision before using dependent rows.",
    "profile_not_resolved": "Check the saved version decision and the reviewed candidate profiles.",
    "earlier_or_recovered_evidence": "Check a current saved input for this exact selection. Earlier parsed rows remain earlier.",
    "feature_table_not_selected": "Check whether the exact dataset was in the saved plan. An unselected table is not an empty result.",
    "feature_receipt_not_bound": "Check that the saved result position and digest match the selected dataset and catalog command.",
    "missing_capture": "Check for the required reply in the matching saved import. A missing file is not an empty response.",
    "not_recorded": "Check the saved plan and attempt record before assuming an input was collected.",
    "command_rejected": "Check the recorded error and exact selected catalog text. The rejection does not establish an accepted parser result.",
    "routing_scope_not_observed": "Check the exact saved routing scope. An unnamed table is not evidence for a requested default scope.",
    "routing_scope_mismatch": "Check the exact saved routing heading and selected scope; do not substitute a different table.",
    "vrf_not_observed": "Check the saved VRF inventory for the exact reviewed name before using the dependent table.",
    "vrf_inventory_unavailable": "Check the required saved VRF inventory. The dependent scope has not qualified.",
    "named_vrf_prerequisite_withheld": "Check the saved named VRF prerequisite. This route-count check was not exercised.",
    "bgp_route_limit": "Check the saved count receipt against the reviewed limit; do not treat the skipped RIB as empty.",
    "total_route_limit": "Check the saved count receipt against the reviewed limit; do not treat the skipped RIB as empty.",
    "unsupported_profile_for_feature": "Check support for this exact feature and profile in the saved catalog. Do not substitute another vendor’s command.",
    "prerequisite_receipt_not_bound": "Check the required prerequisite receipt and its exact source binding.",
}
_STATIC = {platform: {**values, **NATIVE.get(platform, {})} for platform, values in COMMANDS.items()}


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _fit(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _numeric(value, *, zero=False):
    return type(value) is int and (0 if zero else 1) <= value <= (1 << 53) - 1


def _map(table, value, default="Not reported"):
    return table.get(value, default) if isinstance(value, str) else default


def _words(value):
    return escape(value.replace("_", " "), quote=True) if _fit(_TOKEN, value) else "Not reported"


def _code(value):
    return f"<code>{escape(str(value), quote=True)}</code>"


def _name(value):
    if _fit(_NAME, value) and not _IPV4.search(value):
        return _code(value)
    return "Label withheld"


def _scope(value):
    if value is None:
        return "No literal routing scope requested"
    if value == "@unnamed":
        return "<code>@unnamed</code> (no saved name; not default)"
    return _name(value)


def _dl(entries):
    return "<dl>" + "".join(f"<dt>{key}</dt><dd>{value}</dd>" for key, value in entries) + "</dl>"


def _is_reviewed_command(command, dataset, profiles):
    # Do not derive a new command from the current question. These lexical
    # guards only decide if the recorded text may appear in this report.
    if not isinstance(command, str) or len(command) > 128 or not _fit(_DATASET, dataset):
        return False
    for p in profiles:
        if not isinstance(p, str):
            continue
        if command == _STATIC.get(p, {}).get(dataset):
            return True
        base, dot, label = dataset.partition(".")
        if base == "routes" and dot and p in ("cisco_ios", "cisco_nxos", "arista_eos", "cisco_xr"):
            candidate = re.fullmatch(r"show (?:ip route|route) vrf ([A-Za-z0-9][A-Za-z0-9_-]{0,31})", command)
            if (candidate and candidate[1] == label and
                    command.startswith("show route " if p == "cisco_xr" else "show ip route ")):
                return True
        if base == "route_summary":
            if not dot and ((p == "cisco_nxos" and command == "show ip route summary")
                            or (p == "cisco_xr" and command == "show route summary")):
                return True
            if dot and p == "cisco_ios":
                candidate = re.fullmatch(r"show ip route vrf ([A-Za-z0-9][A-Za-z0-9_-]{0,31}) summary", command)
                if candidate and candidate[1] == label:
                    return True
            if dot and p == "cisco_nxos":
                candidate = re.fullmatch(r"show ip route summary vrf ([A-Za-z0-9][A-Za-z0-9_-]{0,31})", command)
                if candidate and candidate[1] == label:
                    return True
    return dataset == "version" and command == "show version" and "auto" in profiles


def _receipt_valid(ref, snapshot):
    if ref is None:
        return
    _require(isinstance(ref, dict) and _numeric(ref.get("result_number")) and _fit(_RUN, ref.get("origin_snapshot"))
             and isinstance(ref.get("basis"), str) and ref["basis"] in _BASIS
             and (ref.get("sha256") is None or _fit(_SHA, ref["sha256"]))
             and (ref.get("origin_snapshot_sha256") is None or _fit(_SHA, ref["origin_snapshot_sha256"])),
             "invalid exact saved result receipt")
    if ref["basis"] == "current":
        _require(ref["origin_snapshot"] == snapshot and ref.get("origin_snapshot_sha256") is None,
                 "saved current input cannot refer to a different run")
    if ref["basis"] in ("retained", "continued"):
        _require(ref["origin_snapshot"] != snapshot and _fit(_SHA, ref.get("origin_snapshot_sha256")),
                 "earlier saved receipt needs its separate origin pin")
    if ref.get("status") == "ok":
        _require(_numeric(ref.get("row_count"), zero=True) and _fit(_SHA, ref.get("sha256")),
                 "accepted saved receipt needs a response digest and row shape")


def _validate(result):
    _require(isinstance(result, dict) and _fit(_RUN, result.get("snapshot")) and _fit(_SHA, result.get("snapshot_sha256"))
             and result.get("expected_digest_checked", True) is True and result.get("goal") in ("endpoint", "ipv4-rib")
             and result.get("status") in ("inputs_recorded", "inconclusive") and isinstance(result.get("device"), str),
             "a private why-plan report requires its verified snapshot pin and exact feature selection")
    request, profile = result.get("scope_requested"), result.get("profile")
    _require(request is None or (_fit(_SCOPE, request) and result["goal"] == "ipv4-rib"), "invalid exact saved scope request")
    tables, deps, gaps = (result.get(k) for k in ("tables", "dependencies", "evidence_gaps"))
    _require(isinstance(tables, list) and len(tables) <= 16 and isinstance(deps, list) and len(deps) <= 16
             and isinstance(gaps, list) and len(gaps) <= 24 and all(isinstance(gap, dict) for gap in gaps),
             "saved feature rows or prerequisite positions exceed the report shape")
    _require((result["status"] == "inputs_recorded") == (not bool(gaps)), "saved feature outcome does not fit its recorded gaps")
    if profile is not None:
        _require(isinstance(profile, dict) and isinstance(profile.get("selection"), str)
                 and profile["selection"] in _SELECTION and type(profile.get("version_required")) is bool
                 and isinstance(result.get("basis"), str) and result["basis"] in _BASIS,
                 "invalid declared and effective saved profile")
        _receipt_valid(profile.get("version_receipt"), result["snapshot"])
        match = profile.get("accepted_version_match")
        if match is not None:
            supporting = profile.get("version_receipt") or {}
            _require(match == profile.get("effective") == profile.get("candidate_version_match")
                     and supporting.get("status") == "ok" and _fit(_SHA, supporting.get("sha256")),
                     "accepted profile must use its bound saved version response")
    else:
        _require(result["status"] == "inconclusive" and not tables and not deps, "provider result cannot promote direct catalog inputs")
    seen = set()
    for row in tables:
        _require(isinstance(row, dict) and _fit(_DATASET, row.get("dataset")) and row["dataset"] not in seen
                 and isinstance(row.get("role"), str) and row["role"] in _ROLES
                 and isinstance(row.get("plan"), str) and row["plan"] in _PLAN
                 and isinstance(row.get("coverage"), str) and row["coverage"] in _COVERAGE,
                 "invalid or repeated saved feature dataset")
        seen.add(row["dataset"])
        coverage, ref = row["coverage"], row.get("receipt")
        _receipt_valid(ref, result["snapshot"])
        if ref is not None:
            accepted = ref.get("status") == "ok"
            if coverage in ("parsed", "known_empty"):
                _require(accepted and (coverage == "known_empty") == (ref["row_count"] == 0),
                         "saved nonempty and empty coverage may not be interchanged")
            else:
                _require(not accepted and coverage != "not_recorded", "an unexercised position is not accepted input")
        else:
            _require(coverage == "not_recorded", "saved coverage requires its result receipt")
    for prereq in deps:
        _require(isinstance(prereq, dict) and isinstance(prereq.get("kind"), str) and prereq["kind"] in _DEP
                 and isinstance(prereq.get("state"), str) and prereq["state"] in _CLASS
                 and _fit(_DATASET, prereq.get("dataset")), "unknown feature prerequisite state")
        _receipt_valid(prereq.get("receipt"), result["snapshot"])
    scope_view = result.get("routing_scope")
    if scope_view is not None:
        _require(result["goal"] == "ipv4-rib" and isinstance(scope_view, dict) and scope_view.get("requested") == request
                 and scope_view.get("dataset") in seen and isinstance(scope_view.get("state"), str)
                 and scope_view["state"] in _SCOPE_STATE, "recorded routing scope does not match the question")
    if result["status"] == "inputs_recorded":
        needed = _REQUIRED[result["goal"]]
        inputs = tuple(row for row in tables if row["role"] in needed)
        catalog_profiles = (profile.get("effective"), profile.get("declared"))
        _require(len(inputs) == len(needed) and {r["role"] for r in inputs} == set(needed)
                 and all(r["coverage"] in ("parsed", "known_empty") and r["receipt"]["basis"] == "current"
                         and _is_reviewed_command(r.get("planned_command"), r["dataset"], catalog_profiles)
                         and r["planned_command"] == r["receipt"].get("command") for r in inputs)
                 and all(gate["state"] == "accepted" for gate in deps)
                 and (scope_view is None or scope_view["state"] != "withheld"),
                 "accepted feature inputs must echo their exact current saved catalog receipts")
    return profile, tables, deps, gaps

_STYLE = """
:root{color-scheme:light;--ink:#15364a;--nav:#15394a;--teal:#075e55;--quiet:#45606c;--bg:#edf5f7;--line:#c8dce3}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:1rem/1.55 system-ui,"Segoe UI",sans-serif}
header{background:var(--nav);color:white;padding:1.65rem 1rem}header>div,main,footer{max-width:71rem;margin:auto}
header p{color:#e0edf2;max-width:64rem}.kicker{font:.78rem/1.2 ui-monospace,monospace;color:#adecdc}
h1{line-height:1.07;font-size:clamp(2rem,5vw,3.1rem);margin:.25rem 0}h2,h3,h4{line-height:1.18;margin:.2rem 0 .5rem}
main,footer{padding:.7rem 1rem 1.3rem}section{margin:1.3rem 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,
minmax(min(100%,18rem),1fr));gap:.6rem}.box{background:white;border:1px solid var(--line);border-radius:.5rem;padding:.65rem .75rem}
.notice{background:#fff1da;color:#503615;padding:.55rem .7rem;border-left:.25rem solid #9b5911}
.badge{font-weight:690;background:#e7f5ed;color:#134c3e;padding:.12rem .33rem;border-radius:.32rem;display:inline-block}
.badge.hold{background:#fff1da;color:#603908}.wrap{overflow:auto;border:1px solid var(--line);border-radius:.45rem}
table{width:100%;border-collapse:collapse;background:white;min-width:57rem}caption{text-align:left;background:#eff7f8;
font-weight:670;padding:.56rem .7rem}td,th{vertical-align:top;text-align:left;padding:.52rem .64rem;border-bottom:1px solid var(--line)}
thead th{background:#e5f0f4}tbody th{background:#f3f8fa}tr:last-child>*{border-bottom:0}
a,summary{color:var(--teal);text-underline-offset:.2em}summary{cursor:pointer;font-weight:670;overflow-wrap:anywhere}
a:focus-visible,summary:focus-visible,[tabindex]:focus-visible{outline:3px solid #9a4300;outline-offset:3px}
dl{margin:.38rem 0}dt{font-weight:680}dd{margin:0 0 .34rem}code{font:.88em/1.35 Consolas,ui-monospace,monospace;overflow-wrap:anywhere}
details{margin:.38rem 0;border:1px solid var(--line);padding:.32rem .48rem;border-radius:.4rem}
nav ul{display:flex;flex-wrap:wrap;gap:.25rem 1rem;list-style:none;padding:0}.muted,small,footer{color:var(--quiet)}
.skip:not(:focus){position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.skip:focus{position:absolute;left:.45rem;top:.45rem;padding:.4rem;background:white;z-index:1}
@media(max-width:640px){main,footer{padding-left:.74rem;padding-right:.74rem}}
@media print{header{background:white;color:black}header p,.kicker{color:black}nav,.skip{display:none}}
"""


def _reason(code):
    return f'<p>Reason code: {_code(code)}.</p>' if _fit(_TOKEN, code) else ""


def _receipt(ref, title="Saved result locator"):
    if ref is None:
        return ""
    info = [
        ("One-based saved dataset position", _code(ref["result_number"])),
        ("Evidence basis", _BASIS[ref["basis"]]),
        ("Origin run ID", _code(ref["origin_snapshot"])),
    ]
    if ref["sha256"] is not None:
        info.append(("Saved response SHA-256", _code(ref["sha256"])))
    if ref.get("origin_snapshot_sha256") is not None:
        info.append(("Earlier origin snapshot SHA-256", _code(ref["origin_snapshot_sha256"])))
    clock = ref.get("clock")
    if clock in ("local_processing", "local_capture"):
        info.append(("Clock basis", "Local processing, not device time" if clock == "local_processing"
                     else "Local capture clock, not proof of device time"))
    return f'<details><summary>{title}</summary>{_dl(info)}</details>'


def _layout_profile(profile):
    if profile is None:
        return ('<p class="notice"><strong>No direct device profile is available.</strong> This input does not '
                'establish saved direct catalog commands, the version gate or a parser result.</p>')
    declared = _name(profile.get("declared")) if profile.get("declared") is not None else "Not recorded"
    effective = _name(profile.get("effective")) if profile.get("effective") is not None else "Not resolved"
    selected = _SELECTION[profile["selection"]]
    gate = ("Not required for this declared profile" if not profile["version_required"] else
            "Accepted using the saved version response" if profile.get("accepted_version_match") is not None else
            "Required but not accepted")
    identification = _dl((("Declared profile", declared), ("Effective saved profile", effective),
                         ("Selection outcome", selected), ("Version gate", gate),
                         ("Candidate version match", _name(profile["candidate_version_match"])
                          if profile.get("candidate_version_match") is not None else "Not recorded"),
                         ("Accepted version match", _name(profile["accepted_version_match"])
                          if profile.get("accepted_version_match") is not None else "None accepted")))
    family = profile.get("family_evidence")
    f_body = "<p>No advisory family observation was available.</p>"
    if isinstance(family, dict):
        f_body = _dl((("Observation", _map(_FAMILY, family.get("state"))),
                      ("Vendor label", _name(family["vendor"]) if family.get("vendor") else "Not recorded"),
                      ("Family label", _name(family["family"]) if family.get("family") else "Not established")))
        f_body += _reason(family.get("reason"))
        refs = []
        entries = family.get("evidence")
        if isinstance(entries, list):
            for witness in entries[:5]:
                if isinstance(witness, dict) and _numeric(witness.get("line")) and _fit(_TOKEN, witness.get("kind")):
                    refs.append(f'<li>Physical line {_code(witness["line"])} in saved version reply '
                                f'({_words(witness["kind"])}).</li>')
        if refs:
            f_body += '<ul>' + "".join(refs) + "</ul>"
        if _fit(_SHA, family.get("sha256")):
            f_body += _dl((("Saved version response SHA-256", _code(family["sha256"])),))
    return ('<div class="grid"><article class="box"><h3>Declared profile and saved version gate</h3>'
            f'{identification}{_receipt(profile.get("version_receipt"),"Version result locator")}</article>'
            f'<article class="box"><h3>Advisory family</h3>{f_body}'
            '<p>This display-only label does not select a catalog profile or a command.</p></article></div>')


def _attempt(row):
    ref, coverage = row.get("receipt"), row["coverage"]
    if ref is None:
        return "No saved attempt record"
    if coverage == "missing":
        return "Required local capture missing; no device send is shown"
    delivery = ref.get("delivery")
    if delivery == "not_sent":
        return "Not sent in the saved ledger"
    if delivery == "uncertain":
        return "Delivery uncertain in the saved ledger"
    if delivery == "offline":
        return "Saved local file input; not a live send by this report"
    if delivery == "sent":
        return "Sent in the saved ledger; not sent by this report"
    return "No qualified saved delivery status"


def _parse(row):
    ref, coverage = row.get("receipt"), row["coverage"]
    if ref is None:
        return "No saved parser result"
    if coverage in ("parsed", "known_empty"):
        return f'Accepted native input · {_code(ref["row_count"])} saved rows'
    if coverage == "missing":
        return "No captured input to parse"
    phase = ref.get("phase")
    if phase == "rejected" or ref.get("reason") == "command_rejected":
        return "Command rejected; no accepted parser result"
    if phase == "parse":
        return "Parser did not accept the saved response"
    if coverage == "skipped":
        return "Parser not reached"
    return "No accepted parser result"


def _recorded_scope(result):
    view = result.get("routing_scope")
    if view is None:
        return "No routing-scope observation reported"
    return _SCOPE_STATE[view["state"]] + (". " + _words(view["reason"]) if _fit(_TOKEN, view.get("reason")) else ".")


def _command(row, profile):
    selected = row.get("planned_command")
    profiles = (profile.get("effective"), profile.get("declared"))
    if selected is None:
        shown = "<p>No command selected.</p>"
    elif _is_reviewed_command(selected, row["dataset"], profiles):
        shown = f'<p>Saved catalog text: {_code(selected)}</p>'
    else:
        shown = "<p>Text withheld: no matching reviewed catalog entry.</p>"
    alternatives = row.get("conditional_commands")
    if isinstance(alternatives, list):
        choices = []
        for item in alternatives[:12]:
            if (isinstance(item, dict) and _fit(_NAME, item.get("profile"))
                    and _is_reviewed_command(item.get("command"), row["dataset"], (item["profile"],))):
                choices.append(f'<li>{_name(item["profile"])}: {_code(item["command"])}</li>')
        if choices:
            shown += '<details><summary>Recorded conditional alternatives (not executed here)</summary><ul>' + "".join(choices) + "</ul></details>"
    guards = row.get("guarded_by")
    if isinstance(guards, list):
        readable = ", ".join(_code(k) for k in guards[:8] if _fit(_DATASET, k))
        if readable:
            shown += f"<p>Saved prerequisites: {readable}.</p>"
    return shown


def _table(result, tables, profile):
    if not tables:
        return "<p>No direct catalog or result rows were reported for this saved input.</p>"
    cells = []
    for i, row in enumerate(tables, 1):
        key, role, coverage = (row[k] for k in ("dataset", "role", "coverage"))
        ref = row.get("receipt")
        basis = _BASIS[ref["basis"]] if ref is not None else "No saved evidence basis"
        scope = _recorded_scope(result) if role == "ipv4_rib" else "Not a printed routing-scope decision."
        parse = _parse(row)
        delivery = _attempt(row)
        reason = _reason(ref.get("reason")) if ref else ""
        held = "" if coverage in ("parsed", "known_empty") and ref is not None and ref["basis"] == "current" else "hold"
        cells.append(f'<tr data-dataset="{escape(key, quote=True)}" data-coverage="{coverage}"><th scope="row">'
                     f'{i}. {_code(key)}<br><small>{_ROLES[role]}</small></th><td><strong>{_PLAN[row["plan"]]}</strong>'
                     f'{_command(row,profile)}</td><td>{delivery}{reason}</td><td>{parse}</td>'
                     f'<td><strong class="badge {held}">{_COVERAGE[coverage]}</strong><p>{basis}</p>{_receipt(ref)}</td>'
                     f'<td>{scope}</td></tr>')
    return ('''<div class="wrap" role="region" tabindex="0" aria-label="Scrollable saved plan and result table">
<table><caption>Saved catalog order. Required inputs, identification and prerequisites are labeled separately. Scroll sideways if needed.</caption>
<thead><tr><th scope="col">Dataset and role</th><th scope="col">Saved plan</th><th scope="col">Attempt or import</th>
<th scope="col">Parser result</th><th scope="col">Coverage and basis</th><th scope="col">Routing scope</th></tr></thead><tbody>'''
            + "".join(cells) + "</tbody></table></div>")


_COUNT_UNIT = {
    "networks_and_subnets": "Networks and subnets",
    "best_and_backup_paths": "Best and backup paths",
    "routes_and_backups": "Routes and backup paths",
}
_COUNT_DETAIL = {"target", "summary", "limits", "scope", "unit", "total", "bgp", "summary_sha256", "reason"}


def _count_witness(entry):
    """Display the recorded evaluator's typed values, not a new count or decision."""
    if entry["state"] == "not_evaluated":
        return "<p>Not evaluated. No observed count is available.</p>"
    detail, ref = (entry.get(key) for key in ("detail", "receipt"))
    if (not isinstance(detail, dict) or detail.keys() != _COUNT_DETAIL or not isinstance(ref, dict)
            or ref.get("status") != "ok" or not _fit(_SHA, detail.get("summary_sha256"))
            or detail["summary_sha256"] != ref.get("sha256") or detail["reason"] != entry.get("reason")
            or not isinstance(detail["unit"], str) or detail["unit"] not in _COUNT_UNIT
            or not isinstance(detail["limits"], dict) or not detail["limits"]
            or not detail["limits"].keys() <= {"total", "bgp"}
            or any(not _numeric(count, zero=True) for count in detail["limits"].values())
            or any(detail[key] is not None and not _numeric(detail[key], zero=True) for key in ("total", "bgp"))):
        return "<p>No qualified saved count detail is shown.</p>"
    scope = detail["scope"]
    if scope is None:
        target, summary = "routes", "route_summary"
    elif _fit(_SCOPE, scope) and scope != "@unnamed":
        target, summary = "routes." + scope, "route_summary." + scope
    else:
        return "<p>No qualified saved count detail is shown.</p>"
    if (detail["target"], detail["summary"], entry.get("targets"), entry["dataset"]) != (
        target, summary, [target], summary
    ):
        return "<p>No qualified saved count detail is shown.</p>"
    items = [("Count unit", _COUNT_UNIT[detail["unit"]])]
    for key, label in (("total", "total"), ("bgp", "BGP")):
        value, limit = detail[key], detail["limits"].get(key)
        items.extend((
            (f"Observed {label} count", _code(f"{value:,}") if value is not None else "No observed value"),
            (f"Configured {label} limit", _code(f"{limit:,}") if limit is not None else "Not configured"),
        ))
    return '<h4>Saved count comparison</h4>' + _dl(items)


def _native_prerequisite_row(entry):
    detail, receipt = (entry.get(key) for key in ("detail", "receipt"))
    if (entry["kind"] != "named_vrf" or entry["state"] == "not_evaluated" or not isinstance(detail, dict)
            or not isinstance(receipt, dict) or receipt.get("status") != "ok" or not _numeric(detail.get("row"))
            or not _numeric(receipt.get("row_count"), zero=True) or detail["row"] > receipt["row_count"]
            or not _fit(_SHA, detail.get("sha256")) or detail["sha256"] != receipt.get("sha256")
            or detail.get("dataset") != entry["dataset"] or not _fit(_SCOPE, detail.get("name"))
            or entry.get("targets") != ["routes." + detail["name"]]):
        return ""
    return f'<p>One-based native prerequisite row (not a physical line): {_code(detail["row"])}.</p>'


def _prerequisites(rows):
    if not rows:
        return "<p>No separate prerequisite gate was reported for this selection.</p>"
    blocks = []
    for entry in rows:
        note = _count_witness(entry) if entry["kind"] == "route_count" else _native_prerequisite_row(entry)
        targets = entry.get("targets")
        names = ", ".join(_code(item) for item in targets[:8] if _fit(_DATASET, item)) if isinstance(targets, list) else ""
        blocks.append(f'<article class="box" data-prerequisite="{entry["kind"]}"><h3>{_DEP[entry["kind"]]}</h3><p><strong>{_CLASS[entry["state"]]}.</strong></p>'
                      f'<p>Prerequisite dataset: {_code(entry["dataset"])}.</p>'
                      + (f'<p>Depends on this gate: {names}.</p>' if names else "")
                      + f'{_reason(entry.get("reason"))}{note}{_receipt(entry.get("receipt"),"Saved prerequisite locator")}</article>')
    return '<div class="grid">' + "".join(blocks) + "</div>"


def _checks(gaps):
    findings = []
    for item in gaps:
        reason, dataset = (item.get(k) for k in ("reason", "dataset"))
        if not _fit(_TOKEN, reason):
            continue
        label = f'{_code(dataset)}: ' if _fit(_DATASET, dataset) else ""
        action = _NEXT.get(reason, "Check the exact reviewed saved input and its recorded reason. Do not substitute a different scope.")
        findings.append(f'<li>{label}{_code(reason)}. {action}</li>')
    if not findings:
        return "<p>No hold code was recorded for the selected saved inputs. This is not a reachability or change verdict.</p>" if not gaps             else "<p>Review the input’s recorded hold in the private result. This report does not guess a reason.</p>"
    return "<ul>" + "".join(findings) + "</ul>"


def render_feature_plan_report(result) -> bytes:
    """Render the exact scoped saved input result; no new plan, read, or command."""
    profile, tables, deps, gaps = _validate(result)
    goal = result["goal"]
    outcome = "Selected saved inputs recorded" if result["status"] == "inputs_recorded" else "Selected saved inputs need review"
    pins = _dl((("Selected device label", _name(result["device"])), ("Selected goal", _GOAL[goal]),
                ("Requested routing scope", "Not part of this endpoint question" if goal == "endpoint" else _scope(result["scope_requested"])),
                ("Saved run ID", _code(result["snapshot"])), ("Snapshot SHA-256", _code(result["snapshot_sha256"])),
                ("Saved source type", _map(_SOURCE, result.get("snapshot_source"), "Other saved or provider source")),
                ("Scope of elapsed evidence", _map(_BASIS, result.get("basis"), "No direct saved basis reported"))))
    native = result.get("normalization")
    ios = native.get("ios_scoped_projection") if isinstance(native, dict) else None
    normalization = ("A separate device and VLAN query is required for an IOS scoped endpoint projection."
                     if ios == "requires_separate_device_vlan_query" else
                     "The recorded inputs do not establish a normalized endpoint projection." if ios == "inputs_not_established" else
                     "This is an input review, not evidence that a relationship or path was built.")
    goal_slots = ", ".join(_ROLES[key] for key in _REQUIRED[goal])
    scope = _recorded_scope(result) if goal == "ipv4-rib" else "No routing-scope assertion in this endpoint question."
    output = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>RelayMap | Why this saved feature plan?</title><style>{_STYLE}</style></head>
<body><a class="skip" href="#main">Skip to saved feature plan</a><header><div><p class="kicker">RELAYMAP · PRIVATE OFFLINE REPORT</p>
<h1>Why this saved feature plan?</h1><p><strong>Selected evidence only.</strong> This report reads one saved device and does not run a command,
scan a device, or establish a network outcome.</p></div></header><main id="main" tabindex="-1">
<nav aria-label="Feature report sections"><ul><li><a href="#selection">Exact question</a></li><li><a href="#profile">Profile and version</a></li>
<li><a href="#plan">Catalog and results</a></li><li><a href="#prerequisites">Prerequisites</a></li><li><a href="#checks">Next checks</a></li></ul></nav>
<section id="selection" aria-labelledby="selection-title"><h2 id="selection-title">1. What was requested?</h2>
<div class="box"><strong>{outcome}.</strong>{pins}<p>Required native goal input roles: {goal_slots}. Prerequisites are separate.</p>
<p>{scope}</p></div></section>
<section id="profile" aria-labelledby="profile-title"><h2 id="profile-title">2. Why this profile?</h2>{_layout_profile(profile)}</section>
<section id="plan" aria-labelledby="plan-title"><h2 id="plan-title">3. What was selected, attempted and accepted?</h2>
<p class="notice">Commands are recorded catalog text only. This is not permission to send them. Accepted empty, missing capture,
not exercised, and retained evidence are different.</p>{_table(result,tables,profile)}</section>
<section id="prerequisites" aria-labelledby="prerequisite-title"><h2 id="prerequisite-title">4. Which prerequisite gates were exercised?</h2>
{_prerequisites(deps)}</section>
<section id="checks" aria-labelledby="checks-title"><h2 id="checks-title">5. Check the saved inputs, not a live conclusion</h2>
{_checks(gaps)}<p>{normalization}</p><p>Accepted saved rows do not prove device identity, scope equivalence across devices,
physical attachment, topology completeness, forwarding, policy, NAT, service reachability or delivery.</p></section>
</main><footer>Private local report. Selected labels and evidence digests may identify your environment. Keep them private.</footer></body></html>""".encode("utf-8")
    _require(len(output) <= 128 << 10, "private saved why-plan report exceeds its byte limit")
    return output
