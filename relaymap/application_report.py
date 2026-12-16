"""Script-free, local view of one verified saved application-evidence result."""

from html import escape
import re

_SHA = re.compile(r"[0-9a-f]{64}")
_RUN = re.compile(r"[0-9a-f]{32}")
_BRANCH_LIMIT = 3
_STEP_LIMIT = 6
_DIRECTIONS = ("forward", "return")
_STATUS = {
    "recorded_service_rib_pair": "Declared service, recorded RIB pair",
    "inconclusive": "Evidence held",
}
_IDENTITY = {
    "not_attempted": "Identity not evaluated",
    "inconclusive": "Declaration not qualified",
    "declared_binding_selected": "Exact declaration selected",
}
_LEG_STATUS = {
    "recorded_rib_direction": "Recorded RIB direction",
    "inconclusive": "Held RIB direction",
}
_NEXT = {
    "manifest_snapshot_mismatch": "Compare the binding file’s snapshot ID with the selected saved run. Do not change an ID just to make them match.",
    "revision_mismatch": "Select the exact reviewed revision or provide the independently retained declaration for that revision.",
    "manifest_identity_conflict": "Review duplicate, conflicting or case-conflicting declarations before using any binding from this revision.",
    "service_not_declared": "Check the exact workload, service, protocol and port. Do not substitute a declaration because it shares the same IPv4 address.",
    "source_device_not_in_snapshot": "Use the exact declared source label in the selected saved inventory.",
    "binding_device_not_in_snapshot": "Compare the binding’s device label to the selected saved inventory.",
    "cross_scope_routing_unmodeled": "The source and service scope labels differ. Do not treat different scopes as equivalent to force a route result.",
    "route_pair_inconclusive": "Inspect the forward and return evidence separately. A recorded direction does not complete a held direction.",
    "recovered_snapshot_not_current": "Prefer separately verified replies in the selected run. Recovered evidence does not qualify as current.",
    "distinct_source_and_service_addresses_required": "Use distinct, explicitly declared source and service IPv4 anchors for this review.",
    "not_direct_schema3": "Use an explicitly verified direct-device snapshot supported by the route evidence model.",
}
_STYLE = """
:root{color-scheme:light;--ink:#18354a;--muted:#475f6c;--bg:#eef4f7;--border:#c6dce2;--paper:#fff;
--nav:#102e45;--teal:#0d6156;--orange:#913f06}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:1rem/1.52 system-ui,"Segoe UI",sans-serif}
a{color:var(--teal);text-underline-offset:.2em}a:focus-visible,summary:focus-visible,[tabindex]:focus-visible{
outline:3px solid var(--orange);outline-offset:3px}
.skip:not(:focus){position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.skip:focus{position:absolute;z-index:2;top:.45rem;left:.65rem;background:white;padding:.5rem;color:#134555}
.hero{background:var(--nav);color:white;padding:clamp(1.2rem,4vw,3rem) 1rem}
.hero>div,main,footer{max-width:71rem;margin:auto}.hero p{color:#dcecf1;max-width:63rem}
.hero h1{font-size:clamp(2rem,5vw,3.55rem);line-height:1.08;margin:.55rem 0}
.kicker{color:#b5efe3;font:.78rem/1.35 ui-monospace,monospace;letter-spacing:.1em}
main,footer{padding:0 1rem 1.15rem}section{margin:1.25rem 0}h2,h3,h4{line-height:1.15}
h2{margin:.25rem 0 .55rem}h3,h4{margin:0 0 .4rem}p{max-width:66rem}
nav ul{display:flex;flex-wrap:wrap;gap:.4rem 1rem;list-style:none;margin:.8rem 0;padding:0}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,19rem),1fr));gap:.75rem}
.card,.branch{background:var(--paper);border:1px solid var(--border);border-radius:.7rem;padding:.75rem;min-width:0}
.branch{margin:.5rem 0}.card p:last-child{margin-bottom:0}dl{margin:.45rem 0}
dt{font-weight:700}dd{margin:0 0 .35rem}code{font-family:Consolas,ui-monospace,monospace;overflow-wrap:anywhere}
code.hash{display:block;font-size:.85rem}.muted,.branch small{color:var(--muted)}.flow{padding:.65rem 0}
.note{background:#fff0db;border-left:.3rem solid #bc680d;color:#533419;padding:.65rem .8rem}
.pill{display:inline-block;border-radius:.38rem;padding:.16rem .4rem;background:#dff2e9;color:#144f43;font-weight:720}
.held{background:#f8e7de;color:#6f371a}ul.gaps{margin:.4rem 0 .75rem;padding-left:1.4rem}
.scroll{overflow:auto;border:1px solid var(--border);border-radius:.6rem;margin:.45rem 0;background:white}
table{border-collapse:collapse;width:100%;min-width:40rem}
caption{text-align:left;font-weight:700;background:#e9f3f5;padding:.45rem .6rem}
th,td{text-align:left;padding:.48rem .6rem;vertical-align:top;border-bottom:1px solid #d9e8ec}
thead th{background:#f0f5f6}tbody tr:last-child>*{border-bottom:0}
summary{color:var(--teal);cursor:pointer;font-weight:680;overflow-wrap:anywhere}
.receipts dl{font-size:.92rem}.unknown ul{columns:2;padding-left:1.4rem}.unknown li{break-inside:avoid}
footer{border-top:1px solid var(--border);padding-top:.7rem;color:var(--muted)}
@media(max-width:620px){main,footer{padding-left:.7rem;padding-right:.7rem}.unknown ul{columns:1}}
@media print{body{background:white}.hero{background:white;color:black}.hero p,.kicker{color:black}.scroll{overflow:visible}
table{min-width:0}nav,.skip{display:none}}
"""


def _text(value, limit=360):
    if value is None:
        return "Not recorded"
    if not isinstance(value, (str, int)):
        raise ValueError("unsupported application report value")
    text = "".join(c if c.isprintable() else " " for c in str(value)[:limit + 1])
    return escape(text if len(text) <= limit else text[:limit] + "…", quote=True)


def _human(code):
    return _text(code.replace("_", " ") if isinstance(code, str) else code, 96)


def _scope(value):
    if value in ("", "@unnamed"):
        return "<code>@unnamed</code> (saved table with no label; not default)"
    return f"<code>{_text(value, 80)}</code>" if value is not None else "Not recorded"


def _dl(rows):
    return "<dl>" + "".join(f"<dt>{_text(k)}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>"


def _check(result):
    if (not isinstance(result, dict) or result.get("kind") != "application_evidence"
            or type(result.get("schema_version")) is not int or result["schema_version"] != 1
            or result.get("status") not in _STATUS or result.get("routing_uses_service_fields") is not False):
        raise ValueError("use output from the pinned application-evidence command")
    snapshot, pins = result.get("snapshot"), result.get("input_pins")
    if not isinstance(snapshot, str) or not _RUN.fullmatch(snapshot) or not isinstance(pins, dict):
        raise ValueError("a verified application review snapshot and input pins are required")
    for key in ("snapshot_sha256", "bindings_file_sha256", "question_file_sha256"):
        if not isinstance(pins.get(key), str) or not _SHA.fullmatch(pins[key]):
            raise ValueError("application evidence pin is missing or malformed")
    if (pins.get("expected_snapshot_checked") is not True or pins.get("expected_bindings_checked") is not True
            or type(pins.get("expected_question_checked")) is not bool):
        raise ValueError("snapshot and declaration pins must have been independently checked")
    identity, routing = result.get("identity"), result.get("routing")
    if not isinstance(identity, dict) or identity.get("status") not in _IDENTITY:
        raise ValueError("unsupported application identity result")
    bound = identity["status"] == "declared_binding_selected"
    row = identity.get("row_number")
    if bound and (not isinstance(identity.get("binding"), dict) or type(row) is not int or not 1 <= row <= 64):
        raise ValueError("selected application declaration has no bound row")
    if not bound and (identity.get("binding") is not None or row is not None):
        raise ValueError("held application identity cannot claim a selected declaration")
    if routing is not None:
        if (not isinstance(routing, dict) or routing.get("snapshot") != snapshot
                or identity.get("status") != "declared_binding_selected"
                or any(not isinstance(routing.get(leg), dict) or routing[leg].get("snapshot") != snapshot
                       or routing[leg].get("pair_status") not in _LEG_STATUS for leg in _DIRECTIONS)):
            raise ValueError("routing directions do not bind to this application review")
    if result["status"] == "recorded_service_rib_pair" and (
        routing is None or routing.get("status") != "recorded_rib_pair"
        or any(routing[leg]["pair_status"] != "recorded_rib_direction" for leg in _DIRECTIONS)
    ):
        raise ValueError("recorded application review lacks its two recorded directions")
    canonical = result.get("manifest", {}).get("canonical_sha256")
    if not isinstance(canonical, str) or not _SHA.fullmatch(canonical):
        raise ValueError("application declaration content hash is missing")
    return pins


def _anchor(title, value, address="address"):
    if not value:
        return f'<article class="card"><h3>{_text(title)}</h3><p>No declaration selected.</p></article>'
    rows = _dl((
        ("Device label", f'<code>{_text(value["device"], 96)}</code>'),
        ("IPv4 anchor", f'<code>{_text(value[address], 18)}</code>'),
        ("Literal routing scope", _scope(value["vrf"])),
    ))
    return f'<article class="card"><h3>{_text(title)}</h3>{rows}</article>'


def _gaps(items, limit=12):
    if not items:
        return ""
    body = "".join(f"<li>{_human(x)} <code>{_text(x, 112)}</code></li>" for x in items[:limit])
    more = f"<p>{len(items) - limit} more reasons in the complete local JSON.</p>" if len(items) > limit else ""
    return f'<ul class="gaps">{body}</ul>{more}'


def _excerpt_plan(routing):
    """Cap the output across both legs, reserving a first branch for each."""
    chosen = []
    for i in range(_BRANCH_LIMIT):
        for side in _DIRECTIONS:
            branches = routing[side]["branches"]
            if i < len(branches) and len(chosen) < _BRANCH_LIMIT:
                chosen.append([side, i, 0])
    left = _STEP_LIMIT
    while left:
        before = left
        for entry in chosen:
            side, i, used = entry
            if left and used < len(routing[side]["branches"][i]["steps"]):
                entry[2] += 1
                left -= 1
        if left == before:
            break
    return {side: [(i, used) for s, i, used in chosen if s == side] for side in _DIRECTIONS}


def _receipt(ref):
    if not ref:
        return '<p class="muted">No result locator supplied.</p>'
    row = ref.get("row")
    bound = ref.get("binding") == "bound" and type(row) is int and row >= 1
    locator = f'One-based saved native result row <strong>{row:,}</strong>.' if bound else "No bound native result row."
    basis = ref.get("basis")
    basis_text = "Current in this saved run, not live" if basis == "current" else _human(basis)
    body = [
        ("Saved result", f'<code>{_text(ref.get("device"), 96)} / {_text(ref.get("dataset"), 90)}</code>'),
        ("Locator", locator),
        ("Binding", _human(ref.get("binding"))),
        ("Basis", basis_text),
    ]
    for key, title in (("sha256", "Saved response SHA-256"), ("origin_snapshot", "Recorded origin run ID")):
        if ref.get(key):
            body.append((title, f'<code class="hash">{_text(ref[key], 70)}</code>'))
    return _dl(body)


def _steps(rows, title, label):
    if not rows:
        return ""
    cells = []
    for number, step in enumerate(rows, 1):
        locators = _receipt(step.get("route_receipt"))
        owners = step.get("owners") or []
        if owners:
            locators += "<h4>First saved interface-owner candidate</h4>" + _receipt(owners[0].get("receipt"))
            if len(owners) > 1:
                locators += f'<p class="muted">{len(owners) - 1} more interface-owner candidates in local JSON.</p>'
        receipt = (f'<details class="receipts"><summary>{_text(label)} step {number} locators</summary>'
                   f'{locators}</details>')
        cells.append(f'<tr class="step"><th scope="row">{number} <code>{_text(step["device"], 96)}</code></th>'
                     f'<td><code>{_text(step["prefix"], 34)}</code></td><td>{_scope(step["vrf"])}</td>'
                     f'<td><code>{_text(step.get("via"), 20)}</code></td><td>{receipt}</td></tr>')
    return (f'<div class="scroll" role="region" tabindex="0" aria-label="{_text(title)}; horizontally scrollable">'
            f'<table><caption>{_text(title)}</caption><thead><tr><th scope="col">Recorded step / device</th>'
            '<th scope="col">Prefix</th><th scope="col">Saved scope</th><th scope="col">Recorded next-hop value</th>'
            f'<th scope="col">Saved locators</th></tr></thead><tbody>{"".join(cells)}</tbody></table></div>')


def _leg(side, view, sample):
    name = side.title()
    status = view["pair_status"]
    begins, ends = view["declared_start"], view["declared_terminal"]
    anchors = (
        f'<code>{_text(begins["device"], 96)}</code> / <code>{_text(begins["ip"], 18)}</code> / {_scope(begins["vrf"])}'
        f' → <code>{_text(ends["device"], 96)}</code> / <code>{_text(ends["ip"], 18)}</code> / {_scope(ends["vrf"])}'
    )
    branches = view["branches"]
    show = []
    for id_, used in sample:
        branch = branches[id_]
        steps = branch["steps"]
        label = f"{name}, branch {id_ + 1}"
        classification = "Recorded candidate" if branch.get("evidence_status") == "recorded_candidate" else "Withheld candidate"
        reason = (f'<p><strong>{classification}:</strong> stopped on <code>{_text(branch["device"], 96)}</code> '
                  f'because of <strong>{_human(branch["stop"])}</strong> '
                  f'<small>({_text(branch["stop"], 100)})</small>.</p>')
        visible = (f'<p class="muted">Showing {used} of {len(steps)} retained steps in this branch excerpt.</p>'
                   if steps else '<p class="muted">No saved route row was retained for this branch.</p>')
        show.append(f'<article class="branch"><h4>{label} · excerpt</h4>{reason}{visible}'
                    f'{_gaps(branch.get("evidence_gaps"), 5)}'
                    f'{_steps(steps[:used], label + " · saved RIB row excerpt", label)}</article>')
    total_steps = sum(len(branch["steps"]) for branch in branches)
    shown_steps = sum(used for _, used in sample)
    report_limit = " The underlying trace also reached its own branch limit." if view["truncated"] else ""
    mode = "pill" if status == "recorded_rib_direction" else "pill held"
    return (f'<section data-direction="{side}" aria-labelledby="{side}-title"><h3 id="{side}-title">{name} RIB</h3>'
            f'<p class="{mode}">{_LEG_STATUS[status]}</p><p>{anchors}</p>'
            f'<p class="muted">Showing {len(sample)} of {len(branches)} saved branches and '
            f'{shown_steps} of {total_steps} saved steps. These are excerpts.{report_limit}</p>'
            f'{_gaps(view.get("pair_gaps"))}{"".join(show)}'
            f'<p class="muted">{_text(view.get("receipt_scope"), 900)}</p></section>')


def _routing(routing):
    if routing is None:
        return ("<p>No route directions are attached to this result. The saved request or declaration was held "
                "before qualifying the route pair. This does not mean route rows are absent.</p>")
    plan = _excerpt_plan(routing)
    return (f'<p>{_text(routing["receipt_scope"], 950)}</p>'
            + "".join(_leg(side, routing[side], plan[side]) for side in _DIRECTIONS))


def _pins(result, pins):
    manifest = result["manifest"]
    question_note = ("Independent question file pin checked." if pins["expected_question_checked"] else
                     "Question digest recorded; no independent question pin supplied.")
    items = (
        ("Selected run ID", f'<code class="hash">{_text(result["snapshot"])}</code>'),
        ("Selected run source", _text(result.get("snapshot_source"), 60)),
        ("Selected snapshot file SHA-256 · checked", f'<code class="hash">{_text(pins["snapshot_sha256"])}</code>'),
        ("Bindings target run ID", f'<code class="hash">{_text(manifest["snapshot"])}</code>'),
        ("Bindings file SHA-256 · checked", f'<code class="hash">{_text(pins["bindings_file_sha256"])}</code>'),
        ("Question file SHA-256", f'<code class="hash">{_text(pins["question_file_sha256"])}</code>{question_note}'),
        ("Canonical declaration content SHA-256 · not a file pin",
         f'<code class="hash">{_text(manifest["canonical_sha256"])}</code>'),
    )
    return _dl(items)


def render_application_report(result) -> bytes:
    """Render the exact display projection of explain_saved_application output."""
    pins = _check(result)
    selection, declared = result["selection"], result["identity"]
    heading = _STATUS[result["status"]]
    pill = "pill" if result["status"] == "recorded_service_rib_pair" else "pill held"
    identities = _dl((
        ("Workload", f'<code>{_text(selection["workload"], 64)}</code>'),
        ("Service", f'<code>{_text(selection["service"], 64)}</code>'),
        ("Requested revision", f'<code>{_text(selection["revision"], 64)}</code>'),
        ("Bindings revision", f'<code>{_text(result["manifest"]["revision"], 64)}</code>'),
        ("Transport selector", f'<code>{_text(selection["protocol"].upper(), 12)}/{_text(selection["port"], 5)}</code>'),
        ("Identity outcome", _IDENTITY[declared["status"]]),
        ("One-based declaration row", _text(declared.get("row_number"), 12)),
    ))
    note = ""
    if result["status"] == "inconclusive":
        reason = result.get("reason")
        follow = _NEXT.get(reason, "Compare the exact declarations and saved receipt scope before relying on this result.")
        note = (f'<p class="note"><strong>Held:</strong> {_human(reason)}. {_text(follow, 300)}</p>'
                f'{_gaps(result.get("evidence_gaps"))}')
    not_proven = "".join(f"<li>{_human(key)}</li>" for key in result["unestablished"][:20])
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>RelayMap | Declared service and saved route evidence</title><style>{_STYLE}</style></head>
<body><a class="skip" href="#main">Skip to application evidence</a><header class="hero"><div>
<div class="kicker">RELAYMAP · PRIVATE OFFLINE REPORT</div><h1>Declared service. Saved routes.</h1>
<p><strong class="{pill}">{heading}</strong></p><p>{_text(result["receipt_scope"], 950)}</p></div></header>
<main id="main" tabindex="-1">
<nav aria-label="Report sections"><ul><li><a href="#declaration">Declared identity</a></li><li><a href="#sources">Exact pins</a></li>
<li><a href="#routing">Independent route evidence</a></li><li><a href="#limits">What is not proved</a></li></ul></nav>
<section id="declaration" aria-labelledby="decl-title"><h2 id="decl-title">1. Workload and service declaration</h2>
<p>This is operator-declared identity, not an observed service, user or host owner.</p>
<div class="cards"><article class="card"><h3>Exact declaration selector</h3>{identities}</article>
{_anchor('Declared source', result["source"])}{_anchor('Selected declaration’s destination', declared.get("binding"))}</div>
{note}</section>
<section id="sources" aria-labelledby="sources-title"><h2 id="sources-title">2. Verified local inputs and content hash</h2>
<div class="card">{_pins(result, pins)}</div><p>A checked file digest binds exact bytes, not who supplied them, when they were collected or truth of the declaration.</p></section>
<section id="routing" aria-labelledby="routing-title"><h2 id="routing-title">3. Independent forward and return RIB evidence</h2>
<p class="note"><strong>Protocol and port do not enter route lookup.</strong> The recorded RIB uses IPv4 anchors and literal scope labels only. Equal labels do not prove scope equivalence.</p>
{_routing(result.get("routing"))}</section>
<section id="limits" class="unknown" aria-labelledby="limits-title"><h2 id="limits-title">4. What this does not prove</h2>
<ul>{not_proven}</ul><p>Keep held and recorded directions distinct. See the complete local JSON for omitted branches or receipt rows.</p></section>
</main><footer>Keep this report private by default. Workload labels, device names and IPv4 addresses may identify your network.</footer>
</body></html>""".encode("utf-8")
    if len(page) > 128 << 10:
        raise ValueError("application report exceeds its output limit")
    return page
