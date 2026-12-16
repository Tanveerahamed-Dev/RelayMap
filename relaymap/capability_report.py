"""Render a bounded, script-free view of an explicitly pinned capability matrix."""

from collections import Counter, defaultdict
from html import escape
import re

from .observed_capability import MAX_CELLS, MAX_INPUTS

_SHA = re.compile(r"[0-9a-f]{64}")
_RUN_ID = re.compile(r"[0-9a-f]{32}")
_CATALOG = {
    "declared": "Catalog declared",
    "explicit_scope_selection": "Explicit scope selection",
    "unresolved_profile": "Unresolved profile",
    "not_declared": "Not catalog declared",
    "controller_projection": "Controller projection",
}
_CELL = {
    "recorded": "Recorded",
    "earlier_only": "Earlier only",
    "no_qualified_current_input": "No qualified current input",
    "not_exercised": "Not exercised",
}
_POSITION = {
    "current_nonempty": "Current with rows",
    "current_empty": "Current, accepted empty",
    "projection_nonempty": "Projection with rows",
    "projection_empty": "Projection, accepted empty",
    "retained": "Retained",
    "continued": "Continued",
    "recovery": "Recovered",
    "failed": "Failed",
    "missing": "Missing capture",
    "skipped": "Skipped",
    "receipt_unbound": "Receipt unbound",
    "unsupported": "Unsupported",
}
_SHAPE = {"inline": "Inline", "verified_paged": "Verified paged", "unsupported_shape": "Unsupported shape"}
_SOURCE = {
    "direct": "Direct snapshot",
    "controller": "Controller projection",
    "unsupported": "Unsupported input",
}
_FIELD_DISPLAY_MAX = 8
_PROFILE_COLS = (
    ("catalog", "Catalog-declared cells"),
    ("recorded", "Recorded"),
    ("earlier_only", "Earlier only"),
    ("no_qualified_current_input", "No qualified current input"),
    ("not_exercised", "Not exercised"),
)
_STYLE = """
:root{color-scheme:light;--ink:#163245;--muted:#46606e;--bg:#f0f5f7;--line:#c6d9e0;
--dark:#12334a;--teal:#075e56;--focus:#9a4800;--card:#fff}
*{box-sizing:border-box}html{scroll-padding-top:1rem}body{margin:0;background:var(--bg);color:var(--ink);
font:1rem/1.5 system-ui,"Segoe UI",sans-serif}a{color:var(--teal);text-underline-offset:.2em}
a:focus-visible,summary:focus-visible,[tabindex]:focus-visible{outline:3px solid var(--focus);outline-offset:3px}
.skip:not(:focus){position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.skip:focus{position:absolute;top:.5rem;left:1rem;z-index:1;padding:.6rem;background:white;color:#0b3d4a}
header.hero{background:var(--dark);color:white;padding:clamp(1.1rem,4vw,2.7rem) 1rem}
.outer,main,footer{max-width:75rem;margin:auto}.hero h1{font-size:clamp(2rem,5vw,3.8rem);line-height:1.08;margin:.45rem 0}
.hero p{max-width:63rem;color:#e0edf1}.eyebrow{font:.78rem/1.2 ui-monospace,monospace;letter-spacing:.1em;color:#ade7dc}
main{padding:0 1rem 1.5rem}section,nav{margin:1.1rem 0}h2{line-height:1.15;margin:.1rem 0 .6rem}
h3{line-height:1.2}p{max-width:69rem}nav ul{display:flex;flex-wrap:wrap;gap:.35rem 1.4rem;padding:0;list-style:none}
.metrics,.legend{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,12rem),1fr));gap:.65rem}
.metric,.legend>div{border:1px solid var(--line);border-radius:.75rem;background:var(--card);padding:.7rem}
.metric strong{display:block;font-size:1.6rem;color:#0b5954}.metric small,.muted,td small{display:block;color:var(--muted)}
.legend dt{font-weight:700}.legend dd{margin:.15rem 0 0;color:var(--muted)}
.notice{padding:.65rem .8rem;background:#fff0d9;color:#563308;border-left:.24rem solid #ab640f}
.scroll{overflow:auto;max-width:100%;border:1px solid var(--line);border-radius:.6rem;background:white;margin:.6rem 0}
table{border-collapse:collapse;width:100%;min-width:44rem}caption{text-align:left;font-weight:700;padding:.55rem .65rem;background:#eaf3f5}
td,th{border-bottom:1px solid #d9e6e9;padding:.52rem .65rem;text-align:left;vertical-align:top}
thead th{background:#eff6f7}tbody tr:last-child>*{border-bottom:0}.num{text-align:right;font-variant-numeric:tabular-nums}
code{font-family:Consolas,ui-monospace,monospace;overflow-wrap:anywhere}code.hash{display:block;font-size:.84rem}
details.family{background:white;border:1px solid var(--line);border-radius:.6rem;margin:.48rem 0;padding:.52rem .7rem}
summary{cursor:pointer;font-weight:690;padding:.18rem;color:var(--teal);overflow-wrap:anywhere}
summary small{font-weight:500;color:var(--muted);padding-left:.4rem}.family:target{border:2px solid var(--focus)}
.state{display:inline-block;border-radius:.35rem;padding:.14rem .34rem;background:#eef2f4;color:#334c60;font-weight:680}
.state.recorded{background:#dff4e9;color:#115245}.state.earlier_only{background:#fff0d9;color:#593900}
.state.no_qualified_current_input{background:#f8e9e5;color:#6d2e28}.state.not_exercised{color:#425767}
.receipt dl{margin:.35rem 0}.receipt dt{font-weight:670}.receipt dd{margin:0 0 .36rem;overflow-wrap:anywhere}
.position{margin:.35rem 0;min-width:10rem}.position li{margin:.1rem 0}
footer{padding:1rem;color:var(--muted);border-top:1px solid var(--line)}
@media(max-width:670px){main,footer{padding-left:.75rem;padding-right:.75rem}summary small{display:block;padding-left:.9rem}}
@media print{body{background:white}.scroll{overflow:visible}table{min-width:0}nav,.skip{display:none}
header.hero{background:white;color:black}.hero p,.eyebrow{color:black}}
"""


def _text(value, limit=260):
    if value is None:
        return "Not recorded"
    if not isinstance(value, (str, int)):
        raise ValueError("unsupported capability report value")
    text = "".join(c if c.isprintable() else " " for c in str(value)[:limit + 1])
    return escape(text if len(text) <= limit else text[:limit] + "…", quote=True)


def _number(value):
    if type(value) is not int or value < 0:
        raise ValueError("invalid capability matrix count")
    return f"{value:,}"


def _require_pin_data(matrix):
    if not isinstance(matrix, dict) or matrix.get("status") not in {"recorded_matrix", "partial"}:
        raise ValueError("use output from a verified capability matrix")
    manifest = matrix.get("input_manifest_sha256")
    if not isinstance(manifest, str) or not _SHA.fullmatch(manifest):
        raise ValueError("a verified capability input manifest digest is required")
    sources, pins = matrix.get("inputs"), matrix.get("input_pins")
    direct, controllers = matrix.get("direct"), matrix.get("controllers")
    if (not isinstance(sources, list) or not 1 <= len(sources) <= MAX_INPUTS
            or not isinstance(pins, list) or not 1 <= len(pins) <= MAX_INPUTS
            or not isinstance(direct, list) or not isinstance(controllers, list)
            or len(direct) + len(controllers) > MAX_CELLS):
        raise ValueError("capability report exceeds its input bounds")
    by_label, by_run = {}, {}
    for pin in pins:
        label, snapshot, sha = pin.get("label"), pin.get("snapshot"), pin.get("sha256")
        if (not isinstance(label, str) or label in by_label or not isinstance(snapshot, str)
                or not _RUN_ID.fullmatch(snapshot) or not isinstance(sha, str) or not _SHA.fullmatch(sha)):
            raise ValueError("invalid or duplicate capability snapshot pin")
        if snapshot in by_run and by_run[snapshot] != sha:
            raise ValueError("capability aliases have conflicting snapshot pins")
        by_run[snapshot] = sha
        by_label[label] = snapshot
    anchors, mapped = {}, set()
    for i, source in enumerate(sources, 1):
        snapshot = source["snapshot"]
        if snapshot in anchors or source["kind"] not in _SOURCE:
            raise ValueError("invalid capability report source")
        anchors[snapshot] = f"source-{i}"
        for label in (source["label"], *source["aliases"]):
            if label in mapped or by_label.get(label) != snapshot:
                raise ValueError("capability report source lacks its exact input pin")
            mapped.add(label)
    if mapped != by_label.keys():
        raise ValueError("capability report source labels disagree with pinned inputs")
    return manifest, by_run, anchors


def _scroll_table(label, caption, headings, body, numbers=()):
    cols = "".join(
        ('<th scope="col" class="num">' if i in numbers else '<th scope="col">') + f'{_text(head)}</th>'
        for i, head in enumerate(headings)
    )
    return (f'<div class="scroll" role="region" tabindex="0" aria-label="{_text(label)}">'
            f'<table><caption>{_text(caption)}</caption><thead><tr>{cols}</tr></thead>'
            f'<tbody>{body}</tbody></table></div>')


def _counts(data, labels):
    if not data:
        return '<span class="muted">None in supplied runs</span>'
    rows = "".join(f"<li>{_text(labels.get(key, key))}: {_number(n)}</li>" for key, n in sorted(data.items()))
    return f'<ul class="position">{rows}</ul>'


def _source_table(sources, pins, anchors):
    rows = []
    for item in sources:
        snapshot = item["snapshot"]
        alias = ""
        if item["aliases"]:
            alias = "<small>Other labels: " + ", ".join(_text(x, 64) for x in item["aliases"]) + "</small>"
        provider = f"<small>Provider: {_text(item['provider'], 80)}</small>" if item.get("provider") else ""
        rows.append(f'<tr id="{anchors[snapshot]}"><th scope="row">{_text(item["label"], 64)}{alias}</th>'
                    f'<td>{_SOURCE[item["kind"]]}{provider}<small>Saved source: {_text(item["snapshot_source"], 50)}; '
                    f'schema: {_text(item["schema"], 12)}</small></td><td><code class="hash">{_text(snapshot)}</code></td>'
                    f'<td><code class="hash">{_text(pins[snapshot])}</code></td></tr>')
    return _scroll_table("Selected source table, horizontally scrollable", "One line per unique pinned run",
                         ("Source labels", "Input basis", "Saved run ID", "Pinned snapshot SHA-256"), "".join(rows))


def _receipt(evidence, label, anchors):
    if not evidence:
        return '<span class="muted">No representative receipt</span>'
    snapshot = evidence["snapshot"]
    origin = evidence["origin_snapshot"]
    if snapshot not in anchors:
        raise ValueError("capability receipt points outside the supplied runs")
    anchor = anchors[snapshot]
    row = evidence.get("row_number")
    count = evidence.get("row_count")
    details = [
        ("Saved run", f'<a href="#{anchor}"><code>{_text(snapshot)}</code></a>'),
        ("Evidence state", _text(_POSITION.get(evidence["state"], evidence["state"]))),
        ("Evidence basis", _text(evidence["basis"])),
        ("Stored device and result position", f'{_number(evidence["device_number"])} / {_number(evidence["result_number"])}'),
        ("Source digest", f'<code class="hash">{_text(evidence["sha256"])}</code>{_text(evidence["sha256_kind"])}'),
        ("Row count", "Not recorded" if count is None else _number(count)),
        ("Representative parsed row", "None" if row is None else _number(row)),
        ("Row storage", _text(_SHAPE.get(evidence["shape"], evidence["shape"]))),
    ]
    if origin != snapshot:
        origin_text = f'<code class="hash">{_text(origin)}</code>'
        if origin in anchors:
            origin_text = f'<a href="#{anchors[origin]}">{origin_text}</a>'
        else:
            origin_text += '<small>Not separately supplied in this corpus.</small>'
        if evidence.get("origin_snapshot_sha256"):
            origin_text += f'<code class="hash">{_text(evidence["origin_snapshot_sha256"])}</code>'
        details.append(("Earlier origin", origin_text))
    if evidence.get("declared_transport") and evidence.get("sha256_kind") == "raw_reply":
        details.append(("Declared transport", _text(evidence["declared_transport"])))
    if evidence.get("captured"):
        details.append(("Saved record time; file import time can be local", _text(evidence["captured"])))
    if evidence.get("sample_fields") is not None:
        shown = evidence["sample_fields"][:_FIELD_DISPLAY_MAX]
        fields = ", ".join(f"<code>{_text(n, 80)}</code>" for n in shown)
        if evidence["sample_field_count"] > len(shown):
            fields += f' <small>(Showing {len(shown)} of {_number(evidence["sample_field_count"])} names in that row.)</small>'
        details.append(("Sample field names only", fields or "None"))
    contents = "".join(f"<dt>{_text(k)}</dt><dd>{v}</dd>" for k, v in details)
    return f'<details class="receipt"><summary>Receipt: {_text(label)}</summary><dl>{contents}</dl></details>'


def _matrix_rows(rows, anchors, *, controller=False):
    out = []
    for item in rows:
        mode = "controller" if controller else "direct"
        state = item["state"]
        if state not in _CELL or item["mode"] != mode or item["catalog_state"] not in _CATALOG:
            raise ValueError("invalid capability matrix cell")
        name = f'{item["profile"]} / {item["dataset"]}'
        if controller:
            name = f'{item["provider"]} / {name}'
        first = (f'<th scope="row"><code>{_text(item["dataset"])}</code>'
                 + (f'<small>{_text(item["profile"])}</small>' if controller else "") + "</th>")
        catalog = "" if controller else f'<td>{_CATALOG[item["catalog_state"]]}<small>{_number(item["selection_count"])} saved selections</small></td>'
        tag = _CELL[state] if not controller or state != "recorded" else "Recorded projection"
        out.append(f'<tr data-basis="{mode}" data-state="{state}">{first}{catalog}'
                   f'<td><span class="state {state}">{tag}</span></td>'
                   f'<td>{_counts(item["counts"], _POSITION)}</td>'
                   f'<td>{_receipt(item["evidence"], name, anchors)}</td></tr>')
    return "".join(out)


def _profiles(matrix, anchors):
    families = defaultdict(list)
    for cell in matrix["direct"]:
        families[cell["profile"]].append(cell)
    profile_rows, sections = [], []
    for i, (profile, rows) in enumerate(sorted(families.items()), 1):
        section = f"profile-{i}"
        tally = Counter(item["state"] for item in rows)
        tally["catalog"] = sum(item["catalog_state"] == "declared" for item in rows)
        totals = "".join(f'<td class="num">{_number(tally[k])}</td>' for k, _ in _PROFILE_COLS)
        profile_rows.append(f'<tr><th scope="row"><a href="#{section}"><code>{_text(profile)}</code></a></th>{totals}</tr>')
        related = _matrix_rows(sorted(rows, key=lambda item: item["dataset"]), anchors)
        caption = f"{profile}: saved direct evidence by dataset"
        table = _scroll_table(caption + ", horizontally scrollable", caption,
                              ("Dataset", "Declaration and selections", "Corpus state", "Saved result positions", "One receipt"), related)
        sections.append(f'<details class="family" id="{section}"><summary><code>{_text(profile)}</code>'
                        f'<small>{_number(tally["recorded"])} recorded of {_number(len(rows))} displayed cells; '
                        f'{_number(tally["catalog"])} catalog declared</small></summary>{table}</details>')
    headers = ("RelayMap profile", *(title for _, title in _PROFILE_COLS))
    summary = _scroll_table("Direct profile summary, horizontally scrollable", "Direct cells by profile in this matrix",
                            headers, "".join(profile_rows), range(1, len(headers)))
    return summary + '<p class="muted">Select a profile link, then open its disclosure to compare individual datasets.</p>' + "".join(sections)


def _projections(matrix, anchors):
    providers = defaultdict(list)
    for cell in matrix["controllers"]:
        providers[cell["provider"]].append(cell)
    if not providers:
        return "<p>No controller projection cells were exercised in these supplied runs.</p>"
    cards = []
    for provider, rows in sorted(providers.items()):
        tally = sum(row["state"] == "recorded" for row in rows)
        related = _matrix_rows(sorted(rows, key=lambda item: (item["profile"], item["dataset"])), anchors, controller=True)
        caption = f"{provider}: controller projection evidence"
        table = _scroll_table(caption + ", horizontally scrollable", caption,
                              ("Projected dataset and profile", "Corpus state", "Projection positions", "One receipt"), related)
        cards.append(f'<details class="family"><summary>{_text(provider)} '
                     f'<small>{_number(tally)} recorded projection cells; {_number(len(rows))} displayed</small></summary>{table}</details>')
    return "".join(cards)


def render_capability_report(matrix) -> bytes:
    """Return local HTML bytes for an output of compare_saved_capabilities.

    This projection does not open snapshots, verify network behavior, expose raw
    responses or add acquisition. Neither local paths nor raw rows are inputs.
    """
    manifest, pins, anchors = _require_pin_data(matrix)
    counts, limits = matrix["counts"], matrix["limits"]
    source_table = _source_table(matrix["inputs"], pins, anchors)
    metrics = (
        ("Unique pinned runs", counts["unique_snapshots"], "Aliases do not add evidence."),
        ("Catalog-declared cells", counts["catalog_declared_cells"], "RelayMap declarations, not observed use."),
        ("Recorded direct cells", counts["direct_recorded_cells"], "Includes explicit scoped selections."),
        ("Recorded projection cells", counts["controller_recorded_cells"], "Separate controller outputs."),
        ("Saved result positions", counts["result_positions"], "Not unique devices or independent live tests."),
    )
    cards = "".join(f'<article class="metric"><strong>{_number(n)}</strong>{title}<small>{scope}</small></article>'
                    for title, n, scope in metrics)
    caveat = (
        f'Partial matrix. {_number(counts["unsupported_inputs"])} unsupported input runs; '
        f'{_number(counts["catalog_cells_outside_matrix"])} catalog cells and '
        f'{_number(counts["result_positions_outside_matrix"])} stored result positions outside the displayed matrix.'
        if matrix["status"] == "partial" else "The supplied inputs fit the matrix limits. This is not a coverage claim beyond those inputs."
    )
    sources_note = ("Exact input-manifest digest matched the separately supplied pin."
                    if matrix["expected_manifest_checked"] else
                    "Manifest digest recorded locally. No separate manifest pin was supplied.")
    direct = _profiles(matrix, anchors)
    controller = _projections(matrix, anchors)
    result = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>RelayMap | Saved evidence capability matrix</title><style>{_STYLE}</style></head>
<body><a class="skip" href="#main">Skip to capability evidence</a>
<header class="hero"><div class="outer"><div class="eyebrow">RELAYMAP · PRIVATE OFFLINE REPORT</div>
<h1>Declared capability. Recorded evidence.</h1>
<p>{_text(matrix["statement_scope"], 980)}</p></div></header>
<main id="main" tabindex="-1">
<nav aria-label="Report sections"><ul><li><a href="#scope">Scope and totals</a></li>
<li><a href="#sources">Pinned sources</a></li><li><a href="#direct">Direct evidence</a></li>
<li><a href="#controllers">Controller projections</a></li></ul></nav>
<section id="scope" aria-labelledby="scope-title"><h2 id="scope-title">Read the scope first</h2>
<div class="metrics">{cards}</div><p class="notice">{caveat}</p>
<dl class="legend">
<div><dt>Declared is not recorded</dt><dd>A profile and dataset exist in the local catalog. An explicit scoped selection is not a catalog default.</dd></div>
<div><dt>Recorded direct</dt><dd>A saved selection has a qualifying current reply. Empty receipts cover only that saved scope.</dd></div>
<div><dt>Earlier only</dt><dd>Retained, continued, or recovered observations. They do not qualify as current in the selected run.</dd></div>
<div><dt>No qualified current input</dt><dd>Some inputs were attempted or present, but no current receipt qualified for this cell.</dd></div>
<div><dt>Not exercised</dt><dd>No saved result position in this finite corpus. This is not evidence that a platform lacks the feature.</dd></div>
</dl></section>
<section id="sources" aria-labelledby="sources-title"><h2 id="sources-title">Pinned source runs</h2>
<p>{_number(counts["input_labels"])} input labels, of which {_number(counts["aliases"])} are aliases.
The labels describe the operator’s input selection; a matching digest is not a signature or a certificate of live behavior.</p>
{source_table}<p>{sources_note}<code class="hash">{_text(manifest)}</code></p></section>
<section id="direct" aria-labelledby="direct-title"><h2 id="direct-title">Direct collection evidence</h2>
<p>Cells are profile and dataset pairs. Saved selections match both the recorded plan and its locally declared or explicit command.
Per-cell position counts are a different unit from the profile totals. “Current” concerns the selected saved run only.</p>
{direct}</section>
<section id="controllers" aria-labelledby="controllers-title"><h2 id="controllers-title">Separate controller projections</h2>
<p>These entries describe normalized controller-derived results. They are not direct command or raw-reply receipts, and they do not count as recorded direct cells.</p>
{controller}</section>
</main><footer>Finite scope: at most {_number(limits["input_labels"])} input labels,
{_number(limits["matrix_cells"])} displayed cells and {_number(limits["receipt_per_cell"])} representative receipt per cell.
The renderer does not read or embed the raw response or device inventory. Source labels are operator-supplied.</footer>
</body></html>""".encode("utf-8")
    if len(result) > 4 << 20:
        raise ValueError("capability HTML exceeds its output limit")
    return result
