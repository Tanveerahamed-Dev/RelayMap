"""Render explicit two-run coverage states without claiming change to the network."""

from html import escape
import re

from .coverage_census import MAX_REQUIREMENTS


_SHA = re.compile(r"[0-9a-f]{64}")
_CURRENT = {"current_empty", "current_nonempty"}
_STYLE = """
:root{color-scheme:light;--ink:#17334a;--muted:#48616e;--card:#fff;--line:#bfd4d9;--bg:#edf5f5}
*{box-sizing:border-box}html{scroll-padding-top:1.2rem}
body{margin:0;font:1rem/1.5 system-ui,"Segoe UI",sans-serif;background:var(--bg);color:var(--ink)}
header{background:#16445b;color:#fff;padding:clamp(1.6rem,5vw,3rem) 1rem}
header p{color:#deeff2;max-width:66rem}header h1{font-size:clamp(1.9rem,5vw,3.4rem);margin:.3rem 0;line-height:1.1}
.inner,main,footer{max-width:72rem;margin:auto}main,footer{padding:1rem}
a{color:#065c60;text-underline-offset:.22em}a:focus-visible,summary:focus-visible,[tabindex]:focus-visible{outline:3px solid #9f4a00;outline-offset:3px}
.skip:not(:focus){position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}.skip:focus{background:white;color:#065c60;padding:.45rem}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,15rem),1fr));gap:.7rem}
.metric,details{border:1px solid var(--line);border-radius:.8rem;background:var(--card);padding:.7rem .9rem;margin:.55rem 0}
.metric strong{display:block;font-size:1.7rem;color:#125b54}.metric small,span.subtle,td small{display:block;color:var(--muted)}
.boundary{background:#fff1da;border-left:.24rem solid #b96a19;padding:.7rem .9rem;color:#523714}
summary{cursor:pointer;color:#185566;font-weight:720}.status,.held{display:inline-block;padding:.12rem .36rem;border-radius:.35rem;background:#def3e9;color:#154f43}
.held{background:#f8eae1;color:#703619}
.scroll{overflow:auto;border:1px solid var(--line);border-radius:.5rem;margin:.6rem 0}
table{border-collapse:collapse;width:100%;min-width:37rem}caption,th,td{text-align:left;padding:.45rem .55rem;vertical-align:top}
caption,thead{background:#ebf3f4;font-weight:700}tbody tr+tr>*{border-top:1px solid #d7e7e9}
code{font-family:Consolas,ui-monospace,monospace;overflow-wrap:anywhere;font-size:.9rem}
.scope-label{display:block;font-weight:500;font-size:.88rem;color:var(--muted)}footer{border-top:1px solid var(--line)}
@media print{body{background:white}header{background:white;color:black}header p{color:black}.scroll{overflow:visible}.skip{display:none}}
"""


def _text(value, max_chars=260):
    if value is None:
        return "Not recorded"
    if type(value) not in (str, int):
        raise ValueError("unsupported comparison display value")
    value = str(value)[:max_chars + 1]
    visible = "".join(char if char.isprintable() else " " for char in value)
    return escape(visible if len(visible) <= max_chars else visible[:max_chars] + "…", quote=True)


def _speak(value):
    return _text(value.replace("_", " ") if isinstance(value, str) else value)


def _sha(value):
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise ValueError("coverage report requires exact input digests")
    return value


def _bound(result):
    if not isinstance(result, dict) or result.get("kind") != "coverage_comparison":
        raise ValueError("use a verified coverage comparison")
    rows = result.get("requirements")
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_REQUIREMENTS:
        raise ValueError("unsupported comparison requirement count")
    size = 2 * len(rows)
    for side in ("before", "after"):
        counts = result[side]["counts"]
        if counts["required_inputs"] != size or not 0 <= counts["covered_inputs"] <= size:
            raise ValueError("comparison report denominator differs")
    if size != result["counts"]["required_inputs"]:
        raise ValueError("comparison report denominator differs")
    pins = result.get("input_pins") or {}
    for key in ("before_sha256", "after_sha256", "requirements_file_sha256"):
        _sha(pins.get(key))
    _sha(result.get("requirements_sha256"))
    for row in rows:
        if len(row["inputs"]) != 2 or len(row["dependencies"]) > 16:
            raise ValueError("comparison row exceeds its report bounds")
    return size


def _cell(slot):
    state = slot["state"]
    state_tag = "status" if state in _CURRENT else "held"
    title = f'<span class="{state_tag}">{_speak(state)}</span>'
    result = title + f'<small>Dataset: <code>{_text(slot["dataset"])}</code></small>'
    if slot.get("reason"):
        result += f'<small>Reason: {_speak(slot["reason"])}</small>'
    receipt = slot.get("receipt") or {}
    if receipt.get("sha256"):
        result += f'<small>Source SHA-256: <code>{_text(receipt["sha256"])}</code></small>'
        if receipt.get("origin_snapshot"):
            result += f'<small>Origin: <code>{_text(receipt["origin_snapshot"])}</code></small>'
    exclusion = slot.get("exclusion") or {}
    if exclusion:
        result += f'<small>Reviewed scope exclusion: <code>{_text(exclusion.get("scope_sha256"))}</code></small>'
    return f"<td>{result}</td>"


def _detail(requirement, index):
    device, goal, scope = (_text(requirement[key]) for key in ("device", "goal", "scope"))
    title = f"{device} · {goal}"
    scopes = "No scope label was requested" if requirement["scope"] is None else f"Requested scope: {scope}"
    parts = []
    for slot in requirement["inputs"]:
        today = _speak(slot["availability_transition"])
        attribution = slot["attribution"]
        cause = _speak(attribution["reason"]) if attribution.get("reason") else "Recorded evidence only"
        parts.append(f'<tr><th scope="row">{_speak(slot["role"])}</th>{_cell(slot["before"])}{_cell(slot["after"])}'
                     f'<td>{today}<small>{_speak(attribution["status"])} · {cause}</small>'
                     f'<small>Byte relation: {_speak(slot["response_digest_relation"])}</small></td></tr>')
    continuity = requirement["continuity"]
    gates = requirement["dependencies"]
    clauses = "".join(f'<li>{_speak(gate["kind"])} · <code>{_text(gate["dataset"])}</code> · '
                      f'{_speak(gate["before_state"])} → {_speak(gate["after_state"])}</li>' for gate in gates)
    gate_text = f"<ul>{clauses}</ul>" if clauses else "<p>No separate prerequisite position in these two reviewed plans.</p>"
    section = f'<div class="scroll" role="region" tabindex="0" aria-label="Requirement {index} input comparison">'
    before, after = (_speak(requirement[side]["status"]) for side in ("before", "after"))
    return (f'<details><summary>{title} <span class="scope-label">{scopes}; {before} → {after}</span></summary>'
            f'<p>Reported continuity: {_speak(continuity["status"])}'
            + (f' · {_speak(continuity["reason"])}' if continuity.get("reason") else "") +
            f'</p>{section}<table><caption>Two required saved positions for {title}</caption><thead><tr>'
            '<th scope="col">Native role</th><th scope="col">Before</th><th scope="col">After</th>'
            f'<th scope="col">Availability and attribution</th></tr></thead><tbody>{"".join(parts)}'
            f'</tbody></table></div><p><strong>Prerequisite positions</strong> (counted separately)</p>{gate_text}</details>')


def render_coverage_comparison(result):
    """Generate a bounded, script-free, local report from verified result data."""
    denominator = _bound(result)
    positions = result["counts"]
    before, after = (result[side]["counts"]["covered_inputs"] for side in ("before", "after"))
    delta = positions["covered_inputs_delta"]
    if delta != after - before:
        raise ValueError("coverage report change does not match its exact denominators")
    source_info = []
    for side in ("before", "after"):
        run = result[side]
        source_info.append(f'<li>{side.title()} <code>{_text(run["snapshot"])}</code> · '
                           f'<code>{_text(result["input_pins"][side + "_sha256"])}</code></li>')
    compare_notice = (f'<p class="boundary">Review boundary: {_speak(result["reason"])}. '
                      'Both separately verified availability views are shown.' + '</p>') if result.get("reason") else ""
    tiles = "".join(f'<div class="metric"><strong>{x}</strong><small>{title}</small></div>' for x, title in (
        (f"{before} / {denominator}", "Before · current recorded positions"),
        (f"{after} / {denominator}", "After · current recorded positions"),
        (f'{delta:+d}', "Difference in saved availability, not device state"),
        (positions["prerequisite_positions"], "Prerequisites compared separately"),
    ))
    body = "".join(_detail(item, index) for index, item in enumerate(result["requirements"], 1))
    provenance = "".join(source_info)
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>RelayMap | Reviewed input coverage</title><style>{_STYLE}</style></head>
<body><header><div class="inner"><a class="skip" href="#main">Skip to comparison</a>
<h1>Compare saved coverage</h1><p>Same reviewed questions. Same denominator.
An availability transition is not a change to a device or service.</p></div></header>
<main id="main" tabindex="-1">{compare_notice}<section aria-label="Current recorded input positions">
<div class="metrics">{tiles}</div></section><section><h2>What changed in each input?</h2>
<p>Expand a requirement. A changed recorded state and attribution to a comparable reported
identity are separate. Retained or missing positions stay in the denominator.</p>{body}</section>
<details><summary>Exact before, after and requirement input digests</summary><ul>{provenance}</ul>
<p>Canonical reviewed requirements: <code>{_text(result["requirements_sha256"])}</code></p>
<p>Exact input JSON: <code>{_text(result["input_pins"]["requirements_file_sha256"])}</code></p></details></main>
<footer><p>{_text(result["statement_scope"], 680)}</p></footer></body></html>'''.encode("utf-8")
