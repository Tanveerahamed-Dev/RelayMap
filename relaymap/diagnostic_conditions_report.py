"""Small private offline report of exact declared evidence conditions."""

from html import escape


_STATES = {"met": "Recorded match", "mismatch": "Recorded difference", "unknown": "Needs evidence"}
_BASES = {None: "No qualified observation", "recorded": "Recorded observation",
          "projection": "Scoped projection", "modeled_only": "Independent ACL model only"}
_SUMMARY = {
    "recorded_conditions_met": "The selected recorded conditions match",
    "recorded_condition_mismatch": "One or more recorded values differ",
    "insufficient_recorded_evidence": "Some required observations are unresolved",
}
_CSS = """
*{box-sizing:border-box}body{margin:0;color:#153346;background:#f1f6f5;font:1rem/1.6 system-ui,sans-serif}
header{background:#193c51;color:#fff;padding:2rem max(1rem,calc((100vw - 70rem)/2))}
h1{font-size:clamp(1.8rem,4vw,3rem);line-height:1.15;margin:.35rem 0}.scope{max-width:56rem}
main{max-width:72rem;margin:auto;padding:1rem}.summary{font-weight:650}.stack{overflow:auto}
table{border-collapse:collapse;width:100%;min-width:52rem;background:#fff}caption{text-align:left;padding:.4rem 0;font-weight:700}
th,td{text-align:left;padding:.7rem;border-bottom:1px solid #cbd8d8;vertical-align:top}
th{background:#e4efed}tr:nth-child(even) td{background:#f8fbfa}td code{overflow-wrap:anywhere}
dl{display:grid;grid-template-columns:minmax(12rem,20rem) 1fr;gap:.25rem;padding:.8rem;background:white}
dd{margin:0;overflow-wrap:anywhere}dt{font-weight:650}summary{cursor:pointer;color:#12655b}
a:focus-visible,summary:focus-visible,[tabindex]:focus-visible{outline:3px solid #aa5a0c;outline-offset:3px}
.skip{color:#fff}li{max-width:38rem;overflow-wrap:anywhere}.unknown{color:#70450e}.mismatch{color:#7b2629}
@media(max-width:38rem){dl{grid-template-columns:1fr}}
"""


def _text(value):
    return escape(str(value))


def _plain(value):
    return value.replace("_", " ") if isinstance(value, str) else "not recorded"


def _receipt(ref):
    if ref.get("role") == "independent_acl_definition":
        where = (f"ACL {ref.get('acl')} · sequence {ref['sequence']} · source line {ref['line']}"
                 if ref.get("sequence") is not None else f"ACL {ref.get('acl')} · independently modeled implicit deny")
        suffix = " · " + ref["line_sha256"] if ref.get("line_sha256") else ""
    else:
        where = f"{ref.get('device')} · {ref.get('dataset')} · native row {ref.get('row')}"
        raw = ref.get("raw_lines") or []
        if raw:
            where += " · physical " + (("lines " + ", ".join(map(str,raw[:4]))) if len(raw)>1 else f"line {raw[0]}")
        suffix = ""
    return f"<li>{_text(where)}<br><code>{_text(str(ref.get('sha256')) + suffix)}</code></li>"


def render_diagnostic_conditions(result):
    if (not isinstance(result, dict) or result.get("kind") != "saved_diagnostic_conditions"
            or type(result.get("schema")) is not int or result["schema"] != 1
            or result.get("status") not in _SUMMARY or not 1 <= len(result.get("conditions", ())) <= 24):
        raise ValueError("use a verified bounded saved diagnostic condition receipt")
    rows = []
    for item in result["conditions"]:
        state = item["state"]
        shown = (f'<details><summary>Source receipts for {_text(item["id"])}</summary><ul>'
                 + "".join(_receipt(ref) for ref in item["locators"][:6]) + "</ul></details>"
                 if item["locators"] else "<small>No qualified source receipt for this condition.</small>")
        reason = f'<br><small>{_text(_plain(item["reason"]))}</small>' if item["reason"] else ""
        rows.append(f'<tr><td><strong>{_text(item["id"])}</strong><br>{_text(_plain(item["field"]))}</td>'
                    f'<td>{_text(_plain(item["expected"]))}</td>'
                    f'<td>{_text(_plain(item["actual"]))}</td>'
                    f'<td class="{state}">{_text(_STATES[state])}{reason}</td>'
                    f'<td>{_text(_BASES[item["basis"]])}<br>{shown}</td></tr>')
    counts = result["counts"]
    digests = "".join(f"<dt>{label}</dt><dd><code>{_text(result[key])}</code></dd>" for key, label in (
        ("snapshot_sha256", "Saved snapshot SHA-256"), ("diagnostic_request_sha256", "Question file SHA-256"),
        ("conditions_file_sha256", "Condition file SHA-256"), ("conditions_sha256", "Canonical condition set SHA-256"),
    ))
    page = f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>RelayMap | Recorded evidence conditions</title><style>{_CSS}</style></head>
<body><header><a class="skip" href="#main">Skip to required conditions</a><h1>Recorded evidence conditions</h1>
<p class="scope">Check exact declared values against selected saved evidence. This is not network readiness, deployed policy or reachability.</p></header>
<main id="main" tabindex="-1"><h2>{_SUMMARY[result['status']]}</h2>
<p class="summary">{counts['met']} recorded matches · {counts['mismatch']} recorded differences · {counts['unknown']} need evidence · {counts['total']} required</p>
<p>Missing or unqualified evidence never counts as a match. A modeled permit or deny remains separate from deployed policy.</p>
<div class="stack" tabindex="0" role="region" aria-label="Compare declared and recorded conditions">
<table><caption>Fixed reviewed conditions</caption><thead><tr>
<th scope="col">Condition</th><th scope="col">Expected</th><th scope="col">Observed</th><th scope="col">Recorded status</th><th scope="col">Basis and receipt</th>
</tr></thead><tbody>{''.join(rows)}</tbody></table></div>
<section><h2>Verified input pins</h2><dl>{digests}</dl></section>
<p>{_text(result['statement_scope'])}</p></main></body></html>
'''
    return page.encode("utf-8")
