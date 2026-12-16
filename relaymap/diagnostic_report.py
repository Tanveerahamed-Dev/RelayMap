"""Render one pinned saved diagnostic as separate evidence, never a verdict."""

from html import escape
import re

_SHA = re.compile(r"[0-9a-f]{64}")
_ID = re.compile(r"[0-9a-f]{32}")
_LAYERS = {
    "forward_rib": "Forward RIB",
    "return_rib": "Return RIB",
    "forward_fib": "Forward FIB evidence",
    "detailed_lldp": "Detailed LLDP pair",
    "local_port_vlan": "Local VLAN and port fields",
    "acl_model": "Independent ACL model",
}
_LAYERS_V2 = {
    **{key: _LAYERS[key] for key in ("forward_rib", "return_rib", "forward_fib")},
    "return_fib": "Return FIB evidence",
    **{key: _LAYERS[key] for key in ("detailed_lldp", "local_port_vlan", "acl_model")},
}
_RETURN_NOTE = (
    "Return FIB uses its own saved table selections and scope with the declared anchors reversed. "
    "It does not reverse the forward hops or establish actual return delivery, policy, NAT or attachment."
)
_STATE = {
    "recorded": "Recorded",
    "held": "Held",
    "not_selected": "Not selected",
    "modeled_only": "Modeled only",
}
_STYLE = """
:root{color-scheme:light;--ink:#17364a;--muted:#425d6c;--paper:#fff;--bg:#f1f6f8;--line:#c9dde4;
--nav:#103247;--teal:#075e56;--focus:#9a4300}*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:1rem/1.55 system-ui,"Segoe UI",sans-serif}
a,summary{color:var(--teal);text-underline-offset:.18em}a:focus-visible,summary:focus-visible,[tabindex]:focus-visible{
outline:3px solid var(--focus);outline-offset:3px}
.skip:not(:focus){position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.skip:focus{position:absolute;top:.4rem;left:.55rem;background:white;padding:.45rem;z-index:1}
.hero{background:var(--nav);padding:clamp(1.1rem,4vw,2.65rem) 1rem;color:white}
.hero>div,main,footer{max-width:72rem;margin:auto}.hero p{color:#dcebF0;max-width:62rem}.hero h1{
font-size:clamp(2rem,5vw,3.35rem);margin:.45rem 0;line-height:1.08}.mark{font:.77rem/1.2 ui-monospace,monospace;
letter-spacing:.12em;color:#a7e9df}main,footer{padding:.7rem 1rem 1.3rem}nav ul{
display:flex;flex-wrap:wrap;gap:.4rem 1.05rem;list-style:none;margin:.25rem 0;padding:0}section{margin:1.2rem 0}
h2,h3,h4{line-height:1.18;margin:.15rem 0 .5rem}p{max-width:66rem}.grid{display:grid;
grid-template-columns:repeat(auto-fit,minmax(min(100%,20rem),1fr));gap:.75rem}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,9rem),1fr));gap:.55rem}
.card,.stats>div{min-width:0;background:var(--paper);border:1px solid var(--line);border-radius:.65rem;padding:.74rem}
.stats strong{display:block;font-size:1.45rem;color:var(--teal)}.notice{background:#fff1da;color:#513514;
border-left:.25rem solid #b56f18;padding:.65rem .8rem}.chip{display:inline-block;background:#e6f4ed;color:#165445;
font-weight:700;border-radius:.38rem;padding:.14rem .42rem}.held{background:#ffecd9;color:#703f15}
.not_selected{background:#edf1f4;color:#3f5260}.modeled_only{background:#e8e9fa;color:#3f3977}
code{font-family:Consolas,ui-monospace,monospace;overflow-wrap:anywhere}.sha{display:block;font-size:.86rem}
.muted,small{color:var(--muted)}dl{margin:.4rem 0}dt{font-weight:680}dd{margin:0 0 .32rem}
details{margin:.38rem 0;border:1px solid #d0e0e5;padding:.38rem .58rem;border-radius:.45rem}
summary{cursor:pointer;overflow-wrap:anywhere;font-weight:680}.gaplist{padding-left:1.3rem}
footer{border-top:1px solid var(--line);color:var(--muted)}
@media(max-width:620px){main,footer{padding-left:.72rem;padding-right:.72rem}}
@media print{body{background:white}.hero{background:white;color:black}.hero p,.mark{color:black}nav,.skip{display:none}}
"""


def _text(value, limit=240):
    if value is None or not isinstance(value, (str, int)):
        return "Not recorded"
    text = "".join(ch if ch.isprintable() else " " for ch in str(value)[:limit + 1])
    return escape(text if len(text) <= limit else text[:limit] + "…", quote=True)


def _human(value):
    return _text(value.replace("_", " ") if isinstance(value, str) else value, 95)


def _pos(value):
    return _text(value) if type(value) is int and 1 <= value <= (1 << 31) - 1 else None


def _dl(items):
    return "<dl>" + "".join(f"<dt>{_text(k)}</dt><dd>{v}</dd>" for k, v in items) + "</dl>"


def _code(value, limit=80):
    return f"<code>{_text(value, limit)}</code>"


def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, (list, tuple)) else ()


def _scope(value):
    if value in ("", "@unnamed"):
        return "<code>@unnamed</code> (no saved label; not default)"
    return _code(value, 64)


def _gaps(items, limit=6):
    values = _list(items)
    if not values:
        return ""
    tokens = [entry.get("reason") if isinstance(entry, dict) else entry for entry in values[:limit]]
    true = [f'<li>{_human(item)} <code>{_text(item, 104)}</code></li>' for item in tokens if isinstance(item, str)]
    more = f"<small>{len(values) - limit} more reasons in local JSON.</small>" if len(values) > limit else ""
    return ("<ul class=\"gaplist\">" + "".join(true) + "</ul>" if true else "") + more


def _state(result):
    if (not isinstance(result, dict) or type(result.get("schema")) is not int or result["schema"] not in (1, 2)
            or result.get("kind") != "saved_reachability_diagnostic" or result.get("status") != "diagnostic_report"):
        raise ValueError("use output of the pinned saved diagnostic")
    selected = result.get("snapshot")
    if not isinstance(selected, str) or not _ID.fullmatch(selected):
        raise ValueError("saved diagnostic report requires its original run ID")
    for key in ("snapshot_sha256", "request_sha256"):
        value = result.get(key)
        if not isinstance(value, str) or not _SHA.fullmatch(value):
            raise ValueError("saved diagnostic report requires the exact snapshot and request pins")
    layers = result.get("layers")
    expected_layers = _LAYERS if result["schema"] == 1 else _LAYERS_V2
    if not isinstance(layers, dict) or layers.keys() != expected_layers.keys():
        number = "six" if result["schema"] == 1 else "seven"
        raise ValueError(f"saved diagnostic report requires all {number} separate evidence layers")
    count = dict.fromkeys(_STATE, 0)
    for key, item in layers.items():
        state = item.get("state") if isinstance(item, dict) else None
        if (state not in _STATE or (state == "modeled_only" and key != "acl_model")
                or (key == "acl_model" and state == "recorded")):
            raise ValueError("invalid recorded or modeled diagnostic layer state")
        if state in {"recorded", "modeled_only"} and not isinstance(item.get("evidence"), dict):
            raise ValueError("a recorded or modeled layer needs its evidence")
        if state == "not_selected" and item.get("evidence") is not None:
            raise ValueError("a non-selected layer may not contain an evidence result")
        count[state] += 1
    supplied = result.get("counts")
    if (not isinstance(supplied, dict) or any(type(v) is not int for v in supplied.values()) or supplied != count):
        raise ValueError("diagnostic layer counts do not match their states")
    pin = result.get("acl_display_sha256")
    if (layers["acl_model"]["state"] == "not_selected") != (pin is None) or (
        pin is not None and (not isinstance(pin, str) or not _SHA.fullmatch(pin))
    ):
        raise ValueError("the independent ACL layer must have its exact file pin, or be unselected")
    return count


def _return_context(result):
    """Check V2 display relations to the inputs. Never decide path authority here."""
    selection = _dict(result.get("selection"))
    if type(selection.get("schema")) is not int or selection["schema"] != 2 or "return_fib" not in selection:
        raise ValueError("version 2 requires its original selection and an explicit return FIB choice")
    files = selection["return_fib"]
    if files is not None and (not isinstance(files, dict) or not 1 <= len(files) <= 16
                              or any(not isinstance(k, str) or v not in ("fib", "cef_detail") for k, v in files.items())):
        raise ValueError("invalid exact return FIB table choices")
    layer = result["layers"]["return_fib"]
    chosen = files is not None
    if (layer["state"] == "not_selected") == chosen:
        raise ValueError("return FIB state does not match its explicit choice")
    flow = _dict(selection.get("flow"))
    start = _dict(flow.get("destination"))
    target = _dict(flow.get("source"))
    if any(not isinstance(x.get(k), str) for x in (start, target) for k in ("device", "ip", "vrf")):
        raise ValueError("return FIB needs exact declared flow anchors")
    evidence = layer.get("evidence")
    if evidence is not None and (not chosen or not isinstance(evidence, dict)
                                 or evidence.get("snapshot") != result["snapshot"]
                                 or evidence.get("source") != start["device"]
                                 or evidence.get("destination") != target["ip"]
                                 or evidence.get("vrf") != start["vrf"]
                                 or evidence.get("selections") != files):
        raise ValueError("returned FIB evidence does not match the separate return lookup")
    if layer["state"] == "recorded" and (_dict(evidence).get("status") != "recorded_rib_fib_path"
                                         or not _list(_dict(evidence).get("hops"))):
        raise ValueError("recorded return FIB needs its independently qualified saved observations")
    checks = result.get("correlations")
    if (not isinstance(checks, list) or len(checks) != 4
            or any(not isinstance(x, dict) or not isinstance(x.get("kind"), str) for x in checks)
            or {x["kind"] for x in checks} != {*_CHECK_TITLE, "return_rib_fib"}):
        raise ValueError("version 2 requires four separate diagnostic cross-checks")
    match = next(x for x in checks if x["kind"] == "return_rib_fib")
    status, receipts = match.get("status"), match.get("receipts")
    if (status not in ("not_selected", "inconclusive", "matched_recorded_observations")
            or (status == "not_selected") == chosen
            or not isinstance(receipts, list)
            or bool(receipts) != (status == "matched_recorded_observations")
            or (status == "matched_recorded_observations" and
                (layer["state"] != "recorded" or result["layers"]["return_rib"]["state"] != "recorded"))):
        raise ValueError("return RIB/FIB cross-check is inconsistent with its saved layers")
    if status == "matched_recorded_observations" and any(
        not isinstance(ref, dict) or ref.get("origin_snapshot") != result["snapshot"] for ref in receipts
    ):
        raise ValueError("return layer match cannot borrow receipts from another saved run")
    limits = _dict(result.get("unestablished"))
    if limits.get("actual_return_delivery") != "not_evaluated" or "return_fib" in limits:
        raise ValueError("version 2 must distinguish return FIB from actual return delivery")
    return start, target, files


def _return_inputs(context):
    start, target, files = context
    if files is None:
        return ""
    names = sorted(files)
    tables = ", ".join(f"{_code(name, 96)} / {_code(files[name], 18)}" for name in names[:6])
    if len(names) > 6:
        tables += f" (showing 6 of {len(names)})"
    return _dl((
        ("Declared return start", f'{_code(start["device"], 96)} / {_code(start["ip"], 18)} / {_scope(start["vrf"])}'),
        ("Return lookup target IPv4", f'{_code(target["ip"], 18)} (declared device {_code(target["device"], 96)})'),
        ("Independently selected saved tables", tables),
    ))


def _receipt(ref, *, witness=None, device=None, line_fields=(), label="Saved receipt"):
    ref, witness = _dict(ref), _dict(witness)
    if not ref and not witness:
        return ""
    values = []
    if device or ref.get("device"):
        values.append(("Saved device", _code(device or ref["device"], 96)))
    if ref.get("dataset"):
        values.append(("Dataset", _code(ref["dataset"], 90)))
    native = _pos(witness.get("row_number"))
    if native is None and ref.get("binding") == "bound":
        native = _pos(ref.get("row"))
    if native is not None:
        values.append(("One-based native result row", native))
    elif ref.get("row") is not None:
        values.append(("Native row binding", _human(ref.get("binding", "not_bound"))))
    for key, title in (("device_number", "One-based device position"), ("result_number", "One-based dataset position")):
        n = _pos(ref.get(key))
        if n:
            values.append((title, n))
    for key, name in line_fields:
        n = _pos(witness.get(key))
        if n:
            values.append((f"Physical line in saved reply: {name}", n))
    if ref.get("basis"):
        values.append(("Receipt basis", _human(ref["basis"])))
    if ref.get("sha256"):
        values.append(("Saved response SHA-256", '<span class="sha">' + _code(ref["sha256"], 64) + "</span>"))
    if not values:
        return ""
    return f"<details><summary>{_text(label)}</summary>{_dl(values)}</details>"


def _rib(view, side):
    branches = _list(view.get("branches"))
    parts, remaining = [], 4
    for n, branch in enumerate(branches[:2], 1):
        steps = _list(branch.get("steps"))
        shown = steps[:remaining]
        remaining -= len(shown)
        state = "Recorded candidate" if branch.get("evidence_status") == "recorded_candidate" else "Withheld candidate"
        parts.append(f'<h4>{side} branch {n} · excerpt</h4><p>{state}; stop {_code(branch.get("stop"))}. '
                     f'{len(shown)} of {len(steps)} saved steps shown.</p>')
        if not steps:
            parts.append('<p class="muted">This branch has no saved route row.</p>')
        for i, step in enumerate(shown, 1):
            labels = _list(step.get("interfaces"))
            interfaces = ", ".join(_code(label) for label in labels[:4]) or "none recorded"
            if len(labels) > 4:
                interfaces += f" (showing 4 of {len(labels)})"
            parts.append(f'<p>Step {i}: {_code(step.get("device"), 96)} · prefix {_code(step.get("prefix"), 34)} '
                         f'· {_scope(step.get("vrf"))}. Saved interface labels: {interfaces}.</p>'
                         + _receipt(step.get("route_receipt"), label=f"{side} branch {n}, step {i} route locator"))
    if len(branches) > 2:
        parts.append(f"<small>Showing 2 of {len(branches)} branches. Full local JSON holds the remainder.</small>")
    return "".join(parts) or '<p class="muted">No route branches are attached to this layer.</p>'


def _audit_witness(audit, receipt=None):
    audit, receipt = _dict(audit), _dict(receipt)
    if audit.get("status") != "qualified":
        return {}
    needed = receipt.get("row")
    if "witnesses" in audit and needed is not None:
        return next((w for w in _list(audit["witnesses"]) if w.get("row_number") == needed), {})
    return _dict(audit.get("witness"))


def _fib(view, side="Forward"):
    hops = _list(view.get("hops"))
    parts = [f'<p class="muted">Showing {min(3, len(hops))} of {len(hops)} saved FIB hop excerpts.</p>']
    for index, hop in enumerate(hops[:3], 1):
        parts.append(f'<h4>Hop {index} · {_code(hop.get("device"), 96)}</h4>'
                     f'<p>{_human(hop.get("status"))}. Selected table {_code(hop.get("selection"))}.</p>')
        for field, audit, title in (("route_receipt", "raw_rib_audit", "RIB"),
                                    ("forwarding_receipt", "raw_fib_audit", "FIB")):
            receipt = hop.get(field)
            parts.append(_receipt(receipt, witness=_audit_witness(hop.get(audit), receipt),
                                  line_fields=(("prefix_line", "prefix"), ("nexthop_line", "next hop")),
                                  label=f"{side} FIB hop {index}, {title} locator"))
    return "".join(parts)


def _lldp(view):
    edge = _dict(view.get("edge"))
    parts = []
    if edge:
        parts.append(f'<p>Selected labels: {_code(edge.get("from"), 96)} {_code(edge.get("from_port"))} '
                     f'↔ {_code(edge.get("to"), 96)} {_code(edge.get("to_port"))}.</p>')
    for i, item in enumerate(_list(view.get("inputs"))[:2], 1):
        receipt = {**_dict(item.get("receipt")), **_dict(item.get("table_receipt"))}
        parts.append(_receipt(
            receipt, witness=_audit_witness(item.get("raw_audit")), device=item.get("device"),
            label=f"LLDP input {i}: {_human(item.get('direction'))} locator",
            line_fields=(("local_line", "local port ID"), ("remote_line", "remote port ID")),
        ))
    return "".join(parts)


def _port(view):
    fields = _dict(view.get("printed_fields"))
    rows = (
        ("port_status", "Port status"), ("port_status_vlan_field", "Port status VLAN token"),
        ("mode", "Selected mode"), ("vlan_membership", "Chosen VLAN in selected field"),
        ("stp_role", "STP role token"), ("stp_state", "STP state token"),
    )
    result = f'<p>Saved device {_code(view.get("device"), 96)}; port {_code(view.get("port"))}; VLAN {_code(view.get("vlan"), 4)}.</p>'
    if fields:
        result += _dl((title, _code(fields[key], 84)) for key, title in rows if key in fields)
    result += "<p class=\"muted\">Printed membership and STP state are separate observations. Neither proves a frame was forwarded or dropped.</p>"
    for field, title in (("port_status_evidence", "Port status"), ("switchport_evidence", "Switchport"),
                         ("stp_evidence", "Spanning tree")):
        item = _dict(view.get(field))
        result += _receipt(
            item.get("receipt"), witness=_audit_witness(item.get("raw_audit")), device=item.get("device"),
            label=f"{title} locator", line_fields=(("line_number", "selected row or block"),
                                                   ("allowed_line", "allowed VLANs"),
                                                   ("native_line", "native VLAN")),
        )
    return result


def _acl(view, modeled):
    if not modeled:
        return "<p>No qualified modeled outcome is shown. A held display does not show deployed enforcement.</p>"
    decision = _dict(view.get("decision"))
    action = decision.get("action")
    if (action not in {"permit", "deny"} or view.get("status") != f"modeled_{action}"):
        raise ValueError("independent ACL evidence lacks its declared modeled outcome")
    items = [("Independent model outcome", f"<strong>Modeled {action}</strong>"),
             ("Match basis", _human(decision.get("kind")))]
    for key, name in (("sequence", "Reviewed ACL sequence"), ("line", "Physical line in the separate ACL display")):
        if _pos(decision.get(key)):
            items.append((name, _pos(decision[key])))
    return _dl(items) + '<p class="muted">Only the separately reviewed display was modeled. ACL attachment, actual enforcement, NAT and packet treatment are not established.</p>'


def _layer(key, layer, return_context=None):
    title, state = _LAYERS_V2[key], layer["state"]
    view = _dict(layer.get("evidence"))
    desc = _text(layer.get("description"), 220)
    reasons = _gaps(layer.get("reasons"))
    body = ""
    if state == "not_selected":
        body = "<p>No optional input was selected for this layer.</p>"
    elif view:
        if key in {"forward_rib", "return_rib"}:
            body = _rib(view, "Forward" if key == "forward_rib" else "Return")
        elif key in ("forward_fib", "return_fib"):
            body = _fib(view, "Return" if key == "return_fib" else "Forward")
        elif key == "detailed_lldp":
            body = _lldp(view)
        elif key == "local_port_vlan":
            body = _port(view)
        else:
            body = _acl(view, state == "modeled_only")
    else:
        body = "<p>No selected evidence excerpt was available for this layer.</p>"
    if key == "return_fib":
        body = _return_inputs(return_context) + body
    return (f'<article id="layer-{key}" class="card" data-layer="{key}" data-state="{state}">'
            f'<h3>{title}</h3><p class="chip {state}">{_STATE[state]}</p><p>{desc}</p>{reasons}{body}</article>')


_CHECK_TITLE = {
    "forward_rib_fib": "Forward RIB and selected FIB",
    "forward_path_lldp": "Forward branch and detailed LLDP",
    "forward_egress_port": "Forward egress and selected local port",
}
_CHECK_REASON = {
    "forward_literal_single_egress_required": "The saved route does not supply one supported literal physical egress. Do not substitute the selected LLDP or VLAN port.",
    "egress_literal_port_echo_mismatch": "The saved route interface and selected local port label differ.",
    "lldp_literal_port_echo_mismatch": "The detailed LLDP port labels are not the exact labels on the saved forward step.",
    "source_route_or_owner_not_qualified": "The saved route or next-hop owner did not qualify. The possible label link is withheld; independent layer results stay separate.",
    "selected_edge_not_unique_directed_forward_step": "The chosen LLDP pair does not exactly identify one directed step of the recorded forward branch.",
}


def _correlation_receipt(ref, index, number):
    if not isinstance(ref, dict):
        return ""
    pin = ref.get("sha256")
    row = _pos(ref.get("row"))
    lines = [_pos(line) for line in _list(ref.get("raw_lines"))[:8]]
    if row is None or not isinstance(pin, str) or not _SHA.fullmatch(pin):
        return ""
    rows = [
        ("Role", _human(ref.get("role"))),
        ("One-based hop position", _pos(ref.get("hop")) or "Not supplied"),
        ("Saved device and dataset", f'{_code(ref.get("device"), 96)} / {_code(ref.get("dataset"), 90)}'),
        ("One-based native result row", row),
        ("Origin run", _code(ref.get("origin_snapshot"), 32)),
        ("Saved response SHA-256", '<span class="sha">' + _code(pin, 64) + "</span>"),
    ]
    physical = ", ".join(line for line in lines if line)
    if physical:
        rows.append(("Physical lines in that saved reply", physical))
    return f'<details><summary>Cross-check {index}, locator {number}</summary>{_dl(rows)}</details>'


def _checks(values, *, has_return=False):
    values = _list(values)
    rows = []
    for i, item in enumerate(values[:8], 1):
        receipts = _list(item.get("receipts"))
        kind, status, reason = (item.get(key) for key in ("kind", "status", "reason"))
        title = ("Return RIB and independently selected FIB" if has_return and kind == "return_rib_fib"
                 else _CHECK_TITLE.get(kind, _human(kind)))
        detail = ""
        if status == "matched_recorded_observations":
            detail = "".join(_correlation_receipt(ref, i, n) for n, ref in enumerate(receipts[:4], 1))
            if len(receipts) > 4:
                detail += f"<small>Showing 4 of {len(receipts)} cross-check locators.</small>"
        context = f'<p>Reason: {_human(reason)} <code>{_text(reason, 108)}</code>.</p>' if reason else ""
        if reason in _CHECK_REASON:
            context += f'<p>{_CHECK_REASON[reason]}</p>'
        rows.append(f'<article class="card"><h3>Cross-check {i}: {title}</h3>'
                    f'<p>Cross-check status: <strong>{_human(status)}</strong>.</p>{context}{detail}</article>')
    if not rows:
        return '<p>No saved layer relationship was evaluated for this selection.</p>'
    more = f'<p class="muted">Showing 8 of {len(values)} cross-checks.</p>' if len(values) > 8 else ""
    return more + '<div class="grid">' + "".join(rows) + "</div>"


_GUARD_STATE = {
    "not_needed": ("Not needed", "No eligible literal LLDP or local-port link needed this additional source check."),
    "qualified": ("Qualified in this saved scope", "The saved raw route and the scoped next-hop owner passed this additional check. This does not establish a physical path, packet behavior or network-wide address uniqueness."),
    "inconclusive": ("Inconclusive", "The source route or its owner did not qualify. Literal LLDP and port links that depend on it are held; the independent layer states above do not change."),
}


def _source_guard(value):
    if value is None:
        return ('<article class="card"><h3>Source qualification for literal links</h3>'
                '<p>Not reported by the producer. Do not infer source qualification.</p></article>')
    check = _dict(value)
    state = check.get("status")
    if not isinstance(state, str) or state not in _GUARD_STATE:
        raise ValueError("unknown diagnostic correlation source qualification")
    label, explanation = _GUARD_STATE[state]
    details = ""
    reasons = _gaps(check.get("reasons"))
    locations = _list(check.get("route_inputs"))
    if state != "not_needed":
        bodies = check.get("owner_bodies_checked")
        if type(bodies) is int and 0 <= bodies <= (1 << 31) - 1:
            details += f"<p>Saved next-hop owner responses checked: {bodies}.</p>"
        for item in locations[:4]:
            ref = _dict(item)
            pin, row = ref.get("sha256"), _pos(ref.get("row"))
            hop = _pos(ref.get("hop"))
            if not isinstance(pin, str) or not _SHA.fullmatch(pin) or not hop or not row:
                continue
            items = [
                ("Saved device and dataset", f'{_code(ref.get("device"), 96)} / {_code(ref.get("dataset"), 80)}'),
                ("One-based native result row", row), ("Raw-RIB source check", _human(ref.get("status"))),
                ("Saved response SHA-256", '<span class="sha">' + _code(pin, 64) + '</span>'),
            ]
            if isinstance(ref.get("reason"), str):
                items.append(("Reason", _code(ref["reason"], 108)))
            details += f'<details><summary>Raw-RIB source locator, hop {hop}</summary>{_dl(items)}</details>'
        if len(locations) > 4:
            details += f'<p class="muted">Showing at most 4 of {len(locations)} source route locators.</p>'
    return (f'<article class="card" data-source-guard="{state}"><h3>Source qualification for literal links</h3>'
            f'<p><strong>{label}.</strong> {explanation}</p>{reasons}{details}</article>')


def render_diagnostic_report(result) -> bytes:
    """Render saved facts, held questions and reviewed-model output with distinct scope."""
    count = _state(result)
    has_return = result["schema"] == 2
    context = _return_context(result) if has_return else None
    layer_titles = _LAYERS_V2 if has_return else _LAYERS
    number = "Seven" if has_return else "Six"
    return_note = f'\n<p class="notice">{_RETURN_NOTE}</p>' if has_return else ""
    flow = result["selection"]["flow"]
    anchors = []
    for key, title in (("source", "Declared source"), ("destination", "Declared destination")):
        value = flow[key]
        anchors.append(f'<article class="card"><h3>{title}</h3>'
                       + _dl((("Saved device label", _code(value["device"], 96)),
                              ("IPv4 anchor", _code(value["ip"], 18)), ("Literal scope", _scope(value["vrf"])))) + "</article>")
    if flow["protocol"] == "icmp":
        ports = "Not used for ICMP"
    else:
        ports = f"{_code(flow['source_port'], 5)} → {_code(flow['destination_port'], 5)}"
    security = _dl((("Declared transport", _code(flow["protocol"].upper(), 5)), ("Source → destination ports", ports)))
    stats = "".join(f"<div><strong>{count[state]}</strong>{_STATE[state]}</div>" for state in _STATE)
    pins = _dl((
        ("Saved run ID", _code(result["snapshot"], 32)),
        ("Snapshot SHA-256", '<span class="sha">' + _code(result["snapshot_sha256"], 64) + "</span>"),
        ("Diagnostic request SHA-256", '<span class="sha">' + _code(result["request_sha256"], 64) + "</span>"),
        ("Separate ACL display SHA-256", '<span class="sha">' + _code(result["acl_display_sha256"], 64) + "</span>"
         if result["acl_display_sha256"] is not None else "Not selected"),
    ))
    unestablished = "".join(f"<li>{_human(key)}: not evaluated</li>" for key in list(result["unestablished"])[:14])
    output = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>RelayMap | Saved evidence diagnostic</title><style>{_STYLE}</style></head>
<body><a class="skip" href="#main">Skip to saved evidence</a><header class="hero"><div>
<div class="mark">RELAYMAP · PRIVATE OFFLINE REPORT</div><h1>Saved evidence diagnostic</h1>
<p><strong>No combined verdict.</strong> Read recorded, held, not-selected and modeled results separately.</p>
<p>{_text(result["statement_scope"], 850)}</p></div></header>
<main id="main" tabindex="-1"><nav aria-label="Report sections"><ul><li><a href="#selection">Declared flow and pins</a></li>
<li><a href="#layers">Evidence layers</a></li><li><a href="#checks">Cross-checks</a></li><li><a href="#limits">Limits</a></li></ul></nav>
<section id="selection" aria-labelledby="select-heading"><h2 id="select-heading">1. Declared flow and exact inputs</h2>
<div class="grid">{"".join(anchors)}<article class="card"><h3>Tuple for the independent model</h3>{security}</article></div>
<p class="notice">Routing uses the two IPv4 anchors and literal scope labels. Transport and ports belong to the separate modeled tuple, not to RIB lookup.</p>
<div class="card">{pins}</div></section>
<section id="layers" aria-labelledby="layers-heading"><h2 id="layers-heading">2. {number} independent evidence layers</h2>
<div class="stats" aria-label="Counts of layer states">{stats}</div>
<p>Counts describe layers in this report. Held means evidence did not qualify; not selected means no optional input was chosen. Neither is a network failure.</p>{return_note}
<div class="grid">{"".join(_layer(k, result["layers"][k], context) for k in layer_titles)}</div></section>
<section id="checks" aria-labelledby="checks-heading"><h2 id="checks-heading">3. Cross-checks between saved layers</h2>
<p>Where supported, a match connects specific saved identifiers and scope. No cross-check establishes a physical path, live traffic or an ACL attachment.</p>
{_source_guard(result.get("correlation_source_guard"))}
{_checks(result.get("correlations"), has_return=has_return)}</section>
<section id="limits" aria-labelledby="limits-heading"><h2 id="limits-heading">4. What was not evaluated</h2>
<ul>{unestablished}</ul><p>These are excerpts. Retain the original reviewed inputs and complete local JSON for all reported gaps and locators.</p></section>
</main><footer>Keep this report private. Device names, addresses and local labels can identify your network.</footer></body></html>""".encode("utf-8")
    if len(output) > 128 << 10:
        raise ValueError("saved diagnostic HTML exceeds its output limit")
    return output
