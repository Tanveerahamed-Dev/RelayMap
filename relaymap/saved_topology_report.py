"""Draw only selected, reciprocal current saved detail; preserve every reviewed question."""

from collections import Counter
from html import escape
import re

_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
_RUN = re.compile(r"[0-9a-f]{32}", re.ASCII)
_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}", re.ASCII)
_CODE = re.compile(r"[a-z][a-z0-9_]{0,119}", re.ASCII)
_PORT = re.compile(r"(?:Gi|GigabitEthernet|Eth|Ethernet)[0-9]{1,3}(?:/[0-9]{1,3}){1,2}", re.ASCII)
_ADDRESS = re.compile(r"[0-9]{1,3}(?:[.][0-9]{1,3}){3}")
_PROTO = {
    "lldp": "LLDP", "cdp": "CDP", "ios_cdp": "CDP",
    "lldp_pair": "LLDP", "cdp_pair": "CDP",
    "lldp_ports": "LLDP", "ios_cdp_ports": "CDP",
}
_STATES = {
    "drawable": "Two current reciprocal details",
    "evidence_only": "Saved evidence only",
    "needs_review": "Needs review",
    "not_selected": "Not selected",
}
_ACQUISITION = {
    "files": "Imported saved files", "toolkit": "Imported toolkit captures",
    "ssh": "Saved SSH collection", "network": "Saved network collection",
    "recovery": "Recovered saved inputs",
}


def _need(condition, message):
    if not condition:
        raise ValueError(message)


def _match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _ordinal(value):
    return type(value) is int and 1 <= value <= 1 << 40


def _unpack(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, (list, tuple)) else ()


def _words(value):
    if _match(_CODE, value):
        return value.replace("_", " ")
    return "Not reported"


def _code(value):
    return f"<code>{escape(str(value), quote=True)}</code>"


def _label(value):
    # The selected label is useful to the report owner, but never preserve an
    # address-shaped label or copy a location into generated HTML.
    if not _match(_KEY, value) or ":" in value or _ADDRESS.search(value):
        return "Label withheld"
    return escape(value, quote=True)


def _proto(value):
    return _PROTO.get(value.casefold()) if isinstance(value, str) else None


def _dataset(value):
    proto = _proto(value)
    return "LLDP summary" if value == "lldp_summary" else proto or "Not shown"


def _dl(rows):
    return "<dl>" + "".join(f"<dt>{label}</dt><dd>{value}</dd>" for label, value in rows) + "</dl>"


def _anchored(obj):
    obj = _unpack(obj)
    run = obj.get("snapshot", obj.get("id"))
    pin = obj.get("snapshot_sha256", obj.get("sha256"))
    source = obj.get("snapshot_source", obj.get("source"))
    _need(_match(_RUN, run) and _match(_SHA, pin), "invalid saved topology run or baseline pin")
    return run, pin, source

def _qualified(ref, run, kind, direction, device, peer, ports):
    dataset = _proto(kind).lower()
    source = _unpack(ref)
    raw = _unpack(source.get("raw_lines"))
    line_keys = ("local_line", "remote_line", "name_line", "management_line" if dataset == "cdp" else "address_line")
    return (source.get("proof") == "raw_detailed" and source.get("basis") == "current"
            and source.get("direction") == direction and source.get("device") == device and source.get("peer") == peer
            and source.get("dataset") == dataset and source.get("origin_snapshot") == run
            and source.get("origin_snapshot_sha256") is None
            and (source.get("local_port"), source.get("remote_port")) == (ports[device], ports[peer])
            and all(_ordinal(raw.get(key)) for key in line_keys)
            and (raw["local_line"] == raw["remote_line"]) == (dataset == "cdp")
            and _ordinal(source.get("row")) and _ordinal(source.get("observation")) and _match(_SHA, source.get("sha256")))


def _validate(result):
    _need(isinstance(result, dict) and type(result.get("schema")) is int and result["schema"] == 1
          and result.get("kind") == "saved_topology_projection"
          and result.get("status") in ("drawable_selected_edges", "no_drawable_selected_edges"),
          "use output of a pinned saved topology review")
    _need(_match(_SHA, result.get("review_sha256")) and _match(_SHA, result.get("request_sha256")),
          "saved topology requires separate review and exact request pins")
    run = _anchored(result.get("run"))
    baseline = _anchored(result["baseline"]) if result.get("baseline") is not None else None
    questions, nodes, edges = (result.get(k) for k in ("selected_questions", "nodes", "drawable_edges"))
    _need(isinstance(questions, list) and 1 <= len(questions) <= 24
          and isinstance(nodes, list) and len(nodes) <= 48 and isinstance(edges, list) and len(edges) <= len(questions),
          "saved topology question or edge bound exceeded")
    bounded = {}
    for index, row in enumerate(questions, 1):
        _need(isinstance(row, dict) and _match(_KEY, row.get("id")) and row["id"] not in bounded
              and isinstance(row.get("status"), str) and row["status"] in _STATES
              and isinstance(row.get("kind"), str)
              and isinstance(row.get("locators"), list) and len(row["locators"]) <= 16
              and isinstance(row.get("conflict_witnesses"), list) and len(row["conflict_witnesses"]) <= 16
              and type(row.get("locators_truncated")) is bool and type(row.get("conflict_witnesses_truncated")) is bool
              and ((row["status"] == "not_selected" and row.get("source") is None and row.get("target") is None)
                   or (row["status"] != "not_selected" and _match(_KEY, row.get("source"))
                       and _match(_KEY, row.get("target")) and row["source"] != row["target"])),
              "invalid ordered saved topology question")
        bounded[row["id"]] = (index, row)
    selected_devices = {row[field] for _, row in bounded.values() for field in ("source", "target")
                        if row["status"] != "not_selected"}
    indexed = {}
    used = set()
    for node in nodes:
        _need(isinstance(node, dict) and _match(_KEY, node.get("id")) and node["id"] not in indexed
              and isinstance(node.get("device"), str) and node["device"] in selected_devices
              and node["device"] not in used, "unselected or duplicate topology label")
        indexed[node["id"]] = node["device"]
        used.add(node["device"])
    membership = {}
    known_edges = {}
    port_pairs = set()
    for edge in edges:
        _need(isinstance(edge, dict) and _match(_KEY, edge.get("id")) and edge["id"] not in known_edges,
              "invalid topology edge identity")
        end, ids, protocols = (edge.get(key) for key in ("endpoints", "question_ids", "protocols"))
        _need(isinstance(end, list) and len(end) == 2 and all(
             isinstance(x, dict) and _match(_KEY, x.get("node")) and x["node"] in indexed
             and x.get("device") == indexed[x["node"]] and _match(_PORT, x.get("port")) for x in end),
              "edge needs an exact selected endpoint and literal proven port at both sides")
        pair = {x["device"] for x in end}
        _need(len(pair) == 2 and isinstance(ids, list) and ids and len(ids) <= len(questions)
              and isinstance(protocols, list) and protocols and len(protocols) <= 2
              and all(_proto(p) for p in protocols) and len({_proto(p) for p in protocols}) == len(protocols),
              "edge requires selected distinct endpoint labels and supported protocols")
        pair_key = tuple(sorted((x["device"], x["port"]) for x in end))
        _need(pair_key not in port_pairs, "the same exact port pair cannot generate multiple lines")
        port_pairs.add(pair_key)
        reviewed_protocols = set()
        for qid in ids:
            _need(_match(_KEY, qid) and qid in bounded and qid not in membership,
                  "edge cannot point at an unselected or duplicate question")
            _, row = bounded[qid]
            _need(row["status"] == "drawable" and row.get("edge_id") == edge["id"]
                  and {row["source"], row["target"]} == pair and row.get("selected_hop_count") == 1
                  and row.get("saved_qualification") == "recorded" and row.get("reason") is None
                  and not row["conflict_witnesses"] and not row["conflict_witnesses_truncated"]
                  and _proto(row["kind"]) in {_proto(name) for name in protocols},
                  "edge must point at a reciprocal-detail question for exactly this pair")
            local, remote = row["source"], row["target"]
            ports = {x["device"]: x["port"] for x in end}
            observed = {"from": local, "from_port": ports[local], "to": remote, "to_port": ports[remote]}
            _need(row.get("observed_edge") == observed and len(row["locators"]) == 2
                  and all(_qualified(proof, run[0], row["kind"], side, expected, peer, ports)
                          for proof, (side, expected, peer) in zip(row["locators"],
                              (("forward", local, remote), ("reverse", remote, local)), strict=True))
                  and row["locators"][0]["observation"] != row["locators"][1]["observation"],
                  "a drawn edge needs two distinct raw-qualified current reciprocal locators")
            membership[qid] = edge["id"]
            reviewed_protocols.add(_proto(row["kind"]))
        _need(reviewed_protocols == {_proto(name) for name in protocols}, "line protocol must be backed by a review question")
        known_edges[edge["id"]] = edge
    _need((result["status"] == "drawable_selected_edges") == bool(edges)
          and all((row["id"] in membership) == (row["status"] == "drawable") for row in questions)
          and all(row.get("edge_id") is None for row in questions if row["status"] != "drawable"),
          "held or unselected topology evidence cannot generate a drawn edge")
    current_states = Counter(q["status"] for q in questions)
    expected = {"questions": len(questions), "topology_questions": len(questions) - current_states["not_selected"],
                **{key: current_states[key] for key in _STATES}, "nodes": len(indexed), "drawable_edges": len(known_edges)}
    supplied = _unpack(result.get("counts"))
    conflicts = supplied.get("conflicting_ports")
    _need(type(conflicts) is int and 0 <= conflicts <= 96 and set(supplied) == {*expected, "conflicting_ports"}
          and all(type(supplied[key]) is int and supplied[key] == value for key, value in expected.items()),
          "saved topology counts do not match the ordered selected questions and edges")
    # Use local numeric labels, not normalization guesses. These labels do not
    # identify equipment. The card preserves the explicitly selected names.
    aliases = {name: f"Node {i:02}" for i, name in enumerate(sorted(selected_devices), 1)}
    return run, baseline, questions, bounded, known_edges, aliases

_MAX_DRAW_NODES = 12
_MAX_DRAW_EDGES = 8
_SCOPE = (
    "These are selected pairs from one saved run. A drawn line means two qualified current reciprocal saved "
    "detail observations only. It is not proof of physical wiring, current link state, forwarding or a complete network map."
)
_STYLE = """
:root{color-scheme:light;--ink:#143247;--muted:#405a6a;--nav:#16374b;--teal:#075e56;--line:#cbdde4;--paper:#fff;--bg:#eef5f7}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:1rem/1.55 system-ui,"Segoe UI",sans-serif}
header{background:var(--nav);color:#fff;padding:1.65rem 1rem}header>div,main,footer{max-width:67rem;margin:auto}
header h1{font-size:clamp(2rem,5vw,3.15rem);line-height:1.08;margin:.35rem 0}.kicker{color:#aaf1de;font:.78rem/1.2 ui-monospace,monospace}
header p{color:#e1eff2;max-width:61rem}main,footer{padding:.65rem 1rem 1.2rem}
h2,h3,h4{line-height:1.18;margin:.18rem 0 .45rem}section{margin:1.3rem 0}article,.box,.stat,figure{background:var(--paper);
border:1px solid var(--line);border-radius:.62rem;padding:.72rem .78rem;min-width:0}
article{margin:.65rem 0}article:target{border-color:var(--teal);outline:2px solid var(--teal);outline-offset:2px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,10rem),1fr));gap:.55rem}
.stat strong{display:block;font-size:1.25rem}.evidence{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.55rem}
.badge{display:inline-block;font-weight:700;border-radius:.32rem;background:#e7f4ef;padding:.15rem .35rem}
.badge.hold,.notice{background:#fff1da;color:#513514}.notice{border-left:.24rem solid #a96511;padding:.48rem .62rem}
a,summary{color:var(--teal);text-underline-offset:.2em}a:focus-visible,summary:focus-visible,[tabindex]:focus-visible{
outline:3px solid #9a4300;outline-offset:3px}nav ul{display:flex;flex-wrap:wrap;gap:.25rem 1rem;list-style:none;padding:0}
code{font: .9em/1.3 Consolas,ui-monospace,monospace;overflow-wrap:anywhere}dl{margin:.45rem 0}dt{font-weight:680}
dd{margin:0 0 .38rem}details{margin:.4rem 0;border:1px solid var(--line);border-radius:.42rem;padding:.35rem .45rem}
summary{cursor:pointer;font-weight:670;overflow-wrap:anywhere}.muted,small,footer{color:var(--muted)}
.skip:not(:focus){position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.skip:focus{position:absolute;top:.45rem;left:.45rem;background:white;padding:.4rem;z-index:1}
figure{margin:.6rem 0}.diagram-scroll{overflow:auto}.diagram-scroll svg{display:block;width:100%;min-width:33rem;height:auto}
svg a:hover .hit,svg a:focus .hit,svg a:focus-visible .hit{stroke:#9a4300;stroke-width:3;fill:#fff8eb}
.question-list li{padding:.23rem 0}.question-list a{font-weight:680}
@media(max-width:640px){.evidence{grid-template-columns:1fr}main,footer{padding-left:.75rem;padding-right:.75rem}}
@media print{header{background:white;color:black}header p,.kicker{color:black}.skip,nav{display:none}}
"""


def _diagram(lanes):
    """Each independent lane is one reciprocal question; coordinates are for reading."""
    if not lanes:
        return '<p>No diagram: no selected pair has two qualifying current detailed observations.</p>'
    node_count = len({node for _, start, target, _ in lanes for node in (start, target)})
    if node_count > _MAX_DRAW_NODES or len(lanes) > _MAX_DRAW_EDGES:
        return (f'<p class="notice"><strong>Diagram not drawn.</strong> This report has {node_count} qualifying node labels '
                f'and {len(lanes)} qualifying pair questions. The drawing limit is {_MAX_DRAW_NODES} node labels and '
                f'{_MAX_DRAW_EDGES} questions. Every reviewed question is still listed below.</p>')
    interactions = []
    for position, (ordinal, start, target, proto) in enumerate(lanes):
        y = 8 + 61 * position
        label = f"Q{ordinal} · {proto}"
        title = (f"Question {ordinal}: {start} and {target}, current reciprocal saved {proto} detail. "
                 "Open receipts.")
        interactions.append(f"""
<a href="#question-{ordinal}" tabindex="0" aria-label="{escape(title, quote=True)}" data-edge="{ordinal}">
<rect class="hit" x="5" y="{y}" width="582" height="54" rx="8" fill="#f7fafb"/>
<line x1="137" y1="{y+27}" x2="456" y2="{y+27}" stroke="#168374" stroke-width="3"/>
<rect x="15" y="{y+10}" width="121" height="34" rx="6" fill="#e8f2f6" stroke="#a9c4ce"/>
<rect x="456" y="{y+10}" width="121" height="34" rx="6" fill="#e8f2f6" stroke="#a9c4ce"/>
<rect x="221" y="{y+12}" width="148" height="30" rx="13" fill="#075e56"/>
<text x="75" y="{y+33}" fill="#143247" text-anchor="middle">{escape(start)}</text>
<text x="295" y="{y+33}" fill="#ffffff" text-anchor="middle">{escape(label)}</text>
<text x="517" y="{y+33}" fill="#143247" text-anchor="middle">{escape(target)}</text>
</a>""")
    height = 13 + 61 * len(lanes)
    return f"""<figure aria-labelledby="diagram-caption">
<figcaption id="diagram-caption"><strong>Recorded pair diagram.</strong> Each lane is one selected pair question.
The placement is for reading, not physical layout. Choose a labeled line for the same receipt card as in the list.</figcaption>
<div class="diagram-scroll" role="region" tabindex="0" aria-label="Scrollable diagram with recorded pair links">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 592 {height}" role="group"
 aria-labelledby="svg-title svg-desc" font-family="Segoe UI, sans-serif" font-size="16" font-weight="600">
<title id="svg-title">Selected saved pairs with two qualified current details</title>
<desc id="svg-desc">Parallel lanes show one reciprocal detail question each. Each labeled line opens receipts.
The full question list below is always available.</desc>{"".join(interactions)}</svg></div></figure>"""


def _reason_codes(question):
    values = [question.get("reason")]
    for item in _list(question.get("evidence_gaps"))[:12]:
        values.append(item.get("reason") if isinstance(item, dict) else item)
    return tuple(dict.fromkeys(value for value in values if _match(_CODE, value)))


def _explain(question):
    state = question["status"]
    if state == "drawable":
        return "Two current saved detail sources qualified for the selected reciprocal port labels."
    if state == "not_selected":
        return "This review does not select this context for a drawn pair. This is not evidence that an edge is absent."
    codes = (question.get("source_status"), question.get("saved_qualification"), *_reason_codes(question))
    hints = []
    typed = " ".join(x for x in codes if isinstance(x, str))
    if any(x in typed for x in ("conflict", "disagreement", "disagrees", "mismatch")):
        hints.append("Saved evidence conflicts or does not echo the exact scope. Do not use it to draw a line.")
    if (any(x in typed for x in ("retained", "earlier", "recovered"))
            or any(_unpack(loc).get("basis") in ("retained", "continued", "recovery") for loc in question["locators"])):
        hints.append("At least one source may be retained, earlier or not current in the selected saved run. It cannot substitute for current detail.")
    raw_current = sum(isinstance(loc, dict) and loc.get("basis") == "current" and loc.get("proof") == "raw_detailed"
                      for loc in question["locators"])
    if raw_current == 1 or any(x in typed for x in ("one_sided", "single_sided", "missing_reciprocal", "one_direction")):
        hints.append("Only one directional detail is qualified in this saved scope. It cannot substitute for a reciprocal pair.")
    if state == "evidence_only" and not hints:
        hints.append("A saved observation is available, but it does not qualify as two current reciprocal details.")
    if not hints:
        hints.append("A reciprocal detail question did not qualify. Check both required saved sources before drawing a line.")
    return " ".join(hints)


def _question_name(row, index, alias):
    lang = _proto(row["kind"])
    protocol = f" · {lang} detail" if lang else ""
    if row["status"] == "not_selected":
        return f'Q{index} · {_label(row["id"])} · Outside selected topology questions'
    source, target = (f'{alias[row[key]]} ({_label(row[key])})' for key in ("source", "target"))
    return f'Q{index} · {_label(row["id"])} · {source} and {target}{protocol}'


_LINE_LABEL = {
    "local_line": "Local port ID", "local_port_line": "Local port ID",
    "remote_line": "Remote port ID", "remote_port_line": "Remote port ID",
    "management_line": "Explicit management match", "entry_line": "Entry source",
    "name_line": "Reported-name field", "address_line": "Saved address field (value not shown)",
    "port_line": "Printed port pair", "line": "Saved detail",
}


def _line_items(ref):
    result = []
    for key, name in _LINE_LABEL.items():
        number = ref.get(key)
        if _ordinal(number):
            result.append((f"Physical line: {name}", _code(number)))
    supplied = ref.get("raw_lines", ref.get("physical_lines"))
    if isinstance(supplied, dict):
        for key, number in supplied.items():
            name = _LINE_LABEL.get(key)
            if name and _ordinal(number):
                result.append((f"Physical line: {name}", _code(number)))
    elif isinstance(supplied, list):
        nums = []
        for item in supplied[:8]:
            if _ordinal(item):
                nums.append(str(item))
            elif isinstance(item, dict):
                number = item.get("line")
                role = item.get("role")
                if _ordinal(number):
                    if _match(_CODE, role):
                        result.append((f"Physical line: {_words(role)}", _code(number)))
                    else:
                        nums.append(str(number))
        if nums:
            result.append(("Physical lines in saved response", _code(", ".join(nums))))
    return result


def _locator(ref, index, alias):
    ref = _unpack(ref)
    entries = []
    direction = ref.get("direction", ref.get("role"))
    side = {"forward": "Reported by first selected side", "reverse": "Reported by second selected side",
            "source": "Reported by first selected side", "target": "Reported by second selected side"}.get(
                direction if isinstance(direction, str) else "", "Saved source")
    if _match(_CODE, direction):
        entries.append(("Source role", _words(direction)))
    device = ref.get("device")
    if isinstance(device, str) and device in alias:
        entries.append(("Selected device", f'{alias[device]} ({_label(device)})'))
    dataset = ref.get("dataset")
    if dataset is not None:
        entries.append(("Saved dataset", _dataset(dataset)))
    basis = ref.get("basis")
    if isinstance(basis, str) and basis in ("current", "retained", "continued", "recovery", "controller"):
        named = {"current": "Current in the selected saved run, not live", "retained": "Retained from an earlier run",
                 "continued": "Continued earlier input", "recovery": "Recovered saved input",
                 "controller": "Controller projection, not direct detail"}[basis]
        entries.append(("Saved evidence origin", named))
    proof = ref.get("proof")
    proof_text = {"raw_detailed": "Qualified raw detail", "native_only": "Native row only",
                  "legacy_native": "Legacy native observation", "legacy_summary": "Legacy summary observation"}
    if isinstance(proof, str) and proof in proof_text:
        entries.append(("Receipt basis", proof_text[proof]))
    if proof == "raw_detailed" and isinstance(device, str) and device in alias and isinstance(ref.get("peer"), str) and ref["peer"] in alias:
        for key, name in (("local_port", "Exact local port label"), ("remote_port", "Exact reported peer port label")):
            if _match(_PORT, ref.get(key)):
                entries.append((name, _code(ref[key])))
    if _match(_CODE, ref.get("status")):
        entries.append(("Receipt status", _words(ref["status"])))
    for key, label in (("observation", "One-based saved observation position"), ("row", "One-based native result row"),
                       ("device_number", "One-based saved device position"),
                       ("result_number", "One-based saved dataset position")):
        if _ordinal(ref.get(key)):
            entries.append((label, _code(ref[key])))
    entries.extend(_line_items(ref))
    origin = ref.get("origin_snapshot")
    if _match(_RUN, origin):
        entries.append(("Source run ID", _code(origin)))
    if _match(_SHA, ref.get("origin_snapshot_sha256")):
        entries.append(("Earlier origin snapshot SHA-256", _code(ref["origin_snapshot_sha256"])))
    if _match(_SHA, ref.get("sha256")):
        entries.append(("Saved response SHA-256", _code(ref["sha256"])))
    if _match(_CODE, ref.get("reason")):
        entries.append(("Receipt reason code", _code(ref["reason"])))
    if not entries:
        return ""
    return f"<details><summary>Locator {index} · {side}</summary>{_dl(entries)}</details>"


def _question(row, index, aliases, edges, by_question):
    name = _question_name(row, index, aliases)
    state = row["status"]
    badge = "" if state == "drawable" else "hold"
    summary = _explain(row)
    reasons = "".join(f"<li>{_code(reason)}</li>" for reason in _reason_codes(row))
    reasons = f"<ul>{reasons}</ul>" if reasons else ""
    fields = []
    for key, title in (("saved_qualification", "Saved review qualification"), ("source_status", "Source observation status")):
        if _match(_CODE, row.get(key)):
            fields.append((title, _words(row[key])))
    if type(row.get("selected_hop_count")) is int and 0 <= row["selected_hop_count"] <= 64:
        fields.append(("Saved projection entries for this selection", _code(row["selected_hop_count"])))
    observed = ""
    if state == "drawable":
        edge = edges[row["edge_id"]]
        ports = {end["device"]: end["port"] for end in edge["endpoints"]}
        observed = '<h4>Qualified saved labels</h4>' + _dl(
            (f'{aliases[device]} ({_label(device)})', _code(ports[device])) for device in (row["source"], row["target"])
        )
        siblings = [by_question[qid][0] for qid in edge["question_ids"] if qid != row["id"]]
        if siblings:
            related = ", ".join(f'<a href="#question-{i}">Q{i}</a>' for i in siblings)
            observed += f'<p>Other reviewed questions for this same exact saved port pair: {related}.</p>'
    elif row.get("observed_edge") is not None:
        observed = "<p>A candidate observation is part of this review. It is not a drawn edge.</p>"
    locators = "".join(_locator(ref, i, aliases) for i, ref in enumerate(row["locators"][:4], 1))
    if len(row["locators"]) > 4:
        locators += f'<p class="muted">Showing the first 4 of {len(row["locators"])} locators in saved order.</p>'
    if row["locators_truncated"]:
        locators += '<p class="muted">The saved projection also reached its own locator bound.</p>'
    if not locators:
        locators = "<p>No saved detail locators are shown for this selection.</p>"
    return (f'<article id="question-{index}" tabindex="-1" aria-labelledby="title-{index}" data-state="{state}">'
            f'<h3 id="title-{index}">{name}</h3><p><span class="badge {badge}">{_STATES[state]}</span></p>'
            f'<p>{summary}</p>{_dl(fields) if fields else ""}{reasons}{observed}'
            f'<h4>Saved source locators</h4><div class="evidence">{locators}</div>'
            f'{_conflicts(row, aliases, by_question)}</article>')

def _conflicts(row, aliases, by_question):
    found = row["conflict_witnesses"]
    if not found:
        return ""
    items = []
    for index, witness in enumerate(found[:3], 1):
        w = _unpack(witness)
        qid = w.get("question_id")
        if not _match(_KEY, qid) or qid not in by_question or not _pin_witness(w, aliases):
            continue
        origin = by_question[qid][0]
        summary = (
            (f'{aliases[w["device"]]} local port', _code(w["port"])),
            (f'{aliases[w["peer"]]} reported peer port', _code(w["peer_port"])),
            ("Saved dataset", _dataset(w["dataset"])),
            ("One-based native result row", _code(w["row"])),
            ("One-based saved observation position", _code(w["observation"])),
            ("Saved response SHA-256", _code(w["sha256"])),
            ("Related reviewed source", f'<a href="#question-{origin}">Q{origin}</a>'),
        )
        items.append(f"<details><summary>Conflicting saved source {index}</summary>{_dl(summary)}</details>")
    bound = '<p>Additional conflict witnesses are available in the full saved result.</p>' if (
        len(found) > 3 or row["conflict_witnesses_truncated"]
    ) else ""
    return ('<h4>Conflicting saved witness locators</h4>'
            '<p>A conflicting current detail can withhold drawing without deleting either observation.</p>'
            + "".join(items) + bound)


def _pin_witness(w, aliases):
    return (isinstance(w.get("device"), str) and isinstance(w.get("peer"), str)
            and w["device"] in aliases and w["peer"] in aliases and _match(_PORT, w.get("port"))
            and _match(_PORT, w.get("peer_port")) and isinstance(w.get("dataset"), str)
            and _ordinal(w.get("observation")) and _ordinal(w.get("row")) and _match(_SHA, w.get("sha256")))


def _run_fields(label, anchored):
    if anchored is None:
        return f'<div class="box"><h3>{label}</h3><p>Not supplied for this review.</p></div>'
    identity, pin, source = anchored
    safe_source = _ACQUISITION.get(source, "Other saved source") if isinstance(source, str) else "Not reported"
    return (f'<div class="box"><h3>{label}</h3>' + _dl(
        (("Saved run ID", _code(identity)), ("Snapshot SHA-256", _code(pin)), ("Saved source type", safe_source))
    ) + "</div>")


def render_saved_topology(result) -> bytes:
    """Produce a static local diagram and equivalent concrete evidence list."""
    run, baseline, questions, indexed, edges, aliases = _validate(result)
    states = Counter(row["status"] for row in questions)
    lanes = []
    for edge in edges.values():
        representative = min(indexed[qid][0] for qid in edge["question_ids"])
        first, second = (aliases[item["device"]] for item in edge["endpoints"])
        protocol = "/".join(_proto(name) for name in edge["protocols"])
        lanes.append((representative, first, second, protocol))
    lanes.sort(key=lambda row: row[0])
    cards = "".join(_question(row, index, aliases, edges, indexed) for index, row in enumerate(questions, 1))
    entries = "".join(f'<li><a href="#question-{index}">{_question_name(row, index, aliases)}</a>'
                      f' · {_STATES[row["status"]]}</li>' for index, row in enumerate(questions, 1))
    pins = _dl((("Saved evidence review SHA-256", _code(result["review_sha256"])),
                ("Exact saved review request SHA-256", _code(result["request_sha256"]))))
    counters = "".join(f'<div class="stat"><strong>{states[key]}</strong>{label}</div>'
                       for key, label in _STATES.items())
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>RelayMap | Selected saved topology evidence</title><style>{_STYLE}</style></head>
<body><a class="skip" href="#main">Skip to saved topology</a><header><div><p class="kicker">RELAYMAP · PRIVATE OFFLINE REPORT</p>
<h1>Selected saved topology evidence</h1><p>{_SCOPE}</p></div></header>
<main id="main" tabindex="-1"><nav aria-label="Report sections"><ul><li><a href="#evidence-graph">Diagram</a></li>
<li><a href="#questions">All reviewed questions</a></li><li><a href="#source-pins">Source pins</a></li></ul></nav>
<section id="evidence-graph" aria-labelledby="graph-heading"><h2 id="graph-heading">1. Which selected pairs can be drawn?</h2>
<p><strong>{len(questions)} reviewed topology questions</strong> · <strong>{len(edges)} exact saved port pairs qualify for drawing.</strong>
Questions may address the same exact saved port pair. Held, one-sided, earlier, conflicting and unselected observations never become drawn lines.</p>
<div class="stats" aria-label="Question disposition counts">{counters}</div>{_diagram(lanes)}</section>
<section id="questions" aria-labelledby="questions-heading"><h2 id="questions-heading">2. All reviewed questions and receipt cards</h2>
<p>Find the selected device labels below. The report uses local node numbers to refer to those labels; it does not identify physical devices.</p>
{f'<ol class="question-list">{entries}</ol>' if entries else '<p>No topology questions were selected.</p>'}{cards}</section>
<section id="source-pins" aria-labelledby="pins-heading"><h2 id="pins-heading">3. Exact saved inputs</h2>
<div class="evidence">{_run_fields("Selected saved run",run)}{_run_fields("Review baseline",baseline)}</div>
<details><summary>Independently pinned review inputs</summary>{pins}</details>
<p>A digest ties the report to bytes selected for review. It does not show freshness, identity, physical wiring, or traffic.</p></section>
</main><footer>Private local report. The selected device and port labels may identify your network. Keep it private.</footer></body></html>""".encode("utf-8")
    _need(len(page) <= 128 << 10, "saved topology report exceeds its output limit")
    return page
