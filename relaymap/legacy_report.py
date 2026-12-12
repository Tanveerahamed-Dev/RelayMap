"""A standalone snapshot viewer. Device-supplied strings are data, never markup."""

import base64
import hashlib
import json


def _project(snapshot: dict) -> dict:
    """Keep only the report contract, even if the input also contains raw captures."""
    def fields(record, names):
        return {key: record[key] for key in names.split() if key in record}

    data = fields(snapshot, "id started finished source")
    data["devices"] = []
    for device in snapshot["devices"]:
        item = fields(device, "name host platform status")
        item["results"] = [
            fields(result, "dataset command status error sha256 rows")
            for result in device["results"]
        ]
        data["devices"].append(item)
    data["links"] = [
        fields(link, "source local_port neighbor remote_port protocol target match address")
        for link in snapshot["links"]
    ]
    return data


def _hash(text: str) -> str:
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    return base64.b64encode(digest).decode("ascii")


def render(snapshot: dict) -> str:
    """Render a UTF-8 HTML document with no network dependencies."""
    data = json.dumps(_project(snapshot), ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    # A script element uses the HTML raw text tokenizer even for application/json.
    data = data.replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026")
    policy = (
        "default-src 'none'; base-uri 'none'; form-action 'none'; "
        f"script-src 'sha256-{_hash(_SCRIPT)}'; style-src 'sha256-{_hash(_STYLE)}'"
    )
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{policy}">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<title>Network snapshot · RelayMap</title>'
        f"<style>{_STYLE}</style></head><body>{_BODY}"
        f'<script id="snapshot" type="application/json">{data}</script>'
        f"<script>{_SCRIPT}</script></body></html>\n"
    )


_BODY = """
<header><div class="wrap mast">
  <div class="brand">
    <svg width="33" height="33" viewBox="0 0 34 34" aria-hidden="true">
      <rect width="34" height="34" rx="9" fill="#2454d8"/>
      <path d="M9 24V10h15L9 24h15" stroke="white" stroke-width="2" fill="none"/>
      <g fill="white"><circle cx="9" cy="10" r="3"/><circle cx="24" cy="10" r="3"/>
      <circle cx="9" cy="24" r="3"/><circle cx="24" cy="24" r="3"/></g>
    </svg>RelayMap
  </div>
  <div class="source"><span id="origin">Offline report</span><code id="snapshotId"></code></div>
</div></header>
<main class="wrap">
  <noscript>This offline report needs JavaScript to display snapshot data.</noscript>
  <div class="heading"><h1>Network snapshot</h1><div id="summary"></div></div>
  <p id="when"></p>
  <p id="recovery" class="error" hidden>Recovered journal. The original collection was unsealed.
    Its completeness and integrity cannot be confirmed. Missing journals appear as skipped datasets.</p>
  <section id="metrics" aria-label="Snapshot totals"></section>
  <section class="panel" aria-label="Snapshot explorer">
    <nav id="views" aria-label="Choose a view"></nav>
    <div class="tools" id="listTools">
      <label class="search">
        <svg width="18" height="18" viewBox="0 0 20 20" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.7">
          <circle cx="8" cy="8" r="5.8"/><path d="m12 12 5 5"/>
        </svg>
        <input type="search" id="query" autocomplete="off" aria-label="Search current view">
      </label>
      <select id="filter" aria-label="Filter current view"></select>
      <span id="count" role="status"></span>
    </div>
    <div class="tools" id="mapTools" hidden>
      <label for="focusDevice">Focus device</label>
      <select id="focusDevice"></select>
      <button class="link" id="focusData">Inspect evidence →</button>
      <span id="mapCount" role="status"></span>
    </div>
    <p id="hint"></p>
    <div id="table"></div><div id="pages"></div>
  </section>
  <footer>Coverage refers to the requested datasets. Device health and unobserved links remain unknown.</footer>
</main>
<dialog aria-labelledby="deviceName">
  <div class="dialogHead">
    <div><h2 id="deviceName"></h2><p id="identity"></p></div>
    <button id="close" aria-label="Close device details">Close ×</button>
  </div>
  <div class="split">
    <nav id="datasets" aria-label="Select a dataset"></nav>
    <section id="detail" aria-label="Dataset evidence"></section>
  </div>
</dialog>
"""


_STYLE = """
* {box-sizing:border-box}
:root {
  color-scheme:light; --ink:#14233b; --muted:#54647b; --line:#dce3ec;
  --blue:#204fc9; --green:#087854; --amber:#9a5308; --red:#ae2938; --base:#f5f7fb;
}
body {margin:0;font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:var(--ink);background:var(--base);font-variant-numeric:tabular-nums}
button,input,select {color:inherit;font:inherit}
button,select {cursor:pointer}
button {padding:0;border:0;background:none;font-weight:600}
button:hover {color:var(--blue)}
:focus-visible {outline:3px solid #4c89ff;outline-offset:2px}
button:disabled {cursor:default;opacity:.5;color:var(--muted)}
code,.mono {font:13px/1.55 Consolas,monospace;overflow-wrap:anywhere}
h1,h2,h3,p {margin:0}
p,footer,.muted {color:var(--muted)}
.wrap {width:min(1280px,92%);margin:auto}
header {background:white;border-bottom:1px solid var(--line)}
.mast,.brand,.heading,.dialogHead,.tools,.metric,.pages,.datasetTitle {display:flex;align-items:center;gap:14px}
.mast {justify-content:space-between;min-height:68px}
.brand {gap:10px;font-size:21px;letter-spacing:-.7px;font-weight:700}
.source {text-align:right;color:var(--muted);font-size:13px;min-width:0}
.source code {display:inline-block;vertical-align:middle;max-width:42vw;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;border-left:1px solid var(--line);padding-left:15px;margin-left:12px}
#recovery {margin-top:12px}
.heading {margin:30px 0 4px;flex-wrap:wrap}
h1 {font-size:clamp(26px,3vw,34px);line-height:1.25;letter-spacing:-1.2px;font-weight:650}
#when {font-size:13px}
#metrics,.panel,dialog {background:white;border:1px solid var(--line);border-radius:14px;box-shadow:0 2px 4px #26395705}
#metrics {display:grid;grid-template-columns:1.2fr 1fr .8fr 1.1fr;margin:24px 0}
.metric {padding:22px 24px}
.metric+.metric {border-left:1px solid var(--line)}
.metric span {color:var(--muted);font-size:13px;font-weight:500}
.metric strong {display:block;line-height:1.4;font-size:29px;font-weight:650;letter-spacing:-1px}
.metric small {color:var(--muted);font-size:12.5px}
.metric svg {flex-shrink:0;transform:rotate(-90deg)}
.panel {overflow:hidden}
#views {display:flex;padding:0 24px;gap:26px;border-bottom:1px solid var(--line);overflow:auto}
#views button {display:flex;align-items:center;gap:8px;white-space:nowrap;padding:17px 0 14px;color:var(--muted);border-bottom:3px solid transparent}
#views button:hover,#views button[aria-pressed=true] {color:var(--blue);border-bottom-color:var(--blue)}
nav button:focus-visible {outline-offset:-3px}
#views span {border-radius:6px;padding:1px 7px;font-size:12px;background:#eef2f7}
#views [aria-pressed=true] span {background:#edf3ff}
#views span.alert {background:#fff0d6;color:var(--amber)}
.tools {padding:18px 24px}
.search {display:flex;align-items:center;gap:6px;flex:0 1 410px;color:var(--muted);min-width:0}
.search,select,.pages button,#close {border:1px solid #ccd6e4;border-radius:8px;background:white;padding:8px 12px}
.search input {width:100%;min-width:0;border:none;padding:0;outline:none;color:var(--ink)}
.search:focus-within {outline:2px solid var(--blue)}
input::placeholder {color:#64748b}
#count,#mapCount {margin-left:auto;color:var(--muted);font-size:13px}
[hidden] {display:none!important}
#hint:not(:empty) {padding:0 24px 16px}
.scroll {overflow:auto}
table {width:100%;border-collapse:collapse;text-align:left}
td,th {padding:14px 24px;border-top:1px solid #e7ebf2;overflow-wrap:anywhere;min-width:110px}
th {padding-block:10px;background:#f6f8fc;color:var(--muted);font-size:12px;font-weight:600}
td:first-child {min-width:180px}
tbody tr:hover {background:#f9fbff}
.link {font-weight:600;color:var(--blue);text-align:left;overflow-wrap:anywhere}
.link:hover {text-decoration:underline}
.sub {display:block;color:var(--muted);font-size:12px;margin-top:2px}
.fields {min-width:210px;display:flex;flex-wrap:wrap;gap:5px 8px;align-items:center}
.fields code {background:#f3f6fb;padding:2px 6px;border-radius:4px;font-size:12px}
.fields b {color:var(--blue);font-weight:600}
.badge {display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600;border-radius:6px;padding:3px 9px;white-space:nowrap;color:var(--muted);background:#edf1f6}
.badge:before {content:"";border-radius:50%;width:7px;height:7px;background:currentColor}
.ok,.complete {background:#e5f7ef;color:var(--green)}
.partial {background:#fff2da;color:var(--amber)}
.failed {background:#ffebee;color:var(--red)}
progress {height:6px;display:block;margin-top:5px;width:90px;border-radius:5px;background:#e8edf6;border:0;appearance:none;overflow:hidden}
progress::-webkit-progress-bar {background:#e8edf6}
progress::-webkit-progress-value {background:var(--blue)}
progress::-moz-progress-bar {background:var(--blue)}
.pages {justify-content:flex-end;color:var(--muted);font-size:13px;padding:12px 20px;border-top:1px solid var(--line)}
.pages button,#close {padding:5px 12px;font-size:13px}
.empty {border-top:1px solid var(--line);text-align:center;padding:44px 16px}
footer {font-size:13px;margin:18px 0 34px}
dialog {padding:0;width:min(1200px,96vw);max-height:92vh;color:var(--ink)}
dialog::backdrop {background:#10224374}
.dialogHead {justify-content:space-between;border-bottom:1px solid var(--line);padding:18px 24px;overflow-wrap:anywhere}
#close {flex-shrink:0}
.split {display:grid;grid-template-columns:245px minmax(0,1fr);height:min(610px,73vh)}
#datasets {background:var(--base);padding:12px;overflow:auto;border-right:1px solid var(--line)}
#datasets button {display:flex;flex-direction:column;align-items:flex-start;gap:6px;width:100%;text-align:left;overflow-wrap:anywhere;padding:10px 12px;border:1px solid transparent;border-radius:9px}
#datasets button:hover {background:white}
#datasets [aria-pressed=true] {color:var(--blue);background:white;border-color:#abc3ff}
#detail {overflow:auto;padding:22px}
.datasetTitle {margin-bottom:8px;flex-wrap:wrap;overflow-wrap:anywhere}
h3 {font-size:19px}
#detail>code {display:block}
#detail>.hash {font-size:12px;color:var(--muted);margin:5px 0 16px}
#detail td,#detail th {padding:10px 12px;min-width:130px;white-space:pre-wrap}
#detail .scroll {max-height:45vh;border:1px solid var(--line);border-radius:8px}
#detail th {position:sticky;top:0;border-top:none}
#detail .tools {padding:0 0 12px;justify-content:space-between}
#detail input {border:1px solid #ccd6e4;border-radius:6px;width:min(260px,68%);padding:6px 10px}
.error {border-radius:8px;background:#fff2e6;color:#89420f;padding:14px;overflow-wrap:anywhere}
#focusDevice {max-width:min(420px,100%)}
.tree {
  display:grid;grid-template-columns:minmax(175px,22%) 1fr;align-items:center;
  background:radial-gradient(#dfe7f4 .8px, transparent .9px) 0 0 / 15px 15px,#f8faff;
  padding:18px 32px;border-top:1px solid var(--line);
}
.branches {position:relative;min-width:0}
.branches svg {position:absolute;inset:0;width:100%;height:100%;pointer-events:none}
.branch {
  position:relative;height:110px;padding-left:17%;display:grid;align-items:center;
  grid-template-columns:minmax(0,1fr) minmax(155px,34%);gap:9%;
}
.node,.segment {
  background:white;text-align:left;padding:10px 14px;border:1px solid #c8d6ee;border-radius:10px;
  box-shadow:0 2px 4px #2838670a;min-width:0;
}
.node strong,.node small,.segment strong,.segment small {
  display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
}
.node strong {font-size:15px;font-weight:650}
.node small,.segment small {font-weight:400;color:var(--muted);font-size:12px}
.node .badge {font-size:11px;padding:1px 7px;margin-top:4px}
button.node:hover,.segment:hover {border-color:var(--blue);background:#f1f6ff}
button.node strong:after {content:" ↗";font-size:13px;color:var(--blue)}
.node.focus {border-color:#93b0f8;background:#edf3ff}
.node.focus strong {color:#1641ab}
.node.unknown {border:1px dashed #cc9134;background:#fffaf1}
.segment {text-align:center;padding:7px 9px;border-radius:8px}
.segment strong {font:600 13px/1.6 Consolas,monospace}
.segment small {font-size:11.5px}
.treeLegend {font-size:12px;padding:12px 24px;border-top:1px solid var(--line)}
@media(max-width:1050px) {
  #metrics {grid-template-columns:1fr 1fr}
  .metric:nth-child(odd) {border-left:0}
  .metric:nth-child(n+3) {border-top:1px solid var(--line)}
  .tools {flex-wrap:wrap;gap:10px}
  td,th {padding-inline:16px}
}
@media(max-width:720px) {
  .mast,.heading {gap:8px}
  .source {font-size:12px}
  .source code {display:block;font-size:11px;border:0;padding:0;margin:0}
  .metric {padding:14px;align-items:flex-start}
  .metric strong {font-size:24px}
  .metric svg {display:none}
  #views {display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:0;padding:0 6px}
  #views button {grid-column:span 2;padding:10px 0 8px;justify-content:center;font-size:13px;gap:4px}
  #views button:nth-child(n+4) {grid-column:span 3}
  #views span {max-width:42px;text-overflow:ellipsis;overflow:hidden;padding:1px 5px}
  .tools,.dialogHead,#detail {padding:14px}
  .search {flex-basis:100%}
  .split {display:flex;flex-direction:column;height:70vh}
  #datasets {display:flex;flex-shrink:0;gap:5px;padding:6px}
  #datasets button {min-width:max-content;max-width:50vw;padding:6px 10px}
  #detail {flex:1}
  .tree {display:block;padding:14px}
  .tree .node.focus {width:max-content;max-width:100%;padding:10px 20px}
  .branch {padding-left:7%;gap:3%;grid-template-columns:minmax(0,1fr) minmax(0,1fr);height:105px}
  .node,.segment {padding:8px}
  .segment strong,.segment small {white-space:normal;overflow-wrap:anywhere}
  .segment strong {font-size:12px;max-height:38px}
  .segment small {font-size:11px;max-height:33px}
  .node .badge {max-width:100%;padding-inline:4px}
  .wide {display:none}
  #mapTools {align-items:baseline}
  #focusDevice {width:100%}
  #mapCount {margin:0}
}
@media(max-width:368px) {#views span {display:none}}
@media(min-width:721px) {.narrow {display:none}}
"""


_GRAPH = r"""
// Only combine opposite observations when both endpoint identities and both
// literal port labels agree. Empty or abbreviated labels carry no extra proof.
function matched(link) {
  return link.target != null && byName.has(link.target) && link.target !== link.source
    && (!link.match || link.match === 'exact_name' || link.match === 'management_ip');
}
function neighborhood(name) {
  const groups = new Map();
  for (const link of links) {
    const incoming = link.source !== name;
    const known = matched(link);
    if (incoming && (!known || link.target !== name)) continue;
    const peer = known ? (incoming ? link.source : link.target) : null;
    const local = incoming ? link.remote_port : link.local_port;
    const remote = incoming ? link.local_port : link.remote_port;
    const identity = peer == null ? [link.neighbor,link.address,link.match] : peer;
    const key = JSON.stringify([identity,local,remote,local && remote ? null : incoming]);
    if (!groups.has(key)) groups.set(key,{
      peer,local,remote,example:link,incoming:false,outgoing:false,protocols:new Set(),reasons:new Set()
    });
    const group = groups.get(key);
    if (incoming) group.incoming = true;
    else group.outgoing = true;
    group.protocols.add(link.protocol);
    if (link.match) group.reasons.add(link.match);
  }
  return Array.from(groups.values());
}
"""


_SEARCH = r"""
// Exact full IPv4 and 48-bit MAC lookups avoid treating .11 as .1.
function valueMatcher(query) {
  const q = query.trim().toLowerCase();
  const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(q);
  const mac = /^(?:[a-f0-9]{12}|(?:[a-f0-9]{4}\.){2}[a-f0-9]{4}|(?:[a-f0-9]{2}[:-]){5}[a-f0-9]{2})$/;
  const compact = s => s.replace(/[.:-]/g,'');
  const address = mac.test(q) ? compact(q) : '';
  function matches(value) {
    if (Array.isArray(value)) return value.some(matches);
    if (value == null || value === '') return false;
    if (typeof value === 'object') return Object.values(value).some(matches);
    const text = String(value).toLowerCase();
    if (ipv4) return text.split(/[^\d.]+/).includes(q);
    if (address) return text.split(/[^a-f0-9:.-]+/).some(v => mac.test(v) && compact(v) === address);
    return text.includes(q);
  }
  return matches;
}

// Record numeric offsets only. Materialize a page of hits when grid asks for it.
function fleetRows(devices, query, filter) {
  const matches = valueMatcher(query);
  const groups = [];
  let length = 0;
  for (const device of devices) device.results.forEach((result,index) => {
    if (result.status !== 'ok' || (filter && result.dataset !== filter)) return;
    const offsets = query ? [] : null;
    if (offsets) result.rows.forEach((row,i) => {
      if (Object.values(row).some(matches)) offsets.push(i);
    });
    const count = offsets ? offsets.length : result.rows.length;
    if (count) groups.push({device,index,offsets,count,start:length});
    length += count;
  });
  function slice(start,end) {
    const page = [];
    for (const group of groups) {
      if (group.start >= end) break;
      const {device,index,offsets,count} = group;
      const result = device.results[index];
      for (let i=Math.max(0,start-group.start); i<Math.min(count,end-group.start); i++) {
        const position = offsets ? offsets[i] : i;
        const fields = Object.entries(result.rows[position]).filter(([,v]) => matches(v));
        page.push({device,index,position,fields});
      }
    }
    return page;
  }
  return {length,slice};
}
"""


_SCRIPT = "'use strict';\n" + _GRAPH + _SEARCH + r"""
const $ = id => document.getElementById(id);
const snapshot = JSON.parse($('snapshot').textContent);
const {devices, links} = snapshot;
const dialog = document.querySelector('dialog');
const byName = new Map(devices.map(d => [d.name, d]));
const reasons = new Map([
  ['management_ip','Management IP'],['exact_name','Exact name'],['unresolved','Unresolved'],
  ['ambiguous','Ambiguous'],['conflict','Conflicting IDs'],['self_reference','Self reference'],
  ['address_conflict','Address conflict']
]);
const reason = value => reasons.get(value) || 'Unmatched';
const number = n => n.toLocaleString('en-US');
const total = values => values.reduce((a, b) => a + b, 0);
const includes = (values, query) => values.some(v => String(v ?? '').toLowerCase().includes(query));
const label = value => value == null || value === '' ? '—' : String(value);

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}
function button(text, action, cls) {
  const b = el('button', text, cls);
  b.type = 'button';
  b.onclick = action;
  return b;
}
function badge(status, title) {
  const names = new Map([['complete','Complete'], ['partial','Partial'], ['failed','Failed'],
                         ['ok','OK'], ['skipped','Skipped']]);
  return el('span', title || names.get(status) || 'Unknown', 'badge ' + (names.has(status) ? status : ''));
}
function cell(main, sub) {
  const group = el('div');
  group.append(main);
  if (sub) group.append(el('span', sub, 'sub'));
  return group;
}
function deviceButton(device, index) {
  return button(label(device.name), () => inspect(device, index), 'link');
}
function rowCount(result) {
  return result.status === 'ok' ? result.rows.length : 0;
}
function stats(device) {
  const ok = device.results.filter(r => r.status === 'ok').length;
  const count = device.results.length;
  const status = device.status === 'complete' && count && count === ok ? 'complete'
    : (device.status === 'failed' || !ok ? 'failed' : 'partial');
  return {device, ok, count, status, rows:total(device.results.map(rowCount))};
}
const inventory = devices.map(stats);
const gaps = inventory.flatMap(({device, count}) => count
  ? device.results.map((result, index) => ({device, index, result})).filter(g => g.result.status !== 'ok')
  : [{device, index:0, result:{dataset:'—', status:'failed', error:'No dataset results'}}]);
const complete = inventory.filter(d => d.status === 'complete').length;
const failed = inventory.filter(d => d.status === 'failed').length;
const partial = devices.length - complete - failed;

function ring() {
  const svg = tag => document.createElementNS('http://www.w3.org/2000/svg', tag);
  const chart = svg('svg');
  chart.setAttribute('width', 58);
  chart.setAttribute('height', 58);
  chart.setAttribute('aria-hidden', 'true');
  let offset = 0;
  for (const [count, color] of [[complete,'#0a9969'],[partial,'#ef9d28'],[failed,'#db4553']]) {
    if (!count) continue;
    const percent = 100 * count / devices.length;
    const slice = svg('circle');
    const attrs = {cx:29, cy:29, r:24, fill:'none', stroke:color, 'stroke-width':8, pathLength:100,
                   'stroke-dasharray':percent+' 100', 'stroke-dashoffset':-offset};
    for (const [name, value] of Object.entries(attrs)) slice.setAttribute(name, value);
    chart.append(slice);
    offset += percent;
  }
  return chart;
}
function metric(title, value, note, chart) {
  const box = el('div', null, 'metric');
  const body = el('div');
  body.append(el('span', title), el('strong', value), el('small', note));
  if (chart) box.append(chart);
  box.append(body);
  $('metrics').append(box);
}
function timestamp(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? label(value)
    : date.toISOString().slice(0,19).replace('T',' ') + ' UTC';
}
function overview() {
  const n = devices.length;
  const ok = total(inventory.map(d => d.ok));
  const count = total(inventory.map(d => d.count));
  const linked = links.filter(matched).length;
  const origins = new Map([['ssh','SSH collection'],['files','File replay'],['toolkit','Toolkit import'],
                           ['recovery','Recovered journal']]);
  $('origin').textContent = origins.get(snapshot.source) || 'Offline report';
  $('recovery').hidden = snapshot.source !== 'recovery';
  $('snapshotId').textContent = label(snapshot.id);
  $('snapshotId').title = label(snapshot.id);
  $('when').textContent = 'Started ' + timestamp(snapshot.started) + ' · Finished ' + timestamp(snapshot.finished);
  $('summary').append(!n ? badge('skipped','No devices') : complete === n ? badge('complete','Collection complete')
    : failed === n ? badge('failed','Collection failed') : badge('partial','Partial coverage'));
  metric('Complete devices', number(complete)+' / '+number(n), number(partial)+' partial · '+number(failed)+' failed', n && ring());
  metric('Successful datasets', number(ok)+' / '+number(count), number(count-ok)+' failed or skipped');
  metric('Parsed rows', number(total(inventory.map(d => d.rows))), 'Successful datasets only');
  metric('Neighbor observations', number(links.length), number(linked)+' matched · '+number(links.length-linked)+' unmatched');
}

// Paint at most one page, even for route tables with many thousands of rows.
function grid(container, pager, columns, items, makeRow, empty) {
  const size = 40;
  let page = 0;
  pager.replaceChildren();
  if (!items.length) {
    container.replaceChildren(el('p', empty, 'empty'));
    return;
  }
  const scroll = el('div', null, 'scroll');
  scroll.tabIndex = 0;
  const table = el('table');
  const head = table.createTHead().insertRow();
  for (const name of columns) {
    const h = el('th', name);
    h.scope = 'col';
    head.append(h);
  }
  const body = table.createTBody();
  scroll.append(table);
  container.replaceChildren(scroll);
  const prev = button('Previous', () => { page--; draw(); });
  const next = button('Next', () => { page++; draw(); });
  const range = el('span');
  range.setAttribute('role', 'status');
  if (items.length > size) {
    const bar = el('div', null, 'pages');
    bar.append(prev, range, next);
    pager.append(bar);
  }
  function draw() {
    body.replaceChildren();
    const start = page*size;
    const end = Math.min(start+size, items.length);
    for (const item of items.slice(start,end)) {
      const row = body.insertRow();
      for (const value of makeRow(item)) row.insertCell().append(value instanceof Node ? value : label(value));
    }
    scroll.scrollTop = 0;
    prev.disabled = page === 0;
    next.disabled = end === items.length;
    range.textContent = number(start+1)+'–'+number(end)+' of '+number(items.length);
  }
  draw();
}

function coverage(item) {
  const meter = el('progress');
  meter.max = item.count || 1;
  meter.value = item.ok;
  meter.setAttribute('aria-label', 'Successful datasets');
  const value = el('div', number(item.ok)+' / '+number(item.count));
  if (item.count) value.append(meter);
  return value;
}
function fleetHit({device,index,position,fields}) {
  const detail = el('div',null,'fields');
  for (const [key,value] of fields.slice(0,4)) {
    const pair = el('code');
    pair.append(el('b',key), '  ', typeof value === 'object' ? JSON.stringify(value) : String(value));
    detail.append(pair);
  }
  if (fields.length > 4) detail.append(el('small','+'+number(fields.length-4)+' more','muted'));
  const open = () => inspect(device,index,position);
  return [cell(button(device.name,open,'link'),device.host),
          cell(device.results[index].dataset,'Row '+number(position+1)),detail,
          button('Inspect row →',open,'link')];
}
const names = new Set(devices.flatMap(d => d.results.map(r => r.dataset)));
const rowsTotal = total(inventory.map(d => d.rows));
const views = [
  {
    name:'Devices', list:inventory, search:'Search device, host or platform',
    filters:['All statuses','Complete','Partial','Failed'],
    columns:['Device','Platform','Coverage','Datasets OK','Parsed rows','Evidence'],
    match:(i, q, f) => (!f || i.status === f) && includes([i.device.name,i.device.host,i.device.platform],q),
    row:i => [cell(deviceButton(i.device),i.device.host), i.device.platform, badge(i.status), coverage(i),
              number(i.rows), button('Inspect →', () => inspect(i.device), 'link')],
    empty:'This snapshot contains no devices.'
  },
  {
    name:'Topology', map:true,
    hint:'Arrows show who reported a neighbor. Select a device to refocus or a port pair to inspect the reporting dataset.'
  },
  {
    name:'Neighbors', list:links, search:'Search device, neighbor, port or protocol',
    filters:['All observations','Matched','Unmatched'],
    columns:['Source','Local port','Protocol','Neighbor','Remote port','Inventory match'],
    match:(l,q,f) => (!f || matched(l) === (f === 'matched')) && includes(Object.values(l),q),
    row:l => [byName.has(l.source) ? deviceButton(byName.get(l.source)) : l.source, l.local_port,
              l.protocol, cell(label(l.neighbor),l.address), l.remote_port, matched(l)
                ? cell(deviceButton(byName.get(l.target)), l.match && reason(l.match))
                : badge('partial',reason(l.match))],
    hint:'Each row is a reported neighbor. A match identifies an inventory device. It does not confirm a reciprocal link.',
    empty:'No neighbor observations were recorded. Actual connectivity is unknown.'
  },
  {
    name:'Collection gaps', list:gaps, search:'Search device, dataset, command or error',
    filters:['All gaps','Failed','Skipped'],
    columns:['Device','Dataset','Status','Reason','Evidence'],
    match:({device:d,result:r},q,f) => (!f || f === r.status) && includes([d.name,d.host,r.dataset,r.command,r.error],q),
    row:({device:d,result:r,index}) => [cell(deviceButton(d,index),d.host), cell(label(r.dataset),r.command),
      badge(r.status),r.error,button('Inspect →', () => inspect(d,index), 'link')],
    empty:devices.length ? 'No failed or skipped datasets were recorded.' : 'There are no devices to assess.'
  },
  {
    name:'Search data', fleet:true, search:'Find an IP, MAC, port or other value',
    filters:['All datasets',...[...names].sort()],
    hint:'Search successful datasets across all devices. Full IPv4 and MAC addresses match exactly. Other values use substring search.',
    columns:['Device','Dataset','Parsed values','Evidence'], row:fleetHit,
    empty:'No parsed rows were recorded. Check Collection gaps for details.'
  }
];
let current;
let searchTimer;
function refresh() {
  clearTimeout(searchTimer);
  const q = $('query').value.trim().toLowerCase();
  const f = $('filter').value;
  const count = current.fleet ? rowsTotal : current.list.length;
  const items = current.fleet ? fleetRows(devices,q,f) : current.list.filter(item => current.match(item, q, f));
  $('count').textContent = number(items.length)+' of '+number(count)+(current.fleet ? ' rows' : '');
  grid($('table'), $('pages'), current.columns, items, current.row,
    count ? 'No matches. Clear the search or change the filter.' : current.empty);
}
function select(view) {
  clearTimeout(searchTimer);
  current = view;
  for (const v of views) v.button.setAttribute('aria-pressed', v === view);
  $('hint').textContent = view.hint || '';
  $('listTools').hidden = Boolean(view.map);
  $('mapTools').hidden = !view.map || !devices.length;
  if (view.map) {
    if (!devices.length) {
      $('table').replaceChildren(el('p','No devices to map.','empty'));
      $('pages').replaceChildren();
      return;
    }
    if (!$('focusDevice').children.length) {
      const degree = new Map(devices.map(d => [d.name,0]));
      for (const link of links) {
        degree.set(link.source, (degree.get(link.source) || 0)+1);
        if (matched(link)) degree.set(link.target,degree.get(link.target)+1);
      }
      const focus = devices.reduce((a,b) => degree.get(a.name) >= degree.get(b.name) ? a : b);
      for (const d of devices) $('focusDevice').append(new Option(d.name,d.name));
      $('focusDevice').value = focus.name;
    }
    focusOn($('focusDevice').value);
    return;
  }
  $('query').value = '';
  $('query').placeholder = view.search;
  $('filter').replaceChildren(...view.filters.map((text,i) => new Option(text, i ? text.toLowerCase() : '')));
  refresh();
}

function nodeCard(device, group) {
  const card = device && group ? button('', () => focusOn(device.name), 'node') : el('div',null,'node');
  if (!group) card.classList.add('focus');
  if (!device) card.classList.add('unknown');
  const title = device ? device.name : group.example.neighbor || 'Unknown name';
  const info = device ? device.host : group.example.address || 'No address';
  const status = device ? badge(device.status) : badge('partial',reason(group.example.match));
  card.append(el('strong',title),el('small',info),status);
  card.title = title+' · '+info+' · '+status.textContent;
  return card;
}
function segment(group) {
  const arrow = group.incoming && group.outgoing ? ' ↔ ' : group.outgoing ? ' → ' : ' ← ';
  const ports = label(group.local)+arrow+label(group.remote);
  const how = [...group.protocols].join(' + ')+' · '+(group.incoming && group.outgoing ? 'Both ends' : 'One end');
  const explanation = [...group.reasons].map(reason).join(' / ');
  const source = byName.get(group.example.source);
  const index = source?.results.findIndex(r => r.dataset.toUpperCase() === group.example.protocol);
  const item = index >= 0 ? button('', () => inspect(source,index), 'segment') : el('div',null,'segment');
  item.append(el('strong',ports),el('small',how));
  item.title = [ports,how,explanation].filter(Boolean).join(' · ');
  return item;
}
function branches(groups, mobile) {
  const svg = tag => document.createElementNS('http://www.w3.org/2000/svg', tag);
  const root = svg('svg');
  const height = groups.length*110;
  root.setAttribute('viewBox','0 0 1000 '+height);
  root.setAttribute('preserveAspectRatio','none');
  root.setAttribute('class',mobile ? 'narrow' : 'wide');
  root.setAttribute('aria-hidden','true');
  groups.forEach((group,i) => {
    const wire = svg('path');
    const y = 55 + i*110;
    const path = mobile ? 'M32 0 V'+(y-12)+' Q32 '+y+' 60 '+y+' H750'
      : 'M0 '+height/2+' C80 '+height/2+' 65 '+y+' 160 '+y+' H775';
    wire.setAttribute('d',path);
    wire.setAttribute('fill','none');
    wire.setAttribute('stroke',group.peer == null ? '#b78239' : '#7094db');
    wire.setAttribute('stroke-width','1.8');
    wire.setAttribute('vector-effect','non-scaling-stroke');
    if (!group.incoming || !group.outgoing) wire.setAttribute('stroke-dasharray','5 4');
    root.append(wire);
  });
  return root;
}
function focusOn(name) {
  const device = byName.get(name);
  const groups = neighborhood(name);
  $('focusDevice').value = name;
  $('focusData').onclick = () => inspect(device);
  $('mapCount').textContent = number(groups.length)+(groups.length === 1 ? ' port pair' : ' port pairs');
  $('pages').replaceChildren();
  if (!groups.length) {
    $('table').replaceChildren(el('p','No neighbor observations for this device. Connectivity remains unknown.','empty'));
    return;
  }
  const size = 5;
  let page = 0;
  const prev = button('Previous', () => { page--; draw(); });
  const next = button('Next', () => { page++; draw(); });
  const range = el('span');
  range.setAttribute('role','status');
  if (groups.length > size) {
    const pager = el('div',null,'pages');
    pager.append(prev,range,next);
    $('pages').append(pager);
  }
  function draw() {
    const list = groups.slice(page*size,(page+1)*size);
    const tree = el('div',null,'tree');
    const peers = el('div',null,'branches');
    peers.append(branches(list,false),branches(list,true));
    for (const group of list) {
      const row = el('div',null,'branch');
      row.append(segment(group),nodeCard(byName.get(group.peer),group));
      peers.append(row);
    }
    tree.append(nodeCard(device),peers);
    const note = 'Solid lines pair reports from both ends with identical port labels. Dashed lines show one side only. '
      +'Amber nodes have no reliable inventory match. Device badges reflect collection coverage.';
    $('table').replaceChildren(tree,el('p',note,'treeLegend'));
    prev.disabled = page === 0;
    next.disabled = (page+1)*size >= groups.length;
    range.textContent = number(page*size+1)+'–'+number(page*size+list.length)+' of '+number(groups.length);
  }
  draw();
}

function inspect(device, index, position) {
  $('deviceName').textContent = label(device.name);
  $('identity').textContent = [device.host, device.platform, device.status].map(label).join(' · ');
  const tabs = device.results.map((result,i) => {
    const b = button(label(result.dataset), () => dataset(device,i));
    b.append(badge(result.status));
    return b;
  });
  $('datasets').replaceChildren(...tabs);
  const firstGap = device.results.findIndex(r => r.status !== 'ok');
  const selected = index ?? Math.max(0, firstGap);
  dataset(device, selected, position);
  dialog.showModal();
  tabs[selected]?.scrollIntoView({block:'nearest', inline:'nearest'});
}
function dataset(device, index, position) {
  const result = device.results[index];
  const panel = $('detail');
  panel.scrollTop = 0;
  Array.from($('datasets').children).forEach((b,i) => b.setAttribute('aria-pressed', i === index));
  if (!result) {
    panel.replaceChildren(el('p','No dataset results were recorded.', 'error'));
    return;
  }
  const title = el('div', null, 'datasetTitle');
  title.append(el('h3', label(result.dataset)), badge(result.status));
  panel.replaceChildren(title, el('code',label(result.command)),
    el('code','SHA-256  '+(result.sha256 || 'Unavailable'),'hash'));
  if (result.status !== 'ok') {
    panel.append(el('p',result.error || 'No reason recorded.','error'));
    return;
  }
  const rows = position == null ? result.rows : [result.rows[position]];
  const columns = [...new Set(rows.flatMap(row => Object.keys(row)))];
  if (!columns.length) {
    panel.append(el('p','No parsed fields were recorded.','empty'));
    return;
  }
  const tools = el('div', null, 'tools');
  const query = el('input');
  query.type = 'search';
  query.placeholder = 'Search parsed values';
  query.setAttribute('aria-label', query.placeholder);
  const count = el('span',null,'muted');
  count.setAttribute('role','status');
  if (position == null) tools.append(query, count);
  else tools.append(count,button('Show all rows',() => dataset(device,index),'link'));
  const table = el('div'), pager = el('div');
  panel.append(tools,table,pager);
  const value = v => typeof v === 'object' && v != null ? JSON.stringify(v) : v;
  function filterRows() {
    const q = query.value.trim().toLowerCase();
    const subset = q ? rows.filter(row => includes(Object.values(row).map(value),q)) : rows;
    count.textContent = position == null ? number(subset.length)+' / '+number(result.rows.length)+' rows'
      : 'Row '+number(position+1)+' of '+number(result.rows.length);
    grid(table,pager,columns,subset,
      row => columns.map(key => Object.hasOwn(row,key) ? value(row[key]) : null),'No matching rows.');
  }
  query.oninput = filterRows;
  filterRows();
}

overview();
for (const v of views) {
  v.button = button(v.name, () => select(v));
  if (v.list) v.button.append(el('span',number(v.list.length),v.list === gaps && v.list.length ? 'alert' : ''));
  $('views').append(v.button);
}
$('focusDevice').onchange = () => focusOn($('focusDevice').value);
$('query').oninput = () => {
  clearTimeout(searchTimer);
  if (current.fleet && rowsTotal > 2000) {
    $('count').textContent = 'Searching…';
    searchTimer = setTimeout(refresh,180);
  } else refresh();
};
$('filter').onchange = refresh;
$('close').onclick = () => dialog.close();
select(views[0]);
"""
