"""Build and reopen a deterministic, offline walkthrough of saved evidence.

Only the bundled fictional change-lab inputs are used. The report never opens
a session, publishes a site or embeds the unprocessed device replies.
"""

from html import escape
from json import dumps
from pathlib import Path

from .changes import changes
from .endpoint_evidence import explain_scoped_endpoint
from .engine import Files, digest, encode, run, verify, write
from .facts import inventory_facts
from .family_evidence import classify_with_family_evidence
from .inventory import DETECTABLE, checked_subdir, decode_json, inventory, read_file, read_json
from .neighbor_evidence import explain_neighbor_evidence
from .refresh import assert_lineage
from .route_evidence import explain_route_evidence
from .storage import create_local_folder, local_folder
from .workspace import lab_assets


_LATEST_SCHEMA = 2
_STAGES = ("before", "after", "selective")
_REVIEW_MAX = 4 << 20
_FLOOR, _CORE, _EDGE = "floor-01", "core-01", "border-01"
_ENDPOINT, _DESTINATION = "192.0.2.1", "198.51.100.55"
_NAMES = {
    "before": "Before: complete synthetic input",
    "after": "After: two missing captures",
    "selective": "Selective replay: earlier replies retained",
}


def _snapshot_card(snapshot):
    results = [r for d in snapshot["devices"] for r in d["results"]]
    return {
        "id": snapshot["id"], "sha256": digest(encode(snapshot)), "source": snapshot["source"],
        "datasets": len(results), "parsed": sum(r["status"] == "ok" for r in results),
        "rows": sum(len(r["rows"]) for r in results),
    }


def _identity(root, snapshot):
    index, device = next((i, d) for i, d in enumerate(snapshot["devices"]) if d["name"] == _FLOOR)
    result = next(r for r in device["results"] if r["dataset"] == "version")
    raw = checked_subdir(root, "raw")
    body = read_file(raw / f"{index}-version.bin", snapshot["max_bytes"])
    if digest(body) != result["sha256"]:
        raise ValueError("version response changed after verification")
    profiles, family = classify_with_family_evidence(body, DETECTABLE)
    return {"device": _FLOOR, "dataset": "version", "sha256": result["sha256"],
            "snapshot": snapshot["id"], "classified_profile": profiles["matched_profile"],
            "inventory_profile": device["platform"], "family": family}


def _review(folder, *, schema=_LATEST_SCHEMA):
    snapshots = {name: verify(checked_subdir(folder, name)) for name in _STAGES}
    before, after, selective = (snapshots[k] for k in _STAGES)
    lineage = assert_lineage(before, selective)
    if lineage["selected"] != [_CORE] or not lineage["retained_verified"]:
        raise ValueError("not the evidence lab's selective replay")
    if any(snap["source"] != "files" or snap.get("provider") for snap in snapshots.values()):
        raise ValueError("the evidence lab accepts bundled CLI file replays only")

    address = [
        row for row in inventory_facts(before)["addresses"]
        if row["device"] == _FLOOR and row["interface"] == "Vlan10"
    ]
    chain, endpoints, routes = {}, {}, {}
    for name, snapshot in snapshots.items():
        chain[name] = explain_neighbor_evidence(snapshot, _CORE, "floor-02")
        routes[name] = explain_route_evidence(snapshot, _EDGE, _DESTINATION)
        endpoints[name] = explain_scoped_endpoint(folder / name, snapshot, _FLOOR, _ENDPOINT, 10)
    changeset = changes(before, after)
    return {
        "schema": schema, "mode": "synthetic_network_evidence_lab",
        "scope": "Recorded observations only. Not a test of service or packet reachability.",
        "stages": {name: _snapshot_card(snapshot) for name, snapshot in snapshots.items()},
        "identity": _identity(folder / "before", before),
        "normalized_addresses": address,
        "neighbor": chain, "ipv4_rib": routes, "endpoint": endpoints,
        "change_summary": changeset["summary"], "change_caveats": changeset["caveats"],
        "selective_lineage": lineage,
    }


def _label(value):
    return escape(str(value if value is not None else "Not recorded"))


def _json_details(value, summary_text="Inspect evidence and exact SHA-256"):
    payload = dumps(value, sort_keys=True, ensure_ascii=True, indent=2)
    return f'<details><summary>{_label(summary_text)}</summary><pre>{escape(payload)}</pre></details>'


def _outcome(record, positive):
    state = record["status"]
    klass = "recorded" if state in positive else "held"
    reasons = record.get("evidence_gaps") or [
        f'{gap.get("dataset", "scope")}: {gap["reason"]}'
        for gap in record.get("coverage_gaps", ())
    ]
    reason = f'<small>{_label(", ".join(reasons[:4]))}</small>' if reasons else ""
    return f'<span class="result {klass}">{_label(state.replace("_", " "))}</span>{reason}'


def _page(view):
    snapshots = "".join(
        f'<article><h3>{_label(_NAMES[key])}</h3><p><strong>{item["parsed"]}/{item["datasets"]}</strong>'
        f' parsed datasets &middot; {item["rows"]} rows</p>'
        f'<a href="{key}/report.html">Open sealed snapshot report</a>{_json_details(item, "Run anchor")}</article>'
        for key, item in view["stages"].items()
    )
    widgets = (
        ("Neighbor", "core-01 to floor-02 (LLDP port evidence only)", "neighbor", {"recorded_adjacency"}),
        ("IPv4 RIB", "border-01 toward 198.51.100.55 (one direction)", "ipv4_rib", {"candidate"}),
        ("Endpoint", "floor-01 · 192.0.2.1 · VLAN 10 (learned label only)", "endpoint", {"scoped_candidate"}),
    )
    modern = view["schema"] >= 2
    def cell(title, key, stage, positive):
        result = view[key][stage]
        clue = ""
        label = "Evidence"
        if modern:
            stage_name = "Selective replay" if stage == "selective" else stage.title()
            label = f"{stage_name} {title} receipt"
            if result["status"] not in positive:
                if stage == "selective":
                    text = "Open the earlier run references. They do not count as current."
                elif key == "ipv4_rib":
                    text = "Check the captured prefix and next hop; a table miss does not prove a packet drop."
                elif key == "endpoint":
                    text = "Check both saved replies and the exact VLAN before making a join."
                else:
                    text = "Check both recorded port observations."
                clue = f"<small>{_label(text)}</small>"
        return f'<td>{_outcome(result, positive)}{clue}{_json_details(result, label)}</td>'

    rows = "".join(
        f'<tr><th scope="row">{_label(title)}<small>{_label(query)}</small></th>'
        + "".join(cell(title, key, stage, positive) for stage in _STAGES)
        + '</tr>'
        for title, query, key, positive in widgets
    )
    what_counts = ("<p>The fractions count only dataset inputs listed in each run. "
                   "They do not measure coverage of a physical network.</p>") if modern else ""
    focus = (".table-scroll:focus-visible,#main:focus-visible{outline:3px solid #a64a05;outline-offset:4px}"
             if modern else "")
    identity = view["identity"]
    addresses = view["normalized_addresses"]
    family = identity["family"]
    port = view["endpoint"]["before"].get("candidate") or {}
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>RelayMap | Offline Evidence Lab</title><style>
:root{{color-scheme:light;--ink:#172d39;--panel:#fff;--bg:#f1f5f3;--line:#c9d9d4;--safe:#145649;--held:#804326}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 system-ui,sans-serif}}
a{{color:#0a534d}}a:focus-visible,summary:focus-visible{{outline:3px solid #bf670d;outline-offset:3px}}
header{{background:#153a46;color:#fff;padding:clamp(1.4rem,5vw,3.4rem) max(1rem,calc((100vw - 1120px) / 2))}}
header p{{max-width:47rem}}.tag{{font-size:.88rem;letter-spacing:.12em;text-transform:uppercase;color:#d4eae6}}
h1{{font-size:clamp(2rem,5vw,3.8rem);line-height:1.1;margin:.6rem 0}}
main{{margin:auto;max-width:1152px;padding:1.2rem 1rem 3rem}}h2{{margin-top:1.5rem}}
.panels{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,275px),1fr));gap:1rem}}
article,.guide{{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:1rem}}
article h3{{margin:.1rem 0}}.guide ul{{padding-left:1.4rem}}
.table-scroll{{overflow:auto}}table{{border-collapse:collapse;width:100%;min-width:680px;background:#fff}}
th,td{{border:1px solid var(--line);padding:.75rem;vertical-align:top;text-align:left}}th{{background:#e5eeea}}
small{{display:block;margin-top:.3rem;overflow-wrap:anywhere}}details{{margin:.7rem 0}}
summary{{cursor:pointer;color:#0a534d}}pre{{max-height:24rem;max-width:30rem;overflow:auto;white-space:pre-wrap;
overflow-wrap:anywhere;font-size:.86rem;background:#edf4f3;padding:.8rem;border:1px solid var(--line)}}
.result{{display:inline-block;padding:.1rem .5rem;border-radius:.35rem;font-weight:700}}
.recorded{{background:#e1f2ec;color:var(--safe)}}.held{{background:#f7ebe2;color:var(--held)}}
kbd{{font:inherit;padding:0 .2rem}}.skip{{position:absolute;top:-4rem;color:#fff}}.skip:focus{{top:.5rem}}
{focus}</style></head><body>
<header><a class="skip" href="#main">Skip to evidence</a><span class="tag">RelayMap / Local training run</span>
<h1>Follow the evidence.</h1>
<p>Three synthetic runs of the same listed network. See how a saved reply becomes a model input,
and how the model changes when a reply is missing or inherited.</p></header>
<main id="main" tabindex="-1">
<section class="guide"><h2>Start here</h2><ul>
<li>Read the IOS-family label and the normalized floor interface below. The digest identifies the saved response.</li>
<li>Compare <strong>Before</strong> and <strong>After</strong> in the matrix. Which answer became uncertain without proving a physical outage?</li>
<li>Compare <strong>Before</strong> and <strong>Selective replay</strong>. The older endpoint can be reviewed, but it cannot qualify as current.</li>
</ul><p><strong>Known boundary:</strong> No live devices, no routing-policy simulation, no service reachability verification.</p></section>
<section><h2>1. Verify the source</h2>{what_counts}<div class="panels">{snapshots}</div></section>
<section><h2>2. Follow the projection</h2><div class="panels">
<article><h3>Profile and reported OS family</h3><p>{_label(identity["device"])} &middot;
{_label(identity["classified_profile"])} &middot; {_label(family.get("family") or family["state"])}</p>
{_json_details(identity, "Open the saved version witness")}</article>
<article><h3>Normalized IPv4 interface</h3><p>{_label(addresses[0]["address"] if addresses else None)}
on Vlan10. Missing source masks remain unknown.</p>
{_json_details(addresses, "Open the native-row locator")}</article>
<article><h3>Exact local learned label</h3><p>{_label(port.get("port"))} for {_label(port.get("mac"))}
on the Before run. This does not identify a physical endpoint.</p></article>
</div></section>
<section><h2>3. Compare independent questions</h2>
<div class="table-scroll" tabindex="0" role="region" aria-label="Evidence matrix scrolls horizontally">
<table><caption>Same questions, different evidence</caption><thead><tr><th scope="col">Question</th>
<th scope="col">Before</th><th scope="col">After</th><th scope="col">Selective replay</th></tr></thead><tbody>{rows}</tbody></table></div></section>
<section><h2>4. Review changes, not guesses</h2>
<p>A missing or retained capture is not a changed physical state.</p>
{_json_details(view["change_summary"], "Open normalized change counts")}
{_json_details(view["selective_lineage"], "Open verified selective-run lineage")}
<p><a href="review.json">Download the evidence receipt</a>. Reopen and verify the complete folder with
<kbd>relaymap evidence-lab --verify FOLDER</kbd>. No file is changed by verification.</p></section>
</main></body></html>""".encode("utf-8")


def build_evidence_lab(out):
    """Build three new snapshots from bundled file inputs and verify the report."""
    with lab_assets() as assets:
        devices = inventory(read_json(assets / "inventory.json"))
        target = create_local_folder(out)
        run(devices, Files(assets / "before"), target / "before")
        run(devices, Files(assets / "after"), target / "after")
        first = verify(target / "before")
        run(devices, Files(assets / "before"), target / "selective", refresh=target / "before",
            expected=digest(encode(first)), selected=(_CORE,))
    view = _review(target)
    write(target / "review.json", encode(view))
    write(target / "index.html", _page(view))
    return verify_evidence_lab(target)


def verify_evidence_lab(folder, *, expected=None):
    """Replay all three referenced runs and re-render the exact lab artifacts."""
    folder = local_folder(Path(folder))
    data = read_file(folder / "review.json", _REVIEW_MAX)
    actual = digest(data)
    if expected is not None and expected != actual:
        raise ValueError("evidence lab digest mismatch")
    saved = decode_json(data)
    if (not isinstance(saved, dict) or type(saved.get("schema")) is not int
            or saved["schema"] not in (1, _LATEST_SCHEMA) or saved.get("mode") != "synthetic_network_evidence_lab"):
        raise ValueError("invalid evidence lab receipt")
    view = _review(folder, schema=saved["schema"])
    rendered = _page(view)
    if data != encode(view) or read_file(folder / "index.html", _REVIEW_MAX) != rendered:
        raise ValueError("evidence lab differs from verified snapshots")
    return {
        "mode": view["mode"], "integrity": "verified", "expected_digest_checked": expected is not None,
        "sha256": actual, "report_sha256": digest(rendered), "stages": view["stages"],
        "review": str(folder / "review.json"), "report": str(folder / "index.html"),
        "scope": view["scope"],
    }
