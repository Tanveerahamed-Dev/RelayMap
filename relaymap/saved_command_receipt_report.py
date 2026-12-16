"""Three-stage, no-I/O display of one pinned saved command receipt."""

from html import escape
import re

from .catalog import COMMANDS
from .operation_sources import INDEX_SHA256

_HASH = re.compile(r"[0-9a-f]{64}", re.ASCII)
_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_REV = re.compile(r"[0-9a-f]{40}", re.ASCII)
_DATASET = re.compile(r"[a-z][A-Za-z0-9_.-]{0,95}", re.ASCII)
_TOKEN = re.compile(r"[a-z][a-z0-9_]{0,95}", re.ASCII)
_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,89}(?: [A-Z][A-Z0-9_]{0,20}){0,3}", re.ASCII)
_TEMPLATE = re.compile(r"[a-z][a-z0-9_-]{0,159}[.]textfsm", re.ASCII)
_RELEASE = re.compile(r"[0-9]+(?:[.][0-9]+){1,3}(?:[-+][A-Za-z0-9.-]{1,32})?", re.ASCII)
_ADDRESS = re.compile(r"[0-9]{1,3}(?:[.][0-9]{1,3}){3}")
_ORIGIN = {"current": "Current in the selected saved run, not live", "retained": "Retained earlier",
           "continued": "Continued from an earlier run", "recovery": "Recovered saved input",
           "unsupported": "Outside supported current Files inputs"}
_PROFILE = {
    "declared_only": "Declared profile", "auto_selected": "Accepted saved automatic selection",
    "confirmed": "Accepted saved confirmation", "declared_with_saved_seed_guard": "Declared with a saved seed guard",
    "auto_unresolved": "Saved automatic selection held", "confirmation_withheld": "Saved confirmation held",
    "seed_guard_withheld": "Saved seed guard held",
}
_BIND = {
    "observed_files_literal": "The installed catalog literal matches the saved Files record. No send is proved.",
    "planned_only": "A saved plan selected this dataset, but an eligible Files response literal is not established.",
    "catalog_only": "The installed catalog entry exists; this selection has no saved result for that entry.",
}
_REASON = {
    "parsed_saved_body": "Accepted saved response", "accepted_empty_saved_body": "Accepted empty saved response",
    "requires_direct_schema3": "Only direct schema-3 saved Files runs support this receipt.",
    "requires_current_files": "No current direct Files acquisition receipt qualifies for this selection.",
    "earlier_or_recovered": "An earlier or recovered input does not qualify as a current Files receipt.",
    "saved_plan_result_mismatch": "The saved plan and result do not agree for this exact selection.",
    "profile_unresolved": "The saved profile was not resolved.",
    "dataset_not_indexed_fixed": "There is no fixed catalog entry for this exact key and saved profile.",
    "installed_catalog_unavailable": "The installed catalog and template receipts did not qualify.",
    "required_version_decision_not_accepted": "The saved version decision did not qualify.",
    "dataset_not_selected": "The exact dataset was not selected in this saved run.",
    "dataset_skipped": "The exact dataset was skipped in this saved run.",
    "body_not_recorded": "No qualifying saved response body was recorded.",
    "body_not_accepted": "Saved response bytes exist, but no accepted native table is established.",
    "native_row_out_of_range": "The requested native ordinal is outside this saved table.",
    "native_row_has_no_recorded_indexed_fields": "The requested row has no qualifying indexed nonempty field names.",
}
_STYLE = """
:root{color-scheme:light;--ink:#16374a;--teal:#075e55;--nav:#123849;--muted:#465f6a;--line:#c9dde5;--bg:#edf5f7}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:1rem/1.55 system-ui,"Segoe UI",sans-serif}
header{padding:1.6rem 1rem;background:var(--nav);color:white}header>div,main,footer{max-width:61rem;margin:auto}
h1{font-size:clamp(2rem,5vw,3.1rem);line-height:1.08;margin:.3rem 0}h2,h3{line-height:1.2;margin:.28rem 0 .5rem}
header p{max-width:54rem;color:#e5eff3}.kicker{color:#aff2e3;font:.78rem/1.2 ui-monospace,monospace}
main,footer{padding:.65rem 1rem 1.3rem}section,.card{border:1px solid var(--line);border-radius:.52rem;
background:white;padding:.7rem .8rem;margin:.65rem 0;min-width:0}.notice{padding:.48rem .6rem;border-left:.24rem solid #9b5811;
background:#fff1da;color:#523717}.muted,small,footer{color:var(--muted)}nav ul{display:flex;flex-wrap:wrap;gap:.25rem 1rem;
list-style:none;padding:0}dl{margin:.42rem 0}dt{font-weight:690}dd{margin:0 0 .37rem}code{
font:.9em/1.35 Consolas,ui-monospace,monospace;overflow-wrap:anywhere}a,summary{color:var(--teal);text-underline-offset:.2em}
summary{cursor:pointer;font-weight:680}a:focus-visible,summary:focus-visible,[tabindex]:focus-visible{
outline:3px solid #9a4300;outline-offset:3px}.skip:not(:focus){position:absolute;width:1px;height:1px;overflow:hidden;
clip-path:inset(50%)}.skip:focus{position:absolute;top:.5rem;left:.5rem;padding:.38rem;background:white;z-index:1}
@media print{header{background:white;color:black}header p,.kicker{color:black}nav,.skip{display:none}}
"""


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _fit(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _int(value, minimum=1, maximum=(1 << 31) - 1):
    return type(value) is int and minimum <= value <= maximum


def _word(value):
    return escape(value.replace("_", " "), quote=True) if _fit(_TOKEN, value) else "Not reported"


def _code(value):
    return f"<code>{escape(str(value), quote=True)}</code>"


def _dl(rows):
    return "<dl>" + "".join(f"<dt>{key}</dt><dd>{value}</dd>" for key, value in rows) + "</dl>"


def _lookup(mapping, value, default="Not reported"):
    return mapping.get(value, default) if isinstance(value, str) else default


def _pin_or_none(x):
    return x is None or _fit(_HASH, x)


def _profile_id(x):
    return _code(x) if isinstance(x, str) and x in (*COMMANDS, "auto") else "Not resolved"


def _validate(result):
    _require(isinstance(result, dict) and type(result.get("schema")) is int and result["schema"] == 1
             and result.get("kind") == "saved_command_receipt" and _fit(_ID, result.get("snapshot"))
             and _fit(_HASH, result.get("snapshot_sha256"))
             and result.get("status") in ("recorded_native_receipt", "inconclusive")
             and _fit(_TOKEN, result.get("reason")), "use one independently pinned saved command receipt")
    selection = result.get("selection")
    _require(isinstance(selection, dict) and _fit(_DATASET, selection.get("dataset"))
             and ".." not in selection["dataset"] and not selection["dataset"].endswith(".")
             and isinstance(selection.get("device"), str)
             and (selection.get("native_row") is None or _int(selection["native_row"], maximum=1_000_000)),
             "invalid exact saved dataset or native ordinal")
    dataset, request = selection["dataset"], selection.get("native_row")
    origin, profile, saved, reader, native = (result.get(k) for k in
        ("origin", "profile", "saved_result", "installed_reader", "native_table"))
    if origin is not None:
        _require(isinstance(origin, dict) and isinstance(origin.get("basis"), str) and origin["basis"] in _ORIGIN
                 and _fit(_ID, origin.get("snapshot")) and _pin_or_none(origin.get("snapshot_sha256"))
                 and (origin["basis"] != "current" or (origin["snapshot"] == result["snapshot"]
                                                      and origin.get("snapshot_sha256") is None)),
                 "invalid saved command origin")
    if profile is not None:
        _require(isinstance(profile, dict) and isinstance(profile.get("selection"), str) and profile["selection"] in _PROFILE
                 and type(profile.get("version_required")) is bool and _pin_or_none(profile.get("version_raw_sha256"))
                 and (profile.get("version_result_number") is None or _int(profile["version_result_number"])),
                 "invalid saved profile selection")
    if saved is not None:
        _require(isinstance(saved, dict) and isinstance(origin, dict) and origin["basis"] == "current"
                 and result.get("snapshot_source") == "files"
                 and _int(saved.get("device_index"), minimum=0) and _int(saved.get("result_number"))
                 and _pin_or_none(saved.get("raw_sha256")) and _fit(_TOKEN, saved.get("status"))
                 and _fit(_TOKEN, saved.get("phase")) and _fit(_TOKEN, saved.get("delivery")),
                 "saved command result lacks exact Files receipt positions")
    if reader is not None:
        _require(isinstance(reader, dict) and isinstance(profile, dict) and isinstance(origin, dict)
                 and origin["basis"] == "current" and result.get("snapshot_source") == "files"
                 and reader.get("source_index_sha256") == INDEX_SHA256 and _fit(_REV, reader.get("ntc_revision"))
                 and _fit(_HASH, reader.get("upstream_ntc_index_sha256")) and _int(reader.get("ntc_index_line"))
                 and reader.get("ntc_index_match") in ("prefix", "full")
                 and _fit(_RELEASE, reader.get("installed_relaymap_version"))
                 and reader.get("resource_scope") == "installed_configuration_not_execution_trace",
                 "invalid independently checked installed reader input")
        platform = profile.get("recorded_platform")
        _require(isinstance(platform, str) and platform in COMMANDS and dataset in COMMANDS[platform]
                 and reader.get("entry_id") == f"fixed/{platform}/{dataset}",
                 "installed index entry differs from this exact dataset and recorded profile")
        templates, names = reader.get("configured_templates"), reader.get("field_names")
        _require(isinstance(templates, list) and len(templates) <= 8 and all(
            isinstance(t, dict) and _fit(_TEMPLATE, t.get("name")) and _fit(_HASH, t.get("sha256")) for t in templates),
            "installed template list contains an unsupported resource token")
        _require(isinstance(names, list) and len(names) <= 128 and all(_fit(_FIELD, n) for n in names)
                 and len(set(names)) == len(names), "installed indexed field names are invalid")
        binding, command = reader.get("command_binding"), reader.get("catalog_command")
        _require(isinstance(binding, str) and binding in _BIND, "invalid saved catalog text binding")
        if binding == "observed_files_literal":
            _require(command == COMMANDS[platform][dataset] and isinstance(saved, dict)
                     and saved["delivery"] == "offline" and _fit(_HASH, saved.get("raw_sha256")),
                     "catalog text lacks its observed saved Files binding")
        else:
            _require(command is None and ((binding == "planned_only") == (saved is not None)),
                     "unobserved catalog text cannot become a Files literal")
    if native is not None:
        _require(isinstance(native, dict) and native.get("storage") in ("inline", "paged")
                 and _int(native.get("row_count"), minimum=0) and isinstance(reader, dict)
                 and reader["command_binding"] == "observed_files_literal" and saved["phase"] == "parsed"
                 and saved["status"] == "ok", "saved native count needs an accepted Files result")
        number, fields = native.get("row_number"), native.get("recorded_nonempty_fields")
        _require((number is None and fields is None) or (
            _int(number, maximum=1_000_000) and number == request and number <= native["row_count"]
            and isinstance(fields, list) and bool(fields) and all(_fit(_FIELD, x) for x in fields)
            and fields == [name for name in reader["field_names"] if name in fields]),
            "native field names need their exact selected ordinal and installed key order")
    if result["status"] == "recorded_native_receipt":
        _require(isinstance(native, dict) and (request is None or native["row_number"] == request)
                 and result["reason"] == ("parsed_saved_body" if native["row_count"] else "accepted_empty_saved_body"),
                 "recorded status needs an accepted native table")
    else:
        _require(result["reason"] not in ("parsed_saved_body", "accepted_empty_saved_body")
                 and (native is None or native.get("row_number") is None),
                 "held output cannot claim a recorded native row")
    return dataset, request, origin, profile, saved, reader, native


def _loaded_profile(profile):
    if profile is None:
        return ""
    rows = [("Declared profile", _profile_id(profile.get("declared"))),
            ("Effective saved profile", _profile_id(profile.get("effective"))),
            ("Selection outcome", _PROFILE[profile["selection"]]),
            ("Version evidence required for this selection", "Yes" if profile["version_required"] else "No")]
    if _int(profile.get("version_result_number")):
        rows.append(("One-based saved version dataset position", _code(profile["version_result_number"])))
    if _fit(_HASH, profile.get("version_raw_sha256")):
        rows.append(("Saved version response SHA-256", _code(profile["version_raw_sha256"])))
    return "<details><summary>Saved selection and version receipt</summary>" + _dl(rows) + "</details>"


def _response(origin, profile, saved):
    body = ("<p>No qualifying saved response receipt to show for this selection.</p>" if saved is None else _dl((
        ("Saved device index (zero-based)", _code(saved["device_index"])),
        ("Saved dataset position (one-based)", _code(saved["result_number"])),
        ("Saved result status", _word(saved["status"])), ("Saved result phase", _word(saved["phase"])),
        ("Saved delivery record", "Offline Files input, not a recorded send" if saved["delivery"] == "offline"
         else _word(saved["delivery"])),
        ("Submitted response SHA-256", _code(saved["raw_sha256"]) if saved.get("raw_sha256") is not None
         else "No saved response digest"),
    )))
    if saved is not None and _fit(_TOKEN, saved.get("reason")):
        body += f'<p>Saved result reason: {_code(saved["reason"])}.</p>'
    if saved is not None and saved.get("clock") == "local_processing":
        body += "<p>Saved clock basis: local processing, not device observation time.</p>"
    if origin is not None:
        body += _dl((("Saved evidence origin", _ORIGIN[origin["basis"]]), ("Origin run ID", _code(origin["snapshot"]))))
        if _fit(_HASH, origin.get("snapshot_sha256")):
            body += _dl((("Earlier origin SHA-256", _code(origin["snapshot_sha256"])),))
    return (body + _loaded_profile(profile)
            + "<p>A response digest identifies submitted bytes. It does not prove a send, device, author, or observation time.</p>")


def _installed(reader):
    if reader is None:
        return "<p>No installed fixed catalog or configured template receipt qualified for this selection.</p>"
    values = [
        ("Logical fixed index ID (not a file path)", _code(reader["entry_id"])),
        ("Installed RelayMap version", _code(reader["installed_relaymap_version"])),
        ("Installed source index SHA-256", _code(reader["source_index_sha256"])),
        ("Pinned upstream template revision", _code(reader["ntc_revision"])),
        ("Upstream index SHA-256", _code(reader["upstream_ntc_index_sha256"])),
        ("Upstream index position (not a response line)", _code(reader["ntc_index_line"])),
        ("Upstream index match", "Full" if reader["ntc_index_match"] == "full" else "Prefix"),
    ]
    if reader["catalog_command"] is not None:
        values.append(("Observed catalog text (never an instruction)", _code(reader["catalog_command"])))
    templates = "".join(f'<li>{_code(t["name"])}<br>SHA-256 {_code(t["sha256"])}</li>'
                        for t in reader["configured_templates"])
    ordered = ("<h3>Installed configured templates (in configured order)</h3><ol>" + templates + "</ol>" if templates
               else "<p>No configured templates were listed for this entry.</p>")
    return (f'<p>{_BIND[reader["command_binding"]]}</p>{_dl(values)}{ordered}'
            '<p class="notice">The installed index and templates were checked separately. This is configuration, '
            'not proof of the historical reader, not a template execution trace, and not a raw-line mapping.</p>')


def _table(native, request, reason):
    requested = _dl((("Requested one-based native row", _code(request)),)) if request is not None else ""
    if native is None:
        return requested + "<p>No accepted saved native table is available for this selection.</p>"
    data = [("Saved native row count", _code(native["row_count"])),
            ("Saved table storage", "Paged" if native["storage"] == "paged" else "Inline")]
    if native.get("row_number") is not None:
        data.append(("Selected one-based native row (not a physical line)", _code(native["row_number"])))
    shown = requested + _dl(data)
    if native.get("recorded_nonempty_fields") is not None:
        fields = "".join(f"<li>{_code(name)}</li>" for name in native["recorded_nonempty_fields"])
        shown += "<h3>Indexed field names with a saved nonempty value</h3><ul>" + fields + "</ul>"
    elif request is not None:
        shown += f"<p>{_lookup(_REASON, reason, 'No qualified selected native row is shown.')}</p>"
    else:
        shown += "<p>No specific native row was requested.</p>"
    if native["row_count"] == 0:
        shown += "<p>Zero accepted rows describe this saved input only; they are not a live empty table.</p>"
    return shown + "<p>Only indexed field names are shown. No native values, raw lines, or relationships are shown.</p>"


def render_saved_command_receipt(result) -> bytes:
    """Render the typed projection, without loading any response or template."""
    dataset, requested, origin, profile, saved, reader, native = _validate(result)
    data = _code(dataset) if not _ADDRESS.search(dataset) else "Address-like dataset label withheld"
    state = "Recorded native receipt" if result["status"] == "recorded_native_receipt" else "Held"
    reason = result["reason"]
    line = _lookup(_REASON, reason, "Review the saved receipt reason.")
    output = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>RelayMap | Saved command receipt</title><style>{_STYLE}</style></head>
<body><a class="skip" href="#main">Skip to saved command receipt</a><header><div><p class="kicker">RELAYMAP · PRIVATE OFFLINE REPORT</p>
<h1>Saved command receipt</h1><p>Review one selected dataset’s saved Files response, independently checked catalog evidence, and native row shape.
This report does not send a command or display a network outcome.</p></div></header><main id="main" tabindex="-1">
<nav aria-label="Receipt steps"><ul><li><a href="#saved">Saved response</a></li><li><a href="#installed">Installed catalog</a></li>
<li><a href="#native">Native row</a></li></ul></nav>
<div class="card"><p><strong>{state}.</strong> {line}</p>{_dl((("Scope","Selected device (label withheld)"),
("Exact dataset key",data),("Saved run ID",_code(result["snapshot"])),("Snapshot SHA-256",_code(result["snapshot_sha256"]))))}
<p>Receipt reason: {_code(reason)}.</p></div>
<section id="saved" aria-labelledby="saved-title"><h2 id="saved-title">1. Saved Files response</h2>{_response(origin,profile,saved)}</section>
<section id="installed" aria-labelledby="installed-title"><h2 id="installed-title">2. Installed catalog and configured templates</h2>
{_installed(reader)}</section>
<section id="native" aria-labelledby="native-title"><h2 id="native-title">3. Saved native row shape</h2>{_table(native,requested,reason)}</section>
</main><footer>Private local report. This receipt does not establish normalized entities, forwarding, or reachability.</footer></body></html>""".encode("utf-8")
    _require(len(output) <= 64 << 10, "saved command receipt exceeds the report byte limit")
    return output
