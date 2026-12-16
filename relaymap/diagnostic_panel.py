"""App-owned, read-only inspection of one independently pinned saved diagnostic."""

from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from queue import Empty, SimpleQueue
import re
from threading import Thread

from .diagnostic_report import _return_context
from .saved_diagnostic import build_saved_diagnostic

_TITLE = "Saved reachability diagnostic"
_EMPTY = "No verified result. Choose local inputs and paste the SHA-256 values you kept separately."
_SCOPE = (
    "No combined verdict. This compares saved evidence only. It does not connect to devices, "
    "send test traffic or write a report."
)
_TABS = ("Overview", "Forward RIB", "Return RIB", "Local checks", "ACL and limits")
_FIELDS = (
    ("snapshot", "Saved snapshot folder", "folder"),
    ("snapshot_sha", "Snapshot SHA-256", None),
    ("request", "Diagnostic request JSON", "json"),
    ("request_sha", "Request SHA-256", None),
    ("acl", "Separate ACL display (if selected)", "text"),
    ("acl_sha", "ACL display SHA-256 (if selected)", None),
)
_LAYERS = {
    "forward_rib": "Forward RIB", "return_rib": "Return RIB", "forward_fib": "Forward FIB",
    "detailed_lldp": "Detailed LLDP", "local_port_vlan": "Local port and VLAN",
    "acl_model": "Independent ACL model",
}
_LAYERS_V2 = {
    **{key: _LAYERS[key] for key in ("forward_rib", "return_rib", "forward_fib")},
    "return_fib": "Return FIB",
    **{key: _LAYERS[key] for key in ("detailed_lldp", "local_port_vlan", "acl_model")},
}
_STATE = {
    "recorded": "Recorded", "held": "Held", "not_selected": "Not selected", "modeled_only": "Modeled only",
}
_CHECK = {
    "forward_rib_fib": "Forward RIB and selected FIB",
    "forward_path_lldp": "Forward branch and detailed LLDP",
    "forward_egress_port": "Forward egress and selected local port",
}
_RELATION_STATE = {
    "matched_recorded_observations": "Matched saved observations",
    "inconclusive": "Inconclusive",
    "not_selected": "Not selected",
}
_RELATION_REASON = {
    "forward_literal_single_egress_required": "No single supported literal physical egress in the saved route; do not substitute the selected port.",
    "lldp_literal_port_echo_mismatch": "The saved LLDP labels and saved forward step use different port labels.",
    "egress_literal_port_echo_mismatch": "The saved route interface and the selected local port label differ.",
    "source_route_or_owner_not_qualified": "The raw route or scoped next-hop owner did not qualify; this potential link is held.",
}
_GUARD = {
    "not_needed": "Not needed: no eligible literal link required the additional source check.",
    "qualified": "Qualified in this saved scope only. Not proof of physical wiring or packets.",
    "inconclusive": "Inconclusive: dependent literal links are held; independent layer states do not change.",
}
_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII | re.IGNORECASE)
_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_URL = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_DRIVE = re.compile(r"^[A-Za-z]:[/\\]")


@dataclass(frozen=True)
class _Action:
    snapshot: Path
    request: Path
    snapshot_sha: str
    request_sha: str
    acl: Path | None
    acl_sha: str | None


@dataclass(frozen=True)
class _View:
    heading: str
    tabs: tuple[str, ...]


@dataclass(frozen=True)
class _Failure:
    text: str


def _path(raw, label, *, json=False):
    if not raw:
        raise ValueError(f"Choose {label}.")
    if (len(raw) > 2048 or raw.startswith(("//", "\\\\")) or (_URL.match(raw) and not _DRIVE.match(raw))
            or any(ord(ch) < 32 or ch == '"' for ch in raw)
            or ".." in PureWindowsPath(raw).parts or ".." in Path(raw).parts):
        raise ValueError(f"Choose an ordinary local path for {label}, not a network share or URL.")
    path = Path(raw)
    if json and path.suffix.casefold() != ".json":
        raise ValueError(f"Choose a .json file for {label}.")
    return path


def _pin(raw, label):
    if not _SHA.fullmatch(raw):
        raise ValueError(f"{label} needs 64 hexadecimal characters from your independent record.")
    return raw.lower()


def _make_action(fields):
    values = {key: fields.get(key, "").strip() for key, *_ in _FIELDS}
    if bool(values["acl"]) != bool(values["acl_sha"]):
        raise ValueError("Choose both the separate ACL display and its SHA-256, or leave both blank.")
    return _Action(
        _path(values["snapshot"], "the saved snapshot folder"),
        _path(values["request"], "the diagnostic request", json=True),
        _pin(values["snapshot_sha"], "Snapshot SHA-256"), _pin(values["request_sha"], "Request SHA-256"),
        _path(values["acl"], "the separate ACL display") if values["acl"] else None,
        _pin(values["acl_sha"], "ACL display SHA-256") if values["acl_sha"] else None,
    )


def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, (tuple, list)) else ()


def _text(value, limit=105):
    if type(value) not in (str, int):
        return "not recorded"
    text = "".join(ch if ch.isprintable() else " " for ch in str(value)[:limit + 1])
    return text if len(text) <= limit else text[:limit] + "…"


def _pos(value):
    return type(value) is int and 1 <= value <= (1 << 31) - 1


def _scope(value):
    return "@unnamed (not default)" if value in ("", "@unnamed") else _text(value, 64)


def _reason_lines(items, cap=4):
    if not items:
        return []
    reasons = items[:cap]
    lines = [f"  • {_text(_dict(reason).get('reason') if isinstance(reason, dict) else reason)}"
             for reason in reasons]
    if len(items) > cap:
        lines.append(f"  • {len(items) - cap} further reasons not shown here.")
    return lines


def _locator(ref, audit=None, physical=()):
    ref, audit = _dict(ref), _dict(audit)
    bits = []
    if isinstance(ref.get("device"), str) and isinstance(ref.get("dataset"), str):
        bits.append(f"{_text(ref['device'], 96)} / {_text(ref['dataset'], 72)}")
    elif isinstance(ref.get("dataset"), str):
        bits.append(_text(ref["dataset"], 72))
    if audit.get("status") == "qualified":
        wanted = ref.get("row")
        witness = next((_dict(x) for x in _list(audit.get("witnesses"))
                        if _dict(x).get("row_number") == wanted), {})
        witness = witness or _dict(audit.get("witness"))
    else:
        witness = {}
    row = witness.get("row_number")
    if not _pos(row) and ref.get("binding") == "bound":
        row = ref.get("row")
    if _pos(row):
        bits.append(f"one-based native result row {row}")
    for key, label in (("device_number", "device"), ("result_number", "dataset")):
        n = ref.get(key)
        if _pos(n):
            bits.append(f"one-based saved {label} position {n}")
    physical_items = [f"{name} line {witness[key]}" for key, name in physical if _pos(witness.get(key))]
    if physical_items:
        bits.append("physical lines in saved reply: " + ", ".join(physical_items))
    if ref.get("basis") == "current":
        bits.append("in this saved run, not live")
    if isinstance(ref.get("sha256"), str) and _SHA.fullmatch(ref["sha256"]):
        bits.append(f"reply SHA-256 {ref['sha256']}")
    return " · ".join(bits) or "no bound saved locator"


def _route_heading(key, layer):
    return f"{_LAYERS_V2[key]} — {_STATE[layer['state']]}"


def _direction(key, layer):
    view = _dict(layer.get("evidence"))
    branches = _list(view.get("branches"))
    lines = [_route_heading(key, layer), *_reason_lines(layer["reasons"])]
    if not branches:
        lines.append("No selected saved branch excerpt. This is not proof that a route is absent.")
    remaining = 4
    for n, branch in enumerate(branches[:2], 1):
        branch = _dict(branch)
        steps = _list(branch.get("steps"))
        shown = steps[:remaining]
        remaining -= len(shown)
        qualifier = "Recorded candidate" if branch.get("evidence_status") == "recorded_candidate" else "Withheld candidate"
        lines += ["", f"Branch {n} excerpt: {qualifier} · {_text(branch.get('stop'))} "
                   f"({len(shown)} of {len(steps)} saved steps shown)."]
        for k, step in enumerate(shown, 1):
            step = _dict(step)
            labels = ", ".join(_text(x, 38) for x in _list(step.get("interfaces"))[:4]) or "not recorded"
            lines.append(f"{k}. {_text(step.get('device'), 96)} • {_text(step.get('prefix'), 34)} • "
                         f"scope {_scope(step.get('vrf'))} • interfaces {labels}")
            lines.append("    Route locator: " + _locator(step.get("route_receipt")))
    if len(branches) > 2:
        lines.append(f"Showing 2 of {len(branches)} branches.")
    return "\n".join(lines)


def _local(layers, checks, guard, return_context=None):
    lines = ["Separate local observations. These printed labels do not establish physical attachment or forwarding."]
    has_return = return_context is not None
    for key in ("forward_fib", *(("return_fib",) if has_return else ()), "detailed_lldp", "local_port_vlan"):
        layer = layers[key]
        lines += ["", _route_heading(key, layer), *_reason_lines(layer["reasons"])]
        if key == "return_fib":
            start, target, files = return_context
            lines.append("  Independent return lookup, not a reversal of the forward hops.")
            if files is not None:
                lines.append(f"  Declared return start: {_text(start['device'], 96)} · {_text(start['ip'], 18)} "
                             f"· scope {_scope(start['vrf'])}")
                lines.append(f"  Return lookup target IPv4: {_text(target['ip'], 18)} "
                             f"(declared device {_text(target['device'], 96)})")
                names = sorted(files)
                lines.append("  Independently selected saved tables: "
                             + ", ".join(f"{_text(name, 96)} / {files[name]}" for name in names[:6])
                             + (f" (showing 6 of {len(names)})" if len(names) > 6 else ""))
        view = _dict(layer.get("evidence"))
        if not view:
            continue
        if key in ("forward_fib", "return_fib"):
            hops = _list(view.get("hops"))
            lines.append(f"{min(3, len(hops))} of {len(hops)} saved hop excerpts.")
            for index, hop in enumerate(hops[:3], 1):
                hop = _dict(hop)
                lines.append(f"  Hop {index}: {_text(hop.get('device'), 96)} · {_text(hop.get('status'))}")
                for field, audit, title in (("route_receipt", "raw_rib_audit", "RIB"),
                                          ("forwarding_receipt", "raw_fib_audit", "FIB")):
                    lines.append(f"    {title}: " + _locator(hop.get(field), hop.get(audit),
                                 (("prefix_line", "prefix"), ("nexthop_line", "next hop"))))
        elif key == "detailed_lldp":
            edge = _dict(view.get("edge"))
            if edge:
                lines.append(f"  {_text(edge.get('from'), 96)} {_text(edge.get('from_port'), 38)} ↔ "
                             f"{_text(edge.get('to'), 96)} {_text(edge.get('to_port'), 38)}")
            for n, item in enumerate(_list(view.get("inputs"))[:2], 1):
                item = _dict(item)
                ref = {**_dict(item.get("receipt")), **_dict(item.get("table_receipt")), "device": item.get("device")}
                lines.append(f"  LLDP locator {n}: " + _locator(ref, item.get("raw_audit"),
                             (("local_line", "local port ID"), ("remote_line", "remote port ID"))))
        else:
            lines.append(f"  {_text(view.get('device'), 96)} {_text(view.get('port'), 38)} · VLAN {_text(view.get('vlan'), 4)}")
            fields = _dict(view.get("printed_fields"))
            for field, label in (("port_status", "Port status"), ("mode", "Selected mode"),
                                 ("vlan_membership", "VLAN membership"), ("stp_role", "STP role"),
                                 ("stp_state", "STP state")):
                if field in fields:
                    lines.append(f"  {label}: {_text(fields[field], 30)}")
            for field, label in (("port_status_evidence", "Port status"), ("switchport_evidence", "Switchport"),
                                 ("stp_evidence", "Spanning tree")):
                item = _dict(view.get(field))
                if item:
                    lines.append(f"  {label} locator: " + _locator(item.get("receipt"), item.get("raw_audit"),
                                 (("line_number", "selected row or block"), ("allowed_line", "allowed VLANs"))))

    lines += ["", "Scoped cross-checks, not a combined verdict"]
    if not checks:
        lines.append("No saved layer relationship was evaluated.")
    for check in checks[:4 if has_return else 3]:
        check = _dict(check)
        kind, state = check.get("kind"), check.get("status")
        if not isinstance(kind, str):
            continue
        title = ("Return RIB and independently selected FIB" if has_return and kind == "return_rib_fib"
                 else _CHECK.get(kind))
        if title is None:
            continue
        status = _RELATION_STATE.get(state) if isinstance(state, str) else None
        lines.append(f"  {title}: {status or 'Not understood'}")
        if isinstance(check.get("reason"), str):
            reason = check["reason"]
            if reason in _RELATION_REASON:
                lines.append("    " + _RELATION_REASON[reason])
            lines.append(f"    Reason code: {_text(reason)}")
        if state != "matched_recorded_observations":
            continue
        for ref in _list(check.get("receipts"))[:3]:
            ref = _dict(ref)
            if not _pos(ref.get("row")):
                continue
            lines.append("    " + _locator({**ref, "binding": "bound"}))
            loc = [str(n) for n in _list(ref.get("raw_lines"))[:8] if _pos(n)]
            if loc:
                lines.append("      Physical lines in that reply: " + ", ".join(loc))
    guard_state = _dict(guard).get("status")
    explanation = _GUARD.get(guard_state) if isinstance(guard_state, str) else None
    lines.extend(["", "Raw-route source guard: " + (explanation or "Not reported; do not infer qualification.")])
    lines.extend(_reason_lines(_list(_dict(guard).get("reasons"))))
    for ref in _list(_dict(guard).get("route_inputs"))[:3]:
        ref = _dict(ref)
        if _pos(ref.get("hop")) and _pos(ref.get("row")):
            lines.append(f"  Source hop {ref['hop']}: " + _locator({**ref, "binding": "bound"}))
    return "\n".join(lines)


def _limits(result, acl):
    lines = [_route_heading("acl_model", acl), *_reason_lines(acl["reasons"])]
    if acl["state"] == "modeled_only":
        view = _dict(acl["evidence"])
        decision = _dict(view.get("decision"))
        action = decision.get("action")
        if action not in ("permit", "deny") or view.get("status") != f"modeled_{action}":
            raise ValueError("unexpected independent model result")
        lines.append("Modeled " + action)
        if _pos(decision.get("sequence")):
            lines.append(f"  Reviewed ACL sequence: {decision['sequence']}")
        if _pos(decision.get("line")):
            lines.append(f"  Physical line in the separate ACL display: {decision['line']}")
    elif acl["state"] == "held":
        lines.append("No qualified ACL model decision for this selection.")
    return_limit = "actual return delivery" if result["schema"] == 2 else "return FIB"
    lines += [
        "ACL attachment, enforcement, NAT, and actual packet treatment are not established.",
        "",
        "Exact independent pins checked",
        f"  Saved run ID: {result['snapshot']}",
        f"  Snapshot SHA-256: {result['snapshot_sha256']}",
        f"  Request SHA-256: {result['request_sha256']}",
        f"  Separate ACL display SHA-256: {result['acl_display_sha256'] or 'not selected'}",
        "",
        "Not evaluated: live reachability, physical path or attachment, deployed policy, NAT or state, "
        f"ASIC or frames, service or delivery, {return_limit}, and synchronized capture.",
        "A digest binds the selected bytes. It does not establish who collected them or live network truth.",
        "Keep this view private: network labels and IPv4 addresses can identify an environment.",
    ]
    return "\n".join(lines)


def _project(result, action):
    if (not isinstance(result, dict) or type(result.get("schema")) is not int or result["schema"] not in (1, 2)
            or result.get("kind") != "saved_reachability_diagnostic" or result.get("status") != "diagnostic_report"
            or not isinstance(result.get("snapshot"), str) or not _ID.fullmatch(result["snapshot"])
            or (result.get("snapshot_sha256"), result.get("request_sha256"), result.get("acl_display_sha256"))
               != (action.snapshot_sha, action.request_sha, action.acl_sha)):
        raise ValueError("unexpected diagnostic result")
    layers = _dict(result.get("layers"))
    titles = _LAYERS_V2 if result["schema"] == 2 else _LAYERS
    if layers.keys() != titles.keys():
        raise ValueError("unexpected diagnostic result layers")
    counts = dict.fromkeys(_STATE, 0)
    detail = []
    for key, title in titles.items():
        item = _dict(layers[key])
        state = item.get("state")
        evidence = item.get("evidence")
        if (not isinstance(state, str) or state not in _STATE or not isinstance(item.get("reasons"), list)
                or (state == "modeled_only" and key != "acl_model") or (key == "acl_model" and state == "recorded")
                or (state == "not_selected" and (evidence is not None or key in ("forward_rib", "return_rib")))
                or (state in ("modeled_only", "recorded") and not isinstance(evidence, dict))):
            raise ValueError("unexpected diagnostic layer state")
        counts[state] += 1
        detail.append(f"{title}: {_STATE[state]}")
        detail.extend(_reason_lines(item["reasons"], 2))
    actual_counts = _dict(result.get("counts"))
    if (actual_counts != counts or any(type(x) is not int for x in actual_counts.values())
            or (layers["acl_model"]["state"] == "not_selected") != (action.acl is None)):
        raise ValueError("unexpected diagnostic counts or model authority")
    context = _return_context(result) if result["schema"] == 2 else None
    flow = _dict(_dict(result.get("selection")).get("flow"))
    if flow.get("protocol") not in ("tcp", "udp", "icmp"):
        raise ValueError("unexpected diagnostic flow")
    endpoints = []
    for key in ("source", "destination"):
        value = _dict(flow.get(key))
        if any(not isinstance(value.get(name), str) for name in ("device", "ip", "vrf")):
            raise ValueError("unexpected diagnostic anchor")
        endpoints.append(f"{key.title()}: {_text(value['device'], 96)} · {_text(value['ip'], 18)} · scope {_scope(value['vrf'])}")
    heading = " · ".join(f"{number} {_STATE[state].lower()}" for state, number in counts.items())
    ports = (f" {_text(flow.get('source_port'), 5)} → {_text(flow.get('destination_port'), 5)}"
             if flow["protocol"] != "icmp" else "")
    overview = "\n".join([
        "No combined verdict.", heading, "",
        "Held means evidence did not qualify. Not selected means the question did not request that optional layer.",
        "Neither is a network failure. Each direction is evaluated independently.",
        "", *detail, "", "Declared IPv4 anchors, not observed endpoints", *endpoints,
        f"Independent model tuple: {flow['protocol'].upper()}{ports}. Transport and ports do not enter RIB lookup.",
    ])
    tabs = (
        overview, _direction("forward_rib", layers["forward_rib"]), _direction("return_rib", layers["return_rib"]),
        _local(layers, _list(result.get("correlations")), result.get("correlation_source_guard"), context),
        _limits(result, layers["acl_model"]),
    )
    if any(len(tab) > 32 << 10 for tab in tabs):
        raise ValueError("diagnostic view exceeds its excerpt limit")
    return _View("Saved layers reviewed: " + heading + ". No combined verdict.", tabs)


_KNOWN_ERROR = {
    "diagnostic request digest mismatch": "Request SHA-256 did not match the selected JSON file.",
    "independent ACL display digest mismatch": "ACL SHA-256 did not match the separate ACL display.",
    "snapshot digest mismatch": "Snapshot SHA-256 did not match the selected saved snapshot.",
    "supplied snapshot digest mismatch": "Snapshot SHA-256 did not match the selected saved snapshot.",
    "supply a separately pinned ACL display only when the request selects an ACL model": (
        "This request and the optional ACL inputs do not agree. Choose a display and its SHA-256 only "
        "when the request selects an ACL model."
    ),
    "unsafe_local_folder": "A selected directory is not an ordinary local folder.",
    "unsafe_local_file": "A selected input is not an ordinary local file.",
    "local_file_changed": "A selected local file changed while it was read. Recheck the input and its SHA-256.",
}


def _worker(action, events):
    try:
        result = build_saved_diagnostic(
            action.snapshot, action.request, expected=action.snapshot_sha, expected_request=action.request_sha,
            acl_display=action.acl, expected_acl=action.acl_sha,
        )
        value = _project(result, action)
    except FileNotFoundError:
        value = _Failure("A selected file or folder was not found. Check the local inputs.")
    except ValueError as exc:
        value = _Failure(_KNOWN_ERROR.get(str(exc), "The selected inputs did not verify, or the returned evidence "
                            "was not valid. Recheck the independent SHA-256 values and request. No evidence is shown."))
    except OSError:
        value = _Failure("A selected input could not be read. Check local access permissions.")
    except Exception:
        value = _Failure("The local diagnostic could not finish. No evidence is shown.")
    events.put(value)


class _Cycle:
    """Headless state and result gate. A result can only apply to unchanged inputs."""

    def __init__(self):
        self.busy = self.dirty = False
        self.view = None

    def begin(self, fields):
        if self.busy:
            return None
        self.view = None
        action = _make_action(fields)
        self.busy, self.dirty = True, False
        return action

    def edit(self):
        self.view = None
        if self.busy:
            self.dirty = True

    def finish(self, value):
        if not self.busy:
            return None, None
        self.busy = False
        self.view = None
        if self.dirty:
            return None, "Inputs changed during the read. Run the exact new selection."
        if isinstance(value, _Failure):
            return None, value.text
        if not isinstance(value, _View) or len(value.tabs) != len(_TABS) or any(type(s) is not str for s in value.tabs):
            return None, "The local diagnostic did not return valid display evidence."
        self.view = value
        return value, value.heading


class _DiagnosticPanel:
    def __init__(self, owner, tk, ttk, dialogs):
        self.owner, self.tk, self.dialogs = owner, tk, dialogs
        self.cycle, self.events, self.poll = _Cycle(), SimpleQueue(), None
        self.window = win = tk.Toplevel(owner)
        win.withdraw()
        self.previous_grab = win.grab_current()
        self.previous_focus = owner.focus_get()
        win.title("RelayMap | " + _TITLE)
        win.transient(owner)
        win.minsize(560, 465)
        win.geometry(f"{min(840, win.winfo_screenwidth() - 60)}x{min(700, win.winfo_screenheight() - 80)}")
        win.protocol("WM_DELETE_WINDOW", self.close)
        win.bind("<Escape>", self.close)
        win.bind("<Control-Return>", self.start)
        win.bind("<Destroy>", self._destroyed, add="+")
        body = ttk.Frame(win, padding=12)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(5, weight=1)
        ttk.Label(body, text=_TITLE, font=("TkDefaultFont", 14, "bold")).grid(row=0, sticky="w")
        self.scope = ttk.Label(body, text=_SCOPE, wraplength=760, justify="left")
        self.scope.grid(row=1, sticky="ew", pady=(3, 8))
        inputs = ttk.LabelFrame(body, text="Local inputs and separately kept SHA-256 values", padding=6)
        inputs.grid(row=2, sticky="ew")
        inputs.columnconfigure(1, weight=1)
        self.fields, self.controls = {}, []
        for row, (key, title, picker) in enumerate(_FIELDS):
            self.fields[key] = tk.StringVar(master=win)
            entry = ttk.Entry(inputs, textvariable=self.fields[key])
            label = ttk.Label(inputs, text=title)
            label.grid(row=row, column=0, sticky="w", padx=(0, 7), pady=1)
            label.bind("<Button-1>", lambda _event, field=entry: field.focus_set())
            entry.grid(row=row, column=1, sticky="ew", pady=1)
            self.controls.append(entry)
            if row == 0:
                self.first = entry
            if picker:
                caption = {"folder": "Choose snapshot…", "json": "Choose request…", "text": "Choose ACL…"}[picker]
                button = ttk.Button(inputs, text=caption, command=lambda k=key, p=picker, l=title: self._choose(k, p, l))
                button.grid(row=row, column=2, sticky="ew", padx=(5, 0))
                self.controls.append(button)
        actions = ttk.Frame(body)
        actions.grid(row=3, sticky="ew", pady=(7, 3))
        self.run_button = ttk.Button(actions, text="Review saved layers", command=self.start)
        self.run_button.pack(side="left")
        ttk.Label(actions, text="Ctrl+Enter runs; Ctrl+Tab switches tabs.").pack(side="left", padx=7)
        self.close_button = ttk.Button(actions, text="Close", command=self.close)
        self.close_button.pack(side="right")
        self.controls.extend((self.run_button, self.close_button))
        self.status = tk.StringVar(master=win, value=_EMPTY)
        self.status_label = ttk.Label(body, textvariable=self.status, wraplength=760, justify="left")
        self.status_label.grid(row=4, sticky="ew", pady=(0, 5))
        self.book = ttk.Notebook(body, takefocus=True)
        self.book.grid(row=5, sticky="nsew")
        self.book.enable_traversal()
        self.pages = []
        for title in _TABS:
            frame = ttk.Frame(self.book, padding=5)
            self.book.add(frame, text=title)
            content = tk.Text(frame, wrap="word", width=52, height=8, state="disabled", takefocus=True)
            scrollbar = ttk.Scrollbar(frame, orient="vertical", command=content.yview, takefocus=False)
            content.configure(yscrollcommand=scrollbar.set)
            scrollbar.pack(side="right", fill="y")
            content.pack(side="left", fill="both", expand=True)
            content.bind("<Tab>", lambda event: self._focus_next(event, False))
            content.bind("<Shift-Tab>", lambda event: self._focus_next(event, True))
            content.bind("<ISO_Left_Tab>", lambda event: self._focus_next(event, True))
            content.bind("<Control-a>", self._select_all)
            self.pages.append(content)
        self._fill()
        for var in self.fields.values():
            var.trace_add("write", self._edited)
        win.bind("<Configure>", self._resize, add="+")
        win.deiconify()
        win.update_idletasks()
        win.grab_set()
        self.first.focus_set()

    @staticmethod
    def _focus_next(event, backward):
        target = event.widget.tk_focusPrev() if backward else event.widget.tk_focusNext()
        if target is not None:
            target.focus_set()
        return "break"

    @staticmethod
    def _select_all(event):
        event.widget.tag_add("sel", "1.0", "end-1c")
        return "break"

    def _resize(self, event):
        if event.widget is self.window:
            for label in (self.scope, self.status_label):
                label.configure(wraplength=max(280, event.width - 34))

    def _choose(self, key, picker, title):
        if self.cycle.busy:
            return
        if picker == "folder":
            path = self.dialogs.askdirectory(parent=self.window, title=title, mustexist=True)
        else:
            types = (("JSON files", "*.json"),) if picker == "json" else (("Text files", "*.txt"), ("All files", "*"))
            path = self.dialogs.askopenfilename(parent=self.window, title=title, filetypes=types)
        if path:
            self.fields[key].set(path)

    def _fill(self, value=None):
        texts = value.tabs if value is not None else (_EMPTY,) * len(_TABS)
        for page, text in zip(self.pages, texts):
            page.configure(state="normal")
            page.delete("1.0", "end")
            page.insert("1.0", text)
            page.configure(state="disabled")
            page.yview_moveto(0)

    def _edited(self, *_):
        had_view = self.cycle.view is not None
        self.cycle.edit()
        if had_view:
            self._fill()
        if not self.cycle.busy:
            self.status.set("Inputs changed. Review the exact new selection to see evidence.")

    def _lock(self, busy):
        for control in self.controls:
            control.state(("disabled" if busy else "!disabled",))

    def start(self, _event=None):
        if self.cycle.busy:
            return "break"
        self._fill()
        try:
            action = self.cycle.begin({key: value.get() for key, value in self.fields.items()})
        except ValueError as exc:
            self.status.set(str(exc))
            return "break"
        self._lock(True)
        self.status.set("Checking the selected saved files. Nothing is being written.")
        try:
            Thread(target=_worker, args=(action, self.events), daemon=True, name="RelayMap saved diagnostic").start()
        except RuntimeError:
            self._show_completion(_Failure("Could not start the local read. No evidence is shown."))
            return "break"
        self.poll = self.window.after(55, self._poll)
        return "break"

    def _poll(self):
        self.poll = None
        try:
            output = self.events.get_nowait()
        except Empty:
            self.poll = self.window.after(55, self._poll)
            return
        self._show_completion(output)

    def _show_completion(self, output):
        view, message = self.cycle.finish(output)
        self._lock(False)
        if message is None:
            return
        self._fill(view)
        self.status.set(message)
        if view is not None:
            self.book.select(0)
            self.pages[0].focus_set()
        else:
            self.run_button.focus_set()

    def _destroyed(self, event):
        if event.widget is self.window:
            if self.poll is not None:
                self.window.after_cancel(self.poll)
                self.poll = None
            if getattr(self.owner, "_relaymap_diagnostic_panel", None) is self:
                del self.owner._relaymap_diagnostic_panel

    def close(self, _event=None):
        if self.cycle.busy:
            self.status.set("The local read is still running. Close after it finishes.")
            return "break"
        self.window.destroy()
        try:
            if self.previous_grab is not None and self.previous_grab.winfo_exists():
                self.previous_grab.grab_set()
            if self.previous_focus is not None and self.previous_focus.winfo_exists():
                self.previous_focus.focus_set()
        except self.tk.TclError:
            pass
        return "break"


def open_reachability_diagnostic(parent):
    """Open or reuse a local saved diagnostic without starting any read."""
    import tkinter as tk
    from tkinter import filedialog, ttk

    owner = parent.winfo_toplevel()
    current = getattr(owner, "_relaymap_diagnostic_panel", None)
    if current is not None and current.window.winfo_exists():
        current.window.lift()
        if not current.cycle.busy:
            (current.pages[0] if current.cycle.view is not None else current.first).focus_set()
        return current.window
    current = _DiagnosticPanel(owner, tk, ttk, filedialog)
    owner._relaymap_diagnostic_panel = current
    return current.window
