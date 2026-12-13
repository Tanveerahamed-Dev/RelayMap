"""Verified, local discovery history. Never use the catalog to initiate collection."""

import hashlib
import ipaddress
import json
import re
import stat
from collections import Counter, defaultdict
from datetime import UTC, datetime
from functools import lru_cache
from importlib.resources import files

from .accounts import assignment
from .connections import connections
from .engine import Files, digest, encode, run, verify, write
from .facts import identity
from .inventory import inventory, read_file, read_json
from .legacy_report import _hash
from .refresh import prior_origin
from .storage import create_local_folder, local_folder

MAX_RUNS = 128
MAX_DEVICES = 65536
MAX_TABLES = 350000
MAX_HISTORY = 96 << 20
MAX_REPORT = 2 * MAX_HISTORY
CURRENT = "current"


class CapacityError(ValueError):
    """The history cannot be safely completed. No truncated catalog may be sealed."""


def _utc(value):
    moment = datetime.fromisoformat(value)
    if moment.utcoffset() is None:
        raise ValueError("timestamp requires a UTC offset")
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


def _candidate(folder):
    return any(
        (folder / name).exists(follow_symlinks=False)
        for name in ("snapshot.sha256", "plan.json", "preparing.json", "snapshot.json")
    )


def _directory(path):
    info = path.lstat()
    return (
        stat.S_ISDIR(info.st_mode)
        and not getattr(info, "st_file_attributes", 0)
        & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _issue(folder, reason):
    return {"folder": folder, "reason": reason}


def candidates(root):
    """Only explicit local roots, their children and recognized before/after lab pairs."""
    root = local_folder(root)
    if _candidate(root):
        return [(".", root)], []
    found = []
    issues = []
    for n, path in enumerate(root.iterdir()):
        if n >= 16384:
            raise CapacityError(
                "too many directory entries, select a smaller history root"
            )
        try:
            if not _directory(path):
                continue
            safe = local_folder(path)
            if _candidate(safe):
                found.append((path.name, safe))
            elif (safe / "workspace.json").exists(follow_symlinks=False):
                for period in ("before", "after"):
                    nested = safe / period
                    if (
                        nested.exists(follow_symlinks=False)
                        and _directory(nested)
                        and _candidate(local_folder(nested))
                    ):
                        found.append((path.name + "/" + period, nested))
        except (OSError, ValueError):
            issues.append(_issue(path.name, "unreadable_directory"))
        if len(found) > MAX_RUNS:
            raise CapacityError(
                "more than 128 candidate snapshots, select a smaller root"
            )
    found.sort(key=lambda row: (row[0].casefold(), row[0]))
    issues.sort(key=lambda r: r["folder"])
    return found, issues


def _family(snapshot):
    source = snapshot.get("original_source", snapshot["source"])
    return "live" if source in ("ssh", "network") else source


def _binding(family, d):
    if d.get("transport") == "apic":
        return [family, d["apic_origin"], d["name"]]
    if d.get("transport") == "catalyst":
        return [family, d["catalyst_origin"], d["name"]]
    if d.get("transport")=="manager":
        return [family,d["manager_origin"],d["name"],d["manager_identity"]]
    if d.get("transport") == "meraki":
        return [family, d["organizationId"], d["networkId"], d["name"]]
    return [
        family,
        d["name"],
        d["host"],
        d["port"],
        d.get("transport", "ssh"),
        d.get("declared_platform", d["platform"]),
    ]


def _normalized_digest(rows):
    """Digest a multiset of parsed rows. Preserve duplicates and nested value order."""
    values = [hashlib.sha256(encode(row)).digest() for row in rows]
    record = hashlib.sha256()
    for value in sorted(values):
        record.update(value)
    return record.hexdigest()


def _table(t):
    backups = set(t.get("backup_rows", ()))
    values = t["rows"]
    if backups:
        values = ((n in backups, row) for n, row in enumerate(t["rows"], 1))
    if "health_context" in t:
        from .ios_health import contextual_rows
        values = contextual_rows(t)
    if "ipv4_context" in t:
        from .ios_ip import annotated
        values = annotated(t)
    if "cdp_context" in t:
        from .ios_cdp import history_rows
        values = history_rows(t)
    if "starred" in t.get("forwarding_proof",{}):
        from .forwarding import marked_records
        values = marked_records(t)
    return {
        **({"backup_rows":len(backups)} if "backup_rows" in t else {}),
        **({"digest_kind": t["digest_kind"]} if "digest_kind" in t else {}),
        "name": t["dataset"],
        "status": t["status"],
        "error": t.get("error"),
        "captured": t.get("captured"),
        "count": len(t["rows"]) if t["status"] == "ok" else None,
        "response_sha256": t["sha256"],
        "rows_sha256": _normalized_digest(values) if t["status"] == "ok" else None,
    }


def _device(snapshot, index, device, session):
    method = device.get("transport", "ssh")
    controller = method in ("meraki","manager","catalyst","apic")
    asset = identity(device)
    family = _family(snapshot)
    binding=_binding(family,device)
    job=snapshot.get("site_job")
    if job:
        binding.append(job)
    marker = digest(encode(binding))
    origin = prior_origin(snapshot, index)
    basis = (
        "retained"
        if origin
        else "recovery"
        if snapshot["source"] == "recovery"
        else CURRENT
    )
    tables = [_table(t) for t in device["results"]]
    result = device["status"]
    if session["outcome"] == "not_observed" or session["error"] == "not_observed":
        result = "not_observed"
    if basis != CURRENT:
        result = basis
    availability = None
    if controller:
        table = next(
            (
                t
                for t in device["results"]
                if t["dataset"] == "availability" and t["status"] == "ok"
            ),
            None,
        )
        availability = (
            table["rows"][0].get("status") if table and table["rows"] else None
        )
    group, auth = assignment(device)
    times = [t["captured"] for t in tables if t["captured"] and t["response_sha256"]]
    return {
        "slot": marker,
        **({"site":job["site"],"assignment":job["sha256"],
            "declared":device["declared_platform"]} if job else {}),
        "device": device["name"],
        "host": device["host"],
        "port": device["port"],
        "transport": method,
        "platform": device["platform"],
        "account": None if controller else group,
        "auth_method": None if controller else auth,
        "network": device.get("networkId"),
        "organization": device.get("organizationId"),
        "reported_names": asset["reported_names"],
        "serials": asset["serials"],
        "models": asset["models"],
        "software": asset["software"],
        "basis": basis,
        "origin": origin["id"] if origin else snapshot["id"],
        "origin_sha256": origin["sha256"] if origin else None,
        "status": result,
        "source_status": device["status"],
        "outcome": session["outcome"],
        "reason": session.get("error"),
        "availability": availability,
        "attempted": session["attempted"] if basis == CURRENT else None,
        "authenticated": session["authenticated"] if basis == CURRENT else None,
        "started": device.get("started"),
        "finished": device.get("finished"),
        "last_response": max(times, key=_utc) if times else None,
        "parsed": sum(t["status"] == "ok" for t in tables),
        "requested": len(tables),
        "tables": tables,
        "record_sha256": digest(encode(device)),
    }


def summarize(snapshot, folder):
    """Use only a snapshot rebuilt from its evidence. No raw replies or connection settings."""
    summary = connections(snapshot)
    devices = [
        _device(snapshot, i, d, session)
        for i, (d, session) in enumerate(
            zip(snapshot["devices"], summary["devices"], strict=True)
        )
    ]
    if len({d["slot"] for d in devices}) != len(devices):
        raise ValueError("duplicate endpoint within one snapshot")
    current = [d for d in devices if d["basis"] == CURRENT]
    ctrl = snapshot.get("controller", {})
    if "manager" in snapshot:
        metadata=snapshot["manager"]
        calls=metadata["receipts"] if _family(snapshot)=="manager_https" else []
        ctrl={"requests":calls,"halt":metadata["halt"],"issues":metadata["withheld"]}
    if "apic" in snapshot:
        from .apic_model import origin as apic_origin
        metadata = snapshot["apic"]
        calls = metadata["receipts"] if _family(snapshot) == "apic_https" else []
        ctrl = {"requests": calls, "halt": metadata["halt"], "issues": metadata["review"]}
    if "catalyst" in snapshot:
        metadata = snapshot["catalyst"]
        calls = metadata["receipts"] if _family(snapshot) == "catalyst_https" else []
        ctrl = {"requests": calls, "halt": metadata["halt"], "issues": range(metadata["review"])}
    parent = snapshot.get("refresh")
    return {
        "folder": folder,
        **({"site_job":snapshot["site_job"]} if "site_job" in snapshot else {}),
        **({"managed_by":"sdwan_manager"} if "manager" in snapshot else {}),
        **({"managed_by": "catalyst_center"} if "catalyst" in snapshot else {}),
        **({"managed_by": "apic", "apic_origin": list(apic_origin(snapshot)[1:])} if "apic" in snapshot else {}),
        "id": snapshot["id"],
        "sha256": digest(encode(snapshot)),
        "started": snapshot["started"],
        "finished": snapshot["finished"],
        "sort_time": _utc(snapshot["finished"]),
        "source": snapshot["source"],
        "family": _family(snapshot),
        "schema": snapshot["schema"],
        "inventory_sha256": digest(
            encode(snapshot.get("inventory", snapshot.get("scope")))
        ),
        "parent": None
        if not parent
        else {
            "id": parent["parent_id"],
            "sha256": parent["parent_sha256"],
            "finished": parent["parent_finished"],
            "origins": parent["origins"],
            "state": "outside_history",
        },
        "continued_from": snapshot.get("continuation", {}).get("parent_id"),
        "scope": snapshot.get("scope"),
        "listed": len(devices),
        "current": len(current),
        "earlier": len(devices) - len(current),
        "attempted": 0 if snapshot["source"] == "recovery" else summary["attempted"],
        "authenticated": 0
        if snapshot["source"] == "recovery"
        else summary["authenticated"],
        "links": len(snapshot["links"]),
        "parsed": sum(d["parsed"] for d in current),
        "requested": sum(d["requested"] for d in current),
        "complete": sum(d["status"] == "complete" for d in current),
        "gaps": sum(d["requested"] - d["parsed"] for d in current),
        "incomplete": summary["incomplete"] or bool(len(devices) - len(current)),
        "controller_issues": len(ctrl.get("issues", [])),
        "controller_stop": ctrl.get("halt"),
        "requests": len(ctrl.get("requests", [])),
        "states": dict(Counter(d["status"] for d in devices)),
        "devices": devices,
    }


def _parent_matches(entry, parent):
    ref = entry["parent"]
    if not (
        ref["sha256"] == parent["sha256"]
        and entry.get("site_job")==parent.get("site_job")
        and ref["finished"] == parent["finished"]
        and entry["inventory_sha256"] == parent["inventory_sha256"]
        and entry["family"] == parent["family"]
        and parent["source"] != "recovery"
        and len(entry["devices"]) == len(parent["devices"])
    ):
        return False
    for index, expected in ref["origins"].items():
        old = parent["devices"][int(index)]
        new = entry["devices"][int(index)]
        if (
            old["record_sha256"] != new["record_sha256"]
            or old["origin"] != expected["id"]
            or new["origin"] != expected["id"]
        ):
            return False
        if expected["sha256"] != (old.get("origin_sha256") or parent["sha256"]):
            return False
    return True


def _lineage(items, excluded, issues):
    # Exclusion propagates to descendants. A missing parent is reported as
    # unknown and never promoted to a successful parent comparison.
    visiting = set()
    verified = {}

    def valid(key):
        if key in excluded or key in visiting:
            return False
        if key in verified:
            return verified[key]
        item = items[key]
        parent = item["parent"]
        visiting.add(key)
        approved = True
        if parent:
            ref = parent["id"]
            if ref in excluded:
                approved = False
            elif ref in items:
                approved = valid(ref) and _parent_matches(item, items[ref])
                if approved:
                    parent["state"] = "matched"
            else:
                issues.append(_issue(item["folder"], "parent_outside_history"))
        visiting.remove(key)
        if not approved:
            issues.append(_issue(item["folder"], "parent_conflict"))
        verified[key] = approved
        return approved

    return [row for key, row in items.items() if valid(key)]


def _bindings(runs):
    """One series per exact inventory binding. These are not physical chassis IDs."""
    observations = defaultdict(list)
    address = defaultdict(set)
    labels = defaultdict(set)
    seen_serials = defaultdict(set)
    for i, entry in enumerate(runs):
        for row in entry["devices"]:
            slot = row["slot"]
            observations[slot].append((i, row))
            family = entry["family"]
            if row["host"]:
                address[family, row["host"]].add(slot)
            if row["transport"] not in ("meraki","manager","catalyst","apic"):
                labels[family, row["device"].casefold()].add(slot)
            for serial in row["serials"]:
                seen_serials[family, serial].add(slot)
    flags = defaultdict(set)
    for groups, warning in (
        (address, "shared_address"),
        (labels, "reused_label"),
        (seen_serials, "shared_serial"),
    ):
        for series in groups.values():
            if len(series) > 1:
                for slot in series:
                    flags[slot].add(warning)
    rows = []
    for slot, items in observations.items():
        serials = {tuple(sorted(r["serials"])) for _, r in items if r["serials"]}
        if len(serials) > 1:
            flags[slot].add("serial_changed")
        if any(not r["serials"] and r["last_response"] for _, r in items):
            flags[slot].add("serial_unconfirmed")
        if len({r["platform"] for _, r in items if r["platform"] != "auto"}) > 1:
            flags[slot].add("platform_changed")
        if len({(r["account"], r["auth_method"]) for _, r in items}) > 1:
            flags[slot].add("account_changed")
        current = [(i, r) for i, r in items if r["basis"] == CURRENT]
        # Use the actual transaction timestamp. The timestamp of a later
        # report carrying the same data cannot advance the observation.
        received = [r["last_response"] for _, r in items if r["last_response"]]
        accepted = [
            r["started"]
            for _, r in current
            if r["authenticated"] is True and r["started"]
        ]
        rows.append(
            {
                "slot": slot,
                "first": items[0][0],
                "last": items[-1][0],
                "listed_runs": len(items),
                "processed_runs": sum(bool(r["last_response"]) for _, r in current),
                "last_response": max(received, key=_utc, default=None),
                "last_accepted_run": max(accepted, key=_utc, default=None),
                "flags": sorted(flags[slot]),
            }
        )
    return rows


def scan(root, *, stop=None, progress=None):
    paths, issues = candidates(root)
    if not paths:
        raise ValueError("choose a folder containing snapshots or change lab folders")
    items = {}
    duplicates = set()
    device_count = table_count = projected = 0
    for i, (name, path) in enumerate(paths):
        if stop and stop.is_set():
            raise InterruptedError
        try:
            if not (path / "snapshot.sha256").exists(follow_symlinks=False):
                issues.append(_issue(name, "unsealed"))
                continue
            snapshot = verify(path)
            device_count += len(snapshot["devices"])
            table_count += sum(len(d["results"]) for d in snapshot["devices"])
            if device_count > MAX_DEVICES or table_count > MAX_TABLES:
                raise CapacityError(
                    "history exceeds device or table limit, select a smaller folder"
                )
            entry = summarize(snapshot, name)
            projected += len(encode(entry))
            if projected > MAX_HISTORY:
                raise CapacityError(
                    "history exceeds size limit, select a smaller folder"
                )
            del snapshot
            key = entry["id"]
            if key in items:
                if key in duplicates or entry["sha256"] != items[key]["sha256"]:
                    if key not in duplicates:
                        issues.append(_issue(items[key]["folder"], "id_conflict"))
                    duplicates.add(key)
                    issues.append(_issue(name, "id_conflict"))
                else:
                    issues.append(_issue(name, "duplicate_copy"))
                continue
            items[key] = entry
        except CapacityError:
            raise
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            IndexError,
            OverflowError,
            RecursionError,
        ):
            issues.append(_issue(name, "verification_failed"))
        finally:
            if progress:
                progress(i + 1, len(paths))
    accepted = _lineage(items, duplicates, issues)
    accepted.sort(key=lambda item: (item["sort_time"], item["id"]))
    times = Counter(item["sort_time"] for item in accepted)
    for row in accepted:
        row["tied_time"] = times[row["sort_time"]] > 1
    bindings = _bindings(accepted)
    return {
        "format": 1,
        "candidates": len(paths),
        "runs": accepted,
        "issues": issues,
        "endpoints": len(bindings),
        "bindings": bindings,
    }


def _bounded(data):
    if len(data) > MAX_HISTORY:
        raise CapacityError("history exceeds the size limit, split the source folder")
    return data


@lru_cache
def _asset(name):
    return (files("relaymap") / "ui" / name).read_text(encoding="utf-8")


def render(model):
    """One self-contained report. Local relative labels never become URLs or commands."""
    style = _asset("history.css")
    script = _asset("history.js")
    if any("site_job" in row or row.get("managed_by") for row in model["runs"]):
        # Keep plain histories byte-compatible. Show the identity boundary in
        # every device label, in search and on the individual evidence card.
        updates={
            "r=>r.entry.device,r=>deviceButton":"r=>r.entry.site?r.entry.site+' / '+r.entry.device:r.entry.device,r=>deviceButton",
            "t=>t.device.device,t=>deviceButton":"t=>t.device.site?t.device.site+' / '+t.device.device:t.device.device,t=>deviceButton",
            "[d.host,human(d.platform)]":"[d.site,d.host,human(d.platform)]",
            "[d.device,d.host,d.platform,human(d.platform)":"[d.site,d.device,d.host,d.platform,human(d.platform)",
            "['Reported names',d.reported_names]":(
                "...(d.site?[['Site',d.site],['Job SHA-256',code(d.assignment)]]:[]),['Reported names',d.reported_names]"),
            "const names=new Map([":(
                "const names=new Map([['manager_export','Manager export'],['manager_files','Manager files'],"
                "['manager_https','Manager HTTPS'],['cisco_sdwan_manager','Cisco SD-WAN Manager'],"
                "['mikrotik_routeros','MikroTik RouterOS'],"),
            "...(dashboard(d)?[['Organization'":(
                "...(d.transport==='manager'?[['System IP',d.host],['Source','SD-WAN Manager']]:dashboard(d)?[['Organization'"),
            "...(!dashboard(d)?[['Latest accepted":"...(!dashboard(d)&&d.transport!=='manager'?[['Latest accepted",
            "...(r.scope?[['Organization'":(
                "...(r.managed_by?[['Collector',human(r.family)],['Controller requests',number(r.requests)],"
                "['Controller issues',number(r.controller_issues)]]:r.scope?[['Organization'"),
        }
        for old,new in updates.items():
            if script.count(old)!=1:
                raise RuntimeError("unexpected history template")
            script=script.replace(old,new)
    if any(row.get("managed_by") in ("catalyst_center","apic") for row in model["runs"]):
        updates = {
            "const names=new Map([": (
                "const names=new Map([['catalyst_files','Catalyst Center files'],"
                "['catalyst_https','Catalyst Center HTTPS'],['cisco_catalyst_center','Cisco Catalyst Center'],"),
            "...(d.transport==='manager'?": (
                "...(d.transport==='catalyst'?[['Controller',r.scope.controller],['Source','Catalyst Center']]:"
                "d.transport==='manager'?"),
            "!dashboard(d)&&d.transport!=='manager'": "!dashboard(d)&&!['catalyst','manager'].includes(d.transport)",
            "[dashboard(d)?'Projection SHA-256':'Response SHA-256',code(t.response_sha256)]": (
                "[dashboard(d)||t.digest_kind==='projection'?'Projection SHA-256':'Response SHA-256',code(t.response_sha256)]"),
        }
        for old,new in updates.items():
            if script.count(old) != 1:
                raise RuntimeError("unexpected controller history template")
            script = script.replace(old,new)
    if any(row.get("managed_by") == "apic" for row in model["runs"]):
        updates = {
            "const names=new Map([": (
                "const names=new Map([['apic_files','APIC files'],['apic_export','APIC export'],"
                "['apic_https','APIC HTTPS'],['cisco_apic','Cisco APIC'],"),
            "...(d.transport==='catalyst'?": (
                "...(d.transport==='apic'?[['Source','Cisco APIC'],['Controller',r.scope?.controller||'Unspecified export'],"
                "['Management',d.host]]:d.transport==='catalyst'?"),
            "!['catalyst','manager'].includes(d.transport)": "!['catalyst','manager','apic'].includes(d.transport)",
        }
        for old, new in updates.items():
            if script.count(old) != 1:
                raise RuntimeError("unexpected APIC history template")
            script = script.replace(old, new)
    markup = _asset("history.html")
    data = json.dumps(
        model, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    data = data.replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026")
    policy = (
        "default-src 'none'; base-uri 'none'; form-action 'none'; "
        f"script-src 'sha256-{_hash(script)}'; style-src 'sha256-{_hash(style)}'"
    )
    page = (
        "<!doctype html>\n<html lang='en'><head><meta charset='utf-8'>"
        f'<meta http-equiv="Content-Security-Policy" content="{policy}">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>Discovery history · RelayMap</title><style>{style}</style></head><body>{markup}"
        f'<script type="application/json" id="history">{data}</script><script>{script}</script></body></html>\n'
    )
    encoded = page.encode()
    if len(encoded) > MAX_REPORT:
        raise CapacityError("history report exceeds the size limit")
    return encoded


def _save(model, out):
    payload = _bounded(encode(model))
    html = render(model)
    write(out / "history.json", payload)
    write(out / "report.html", html)
    if read_file(out / "report.html", MAX_REPORT) != html:
        raise ValueError("history report write verification failed")
    pending = out / "history.pending"
    write(pending, (digest(payload) + "\n").encode("ascii"))
    pending.rename(out / "history.sha256")
    return model


def build(root, out, *, stop=None, progress=None):
    model = scan(root, stop=stop, progress=progress)
    if stop and stop.is_set():
        raise InterruptedError
    create_local_folder(out)
    return _save(model, out)


def _require(ok):
    if not ok:
        raise ValueError("invalid local history structure")


def _structure(model):
    """Recalculate structural invariants independent of the optional source replay."""
    _require(
        isinstance(model, dict)
        and set(model)
        == {"format", "candidates", "runs", "issues", "endpoints", "bindings"}
        and type(model["format"]) is int
        and model["format"] == 1
        and type(model["candidates"]) is int
        and 1 <= model["candidates"] <= MAX_RUNS
        and isinstance(model["runs"], list)
        and len(model["runs"]) <= model["candidates"]
        and isinstance(model["issues"], list)
        and isinstance(model["bindings"], list)
    )
    for issue in model["issues"]:
        _require(
            isinstance(issue, dict)
            and set(issue) == {"folder", "reason"}
            and isinstance(issue["folder"], str)
            and issue["reason"]
            in {
                "unreadable_directory",
                "unsealed",
                "verification_failed",
                "id_conflict",
                "duplicate_copy",
                "parent_conflict",
                "parent_outside_history",
            }
        )
    runs = model["runs"]
    observed = {}
    seen_paths = set()
    last = None
    total = table_count = 0
    times = Counter(r["sort_time"] for r in runs)
    for r in runs:
        _require(
            isinstance(r["folder"], str)
            and r["folder"] not in seen_paths
            and r["id"] not in observed
            and re.fullmatch("[0-9a-f]{32}", r["id"])
            and re.fullmatch("[0-9a-f]{64}", r["sha256"])
            and isinstance(r["devices"], list)
            and r["sort_time"] == _utc(r["finished"])
            and r["tied_time"] is (times[r["sort_time"]] > 1)
            and r["family"]
            in ("live", "files", "toolkit", "meraki_files", "meraki_https",
                "manager_export","manager_files","manager_https","catalyst_files","catalyst_https",
                "apic_files","apic_https","apic_export")
            and (r["source"]=="recovery" or _family(r)==r["family"])
        )
        order = (r["sort_time"], r["id"])
        _require(last is None or last < order)
        last = order
        observed[r["id"]] = r
        seen_paths.add(r["folder"])
        if r["family"] in ("apic_files", "apic_https", "apic_export"):
            from . import apic_contract
            _require(r.get("managed_by") == "apic" and r.get("site_job") is None)
            if r["family"] == "apic_export":
                _require(r["scope"] is None and isinstance(r["apic_origin"], list) and len(r["apic_origin"]) == 1
                         and re.fullmatch("[0-9a-f]{64}|[0-9a-f]{32}", r["apic_origin"][0]))
            else:
                scope = apic_contract.parse_scope(r["scope"])
                _require(r["apic_origin"] == [scope.controller,scope.port])
        else:
            _require(r.get("managed_by") != "apic" and "apic_origin" not in r)
        devices = r["devices"]
        total += len(devices)
        _require(
            total <= MAX_DEVICES
            and len({d["slot"] for d in devices}) == len(devices) == r["listed"]
        )
        current = [d for d in devices if d["basis"] == CURRENT]
        _require(
            len(current) == r["current"]
            and len(devices) - len(current) == r["earlier"]
            and r["parsed"] == sum(d["parsed"] for d in current)
            and r["requested"] == sum(d["requested"] for d in current)
            and r["gaps"] == r["requested"] - r["parsed"]
            and r["states"] == dict(Counter(d["status"] for d in devices))
        )
        for d in devices:
            job=r.get("site_job")
            if r.get("managed_by") == "apic":
                _require(d["transport"] == "apic" and d["platform"]=="cisco_apic"
                         and d["slot"] == digest(encode([r["family"], r["apic_origin"], d["device"]])))
            if r["family"] in ("catalyst_files", "catalyst_https"):
                scope = r["scope"]
                _require(r.get("managed_by") == "catalyst_center" and job is None
                         and d["transport"] == "catalyst"
                         and d["slot"] == digest(encode([r["family"], [scope["controller"], scope["port"]], d["device"]])))
            if job is not None:
                from .site_jobs import label
                _require(d["site"]==label(job["site"]) and d["assignment"]==job["sha256"]
                         and re.fullmatch("[0-9a-f]{64}",d["assignment"])
                         and d["slot"]==digest(encode([r["family"],d["device"],d["host"],d["port"],
                                                       d["transport"],d["declared"],job])))
            else:
                _require(not {"site","assignment","declared"}.intersection(d))
            _require(
                d["basis"] in ("retained", "current", "recovery")
                and d["status"]
                in (
                    "retained",
                    "recovery",
                    "not_observed",
                    "failed",
                    "partial",
                    "complete",
                )
                and re.fullmatch("[0-9a-f]{64}", d["slot"])
                and re.fullmatch("[0-9a-f]{64}", d["record_sha256"])
                and all(
                    isinstance(d[k], list) and all(isinstance(v, str) for v in d[k])
                    for k in ("reported_names", "models", "serials", "software")
                )
            )
            tabs = d["tables"]
            table_count += len(tabs)
            _require(
                table_count <= MAX_TABLES
                and isinstance(tabs, list)
                and len(tabs) == d["requested"]
                and d["parsed"] == sum(t["status"] == "ok" for t in tabs)
            )
            for t in tabs:
                _require(
                    isinstance(t["name"], str)
                    and t["status"] in ("failed", "skipped", "ok")
                )
                if t["status"] == "ok":
                    _require(
                        type(t["count"]) is int
                        and t["count"] >= 0
                        and re.fullmatch("[0-9a-f]{64}", t["rows_sha256"])
                    )
                else:
                    _require(t["count"] is None and t["rows_sha256"] is None)
    for r in runs:
        if r["parent"]:
            parent = observed.get(r["parent"]["id"])
            if parent is None:
                _require(r["parent"]["state"] == "outside_history")
            else:
                _require(
                    r["parent"]["state"] == "matched" and _parent_matches(r, parent)
                )
    _require(
        len(model["bindings"]) == model["endpoints"]
        and encode(_bindings(runs)) == encode(model["bindings"])
    )


def verify_history(folder, *, expected=None, source=None, stop=None, progress=None):
    """Check the local report and optionally reconstruct it from all original run folders."""
    root = local_folder(folder)
    data = read_file(root / "history.json", MAX_HISTORY)
    identity = read_file(root / "history.sha256", 128).decode("ascii").strip()
    if (
        not re.fullmatch("[a-f0-9]{64}", identity)
        or digest(data) != identity
        or expected is not None
        and expected != identity
    ):
        raise ValueError("history digest mismatch")
    model = read_json(root / "history.json", MAX_HISTORY)
    try:
        _structure(model)
        _require(encode(model) == data)
    except (
        KeyError,
        TypeError,
        AttributeError,
        IndexError,
        OverflowError,
        RecursionError,
    ):
        raise ValueError("invalid local history structure") from None
    if (
        source is not None
        and encode(scan(source, stop=stop, progress=progress)) != data
    ):
        raise ValueError("history differs from the supplied snapshot folder")
    if render(model) != read_file(root / "report.html", MAX_REPORT):
        raise ValueError("history report differs from its records")
    return model


def result(model, out):
    return {
        "verified": len(model["runs"]),
        "candidates": model["candidates"],
        "endpoints": model["endpoints"],
        "issues": model["issues"],
        "sha256": digest(encode(model)),
        "report": str((out / "report.html").resolve()),
        "incomplete": bool(model["issues"]),
        "partial_or_mixed_runs": sum(item["incomplete"] for item in model["runs"]),
    }


def resolve_source(root, entry):
    """Revisit only an enumerated local child. The catalog cannot supply a new path."""
    paths, _ = candidates(root)
    source = next((path for label, path in paths if label == entry["folder"]), None)
    if source is None:
        raise ValueError("history source is no longer present")
    snap = verify(source, expected=entry["sha256"])
    if (
        snap["id"] != entry["id"]
        or _family(snap) != entry["family"]
        or _utc(snap["finished"]) != entry["sort_time"]
    ):
        raise ValueError("snapshot identity has changed")
    return source, snap


def compare_sources(root, before, after, out):
    from .workspace import _save as save_workspace

    if before["id"] == after["id"]:
        raise ValueError("select two distinct verified snapshots")
    if before["family"] != after["family"]:
        raise ValueError("select two snapshots of the same input family")
    if before["sort_time"] >= after["sort_time"]:
        raise ValueError("select an earlier baseline and a later snapshot")
    _, first = resolve_source(root, before)
    _, second = resolve_source(root, after)
    create_local_folder(out)
    return save_workspace(out, second, first, None)


def _trace_origin(entry):
    if entry.get("managed_by") == "apic":
        return {"apic_origin": entry["apic_origin"]}
    if entry.get("managed_by") != "catalyst_center":
        return {}
    scope = entry["scope"]
    return {"catalyst_origin": [scope["controller"], scope["port"]]}


def trace(model, query):
    """Return distinct matching series. A missing inventory row is not a lost session."""
    value = query.strip().casefold()
    if not value:
        raise ValueError("supply an exact device label, reported name, IP or serial")
    values = {value}
    try:
        values.add(str(ipaddress.ip_address(value)))
    except ValueError:
        # A label or serial need not be an address.
        values = {value}
    found = set()
    for run_ in model["runs"]:
        for row in run_["devices"]:
            if any(
                x and x.casefold() in values
                for x in (
                    row["device"],
                    row["host"],
                    *row["serials"],
                    *row["reported_names"],
                )
            ):
                found.add(row["slot"])
    if len(found) > 256:
        raise ValueError("too many matching records, use a smaller history")
    tracks = {
        item["slot"]: {
            **item,
            "family": model["runs"][item["first"]]["family"],
            **_trace_origin(model["runs"][item["first"]]),
            **({"site_job":model["runs"][item["first"]]["site_job"]}
                if "site_job" in model["runs"][item["first"]] else {}),
            "observations": [],
        }
        for item in model["bindings"]
        if item["slot"] in found
    }
    for run_ in model["runs"]:
        indexed = {row["slot"]: row for row in run_["devices"]}
        origin = _trace_origin(run_).get("catalyst_origin")
        for key, track in tracks.items():
            if track["family"] != run_["family"] or track.get("site_job")!=run_.get("site_job"):
                continue
            if track.get("catalyst_origin") != origin or track.get("apic_origin") != run_.get("apic_origin"):
                continue
            row = indexed.get(key)
            summary = (
                {
                    k: row[k]
                    for k in (
                        "device",
                        "host",
                        "platform",
                        "status",
                        "basis",
                        "origin",
                        "last_response",
                        "outcome",
                        "parsed",
                        "requested",
                        "availability",
                        "record_sha256",
                    )
                }
                if row
                else {"status": "outside_inventory"}
            )
            track["observations"].append(
                {"run": run_["id"], "finished": run_["finished"], **summary}
            )
    return {
        "matches": len(tracks),
        "series": list(tracks.values()),
        "issues": model["issues"],
    }


def demo(out, *, stop=None, progress=None):
    """Five offline runs. One omits a seed observation, leaving the non-seeds ineligible."""
    from .workspace import lab_assets

    create_local_folder(out)
    root = out / "snapshots"
    root.mkdir()
    with lab_assets() as assets:
        devices = inventory(read_json(assets / "inventory.json"))

        class OmitSeed(Files):
            def collect(self, device, limit, stop):
                for name, payload in super().collect(device, limit, stop):
                    yield name, "missing_capture" if name == "lldp" else payload

        for n, (label, source) in enumerate(
            (
                ("01-baseline", Files(assets / "before")),
                ("02-selective", Files(assets / "after")),
                ("03-follow-up", Files(assets / "after")),
                ("04-missing-seed-report", OmitSeed(assets / "after")),
                ("05-restored", Files(assets / "before")),
            ),
            1,
        ):
            if stop and stop.is_set():
                raise InterruptedError
            opts = (
                {"refresh": root / "01-baseline", "selected": ("core-01", "border-01")}
                if n == 2
                else {}
            )
            run(devices, source, root / label, stop=stop, **opts)
            if progress:
                progress(n, 10)
    model = scan(
        root,
        stop=stop,
        progress=(lambda n, total: progress(n + 5, 10)) if progress else None,
    )
    return _save(model, out)
