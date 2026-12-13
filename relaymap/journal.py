"""Verify device journals against inventory, wire captures and parser output."""

import json
import re
from datetime import datetime

from . import (
    BRANCHED,
    CDP_ADDRESS,
    SSH_READS,
    TIMED,
    forwarding_tables,
    ios_cdp,
    ios_health,
    ios_ip,
    seed_history,
    ssh_response,
    tree_scopes,
    xr_tables,
)
from .acquire import digest, interpret, selected, setup_error, status
from .inventory import API_PROFILES, PAGING, read_file
from .refresh import carried
from .scopes import withheld
from .transport import TransportError
from .vendor_api import Reply, decode, receipt

OFFLINE = {"files", "toolkit"}
LIVE = {"ssh", *API_PROFILES}
STAGES = {"initialize", "known_hosts", "socket", "connect", "negotiation", "host_key",
          "authentication", "shell", "prompt", "paging", "dispatch", "request", "response",
          "tls", "envelope", "identification", "skipped", "finished", "offline", "interrupted"}
DELIVERY = {"not_sent", "sent", "uncertain", "offline"}


def require(test, message="invalid session journal"):
    if not test:
        raise ValueError(message)


def _time(value):
    return isinstance(value, str) and datetime.fromisoformat(value).utcoffset() is not None


def _duration(ms):
    return type(ms) is int and ms >= 0


def _error(value):
    return isinstance(value, str) and value != "ok" and re.fullmatch("[a-z_]{1,60}", value)


def _body(raw, name, expected, limit):
    body = read_file(raw / name, limit)
    require(digest(body) == expected, "response digest mismatch")
    return body


def _session(audit, device, offline, original, raw, i, limit):
    require(set(audit) == {"mode", "attempted", "authenticated", "stage", "error", "login_ms", "setup"})
    require(audit["mode"] == (original if offline else device.transport))
    require(audit["stage"] in STAGES)
    if audit["stage"] == "interrupted" and audit["attempted"] is None:
        require(not offline and audit["authenticated"] is None and audit["setup"] is None)
    else:
        require(type(audit["attempted"]) is bool and type(audit["authenticated"]) is bool)
    require(not audit["authenticated"] or audit["attempted"])
    require(audit["error"] is None or _error(audit["error"]))
    require(audit["login_ms"] is None or _duration(audit["login_ms"]))
    if offline or audit["stage"] == "skipped":
        require(not audit["attempted"] and not audit["authenticated"] and audit["setup"] is None
                and audit["login_ms"] is None)
    else:
        require(audit["stage"] != "offline")
    setup = audit["setup"]
    if setup is not None:
        require(device.disable_paging and audit["authenticated"] and set(setup) == {
            "command", "sha256", "elapsed_ms", "delivery"})
        require(setup["command"] == PAGING[device.platform]
                and setup["delivery"] in DELIVERY - {"offline"})
        if setup["elapsed_ms"] is None:
            require(setup["sha256"] is None and setup["delivery"] == "uncertain"
                    and audit["stage"] == "interrupted")
            return
        require(_duration(setup["elapsed_ms"]))
        if setup["sha256"] is not None:
            body = _body(raw, f"{i}-paging.bin", setup["sha256"], limit)
            problem = setup_error(device.platform, body)
            require(setup["delivery"] == "sent")
            if problem:
                require(audit["error"] == problem and audit["stage"] == "paging")
            else:
                require(audit["stage"] != "paging")
        else:
            require(audit["stage"] == "paging" and _error(audit["error"]))


def _envelope(raw, i, limit, device, row, text):
    meta = row["api"]
    require(isinstance(meta, dict) and set(meta) == {"request_id", "request_sha256", "response_sha256"})
    key = row["dataset"]
    packet = _body(raw, f"{i}-{key}.json", meta["response_sha256"], limit)
    req_id = meta["request_id"]
    try:
        reply = Reply(decode(device.transport, key, req_id, packet), packet, req_id)
        require(reply.body == text and receipt(device.transport, key, reply) == meta,
                "API text or request mismatch")
    except TransportError:
        raise ValueError("invalid API response evidence") from None
    return len(packet)


def reconstruct(raw, i, device, plan, record):
    """Reparse from the declared profile. Never trust a saved auto-detection result."""
    original = plan.get("original_source", plan["source"])
    offline = original in OFFLINE
    audit = record["session"]
    limit = plan["max_bytes"]
    _session(audit, device, offline, original, raw, i, limit)
    spec = device.record()
    guard=seed_history.entries(plan).get(device.name)
    if device.branches:
        spec["datasets"]=list(device.active_datasets(record["platform"]))
    require(set(record) == set(spec) | {"declared_platform", "started", "finished", "depth",
                                        "session", "elapsed_ms", "status", "results"}
            and record["declared_platform"] == spec["platform"]
            and all(record[k] == v for k, v in spec.items() if k != "platform")
            and [r["dataset"] for r in record["results"]] == spec["datasets"],
            "journal does not match plan")
    if record["depth"] is None:
        require(audit["stage"] == "skipped" and audit["error"] in {"interrupted", "not_observed"})
        require(all(record[k] is None for k in ("started", "finished", "elapsed_ms")))
        if audit["error"] == "interrupted":
            require(plan["source"] == "recovery")
    else:
        require(type(record["depth"]) is int and 0 <= record["depth"] < len(plan["inventory"]))
        require((device.seed or guard is not None) == (record["depth"] == 0) and _duration(record["elapsed_ms"])
                and _time(record["started"]) and _time(record["finished"]) and audit["stage"] != "skipped")
    partial = audit["stage"] == "interrupted"
    measured = plan["schema"]==3 and plan["versions"]["relaymap"] in TIMED
    inherited = str(i) in carried(plan)
    stream=not offline and device.transport=="ssh" and plan["versions"]["relaymap"] in SSH_READS
    policy=ssh_response.load(plan["settings"]["ssh_response"]) if stream else None
    processing_us=0
    if partial:
        require(plan["schema"] >= 3 and plan["source"] == "recovery" and audit["error"] == "interrupted")
        require(record["results"][-1]["phase"] in {"interrupted", "skipped"})
    effective = device.platform
    gap = audit["error"] if audit["stage"] == "skipped" else None
    for pos,row in enumerate(record["results"]):
        key = row["dataset"]
        fields={"dataset", "command", "status", "error", "captured", "sha256",
                "delivery", "phase", "api", "http_status", "elapsed_ms"}
        if measured and row["sha256"] is not None and (not inherited or "processing" in row):
            fields.add("processing")
        if row["status"] == "ok" and effective == ios_health.PROFILE and key in ios_health.COMMANDS:
            fields.add("health_context")
        if row["status"]=="ok" and effective==ios_ip.PROFILE and key==ios_ip.IP:
            fields.add("ipv4_context")
        cdp = row["status"] == "ok" and ios_cdp.covered(effective, key)
        if cdp and plan["versions"]["relaymap"] in CDP_ADDRESS and (not inherited or "cdp_context" in row):
            fields.add("cdp_context")
        if row["sha256"] is not None and forwarding_tables.has(effective,key):
            fields.add("forwarding_proof")
        if row["status"] == "ok" and xr_tables.is_route(effective, key):
            fields.add("backup_rows")
        if stream and ("ssh_read" in row or not inherited and
                       (row["sha256"] is not None or row["error"]=="ssh_idle_timeout" and row["delivery"]=="sent")):
            fields.add("ssh_read")
        if (key=="version" and row["sha256"] is not None and (device.platform=="auto" or device.confirm_platform)
                and plan["versions"]["relaymap"] in BRANCHED and (not inherited or "identification" in row)):
            fields.add("identification")
        require(set(row)==fields)
        require(row["command"] == selected(effective, key), "command does not match catalog")
        how, phase = row["delivery"], row["phase"]
        if "ssh_read" in row:
            require(stream and how=="sent" and phase not in {"skipped","dependency","interrupted"})
        require(how in DELIVERY and phase in STAGES | {"parsed", "rejected", "parse", "file","dependency"})
        reason=withheld(effective,key,record["results"][:pos],device.route_limits)
        if phase=="dependency":
            require(not gap and reason and row["error"]==reason and how=="not_sent"
                    and row["status"]=="skipped" and row["captured"] is None and row["elapsed_ms"] is None
                    and row["http_status"] is None and row["api"] is None and row["sha256"] is None,
                    "invalid VLAN selection decision" if tree_scopes.tag(key) else "invalid routing scope decision")
            row["rows"]=[]
            continue
        if reason and phase!="skipped":
            if tree_scopes.tag(key):
                raise ValueError("spanning tree request lacks an observed active VLAN")
            raise ValueError("routing request lacks observed scope")
        api = not offline and device.transport in API_PROFILES
        if row["http_status"] is not None:
            require(api and type(row["http_status"]) is int and 100 <= row["http_status"] < 1000)
        if phase == "interrupted":
            require(partial and not offline and not gap and how == "uncertain" and row["error"] == "interrupted")
            require(row["captured"] is None and row["elapsed_ms"] is None and row["http_status"] is None
                    and row["sha256"] is None and row["api"] is None and row["status"] == "skipped")
            require(api or (audit["attempted"] and audit["authenticated"]))
            if device.disable_paging:
                require(audit["setup"] and audit["setup"]["sha256"])
            row["rows"] = []
            gap = "interrupted"
            continue
        if phase == "skipped":
            require(how == "not_sent" and row["captured"] is None and row["elapsed_ms"] is None
                    and row["http_status"] is None and row["error"] == (gap or audit["error"]))
            require(row["sha256"] is None and row["api"] is None)
        else:
            require(not gap and _time(row["captured"]) and _duration(row["elapsed_ms"]))
            require(offline == (how == "offline"))
            if not offline:
                require(not device.disable_paging or (audit["setup"] and audit["setup"]["sha256"]
                                                       and audit["stage"] != "paging"))
                if how in {"sent", "uncertain"}:
                    require(audit["attempted"] and (api or audit["authenticated"]))
        if row["sha256"] is not None:
            body = _body(raw, f"{i}-{key}.bin", row["sha256"], limit)
            require(how in {"sent", "offline"})
            if api:
                require(row["http_status"] == 200 and audit["authenticated"])
                envelope_size=_envelope(raw, i, limit, device, row, body)
            else:
                require(row["api"] is None)
                envelope_size=0
            if "processing" in row:
                detail=row["processing"]
                require(isinstance(detail,dict) and set(detail)=={
                    "body_bytes","envelope_bytes","capture_us","parse_us","table_us"}
                    and all(_duration(value) for value in detail.values())
                    and detail["body_bytes"]==len(body) and detail["envelope_bytes"]==envelope_size,
                    "invalid processing evidence")
                processing_us+=sum(detail[name] for name in ("capture_us","parse_us","table_us"))
            decision={}
            effective, rows, error = interpret(device, effective, key, body,decision,guard=guard)
            if cdp and not error:
                if "cdp_context" in row:
                    require(json.dumps(row["cdp_context"], sort_keys=True) ==
                            json.dumps(ios_cdp.context(body, rows, platform=effective), sort_keys=True),
                            "CDP management evidence differs from the response")
                else:
                    rows = ios_cdp.legacy(body, rows, platform=effective)
            if "health_context" in row:
                require(not error and json.dumps(row["health_context"], sort_keys=True) ==
                        json.dumps(ios_health.annotations(key, body.decode("utf-8"), rows), sort_keys=True),
                        "IOS health evidence differs from the response")
            if "ipv4_context" in row:
                require(not error and row["ipv4_context"]==ios_ip.context(body),
                        "interface context differs from the response")
            if "forwarding_proof" in row:
                expected=forwarding_tables.proof(effective,key,body,not error)
                require(json.dumps(row["forwarding_proof"],sort_keys=True)==json.dumps(expected,sort_keys=True),
                        "forwarding proof differs from the response")
            if "backup_rows" in row:
                require(not error and isinstance(row["backup_rows"], list)
                        and all(type(n) is int for n in row["backup_rows"])
                        and row["backup_rows"] == xr_tables.backups(body), "XR backup positions differ from the response")
            if "identification" in row:
                require(json.dumps(decision,sort_keys=True)==json.dumps(row["identification"],sort_keys=True)
                        and effective==record["platform"],
                        "branch decision does not match version evidence")
            expected_phase = "rejected" if error == "command_rejected" else "parse" if error else "parsed"
            require(row["error"] == error and row["status"] == ("failed" if error else "ok")
                    and phase == expected_phase, "parse status changed")
        else:
            rows = []
            require(row["api"] is None and _error(row["error"])
                    and row["status"] == ("skipped" if how == "not_sent" else "failed")
                    and phase not in {"parsed", "parse", "rejected"}, "missing command evidence")
            if phase != "skipped" and not offline:
                require(audit["error"] == row["error"] and phase == audit["stage"])
                gap = "session_aborted"
            if phase == "skipped":
                gap = row["error"]
        if "ssh_read" in row:
            ssh_response.validate(row,policy,retained=inherited,
                                  body_bytes=len(body) if row["sha256"] is not None else None,limit=limit)
        if (key == "version" and phase != "skipped" and row["error"]
                and (guard is not None or device.platform == "auto" or device.confirm_platform)):
            gap = "identification_failed"
        row["rows"] = rows
    if measured and record["depth"] is not None and any("processing" in r for r in record["results"]):
        measured_us = processing_us + sum((r["elapsed_ms"] or 0)*1000 for r in record["results"])
        # The enclosing device duration is rounded down to whole milliseconds.
        require(measured_us//1000<=record["elapsed_ms"], "command times exceed device time")
    require(effective == record["platform"] and status(record["results"]) == record["status"],
            "device status mismatch")
    return record
