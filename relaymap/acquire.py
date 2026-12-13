"""One collection transaction. No network operation occurs during re-interpretation."""

import hashlib
import re
import time
from dataclasses import replace
from datetime import UTC, datetime

from . import (
    forwarding_tables,
    ios_cdp,
    ios_health,
    ios_ip,
    route_limits,
    seed_history,
    tree_scopes,
    xr_tables,
)
from .catalog import command_for, parse
from .inventory import PAGING, classify, version_command
from .scopes import name_of, withheld
from .transport import TransportError
from .vendor_api import Reply, receipt


def timestamp():
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def elapsed(since):
    # A common duration clock for the device and Dashboard callers. On Windows,
    # CPython 3.12 may use 15.625 ms ticks for the ordinary monotonic clock.
    return (time.perf_counter_ns() - since) // 1_000_000


def status(results):
    ok = sum(r["status"] == "ok" for r in results)
    return "complete" if ok == len(results) else "partial" if ok else "failed"


def setup_error(platform, body):
    # A silent prompt return on Cisco only means no rejection was seen.
    if platform in {"cisco_ios", "cisco_nxos"} and not body.strip():
        return None
    if platform == "arista_eos" and body.strip() == b"Pagination disabled.":
        return None
    if platform == "juniper_junos" and re.fullmatch(rb"Screen length set to +0", body.strip()):
        return None
    return "unconfirmed_paging_setup"


def interpret(device, platform, key, body, decision=None, guard=None):
    """Return the effective platform and native NTC rows or an explicit gap."""
    try:
        if key == "version" and (device.platform == "auto" or device.confirm_platform):
            choice = classify(body,device.candidates)
            if decision is not None:
                decision.update(choice)
            if choice["error"]:
                raise ValueError(choice["error"])
            detected = choice["matched_profile"]
            if device.platform == "auto":
                platform = detected
            elif detected != device.platform:
                return platform, [], "platform_mismatch"
        rows = parse(platform, key, body)
        if device.route_limits:
            route_limits.after_read(platform,key,rows,device.route_limits)
        if key=="version" and guard is not None:
            reason=seed_history.version_error(platform,body,rows,guard)
            if reason:
                return platform, [], reason
        check_layout=device.require_vlan_layout or tree_scopes.selections(device.datasets)
        if key=="vlans" and check_layout:
            tree_scopes.validate_list(body,rows)
        if platform=="cisco_nxos" and key=="switchports" and check_layout:
            tree_scopes.validate_nexus_ports(body,rows)
    except ValueError as exc:
        code = str(exc)
        return platform, [], code if re.fullmatch("[a-z_]{1,60}", code) else "parse_error"
    return platform, rows, None


def selected(platform, key):
    if platform == "auto":
        return version_command() if key == "version" else None
    return command_for(platform,key)


def _gap(platform, key, code):
    return {"dataset": key, "command": selected(platform, key), "status": "skipped", "error": code,
            "sha256": None, "rows": [], "captured": None, "elapsed_ms": None,
            "delivery": "not_sent", "phase": "skipped", "api": None, "http_status": None}


def _blank(mode):
    return {"mode": mode, "attempted": False, "authenticated": False, "stage": "skipped",
            "error": None, "login_ms": None, "setup": None}


def uncollected(device, mode, reason):
    return {**device.record(), "declared_platform": device.platform, "depth": None,
            "started": None, "finished": None, "elapsed_ms": None, "status": "failed",
            "session": {**_blank(mode), "error": reason},
            "results": [_gap(device.platform, key, reason) for key in device.datasets]}


def _steps(device,session,audit,results):
    if not device.branches:
        yield from device.datasets
        return
    yield "version"
    # The caller has now stored and interpreted exactly one response.
    if len(results)!=1 or results[0]["status"]!="ok" or audit.get("effective") not in device.candidates:
        return
    chosen=audit["effective"]
    if session is not None:
        session.bind_profile(chosen)
    yield from device.active_datasets(chosen)[1:]


def _commands(device, source, session, limit, stop, audit, save, progress, results, guard, observe):
    """Return timed responses from exactly one session or explicit file source."""
    if session is None:
        audit["stage"] = "offline"
        if guard is not None or device.branches or device.route_limits or tree_scopes.selections(device.datasets) or any(name_of(k) for k in device.datasets):
            if source.mode!="files":
                raise ValueError("conditional commands require individual response files")
            for key in _steps(device,session,audit,results):
                if stop.is_set():
                    raise InterruptedError
                reason=withheld(device.platform,key,results,device.route_limits)
                if reason:
                    yield key,reason,"not_sent","dependency",None,None
                    continue
                start=time.perf_counter_ns()
                # Do not read a file that was excluded by an earlier dependency.
                one=replace(device,datasets=(key,),platform=audit.get("effective",device.platform),branches=())
                observe("reading",key)
                ((returned,value),)=source.collect(one,limit,stop)
                if returned!=key:
                    raise ValueError("source departed from plan")
                if stop.is_set():
                    raise InterruptedError
                yield key,value,"offline","file",elapsed(start),None
            return
        observe("reading",device.datasets[0])
        start = time.perf_counter_ns()
        for key, value in source.collect(device, limit, stop):
            if stop.is_set():
                raise InterruptedError
            yield key, value, "offline", "file", elapsed(start), None
            if len(results)<len(device.datasets):
                observe("reading",device.datasets[len(results)])
            start = time.perf_counter_ns()
        return

    if device.transport == "ssh":
        progress("opening")
        observe("opening")
    start = time.perf_counter_ns()
    current = None
    try:
        with session:
            if device.transport == "ssh":
                audit["login_ms"] = elapsed(start)
            if device.disable_paging:
                if stop.is_set():
                    raise InterruptedError
                progress("setup_pending")
                observe("setup_pending","disable_paging")
                start = time.perf_counter_ns()
                command = PAGING[device.platform]
                setup = audit["setup"] = {"command": command, "sha256": None}
                try:
                    output = session.run(command)
                finally:
                    setup.update(elapsed_ms=elapsed(start), delivery=session.sent)
                save("paging", output, "bin")
                setup["sha256"] = digest(output)
                problem = setup_error(device.platform, output)
                if problem:
                    raise TransportError(problem)
                observe("setup_complete","disable_paging",session.sent)
            for key in _steps(device,session,audit,results):
                if stop.is_set():
                    progress("stopped")
                    raise InterruptedError
                reason=withheld(device.platform,key,results,device.route_limits)
                if reason:
                    yield key,reason,"not_sent","dependency",None,None
                    continue
                progress("command_pending")
                observe("command_pending",key)
                current, start = key, time.perf_counter_ns()
                command = selected(audit.get("effective", device.platform), key)
                if command is None:
                    raise ValueError("platform unresolved before command")
                reply = session.run(command if device.transport == "ssh" else key)
                yield (key, reply, session.sent, "response", elapsed(start),
                       getattr(session, "http_status", None))
                current = None
            audit["stage"] = "finished"
    except TransportError as exc:
        audit["error"] = exc.code
        audit["stage"] = "paging" if audit["setup"] and current is None else session.stage
        if audit["login_ms"] is None and device.transport == "ssh":
            audit["login_ms"] = elapsed(start)
        if current is not None:
            yield (current, exc.code, session.sent, session.stage, elapsed(start),
                   getattr(session, "http_status", None))
    finally:
        audit.update(attempted=session.attempted, authenticated=session.authenticated)


def acquire(device, source, depth, limit, stop, save, checkpoint=None, store_rows=None, *, guard=None,
            board=None,index=None):
    """A setup failure never becomes evidence that a dataset command was sent."""
    if stop.is_set():
        raise InterruptedError
    offline = source.mode in {"files", "toolkit"}
    mode = source.mode if offline else device.transport
    if depth is None:
        return uncollected(device, mode, "not_observed")
    audit = _blank(mode)
    record = {**device.record(), "declared_platform": device.platform,
              "started": timestamp(), "depth": depth, "session": audit}
    start = time.perf_counter_ns()
    platform = device.platform
    results = []
    skip = None
    session = None

    def observe(stage,key=None,delivery=None):
        if board is not None:
            slot=len(results)+1 if key and not stage.startswith("setup_") else None
            board.phase_at(index,stage,slot,key,delivery)

    def progress(phase):
        """A checkpoint proves a completed prefix, never receipt of the next command."""
        if checkpoint is None:
            return
        pending = device.active_datasets(platform)[len(results):]
        if not pending:
            return
        observed = {k: v for k, v in audit.items() if k != "effective"}
        observed.update(stage="interrupted", error="interrupted")
        if session is not None:
            observed.update(attempted=session.attempted, authenticated=session.authenticated)
            if phase == "opening":
                observed.update(attempted=None, authenticated=None)
            if phase == "setup_pending":
                observed["setup"] = {"command": PAGING[device.platform], "delivery": "uncertain",
                                     "elapsed_ms": None, "sha256": None}
            if phase == "command_pending" and device.transport != "ssh" and not results:
                observed.update(attempted=None, authenticated=None)
        remainder = [_gap(platform, key, "interrupted") for key in pending]
        if phase == "command_pending":
            remainder[0].update(delivery="uncertain", phase="interrupted")
        partial = [*results, *remainder]
        checkpoint({**record, "session": observed, "results": partial, "status": status(partial),
                    "platform": platform, "finished": timestamp(), "elapsed_ms": elapsed(start)})

    try:
        session = None if offline else source.session(device, limit)
    except TransportError as exc:
        audit.update(error=exc.code, stage="initialize")
        skip = exc.code
    if not skip:
        stream = _commands(device, source, session, limit, stop, audit, save, progress, results, guard,observe)
        try:
            for key, response, delivery, phase, ms, http_status in stream:
                active=device.active_datasets(platform)
                if len(results) >= len(active) or key != active[len(results)]:
                    raise ValueError("source departed from plan")
                command = selected(platform, key)
                if isinstance(response,(Reply,bytes)):
                    observe("processing",key,delivery)
                captured = None if phase=="dependency" else timestamp()
                meta = sha = None
                rows = []
                decision = {}
                # These measurements belong to RelayMap. The existing exchange
                # duration ends when a response or offline read is available.
                processing_start=time.perf_counter_ns()
                envelope_bytes=0
                if isinstance(response, Reply):
                    envelope_bytes=len(response.envelope)
                    save(key, response.envelope, "json")
                    meta = receipt(mode, key, response)
                    response = response.body
                if isinstance(response, bytes):
                    if len(response) > limit:
                        raise ValueError("source exceeded byte limit")
                    save(key, response, "bin")
                    sha = digest(response)
                    parser_start=time.perf_counter_ns()
                    platform, rows, error = interpret(device, platform, key, response,decision,guard)
                    parser_end=time.perf_counter_ns()
                    audit["effective"] = platform
                    if device.branches:
                        record["datasets"]=list(device.active_datasets(platform))
                    if error == "command_rejected":
                        phase = "rejected"
                    elif error:
                        phase = "parse"
                    else:
                        phase = "parsed"
                else:
                    error = response
                state = "failed" if error else "ok"
                if delivery == "not_sent":
                    state = "skipped"
                results.append({"dataset": key, "command": command, "status": state, "error": error,
                                "sha256": sha, "captured": captured, "elapsed_ms": ms, "delivery": delivery,
                                "phase": phase, "api": meta, "http_status": http_status, "rows": rows})
                if decision:
                    results[-1]["identification"]=decision
                if state == "ok" and platform == ios_health.PROFILE and key in ios_health.COMMANDS:
                    results[-1]["health_context"] = ios_health.annotations(key, response.decode("utf-8"), rows)
                if state == "ok" and ios_cdp.covered(platform, key):
                    results[-1]["cdp_context"] = ios_cdp.context(response, rows, platform=platform)
                if state=="ok" and platform==ios_ip.PROFILE and key==ios_ip.IP:
                    results[-1]["ipv4_context"]=ios_ip.context(response)
                if sha is not None and forwarding_tables.has(platform,key):
                    results[-1]["forwarding_proof"]=forwarding_tables.proof(platform,key,response,state=="ok")
                if state == "ok" and xr_tables.is_route(platform, key):
                    results[-1]["backup_rows"] = xr_tables.backups(response)
                if (not offline and device.transport=="ssh" and delivery=="sent"
                        and getattr(session,"last_read",None) is not None):
                    results[-1]["ssh_read"]=session.last_read
                paging_start=time.perf_counter_ns()
                if store_rows is not None:
                    store_rows(platform, results[-1])
                    del rows
                if sha is not None:
                    results[-1]["processing"]={
                        "body_bytes":len(response),"envelope_bytes":envelope_bytes,
                        "capture_us":(parser_start-processing_start)//1000,
                        "parse_us":(parser_end-parser_start)//1000,
                        "table_us":(time.perf_counter_ns()-paging_start)//1000 if store_rows is not None else None,
                    }
                if board is not None:
                    board.step(index,platform,len(record["datasets"]),results[-1])
                if key == "version" and (guard is not None or device.platform == "auto" or device.confirm_platform) and error:
                    skip = "identification_failed"
                    if audit["error"] is None:
                        audit.update(error=error, stage="identification")
                    break
                if offline:
                    progress("file")
        finally:
            stream.close()
    audit.pop("effective", None)
    active=device.active_datasets(platform)
    if len(results) < len(active):
        skip = skip or ("session_aborted" if results else audit["error"])
        if not skip:
            raise ValueError("source did not account for entire plan")
        if not results and audit["error"]:
            if audit["setup"]:
                observe("setup_failed","disable_paging",audit["setup"].get("delivery"))
            else:
                observe("session_issue")
        results.extend(_gap(platform, key, skip) for key in active[len(results):])
    record.update(platform=platform, finished=timestamp(), elapsed_ms=elapsed(start),
                  status=status(results), results=results)
    observe("closing")
    return record
