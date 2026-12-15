"""Offline review of indexed device evidence. No socket or request transport."""

import ipaddress
import re
from collections import Counter, defaultdict
from dataclasses import dataclass

from . import (
    archive_cisco,
    archive_events,
    archive_links,
    archive_tables,
    ios_cdp,
    ios_gateway,
    ios_health,
    ios_ip,
    recorded_bgp,
    recorded_cef,
    recorded_ios,
    recorded_multicast,
    recorded_outcomes,
    recorded_stp,
    recorded_tree,
    recorded_vrf,
)
from .archive_match import OFFLINE, filtered_reference, identify
from .archive_reader import (
    MAX_EVENTS,
    Source,
    encoded,
    ensure,
    log_key,
    read_file,
    sha,
    text,
)
from .catalog import parse
from .inventory import PAGING

_STATUSES = frozenset(
    (
        "ok",
        "error",
        "found",
        "notInIncludeList",
        "inExcludeList",
        "deviceAlreadyInQueue",
    )
)
_KNOWN_LOG_ERRORS = frozenset(
    (
        "session_identity_conflict",
        "malformed_session",
        "ambiguous_command_identity",
        "malformed_command_name",
        "invalid or ambiguous archive JSON",
        "invalid transcript encoding",
        "invalid JSON Lines record",
        "invalid or incomplete gzip member",
    )
)


def _label(value):
    # Never copy a server message, prompt, username, endpoint path or log string.
    if isinstance(value, str) and re.fullmatch(
        r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,126}", value
    ):
        return value
    return None


def _identity(device):
    serial = device.get("sn")
    serial = serial if isinstance(serial, dict) else {}

    def tag(name):
        value = serial.get(name)
        return sha(encoded(value)) if text(value) else None

    return tag("sn"), tag("snHw")


def _ip(value):
    if isinstance(value, str) and "%" not in value:
        try:
            address = ipaddress.ip_address(value)
            if not address.is_multicast and not address.is_unspecified:
                return str(address)
        except ValueError:
            pass
    return None


def _status(record):
    value = record.get("status")
    return value if isinstance(value, str) and value in _STATUSES else "other"


def _link(archive, device, owners, targets):
    token = device.get("vTaskId")
    task = archive.tasks.get(token) if text(token) else None
    path = log_key(device.get("logFile"), archive.key)
    ip = device.get("ip")
    if device.get("vCollectId") != archive.identity or not task:
        return "foreign_task"
    if owners[token] != 1:
        return "shared_task"
    if (
        task.get("logFile") != device.get("logFile")
        or task.get("ip") != ip
        or _status(task) != _status(device)
        or task.get("isLoggedIn") != device.get("isLoggedIn")
    ):
        return "task_conflict"
    if _status(task) != "ok" or device.get("isLoggedIn") is not True:
        return "task_unconfirmed"
    if not path or path not in archive.logs:
        return "log_missing"
    if targets[path] != 1:
        return "shared_log"
    if device.get("connType") == "api":
        return "api_record"
    if device.get("connType") not in ("ssh", "telnet"):
        return "unknown_transport"
    if not _ip(ip):
        return "invalid_address"
    return None


def _commands(archive, device, item, stop):
    path = log_key(device.get("logFile"), archive.key)
    format_name = archive_events.kind(path, item["transport"])
    item["format"] = format_name
    item["log_member"] = archive.inner.files[path].index
    if format_name == "unknown":
        item["state"] = "unknown_log"
        return []
    try:
        digest, data = archive.log(path)
        item["log_sha256"] = digest
        item["decoded_sha256"] = sha(data)
        captures = archive_events.events(
            data, format_name, device, item["family"], item["profile"], stop
        )
    except ValueError as exc:
        if str(exc) not in _KNOWN_LOG_ERRORS:
            raise
        item["state"] = "invalid_log"
        item["log_error"] = str(exc)
        return []
    if not captures:
        item["state"] = "no_sessions"
    elif item["profile"] is None:
        item["state"] = "unknown_family"
    else:
        item["state"] = "tracked"
    return captures


def _parsed(profile, event):
    try:
        if event.match == archive_cisco.FORM:
            ensure(profile == ios_health.PROFILE, "unsupported_dataset")
            return archive_cisco.parse(event.dataset, event.body), None
        rows = parse(profile, event.dataset, event.body)
        if event.match in (recorded_ios.ALIAS, recorded_ios.SOURCE):
            rows = recorded_ios.resolve(
                profile, event.dataset, event.match, event.body, rows
            )
        # Parsing and capture framing are separate. Never interpret embedded text
        # in a rejected record as another attempt.
    except ValueError as exc:
        code = str(exc)
        if code == "unrecognized_output":
            code = ios_gateway.diagnostic(profile, event.dataset, event.body) or code
        return None, code if re.fullmatch(r"[a-z_]{1,60}", code) else "parse_error"
    return rows, None


def annotations(profile, capture, rows, *, cef=False):
    if cef:
        return "cef_context", recorded_cef.annotations(capture.body, rows)
    if capture.match == archive_cisco.FORM:
        return archive_cisco.annotations(capture.dataset, capture.body, rows)
    if not rows and capture.dataset == "snooping" and profile == ios_health.PROFILE:
        ensure(recorded_outcomes.zero_bindings(capture.body), "unconfirmed_empty")
        return "empty_summary", {"state": "explicit_zero", "bindings": 0}
    if profile == ios_health.PROFILE and capture.dataset in ios_health.COMMANDS:
        return "health_context", ios_health.annotations(
            capture.dataset, capture.body.decode("utf-8"), rows
        )
    if ios_cdp.covered(profile, capture.dataset):
        return "cdp_context", ios_cdp.context(capture.body, rows, platform=profile)
    if profile == ios_ip.PROFILE and capture.dataset == ios_ip.IP:
        return "ipv4_context", ios_ip.context(capture.body)
    return None, None


def _timings(values):
    if not values:
        return None
    ordered = sorted(values)
    return {
        "observed": len(ordered),
        "sum_ms": sum(ordered),
        "max_ms": ordered[-1],
        "median_ms": ordered[(len(ordered) - 1) // 2],
    }


def _process(item, captures, tables, indexes, handler, stop):
    results = []
    tally = Counter()
    reasons = Counter()
    timings = []
    gaps = Counter()
    unbound = defaultdict(Counter)
    evidence = defaultdict(Counter)
    positions = defaultdict(list)
    public = {}
    # This list is local to one attributed log. Only earlier, accepted tables
    # can establish VRF membership. Two candidates are already ambiguous.
    prior = []
    prior_routes = []
    previous_peers = None
    tree_tables = {}
    for i, capture in enumerate(captures, 1):
        if stop and i % 8 == 1:
            stop()
        peers, previous_peers = previous_peers, None
        tally[capture.match] += 1
        if capture.error == "reported_error":
            tally["reported_errors"] += 1
        if capture.elapsed is not None:
            timings.append(capture.elapsed)
        if not capture.dataset:
            gaps[capture.signal] += 1
            if capture.match == "filtered":
                base, slots = filtered_reference(item["family"], capture.name)
            else:
                base, slots = capture.name, capture.positions
            if slots:
                # Only public text can enter a report. The hash identifies the
                # entire recorded request, even when the display is a base.
                group = (slots, capture.match, sha(capture.name.encode("utf-8")))
                public[group] = base
                unbound[group]["events"] += 1
                unbound[group]["errors"] += int(capture.error == "reported_error")
                evidence[group][capture.signal] += 1
                if len(positions[group]) < 3:
                    positions[group].append(capture.line)
            continue
        status = capture.error
        scoped = capture.match == "scoped_recording"
        record = {
            "event": i,
            "first": capture.line,
            "last": capture.last,
            "dataset": capture.dataset,
            "match": capture.match,
            "matrix": list(capture.positions),
            "request": None if scoped else capture.name,
            "command_sha256": sha(capture.name.encode("utf-8")),
            "source_sha256": capture.digest,
            "frame": capture.frame,
            "rows": 0,
            "end_ms": capture.elapsed,
        }
        rows = None
        if not status:
            ensure(capture.body is not None, "no verified response body")
            record["body_sha256"] = sha(capture.body)
            record["body_bytes"] = len(capture.body)
            # Never turn a residual terminal return into a valid row boundary
            # by successively replacing several line-ending patterns.
            if b"\r\r\r\n" in capture.body:
                status = "unsupported_control"
            elif scoped:
                scope = recorded_vrf.identify(item["family"], capture.name)
                ensure(
                    scope and scope.dataset == capture.dataset, "invalid recorded scope"
                )
                rows, record["scope"], status = recorded_vrf.validate(
                    item["profile"], scope, capture.body, tuple(prior)
                )
            else:
                rows, status = _parsed(item["profile"], capture)
                if status:
                    if (
                        capture.dataset == "cef_detail"
                        and capture.match == "recorded"
                        and recorded_cef.identify(item["family"], capture.name)
                    ):
                        fallback, receipt = recorded_cef.qualified(
                            item["profile"],
                            capture.body,
                            status,
                            i,
                            tuple(prior_routes),
                        )
                        if receipt:
                            record["route_check"] = receipt
                    else:
                        fallback = recorded_outcomes.recover(
                            item["profile"], capture, status
                        )
                    if fallback is not None:
                        record["archive_recovery"] = status
                        rows, status = fallback, None
                if not status and capture.dataset == recorded_multicast.INTERFACES:
                    try:
                        record["peer_check"] = recorded_multicast.confirm_interfaces(
                            capture.body, rows, i, peers
                        )
                    except ValueError as exc:
                        rows = None
                        reason = str(exc)
                        status = (
                            reason
                            if re.fullmatch(r"pim_[a-z_]{1,55}", reason)
                            else "pim_evidence_mismatch"
                        )
        if (
            not status
            and not rows
            and capture.match != archive_cisco.FORM
            and not (capture.dataset == "snooping" and "archive_recovery" in record)
        ):
            status, rows = "unconfirmed_empty", None
        if status:
            if capture.dataset == "vrfs":
                # An earlier success cannot bridge a newer unverified inventory.
                prior.clear()
            if capture.dataset == "routes" and not scoped:
                prior_routes.clear()
            reasons[status] += 1
        else:
            record["rows"] = len(rows)
            if not rows:
                tally["verified_empty"] += 1
            if item["profile"] == "arista_eos" and capture.dataset == "inventory":
                from .eos_inventory import port_summary

                record["port_counts"] = [
                    {"row": position, "type": group[0], "count": group[1]}
                    for position, row in enumerate(rows, 1)
                    if (group := port_summary(row))
                ]
            record["rows_sha256"] = sha(encoded(rows))
            if capture.dataset == recorded_multicast.PEERS:
                previous_peers = {
                    "event": i,
                    "rows": rows,
                    "rows_sha256": record["rows_sha256"],
                }
            if (
                item["profile"] == ios_health.PROFILE
                and capture.dataset == "routes"
                and not scoped
                and len(prior_routes) < 2
            ):
                prior_routes.append(
                    {"event": i, "rows": rows, "rows_sha256": record["rows_sha256"]}
                )
            if capture.dataset == "vrfs" and len(prior) < 2:
                prior.append(
                    {"event": i, "rows": rows, "rows_sha256": record["rows_sha256"]}
                )
            if scoped:
                # Inventory position can change without changing the meaning
                # of this table. Compare attribution, not log offsets.
                record["context_sha256"] = sha(
                    encoded(
                        {
                            k: record["scope"][k]
                            for k in ("scope_key", "basis", "abbreviation_rows")
                        }
                    )
                )
            feature, details = annotations(
                item["profile"], capture, rows, cef="route_check" in record
            )
            if feature == "empty_summary":
                ensure(
                    not rows and details["state"] == "explicit_zero",
                    "unconfirmed_empty",
                )
                record["empty_summary"] = details
                record["context_sha256"] = sha(encoded(details))
            elif feature:
                ensure(len(details) == len(rows), "archive context mismatch")
                record["context_sha256"] = sha(encoded(details))
                # Preserve multiplicity and which annotation belongs to each
                # row, even if the device changes their display order.
                record["context_multiset_sha256"] = sha(
                    encoded(
                        sorted(
                            sha(encoded((row, detail)))
                            for row, detail in zip(rows, details, strict=True)
                        )
                    )
                )
                label = "address_mode" if feature == "ipv4_context" else "state"
                record["context"] = dict(Counter(v[label] for v in details))
                if capture.dataset == recorded_bgp.DATASET:
                    record["message_totals"] = dict(
                        Counter(v["statistics"] for v in details)
                    )
            record["multiset_sha256"] = sha(
                encoded(sorted(sha(encoded(row)) for row in rows))
            )
            tally["archive_recovered"] += int("archive_recovery" in record)
            tally["parsed"] += 1
            tally["rows"] += len(rows)
            tally[capture.match + "_parsed"] += 1
            # An unscoped projection cannot corroborate a named table.
            overlap = (
                None
                if scoped
                else archive_tables.overlap(
                    tables, indexes, capture.dataset, rows, item["profile"]
                )
            )
            if overlap:
                record["overlap"] = overlap
        record["status"] = status or "parsed"
        if capture.dataset in (recorded_tree.DATASET, recorded_stp.DATASET):
            # Never let a later summary authorize detail, select one of multiple
            # attempts, or change how either individual reply was interpreted.
            if capture.dataset in tree_tables or status:
                tree_tables[capture.dataset] = None
            else:
                tree_tables[capture.dataset] = (record, rows)
        if handler is not None:
            handler(item, record, capture, rows, indexes)
        results.append(record)
    item["events"] = results
    detail = tree_tables.get(recorded_tree.DATASET)
    summary = tree_tables.get(recorded_stp.DATASET)
    if detail and summary:
        item["tree_check"] = {
            "detail_event": detail[0]["event"],
            "detail_sha256": detail[0]["rows_sha256"],
            "summary_event": summary[0]["event"],
            "summary_sha256": summary[0]["rows_sha256"],
            **recorded_tree.compare_summary(detail[1], summary[1]),
        }
    item["counts"] = {
        k: tally[k]
        for k in (
            "exact",
            *OFFLINE,
            "published",
            "filtered",
            "unknown",
            "reported_errors",
            "parsed",
            "rows",
            "verified_empty",
            "archive_recovered",
            "exact_parsed",
            *(k + "_parsed" for k in OFFLINE),
        )
    }
    matched = len(results)
    ensure(
        matched == tally["exact"] + sum(tally[k] for k in OFFLINE)
        and len(captures)
        == matched + tally["unknown"] + tally["published"] + tally["filtered"]
        and len(captures) == matched + sum(gaps.values())
        and matched == tally["parsed"] + sum(reasons.values()),
        "archive classification totals disagree",
    )
    item["counts"]["offline"] = matched - tally["exact"]
    item["counts"]["offline_parsed"] = tally["parsed"] - tally["exact_parsed"]
    item["counts"].update(
        events=len(captures), matched=matched, withheld=matched - tally["parsed"]
    )
    item["timing"] = _timings(timings)
    item["reasons"] = dict(reasons)
    item["gaps"] = dict(gaps)
    item["unbound"] = [
        {
            "matrix": list(k[0]),
            "relation": k[1],
            "gaps": dict(evidence[k]),
            "lines": positions[k],
            "request": public[k],
            "sha256": k[2],
            **v,
        }
        for k, v in sorted(unbound.items())
    ]
    item["counts"]["repeats"] = len(results) - len(
        {(r["dataset"], r["command_sha256"]) for r in results}
    )
    if item["state"] == "tracked" and not matched:
        item["state"] = "no_readers"


@dataclass
class Review:
    data: dict
    # Internal keys are discarded after comparison, never included in the report.
    projections: dict


def _summary(devices):
    counts = Counter()
    reasons = Counter()
    by_state = Counter()
    gaps = Counter()
    for item in devices:
        gaps.update(item["gaps"])
        counts.update(item["counts"])
        reasons.update(item["reasons"])
        by_state[item["state"]] += 1
    return {
        **counts,
        "devices": len(devices),
        "states": dict(by_state),
        "reasons": dict(reasons),
        "gaps": dict(gaps),
        "with_rows": sum(d["counts"]["rows"] > 0 for d in devices),
    }


def _reader_outcomes(devices):
    """Partition matched attempts by the exact family and reader, keeping retries."""
    totals = defaultdict(Counter)
    reasons = defaultdict(Counter)
    for device in devices:
        seen = set()
        for event in device["events"]:
            key = device["family"], event["dataset"]
            stats = totals[key]
            stats["devices"] += int(key not in seen)
            seen.add(key)
            stats["matched"] += 1
            if event["status"] == "parsed":
                stats["rows"] += event["rows"]
                stats["empty" if "empty_summary" in event else "populated"] += 1
                stats["recovered"] += int("archive_recovery" in event)
            else:
                stats["withheld"] += 1
                reasons[key][event["status"]] += 1
    rows = []
    for key, counts in totals.items():
        ensure(
            counts["matched"]
            == counts["populated"] + counts["empty"] + counts["withheld"]
            and counts["withheld"] == sum(reasons[key].values()),
            "archive reader totals disagree",
        )
        ordered = sorted(reasons[key].items(), key=lambda pair: (-pair[1], pair[0]))
        rows.append(
            {
                "family": key[0],
                "dataset": key[1],
                **{
                    k: counts[k]
                    for k in (
                        "devices",
                        "matched",
                        "populated",
                        "empty",
                        "withheld",
                        "rows",
                        "recovered",
                    )
                },
                "reasons": dict(ordered),
                "most_common_hold": ordered[0][0] if ordered else None,
            }
        )
    return sorted(
        rows, key=lambda r: (-r["withheld"], -r["matched"], r["family"], r["dataset"])
    )


def _rank(devices, relation="published"):
    """Rank public references, separately for literal and filtered spellings."""
    groups = {}
    for d in devices:
        for record in d["unbound"]:
            if record["relation"] != relation:
                continue
            key = (d["family"], record["sha256"])
            if key not in groups:
                groups[key] = {
                    "family": d["family"],
                    "matrix": record["matrix"],
                    "request": record["request"],
                    "sha256": record["sha256"],
                    "relation": relation,
                    "gaps": Counter(),
                    "session": relation == "published"
                    and record["request"] == PAGING.get(d["profile"]),
                    "devices": 0,
                    "events": 0,
                    "errors": 0,
                }
            current = groups[key]
            current["gaps"].update(record["gaps"])
            current["devices"] += 1
            current["events"] += record["events"]
            current["errors"] += record["errors"]
    return sorted(
        groups.values(),
        key=lambda v: (-v["devices"], -v["events"], v["family"], v["matrix"]),
    )


def _jobs(archive, owners):
    all_tasks = Counter()
    waiting = Counter()
    missing = 0
    for token, task in archive.tasks.items():
        state = _status(task)
        all_tasks[state] += 1
        if not owners[token]:
            waiting[state] += 1
        if (
            task.get("logFile")
            and log_key(task["logFile"], archive.key) not in archive.logs
        ):
            missing += 1
    return {
        "count": len(archive.tasks),
        "outcomes": dict(all_tasks),
        "without_device": dict(waiting),
        "missing_logs": missing,
    }


def _group(devices, key):
    groups = defaultdict(list)
    for device in devices:
        groups[device.get(key) or "unassigned"].append(device)
    return {k: _summary(items) for k, items in sorted(groups.items())}


def review(
    path,
    *,
    expected=None,
    identify_devices=False,
    retain=False,
    stop=None,
    progress=None,
    handler=None,
):
    source = Source(read_file(path), expected=expected, stop=stop)
    owners = Counter()
    targets = Counter()
    for name in source.devices:
        if stop:
            stop()
        device = source.inner.record(name)
        ensure(isinstance(device, dict), "device JSON must be an object")
        token = device.get("vTaskId")
        if text(token):
            owners[token] += 1
        target = log_key(device.get("logFile"), source.key)
        if target:
            targets[target] += 1
    links = archive_links.Adjacencies(identify_devices, _ip)
    devices = []
    projections = {}
    total = 0
    for index, name in enumerate(source.devices, 1):
        if stop:
            stop()
        device = source.inner.record(name)
        version = device.get("versionDetail")
        family, profile = identify(version)
        family_pair = (
            [version.get(k) for k in ("vendor", "family")]
            if isinstance(version, dict)
            else []
        )
        assigned, hardware = _identity(device)
        task = device.get("vTaskId")
        transport = device.get("connType")
        ip = _ip(device.get("ip"))
        info = device.get("devInfo")
        hostname = _label(info.get("hostname")) if isinstance(info, dict) else None
        item = {
            "id": index,
            "label": f"device-{index:04d}",
            "member": source.inner.files[name].index,
            "record_sha256": sha(source.inner.get(name)),
            "profile": profile,
            "family": family,
            "family_key": sha(encoded(family_pair))
            if family_pair and all(text(f, 64) for f in family_pair)
            else None,
            "identity": assigned,
            "hardware": hardware,
            "address_key": sha(encoded(ip)) if ip else None,
            "label_key": sha(encoded(hostname.casefold())) if hostname else None,
            "format": None,
            "transport": transport
            if transport in ("ssh", "telnet", "api")
            else "other",
            "task_state": _status(source.tasks.get(task, {}))
            if text(task)
            else "other",
            "device_state": _status(device),
            "state": _link(source, device, owners, targets),
        }
        if identify_devices:
            item["label"] = hostname or ip or item["label"]
            item["address"] = ip
        links.add(device, item)
        tables, indexes = archive_tables.measures(device)
        item["tables"] = tables
        if retain:
            projections[index] = indexes
        captures = [] if item["state"] else _commands(source, device, item, stop)
        total += len(captures)
        ensure(total <= MAX_EVENTS, "archive command limit exceeded")
        _process(item, captures, tables, indexes, handler, stop)
        devices.append(item)
        if progress:
            progress(index, len(source.devices))
    result = {
        "source": source.metadata,
        "tasks": _jobs(source, owners),
        "topology": links.resolve(),
        "published": _rank(devices),
        "filtered": _rank(devices, "filtered"),
        "unreferenced_logs": len(source.logs - targets.keys()),
        "summary": _summary(devices),
        "readers": _reader_outcomes(devices),
        "families": _group(devices, "family"),
        "formats": _group(devices, "format"),
        "devices": devices,
    }
    return Review(result, projections)


def _event_map(device):
    values = defaultdict(list)
    for record in device["events"]:
        values[record["command_sha256"]].append(record)
    return values


def _compare_results(first, second):
    left, right = _event_map(first), _event_map(second)
    result = []
    for digest in sorted(left.keys() | right.keys()):
        earlier = left.get(digest, [])
        later = right.get(digest, [])
        item = (earlier or later)[0]
        if not earlier or not later:
            outcome = "earlier_request_only" if earlier else "later_request_only"
        elif len(earlier) != 1 or len(later) != 1:
            outcome = "multiple_attempts"
        else:
            a, b = earlier[0], later[0]
            if a["status"] != "parsed" or b["status"] != "parsed":
                outcome = (
                    "now_readable"
                    if b["status"] == "parsed"
                    else "no_longer_readable"
                    if a["status"] == "parsed"
                    else "both_withheld"
                )
            elif a["multiset_sha256"] != b["multiset_sha256"]:
                outcome = "rows_differ"
            elif a.get("context_multiset_sha256", a.get("context_sha256")) != b.get(
                "context_multiset_sha256", b.get("context_sha256")
            ):
                outcome = "context_changed"
            elif a["rows_sha256"] != b["rows_sha256"] or a.get(
                "context_sha256"
            ) != b.get("context_sha256"):
                outcome = "order_only"
            else:
                outcome = "same_rows"
        result.append(
            {
                "dataset": item["dataset"],
                "command_sha256": digest,
                "match": item["match"],
                "earlier": [v["event"] for v in earlier],
                "later": [v["event"] for v in later],
                "state": outcome,
            }
        )
    return result


def _device_map(review):
    values = defaultdict(list)
    for device in review.data["devices"]:
        if device["identity"]:
            values[device["identity"]].append(device)
    return values


def compare(first, second):
    """Join unique recorded device identifiers. Never pair by equal display names."""
    left, right = _device_map(first), _device_map(second)
    pairs = []
    results = Counter()
    other = set()
    for a in first.data["devices"]:
        identifier = a["identity"]
        item = {"earlier": a["id"], "later": None}
        pairs.append(item)
        if (
            not identifier
            or len(left[identifier]) != 1
            or len(right.get(identifier, [])) > 1
        ):
            item["state"] = "uncertain_identity"
        elif identifier not in right:
            item["state"] = "earlier_only"
        else:
            b = right[identifier][0]
            item["later"] = b["id"]
            other.add(b["id"])
            if not a["hardware"] or not b["hardware"]:
                item["state"] = "hardware_unconfirmed"
            elif a["hardware"] != b["hardware"]:
                item["state"] = "hardware_conflict"
            elif (
                not a["family_key"]
                or a["family_key"] != b["family_key"]
                or a["transport"] != b["transport"]
            ):
                item["state"] = "scope_changed"
            elif a["format"] != b["format"] or any(
                d["state"]
                not in ("tracked", "no_readers", "api_record", "unknown_family")
                for d in (a, b)
            ):
                # The record identifiers can still be displayed together. An
                # unverified source cannot support negative observations.
                item["state"] = "source_unverified"
            else:
                item["state"] = "paired"
                item["address_changed"] = a["address_key"] != b["address_key"]
                item["tables"] = archive_tables.compare_keys(
                    first.projections[a["id"]],
                    second.projections[b["id"]],
                    a["tables"],
                    b["tables"],
                )
                # A successfully linked device record can establish a reciprocal
                # link even when the CLI family has no reviewed parser.
                if a["state"] == "api_record":
                    item["request_scope"] = "api_record"
                elif not a["profile"] or not b["profile"]:
                    item["request_scope"] = "no_reader"
                else:
                    item["request_scope"] = "matched_requests"
                item["requests"] = (
                    _compare_results(a, b)
                    if item["request_scope"] == "matched_requests"
                    else []
                )
                results.update(r["state"] for r in item["requests"])
    for b in second.data["devices"]:
        if b["id"] not in other:
            identifier = b["identity"]
            single = (
                identifier and len(right[identifier]) == 1 and identifier not in left
            )
            pairs.append(
                {
                    "earlier": None,
                    "later": b["id"],
                    "state": "later_only" if single else "uncertain_identity",
                }
            )
    return {
        "devices": dict(Counter(r["state"] for r in pairs)),
        "links": archive_links.difference(
            first.data["topology"], second.data["topology"], pairs
        ),
        "requests": dict(results),
        "pairs": pairs,
    }
