"""Self-contained coverage reports. Verification re-opens the original TAR inputs."""

import csv
import io
import os
from pathlib import Path

from . import (
    __version__,
    archive_cisco,
    archive_review,
    archive_tables,
    ios_health,
    operation_sources,
    recorded_advertised,
    recorded_udld,
)
from .archive_match import PRIVATE_REQUESTS
from .archive_reader import decode, encoded, ensure, read_file, sha
from .archive_signals import ROLES
from .storage import create_local_folder, local_folder

RECEIPT = "archive-receipt.json"
PIN = "archive.sha256"
FORMAT = 1
MAX_OUTPUT = 96 << 20


def _csv(rows):
    data = io.StringIO(newline="")
    writer = csv.writer(data, lineterminator="\r\n")
    for row in rows:
        # Always quote spreadsheet formulas as literal text, including opt-in labels.
        writer.writerow(
            [
                "'" + v
                if isinstance(v, str) and v.lstrip().startswith(("=", "+", "-", "@"))
                else v
                for v in row
            ]
        )
    return data.getvalue().encode("utf-8-sig")


def _device_rows(model):
    names = (
        "events",
        "matched",
        "parsed",
        "withheld",
        "repeats",
        "rows",
        "published",
        "filtered",
        "unknown",
        "verified_empty",
        "verified_absence",
    )
    yield (
        "input",
        "device",
        "label",
        "address",
        "family",
        "transport",
        "format",
        "state",
        "task_state",
        "device_state",
        "device_member",
        "log_member",
        *names,
        *("unmatched_" + role for role in ROLES),
        "ldp_sources",
        "ldp_sources_in_all_three",
        "ldp_cef_event",
        "ldp_event",
        "ldp_mpls_event",
        "record_sha256",
        "log_sha256",
    )
    for source in model["sources"]:
        for d in source["devices"]:
            yield (
                source["role"],
                d["id"],
                d["label"],
                d.get("address"),
                d["family"],
                d["transport"],
                d["format"],
                d["state"],
                d["task_state"],
                d["device_state"],
                d["member"],
                d.get("log_member"),
                *(d["counts"][k] for k in names),
                *(d["gaps"].get(k, 0) for k in ROLES),
                *(
                    d.get("ldp_check", {}).get(k)
                    for k in (
                        "ldp_sources",
                        "sources_in_all_three",
                        "cef_event",
                        "ldp_event",
                        "mpls_event",
                    )
                ),
                d["record_sha256"],
                d.get("log_sha256"),
            )


def _event_rows(model):
    names = (
        "event",
        "first",
        "last",
        "dataset",
        "match",
        "request",
        "frame",
        "status",
        "rows",
        "end_ms",
        "command_sha256",
        "source_sha256",
        "body_sha256",
        "rows_sha256",
        "routing_source_rows",
        "group_source_rows",
        "archive_recovery",
    )
    yield (
        "input",
        "device",
        "label",
        "profile",
        *names,
        "corrected_rows",
        "original_rows_sha256",
        "explicit_zero",
        "explicit_absence",
        "zero_mode",
        "pim_neighbor_event",
        "bgp_detail_event",
        "bgp_summary_event",
        "bgp_detail_row",
        "printed_prefixes",
        "rd_confirmed",
        "udld_inventory",
        "udld_inventory_event",
        "subblock_rows",
        "subblock_mentions_sha256",
        "cef_event",
        "named_route_event",
        "unscoped_route_event",
        "route_event",
        "route_paths",
        "adjacent_paths",
        "prior_paths",
        "scope_basis",
        "inventory_kind",
        "scope_key",
        "inventory_event",
        "inventory_row",
        "shared_keys",
        "parsed_only",
        "saved_only",
    )
    for source in model["sources"]:
        for d in source["devices"]:
            for r in d["events"]:
                common = r.get("overlap", {})
                peer = r.get("peer_advertisement", {})
                yield (
                    source["role"],
                    d["id"],
                    d["label"],
                    d["profile"],
                    *(r.get(k) for k in names),
                    r.get("detail_correction", {}).get("corrected_rows"),
                    r.get("detail_correction", {}).get("original_rows_sha256"),
                    int("empty_summary" in r),
                    int("absence_summary" in r),
                    r.get("empty_summary", {}).get("mode"),
                    r.get("peer_check", {}).get("neighbor_event"),
                    r.get("bgp_check", peer).get("detail_event"),
                    peer.get("summary_event"),
                    peer.get("detail_row"),
                    peer.get("printed_prefixes"),
                    peer.get("rd_confirmed"),
                    r.get("udld_check", {}).get("basis"),
                    r.get("udld_check", {}).get("inventory_event"),
                    r.get("udld_check", {}).get("subblock_rows"),
                    r.get("subblock_mentions_sha256"),
                    r.get("cef_check", {}).get("cef_event"),
                    r.get("scope", {}).get("route_event"),
                    r.get("scope", {}).get("base_route_event"),
                    *(
                        r.get("route_check", {}).get(k)
                        for k in (
                            "route_event",
                            "route_paths",
                            "adjacent_paths",
                            "prior_paths",
                        )
                    ),
                    *(
                        r.get("scope", peer).get(k)
                        for k in (
                            "basis",
                            "inventory_kind",
                            "scope_key",
                            "inventory_event",
                            "inventory_row",
                        )
                    ),
                    *(common.get(k) for k in ("shared", "parsed_only", "saved_only")),
                )


def _reader_rows(model):
    keys = (
        "family",
        "dataset",
        "devices",
        "matched",
        "populated",
        "empty",
        "absent",
        "withheld",
        "rows",
        "recovered",
        "corrected",
        "most_common_hold",
    )
    yield ("input", *keys, "hold_counts")
    for source in model["sources"]:
        for row in source["readers"]:
            holds = " | ".join(
                f"{code} {n}" for code, n in sorted(row["reasons"].items())
            )
            yield (source["role"], *(row[k] for k in keys), holds)


def _coverage_rows(model):
    yield (
        "input",
        "family",
        "request",
        "matrix_rows",
        "devices",
        "events",
        "recorded_errors",
        "known_session_setup",
        "saved_request_sha256",
        "relation",
        *ROLES,
    )
    for source in model["sources"]:
        for r in (*source["published"], *source["filtered"]):
            yield (
                source["role"],
                r["family"],
                r["request"],
                " ".join(map(str, r["matrix"])),
                r["devices"],
                r["events"],
                r["errors"],
                int(r["session"]),
                r["sha256"],
                r["relation"],
                *(r["gaps"].get(k, 0) for k in ROLES),
            )


def _link_rows(model):
    yield (
        "input",
        "link",
        "first_device",
        "first_port",
        "first_row",
        "second_device",
        "second_port",
        "second_row",
        "common_protocols",
    )
    for source in model["sources"]:
        for i, edge in enumerate(source["topology"]["links"], 1):
            a, b = edge["a"], edge["b"]
            yield (
                source["role"],
                i,
                a["device"],
                a["port"],
                a["row"],
                b["device"],
                b["port"],
                b["row"],
                " ".join(edge["protocols"]),
            )


def _change_rows(comparison):
    yield (
        "earlier_device",
        "later_device",
        "pair_state",
        "dataset",
        "command_sha256",
        "comparison",
        "earlier_events",
        "later_events",
    )
    for pair in comparison["pairs"]:
        items = pair.get("requests") or [{}]
        for entry in items:
            yield (
                pair["earlier"],
                pair["later"],
                pair["state"],
                entry.get("dataset"),
                entry.get("command_sha256"),
                entry.get("state"),
                " ".join(map(str, entry.get("earlier", []))),
                " ".join(map(str, entry.get("later", []))),
            )


def _collect(
    source,
    before,
    *,
    current_sha256=None,
    before_sha256=None,
    identify=False,
    stop=None,
    progress=None,
    handler=None,
):
    # Check installed source metadata even when a prior job in this process
    # populated the fast reader lookup.
    catalog = operation_sources.catalog()
    ensure(type(identify) is bool, "invalid display choice")
    ensure(before is not None or before_sha256 is None, "select the earlier archive")
    roles = [("earlier", before, before_sha256)] if before is not None else []
    roles.append(("current", source, current_sha256))
    runs = []
    for role, path, digest in roles:

        def update(index, total, role=role):
            if progress:
                progress(role, index, total)

        def receive(*args, role=role):
            handler(role, *args)

        current = archive_review.review(
            path,
            expected=digest,
            identify_devices=identify,
            retain=before is not None,
            stop=stop,
            progress=update,
            handler=receive if handler else None,
        )
        current.data["role"] = role
        runs.append(current)
    matrix = {f: row["url"] for f, row in catalog["families"].items()}
    readers = {
        row["profile"] + "/" + row["dataset"]: {
            "request": row["command"],
            "templates": [t["name"] for t in row["templates"]],
            "index_line": row["index_line"],
            "fields": row["fields"],
        }
        for row in catalog["fixed"]
    }
    for row in catalog["native"]:
        if row["profile"] == ios_health.PROFILE:
            readers[row["profile"] + "/" + row["dataset"]] = {
                "request": row["command"],
                "templates": [],
                "references": row["references"],
                "fields": row["fields"],
            }
    readers["cisco_ios/version"]["references"] = [
        {
            "label": "Experimental IOS version fields",
            "url": "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_platform.py#L361-L385",
        }
    ]
    readers["cisco_ios/snooping"]["references"] = [
        {
            "label": "Cisco zero total example",
            "url": "https://www.cisco.com/c/en/us/support/docs/cloud-systems-management/catalyst-center/224569-troubleshoot-dhcp-in-layer-2-only-vlan.pdf#page=48",
        }
    ]
    readers["cisco_ios/cef_detail"]["references"] = [
        {
            "label": "Cisco forwarding reference",
            "url": "https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipswitch/command/isw-cr-book/isw-s1.html",
        },
        {
            "label": "Cisco Genie label fields",
            "url": "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_routing.py#L2072-L2105",
        },
    ]
    readers["cisco_ios/" + recorded_advertised.DATASET] = {
        "request": None,
        "fields": list(recorded_advertised.COLUMNS),
        "templates": [],
        "references": [
            {
                "label": "Cisco BGP neighbor displays",
                "url": "https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/mpls/command/mp-cr-book/mp-s1.html",
            },
            {
                "label": "Cisco Genie advertised route fields",
                "url": "https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_bgp.py#L4315-L4466",
            },
        ],
    }
    extra = archive_cisco.sources()
    ensure(readers.keys().isdisjoint(extra), "ambiguous offline reader")
    readers.update(extra)
    return {
        "format": FORMAT,
        "version": __version__,
        "identified": identify,
        "readers": readers,
        "template_revision": catalog["ntc"],
        "index_sha256": operation_sources.INDEX_SHA256,
        "matrix": matrix,
        "sources": [r.data for r in runs],
        "comparison": archive_review.compare(*runs) if before is not None else None,
    }


def _summary(model):
    comparison = model["comparison"]
    summaries = []
    for source in model["sources"]:
        numbers = source["summary"]
        topology = source["topology"]
        summaries.append(
            {
                "role": source["role"],
                "sha256": source["source"]["sha256"],
                "tasks": source["tasks"]["count"],
                "links": len(topology["links"]),
                **{
                    k: numbers[k]
                    for k in (
                        "devices",
                        "events",
                        "with_rows",
                        "matched",
                        "parsed",
                        "withheld",
                        "unknown",
                        "published",
                        "filtered",
                        "repeats",
                        "rows",
                        "recorded_parsed",
                        "offline_parsed",
                        "verified_empty",
                        "verified_absence",
                        "archive_recovered",
                        "archive_corrected",
                        "exact_parsed",
                    )
                },
            }
        )
    return {
        "inputs": summaries,
        "devices": comparison["devices"] if comparison else None,
        "requests": comparison["requests"] if comparison else None,
        "links": {k: len(v) for k, v in comparison["links"].items()}
        if comparison
        else None,
    }


def needs_review(model):
    if model["comparison"] is not None:
        return True
    for source in model["sources"]:
        s = source["summary"]
        if (
            s["with_rows"] != s["devices"]
            or s["events"] != s["exact_parsed"]
            or s["archive_recovered"]
            or s["archive_corrected"]
            or s["repeats"]
            or source["tasks"]["without_device"]
            or source["unreferenced_logs"]
            or source["topology"]["unpaired"]
            or any(
                t["status"] == "invalid" or t.get("skipped", 0) > 0
                for d in source["devices"]
                for t in d["tables"].values()
            )
            or any(
                d["format"] != "structured" or d["state"] != "tracked"
                for d in source["devices"]
            )
        ):
            return True
        if any(
            r.get("overlap", {}).get("state") not in (None, "same_keys")
            for d in source["devices"]
            for r in d["events"]
        ):
            return True
    return False


def _outputs(model):
    from .archive_page import render

    files = {
        "archive.json": encoded(model),
        "devices.csv": _csv(_device_rows(model)),
        "events.csv": _csv(_event_rows(model)),
        "links.csv": _csv(_link_rows(model)),
        "coverage.csv": _csv(_coverage_rows(model)),
        "readers.csv": _csv(_reader_rows(model)),
    }
    if model["comparison"] is not None:
        files["changes.csv"] = _csv(_change_rows(model["comparison"]))
    ensure(len(files["archive.json"]) <= MAX_OUTPUT // 2, "archive report too large")
    files["report.html"] = render(model)
    ensure(
        all(len(raw) <= MAX_OUTPUT for raw in files.values()),
        "archive output too large",
    )
    receipt = {
        "format": FORMAT,
        "version": __version__,
        "identified": model["identified"],
        "review": needs_review(model),
        "summary": _summary(model),
        "files": {
            key: {"bytes": len(raw), "sha256": sha(raw)} for key, raw in files.items()
        },
    }
    files[RECEIPT] = encoded(receipt)
    digest = sha(files[RECEIPT])
    files[PIN] = (digest + "\n").encode("ascii")
    return files, {**receipt, "sha256": digest}


def save(out, files, stop=None):
    if stop:
        stop()
    path = create_local_folder(Path(out))
    for name, data in files.items():
        if stop:
            stop()
        with (path / name).open("xb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        ensure(
            read_file(path / name, MAX_OUTPUT) == data,
            "archive output verification failed",
        )


def check(out, files, stop=None):
    path = local_folder(Path(out))
    ensure({p.name for p in path.iterdir()} == set(files), "archive file list differs")
    for name, data in files.items():
        if stop:
            stop()
        ensure(
            read_file(path / name, MAX_OUTPUT) == data,
            "archive report differs from source evidence",
        )


def build(
    source,
    out,
    *,
    before=None,
    current_sha256=None,
    before_sha256=None,
    identify=False,
    stop=None,
    progress=None,
):
    if Path(out).exists():
        raise FileExistsError
    model = _collect(
        source,
        before,
        current_sha256=current_sha256,
        before_sha256=before_sha256,
        identify=identify,
        stop=stop,
        progress=progress,
    )
    files, summary = _outputs(model)
    save(out, files, stop)
    return summary


def reconstruct(
    out, source, *, before=None, expected=None, stop=None, progress=None, handler=None
):
    """Verify input order and bytes, then check every output, including the HTML."""
    path = local_folder(Path(out))
    raw = read_file(path / RECEIPT, 1 << 20)
    digest = sha(raw)
    ensure(expected is None or expected == digest, "archive receipt digest mismatch")
    ensure(
        read_file(path / PIN, 128) == (digest + "\n").encode(),
        "invalid archive checksum sidecar",
    )
    record = decode(raw)
    ensure(
        isinstance(record, dict)
        and record.get("format") == FORMAT
        and record.get("version") == __version__,
        "unsupported archive review version",
    )
    try:
        refs = record["summary"]["inputs"]
        ensure(
            isinstance(refs, list) and len(refs) == 1 + int(before is not None),
            "provide the original input archives in the same roles",
        )
        pins = [r["sha256"] for r in refs]
        ensure(
            all(isinstance(v, str) and len(v) == 64 for v in pins),
            "invalid archive pins",
        )
        identify = record["identified"]
    except (TypeError, KeyError):
        raise ValueError("invalid archive receipt") from None
    model = _collect(
        source,
        before,
        current_sha256=pins[-1],
        before_sha256=pins[0] if before is not None else None,
        identify=identify,
        stop=stop,
        progress=progress,
        handler=handler,
    )
    files, summary = _outputs(model)
    check(path, files, stop)
    return model, summary


def verify(out, source, **options):
    return reconstruct(out, source, **options)[1]


def table(
    out,
    source,
    destination,
    *,
    device,
    event,
    role="current",
    before=None,
    expected=None,
    stop=None,
    progress=None,
    verify_output=False,
):
    """Return only a selected accepted table after fully checking both sources."""
    ensure(
        role in ("current", "earlier") and (role == "current" or before is not None),
        "the earlier role requires two inputs",
    )
    ensure(
        all(type(x) is int and x >= 1 for x in (device, event)),
        "use positive device and event numbers",
    )
    selected = []

    def capture(side, item, record, origin, rows, indexes):
        if (
            side != role
            or item["id"] != device
            or record["event"] != event
            or rows is None
        ):
            return
        data = {
            "input": side,
            "device": device,
            "profile": item["profile"],
            "record_sha256": item["record_sha256"],
            "log_sha256": item["log_sha256"],
            "entry": record,
            "rows": rows,
        }
        annotation, context = archive_review.annotations(
            item["profile"], origin, rows, cef="route_check" in record
        )
        if annotation:
            data[annotation] = context
        if "udld_check" in record:
            labels = recorded_udld.subblock_mentions(origin.body, rows)
            ensure(
                sha(encoded(labels)) == record["subblock_mentions_sha256"]
                and len(labels) == record["udld_check"]["subblock_rows"],
                "UDLD interface mentions disagree",
            )
            data["subblock_mentions"] = labels
        if record["dataset"] in indexes and record["match"] not in PRIVATE_REQUESTS:
            key = record["dataset"]
            projected, _ = archive_tables.keys(rows, key, item["profile"])
            data["positions"] = archive_tables.crosswalk(indexes[key], projected)
        selected.append(data)

    model, receipt = reconstruct(
        out,
        source,
        before=before,
        expected=expected,
        stop=stop,
        progress=progress,
        handler=capture,
    )
    ensure(len(selected) == 1, "select one parsed event from the review")
    document = selected[0]
    account = next(data for data in model["sources"] if data["role"] == role)
    owner = account["devices"][device - 1]
    check = owner.get("ldp_check")
    if check and event in (check["cef_event"], check["ldp_event"], check["mpls_event"]):
        document["ldp_check"] = check
    linkage = owner.get("tree_check")
    if linkage and event in (linkage["detail_event"], linkage["summary_event"]):
        document["tree_check"] = linkage
    document["review_sha256"] = receipt["sha256"]
    result = encoded(document)
    ensure(len(result) <= MAX_OUTPUT, "selected table is too large")
    files = {"table.json": result, "table.sha256": (sha(result) + "\n").encode()}
    if verify_output:
        check(destination, files, stop)
    else:
        save(destination, files, stop)
    return {
        "review_sha256": receipt["sha256"],
        "sha256": sha(result),
        "dataset": document["entry"]["dataset"],
        "rows": len(document["rows"]),
        "device": device,
        "event": event,
        "input": role,
    }
