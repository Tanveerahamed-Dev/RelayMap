"""Project verified Manager source groups into independent inventory records."""

from . import manager_contract as api
from .acquire import status
from .manager_input import Export, Manager


def _result(mode, table, event, rows=(), reason=None, start=1):
    if event and event["error"]:
        reason = event["error"]
    if not rows and not reason:
        # The exporter uses an empty array for both an empty response and
        # a failed call. Neither is proof of an empty network.
        reason = "empty_export_or_failure" if mode == Export.mode else "no_observations"
    values = list(rows) if not reason else []
    return {
        "dataset": table,
        "command": "GET " + event["path"] if event and event["path"] else None,
        "status": "ok" if not reason else "failed" if event else "skipped",
        "error": reason,
        "sha256": event["response_sha256"] if event else None,
        "captured": event["captured"] if event else None,
        "elapsed_ms": event["elapsed_ms"] if event else None,
        "delivery": ("controller" if mode == Manager.mode else "offline")
        if event
        else "not_sent",
        "phase": "parsed" if values else "controller_gap" if event else "skipped",
        "http_status": event["http_status"] if event else None,
        "api": None,
        "request": event["ordinal"] if event else None,
        "source_rows": list(range(start, start + len(values))),
        "rows": values,
    }


def _record(scope, address, origin, tables):
    return {
        "name": address,
        "host": address,
        "port": None,
        "platform": api.PROFILE,
        "transport": "manager",
        "manager_origin": [scope.manager, scope.port] if scope else None,
        "manager_identity": origin["uuid"] if origin else None,
        "started": tables[0]["captured"],
        "finished": None,
        "elapsed_ms": None,
        "depth": None,
        "status": status(tables),
        "results": tables,
        "datasets": [t["dataset"] for t in tables],
        "session": {
            "mode": "manager",
            "attempted": False,
            "authenticated": False,
            "stage": "controller",
            "error": None,
            "login_ms": None,
            "setup": None,
        },
    }


def execute(journal):
    mode = journal.mode
    scope = journal.scope
    exported = mode == Export.mode
    first, data = journal.request("export" if exported else api.DEVICES)
    inventory = (data[api.DEVICES] if exported else data) if data else []
    selected = {r["system-ip"]: (i, r) for i, r in enumerate(inventory, 1)}
    targets = (
        list(selected) if exported or not scope.system_ips else list(scope.system_ips)
    )
    tasks = (
        [k for k in api.PROPERTIES if k != api.DEVICES and data and k in data]
        if exported
        else scope.tables
    )
    records = []
    withheld = []
    for address in targets:
        number, owner = selected.get(address, (None, None))
        identities = [owner] if owner else []
        tables = [
            _result(
                mode,
                api.DEVICES,
                first,
                identities,
                reason=None if owner else "system_not_observed",
                start=number or 1,
            )
        ]
        for table in tasks:
            if exported:
                members = data[table].get(address)
                tables.append(
                    _result(
                        mode,
                        table,
                        first,
                        members or (),
                        reason="missing_export_group" if members is None else None,
                    )
                )
                continue
            reason = api.eligible(owner, table)
            if journal.halt:
                reason = "collection_stopped"
            if reason:
                event, value = None, None
            else:
                event, value = journal.request(table, address, owner)
                if event is None:
                    reason = "interrupted"
            if event is None:
                withheld.append(
                    {
                        "system_ip": address,
                        "table": table,
                        "reason": reason,
                        "inventory_row": number,
                    }
                )
            tables.append(_result(mode, table, event, value or (), reason=reason))
        records.append(_record(scope, address, owner, tables))
    gaps = sum(r["status"] != "ok" for d in records for r in d["results"])
    manager = {
        "receipts": journal.events,
        "receipt_sha256": journal.tail,
        "withheld": withheld,
        "source_devices": len(inventory),
        "unselected": len(set(selected) - set(targets)),
        "tables": list(tasks),
        "stored_bytes": journal.bytes,
        "halt": journal.halt,
        "gaps": gaps,
        "incomplete": bool(
            journal.halt or gaps or journal.plan["source"] == "recovery" or not records
        ),
    }
    return {**journal.plan, "manager": manager, "devices": records, "links": []}
