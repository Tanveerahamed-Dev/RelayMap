"""Summarize actual attempts separately from the list of requested datasets."""

from collections import Counter

from .accounts import DEFAULT, PASSWORD
from .refresh import carried, previous


def _outcome(device, session):
    if not session:
        return "legacy_unknown"
    if session["stage"] == "interrupted":
        return "interrupted"
    if session["stage"] == "controller":
        return "controller_observation"
    if device["depth"] is None:
        return session["error"]
    if session["mode"] in {"files", "toolkit"}:
        return "offline"
    if not session["attempted"]:
        return "not_contacted"
    if session["error"]:
        return session["stage"]
    if not session["authenticated"]:
        return "unconfirmed"
    if any(r["phase"] == "rejected" for r in device["results"]):
        return "command_rejected"
    if any(r["phase"] == "parse" for r in device["results"]):
        return "parse_gap"
    if any(r["phase"]=="dependency" for r in device["results"]):
        return "dependency_gap"
    return "completed"


def connections(snapshot):
    summary = Counter()
    rows = []
    grouped=any("account" in d for d in snapshot["devices"])
    accounts={}
    retained = carried(snapshot)
    for index, device in enumerate(snapshot["devices"]):
        session = device.get("session", {})
        results = device["results"]
        outcome = _outcome(device, session)
        summary[outcome] += 1
        row = {
            "device": device["name"], "host": device["host"], "port": device["port"],
            "platform": device["platform"], "depth": device["depth"], "outcome": outcome,
            "mode": session.get("mode"), "attempted": session.get("attempted"),
            "authenticated": session.get("authenticated"), "login_ms": session.get("login_ms"),
            "elapsed_ms": device.get("elapsed_ms"), "setup": session.get("setup"),
            "error": session.get("error"), "requested": len(results),
            "sent": sum(r["delivery"] == "sent" for r in results) if session else None,
            "uncertain": sum(r["delivery"] == "uncertain" for r in results) if session else None,
            "parsed": sum(r["status"] == "ok" for r in results),
            "gaps": [{k: r.get(k) for k in ("dataset", "phase", "delivery", "elapsed_ms", "error")}
                     for r in results if r["status"] != "ok"],
        }
        if str(index) in retained:
            row.update(retained=True, prior_outcome=row["outcome"], outcome="retained")
            if str(index) in previous(snapshot):
                row.update(basis="retained",origin=snapshot["refresh"]["origins"][str(index)]["id"])
            summary[outcome] -= 1
            if not summary[outcome]:
                del summary[outcome]
            summary["retained"] += 1
        if grouped:
            account = device.get("account",DEFAULT)
            method = device.get("auth_method",PASSWORD)
            row.update(account=account,auth_method=method)
            totals=accounts.setdefault(account,{"account":account,"auth_method":method,
                "listed":0,"retained":0,"attempted":0,"authenticated":0,
                "unknown":0,"device_gaps":0})
            totals["listed"]+=1
            totals["device_gaps"]+=bool(row["gaps"])
            if row.get("retained"):
                totals["retained"]+=1
            else:
                totals["attempted"]+=row["attempted"] is True
                totals["authenticated"]+=row["authenticated"] is True
                totals["unknown"]+=row["attempted"] is None or row["authenticated"] is None
        rows.append(row)
    legacy = "legacy_unknown" in summary
    current = [r for r in rows if not r.get("retained")]
    uncertain = any(r["attempted"] is None for r in current)
    return {"snapshot": snapshot["id"], "source": snapshot["source"], "listed": len(rows),
            **({"accounts":list(accounts.values())} if grouped else {}),
            "attempted": None if legacy or uncertain else sum(bool(r["attempted"]) for r in current),
            "authenticated": None if legacy or uncertain else sum(bool(r["authenticated"]) for r in current),
            "incomplete": legacy or snapshot["source"] == "recovery" or bool(previous(snapshot)) or
                          snapshot.get("manager",{}).get("incomplete",False) or
                          snapshot.get("catalyst", {}).get("incomplete", False) or
                          snapshot.get("apic", {}).get("incomplete", False) or
                          snapshot.get("controller", {}).get("incomplete", False) or any(r["gaps"] for r in rows),
            "outcomes": dict(summary), "devices": rows}
