"""Build a new offline analysis directory from one or two verified runs."""

import base64
import hashlib
import re
import sys
import tempfile
from contextlib import contextmanager, nullcontext
from importlib.metadata import files
from pathlib import Path

from .changes import changes
from .checks import evaluate, validate_rules
from .connections import connections
from .engine import Files, digest, encode, run, verify, write
from .inventory import inventory, read_file, read_json
from .report import workspace

MAX_VIEW = 512 << 20


def copy_wheel_resources(destination, package, allowed, *, resources=None):
    """Installers may hardlink resources. Verify RECORD before private staging."""
    for item in (files("relaymap") if resources is None else resources) or ():
        name = item.as_posix()
        if not name.startswith(package + "/"):
            continue
        relative = name.removeprefix(package + "/")
        if not re.fullmatch(allowed, relative):
            continue
        if not item.hash or item.hash.mode != "sha256" or not item.size or item.size > 1 << 20:
            raise ValueError("invalid demo metadata")
        with item.locate().open("rb") as stream:
            payload = stream.read(item.size + 1)
        checksum = base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).decode().rstrip("=")
        if len(payload) != item.size or checksum != item.hash.value:
            raise ValueError("packaged demo differs from wheel")
        dest = destination / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as output:
            output.write(payload)


@contextmanager
def lab_assets():
    source = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1])) / "examples" / "lab"
    if source.is_dir():
        yield source
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp), "relaymap_lab",
                             r"(?:(?:inventory|checks)\.json|(?:before|after)/[\w-]+/[a-z_]+\.txt)")
        yield Path(tmp)


@contextmanager
def controller_assets():
    source = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1])) / "examples" / "controller"
    if source.is_dir():
        yield source
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp), "relaymap_controller",
                             r"(?:(?:scope|checks)\.json|responses/[\w-]+/(?:[\w-]+/)?get[A-Za-z]+/1\.json)")
        yield Path(tmp)


@contextmanager
def routing_assets():
    source = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1])) / "examples" / "routing"
    if source.is_dir():
        yield source
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp), "relaymap_routing",
                             r"(?:inventory|checks)\.json|responses/[\w-]+/(?:vrfs|ip_interfaces|routes\.(?:BLUE|RED))\.txt")
        yield Path(tmp)


@contextmanager
def account_inventory():
    source=Path(getattr(sys,"_MEIPASS",Path(__file__).resolve().parents[1]))/"examples"/"accounts"/"inventory.json"
    if source.is_file():
        yield source
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp),"relaymap_accounts",r"inventory\.json")
        yield Path(tmp)/"inventory.json"


def build_routing_demo(out, *, stop=None, progress=None, accounts=False):
    """The two named tables reach the same prefix through different listed devices."""
    with routing_assets() as assets:
        selection=account_inventory() if accounts else nullcontext(assets/"inventory.json")
        with selection as config:
            devices=inventory(read_json(config))
        run(devices,Files(assets/"responses"),out,stop=stop,progress=progress)
    return verify(out)


def _receipt(snapshot):
    return {"id": snapshot["id"], "source": snapshot["source"], "finished": snapshot["finished"],
            "sha256": digest(encode(snapshot))}


def _save(out, after, before, rules):
    results = [r for device in after["devices"] for r in device["results"]]
    info = {"current": _receipt(after), "incomplete": connections(after)["incomplete"],
            "parsed": sum(r["status"] == "ok" for r in results), "requested": len(results)}
    if before is not None:
        info["baseline"] = _receipt(before)
        delta = changes(before, after)
        info["changes"] = delta["summary"]
        info["caveats"] = delta["caveats"]
        info["incomplete"] |= bool(delta["caveats"])
        write(out / "changes.json", encode(delta))
    if rules is not None:
        validate_rules(rules)
        assessment = evaluate(after, rules)
        info["checks"] = assessment["summary"]
        info["incomplete"] |= bool(assessment["summary"].get("unknown"))
        write(out / "checks.json", encode(rules))
        write(out / "evaluations.json", encode(assessment))
    body = workspace(after, before, checks=rules).encode()
    if len(body) > MAX_VIEW:
        raise ValueError("workspace exceeds view limit, select a smaller inventory")
    info["report_sha256"] = digest(body)
    write(out / "report.html", body)
    if digest(read_file(out / "report.html", MAX_VIEW)) != info["report_sha256"]:
        raise ValueError("workspace write verification failed")
    write(out / "workspace.json", encode(info))
    return info


def build_workspace(current, out, *, before=None, rules=None):
    after_record = verify(current)
    prior = verify(before) if before is not None else None
    conditions = read_json(rules) if rules is not None else None
    if conditions is not None:
        validate_rules(conditions)
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    return _save(out, after_record, prior, conditions)


def build_lab(out, *, stop=None, progress=None):
    """Two independent, isolated file imports. A missing after file stays missing."""
    with lab_assets() as assets:
        spec = inventory(read_json(assets / "inventory.json"))
        rules = read_json(assets / "checks.json")
        validate_rules(rules)
        out.mkdir(parents=True, exist_ok=False, mode=0o700)
        for period in ("before", "after"):
            run(spec, Files(assets / period), out / period, stop=stop, progress=progress)
    return _save(out, verify(out / "after"), verify(out / "before"), rules)


def verify_lab(folder):
    """Verify both runs and re-render before opening an existing paired example."""
    earlier = verify(folder / "before")
    current = verify(folder / "after")
    rules = read_json(folder / "checks.json")
    validate_rules(rules)
    receipt = read_json(folder / "workspace.json")
    if not isinstance(receipt, dict):
        raise TypeError("invalid workspace receipt")
    data = workspace(current, earlier, checks=rules).encode()
    if (receipt.get("current") != _receipt(current) or receipt.get("baseline") != _receipt(earlier)
            or digest(data) != receipt.get("report_sha256")
            or read_file(folder / "report.html", MAX_VIEW) != data
            or read_file(folder / "changes.json", MAX_VIEW) != encode(changes(earlier, current))
            or read_file(folder / "evaluations.json", MAX_VIEW) != encode(evaluate(current, rules))):
        raise ValueError("paired workspace differs from its records")
    results = [r for d in current["devices"] for r in d["results"]]
    if (receipt.get("parsed") != sum(r["status"] == "ok" for r in results)
            or receipt.get("requested") != len(results)):
        raise ValueError("invalid coverage totals")
    return receipt
