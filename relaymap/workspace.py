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
from .refresh import assert_lineage, context, coverage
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
                             r"(?:(?:inventory|checks|session-limits|filters|evidence-review|coverage-census)\.json|acl-review\.(?:json|txt)|vendor-endpoints\.json|vendor-endpoint-review\.json|vendor-endpoints/[\w-]+/[a-z_]+\.txt|service-(?:network|bindings-template|question)\.json|service-network/[\w-]+/[a-z_]+\.txt|switchport-endpoint\.json|switchport-endpoint/[\w-]+/[a-z_]+\.txt|policy-interface\.json|acl-reference-template\.json|policy-interface/[\w-]+/[a-z_]+\.txt|(?:ios|nxos|eos)-bundle\.json|(?:ios|nxos|eos)-bundle/[\w-]+/[a-z_]+\.txt|(?:vlan-chain|port-vlan|lldp-pair|cdp-pair|port-vlan-compare|saved-command)-review\.json|cdp-pair\.json|cdp-pair/[\w-]+/cdp\.txt|diagnostic-(?:network|request|expectations|return-network|return-request|return-expectations|port-comparison-request|port-comparison-expectations)\.json|diagnostic-return-drop\.txt|topology-(?:inventory|review)\.json|topology-captures/[\w-]+/(?:lldp|cdp|interfaces)\.txt|ios-trunk-display\.txt|migration-(?:source|target|plan-template)\.json|migration-source/[\w-]+/[a-z_]+\.txt|why-plan-scopes\.json|why-plan-scope-inputs/[\w-]+/(?:vrfs|interfaces|routes\.BLUE|route_summary\.(?:BLUE|RED))\.txt|diagnostic-return-network/[\w-]+/[a-z_]+\.txt|diagnostic-acl\.txt|diagnostic-network/[\w-]+/(?:[a-z_]+|stp\.[0-9]{1,4})\.txt|port-vlan-change\.json|port-vlan-change/(?:before|after)/[\w-]+/(?:[a-z_]+|stp\.[0-9]{1,4})\.txt|reference/(?:devices\.csv|core\.json)|(?:before|after)/[\w-]+/[a-z_]+\.txt)")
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
def dashboard_assets():
    source=Path(getattr(sys,"_MEIPASS",Path(__file__).resolve().parents[1]))/"examples"/"dashboard"
    if source.is_dir():
        yield source
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp),"relaymap_dashboard",
                             r"scope\.json|responses/[\w-]+/(?:(?:stacks/)?[\w-]+/)?get[A-Za-z]+/1\.json")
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
def wireless_assets():
    source = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1])) / "examples" / "wireless"
    if source.is_dir():
        yield source
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp), "relaymap_wireless", r"inventory\.json|responses/[\w-]+/[a-z_]+\.txt")
        yield Path(tmp)


def build_wireless_demo(out, *, stop=None, progress=None):
    with wireless_assets() as assets:
        devices = inventory(read_json(assets / "inventory.json"))
        run(devices, Files(assets / "responses"), out, stop=stop, progress=progress)
    return verify(out)


@contextmanager
def identification_assets():
    source=Path(getattr(sys,"_MEIPASS",Path(__file__).resolve().parents[1]))/"examples"/"identification"
    if source.is_dir():
        yield source
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp),"relaymap_identification",r"inventory\.json|responses/[\w-]+/[a-z_]+\.txt")
        yield Path(tmp)


def build_identification_demo(out, *, stop=None, progress=None):
    with identification_assets() as assets:
        choices=inventory(read_json(assets/"inventory.json"))
        run(choices,Files(assets/"responses"),out,stop=stop,progress=progress)
    return verify(out)


@contextmanager
def apic_assets():
    source = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1])) / "examples" / "apic"
    if source.is_dir():
        yield source
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp), "relaymap_apic", r"[a-z0-9_-]+\.json")
        yield Path(tmp)


def build_apic_demo(out, *, stop=None, progress=None):
    from .apic_capture import collect
    from .apic_contract import CAPTURE_LIMIT, DEMO
    from .apic_input import Export
    from .inventory import read_file
    with apic_assets() as assets:
        source = assets / "sample_export.json"
        if digest(read_file(source, CAPTURE_LIMIT)) != DEMO:
            raise ValueError("APIC demonstration file digest mismatch")
        collect(None, Export(source), out, stop=stop, progress=progress)
    snap = verify(out)
    if not snap["apic"]["sample"]:
        raise ValueError("APIC demonstration file changed")
    return snap


@contextmanager
def catalyst_assets():
    source = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1])) / "examples" / "catalyst"
    if source.is_dir():
        yield source
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp), "relaymap_catalyst", r"[a-z0-9_-]+\.json")
        yield Path(tmp)


def build_catalyst_demo(out, *, stop=None, progress=None):
    from .catalyst_capture import collect
    from .catalyst_contract import parse_scope
    from .catalyst_input import Responses
    with catalyst_assets() as assets:
        scope = parse_scope(read_json(assets / "scope.json"))
        collect(scope, Responses(assets), out, stop=stop, progress=progress)
    return verify(out)


@contextmanager
def manager_assets():
    source=Path(getattr(sys,"_MEIPASS",Path(__file__).resolve().parents[1]))/"examples"/"manager"
    if source.is_dir():
        yield source
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp),"relaymap_manager",r"(?:export|scope)\.json")
        yield Path(tmp)


def build_manager_demo(out, *, stop=None):
    from .manager_capture import collect
    from .manager_input import Export
    with manager_assets() as assets:
        collect(None,Export(assets/"export.json"),out,stop=stop)
    return verify(out)


@contextmanager
def limit_assets():
    source = Path(getattr(sys,"_MEIPASS",Path(__file__).resolve().parents[1]))/"examples"/"route-limits"
    if source.is_dir():
        yield source
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp),"relaymap_route_limits",
                             r"inventory\.json|responses/[\w-]+/[a-z_0-9]+(?:\.[A-Z0-9_-]+)?\.txt")
        yield Path(tmp)


def build_limit_demo(out, *, stop=None, progress=None):
    with limit_assets() as assets:
        devices=inventory(read_json(assets/"inventory.json"))
        run(devices,Files(assets/"responses"),out,stop=stop,progress=progress)
    return verify(out)


@contextmanager
def ios_health_assets():
    home = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
    folder = home / "examples" / "ios-health"
    if folder.is_dir():
        yield folder
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp), "relaymap_ios_health",
                             r"inventory\.json|responses/example/(?:clock|memory|ntp)\.txt")
        yield Path(tmp)


def build_ios_health_demo(out, *, stop=None, progress=None):
    with ios_health_assets() as assets:
        devices = inventory(read_json(assets / "inventory.json"))
        run(devices, Files(assets / "responses"), out, stop=stop, progress=progress)
    return verify(out)


@contextmanager
def ip_assets():
    folder=Path(getattr(sys,"_MEIPASS",Path(__file__).resolve().parents[1]))/"examples"/"ip-interfaces"
    if folder.is_dir():
        yield folder
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp),"relaymap_ip_interfaces",r"inventory\.json|responses/[\w-]+/[a-z_]+\.txt")
        yield Path(tmp)


def build_ip_demo(out, *, stop=None, progress=None):
    with ip_assets() as assets:
        devices=inventory(read_json(assets/"inventory.json"))
        run(devices,Files(assets/"responses"),out,stop=stop,progress=progress)
    return verify(out)


@contextmanager
def forwarding_assets():
    folder=Path(getattr(sys,"_MEIPASS",Path(__file__).resolve().parents[1]))/"examples"/"forwarding"
    if folder.is_dir():
        yield folder
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(
            Path(tmp), "relaymap_forwarding", r"(?:path/)?(?:inventory\.json|responses/[\w-]+/[a-z_]+\.txt)",
        )
        yield Path(tmp)


def build_forwarding_demo(out, *, stop=None, progress=None):
    with forwarding_assets() as assets:
        devices=inventory(read_json(assets/"inventory.json"))
        run(devices,Files(assets/"responses"),out,stop=stop,progress=progress)
    return verify(out)


def build_forwarding_path_demo(out, *, stop=None, progress=None):
    with forwarding_assets() as assets:
        source = assets / "path"
        devices = inventory(read_json(source / "inventory.json"))
        run(devices, Files(source / "responses"), out, stop=stop, progress=progress)
    return verify(out)


@contextmanager
def chassis_assets():
    folder=Path(getattr(sys,"_MEIPASS",Path(__file__).resolve().parents[1]))/"examples"/"junos-chassis"
    if folder.is_dir():
        yield folder
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp),"relaymap_junos_chassis",r"inventory\.json|responses/[\w-]+/[a-z_]+\.txt")
        yield Path(tmp)


def build_chassis_demo(out, *, stop=None, progress=None):
    with chassis_assets() as assets:
        devices=inventory(read_json(assets/"inventory.json"))
        run(devices,Files(assets/"responses"),out,stop=stop,progress=progress)
    return verify(out)


@contextmanager
def access_assets():
    folder=Path(getattr(sys,"_MEIPASS",Path(__file__).resolve().parents[1]))/"examples"/"campus-access"
    if folder.is_dir():
        yield folder
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp),"relaymap_campus_access",r"inventory\.json|responses/[\w-]+/[a-z_]+\.txt")
        yield Path(tmp)


def build_access_demo(out, *, stop=None, progress=None):
    with access_assets() as assets:
        devices=inventory(read_json(assets/"inventory.json"))
        run(devices,Files(assets/"responses"),out,stop=stop,progress=progress)
    return verify(out)


@contextmanager
def xr_assets():
    source = Path(getattr(sys,"_MEIPASS",Path(__file__).resolve().parents[1])) / "examples" / "xr"
    if source.is_dir():
        yield source
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp), "relaymap_xr",
                             r"inventory\.json|responses/[\w-]+/[a-z_0-9]+(?:\.[a-z]+)?\.txt")
        yield Path(tmp)


def build_xr_demo(out, *, stop=None, progress=None):
    with xr_assets() as assets:
        devices = inventory(read_json(assets/"inventory.json"))
        run(devices, Files(assets/"responses"), out, stop=stop, progress=progress)
    return verify(out)


@contextmanager
def routeros_assets():
    source=Path(getattr(sys,"_MEIPASS",Path(__file__).resolve().parents[1]))/"examples"/"routeros"
    if source.is_dir():
        yield source
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp),"relaymap_routeros",r"inventory\.json|responses/[\w-]+/[a-z_0-9]+\.txt")
        yield Path(tmp)


def build_routeros_demo(out, *, stop=None):
    with routeros_assets() as assets:
        devices=inventory(read_json(assets/"inventory.json"))
        run(devices,Files(assets/"responses"),out,stop=stop)
    return verify(out)


@contextmanager
def vedge_assets():
    source=Path(getattr(sys,"_MEIPASS",Path(__file__).resolve().parents[1]))/"examples"/"vedge"
    if source.is_dir():
        yield source
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp),"relaymap_vedge",r"inventory\.json|responses/[\w-]+/[a-z_]+\.txt")
        yield Path(tmp)


def build_vedge_demo(out, *, stop=None, progress=None):
    with vedge_assets() as assets:
        devices=inventory(read_json(assets/"inventory.json"))
        run(devices,Files(assets/"responses"),out,stop=stop,progress=progress)
    return verify(out)


@contextmanager
def switching_assets():
    source = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1])) / "examples" / "switching"
    if source.is_dir():
        yield source
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy_wheel_resources(Path(tmp), "relaymap_switching",
                             r"(?:per-vlan/)?(?:inventory\.json|responses/[\w-]+/(?:[a-z_]+|stp\.[0-9]{1,4})\.txt)")
        yield Path(tmp)


def build_switching_demo(out, *, stop=None, progress=None, per_vlan=False):
    with switching_assets() as assets:
        if per_vlan:
            assets = assets / "per-vlan"
        choices = inventory(read_json(assets / "inventory.json"))
        run(choices, Files(assets / "responses"), out, stop=stop, progress=progress)
    return verify(out)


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


def _summaries(after, before, rules):
    results = [r for device in after["devices"] for r in device["results"]]
    info = {"current": _receipt(after), "incomplete": connections(after)["incomplete"],
            "parsed": sum(r["status"] == "ok" for r in results), "requested": len(results)}
    info.update(context(after))
    delta=assessment=None
    if "refresh" in after:
        info["current_coverage"]=coverage(after)
    if before is not None:
        info["baseline"] = _receipt(before)
        if after.get("refresh",{}).get("parent_id")==before["id"]:
            info["lineage"]=assert_lineage(before,after)
        delta = changes(before, after)
        info["changes"] = delta["summary"]
        info["caveats"] = delta["caveats"]
        info["incomplete"] |= bool(delta["caveats"])
    if rules is not None:
        validate_rules(rules)
        assessment = evaluate(after, rules)
        info["checks"] = assessment["summary"]
        info["incomplete"] |= bool(assessment["summary"].get("unknown"))
    return info,delta,assessment


def _save(out, after, before, rules):
    info,delta,assessment=_summaries(after,before,rules)
    if delta is not None:
        write(out/"changes.json",encode(delta))
    if assessment is not None:
        write(out/"checks.json",encode(rules))
        write(out/"evaluations.json",encode(assessment))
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


def build_scope_demo(out, *, stop=None, progress=None):
    from .collection_scope import prepare
    with lab_assets() as assets:
        selected=prepare(inventory(read_json(assets/"inventory.json")),read_json(assets/"filters.json"))
        run(selected,Files(assets/"before"),out,stop=stop,progress=progress)
    return verify(out)


def build_lab(out, *, stop=None, progress=None, refresh=False, site_limits=False):
    """Two independent, isolated file imports. A missing after file stays missing."""
    with lab_assets() as assets:
        spec = inventory(read_json(assets / "inventory.json"))
        limits=read_json(assets / "session-limits.json") if site_limits else None
        rules = read_json(assets / "checks.json")
        validate_rules(rules)
        out.mkdir(parents=True, exist_ok=False, mode=0o700)
        run(spec,Files(assets/"before"),out/"before",stop=stop,progress=progress,limits=limits)
        run(spec,Files(assets/"after"),out/"after",stop=stop,progress=progress,limits=limits,
            refresh=out/"before" if refresh else None,selected=("core-01","border-01") if refresh else ())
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
    expected,delta,assessment=_summaries(current,earlier,rules)
    expected["report_sha256"]=digest(data)
    if "refresh" in current and ("lineage" not in expected or receipt.get("lineage")!=expected["lineage"]):
        raise ValueError("invalid refresh lineage")
    if (encode(receipt)!=encode(expected) or read_file(folder / "report.html", MAX_VIEW) != data
            or read_file(folder / "changes.json", MAX_VIEW) != encode(delta)
            or read_file(folder / "evaluations.json", MAX_VIEW) != encode(assessment)):
        raise ValueError("paired workspace differs from its records")
    return receipt
