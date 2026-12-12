"""Operator entry points. Only collect opens SSH connections."""

import argparse
import getpass
import json
import sys
import warnings
from pathlib import Path

from . import __version__
from .accounts import KEY, Login, close_logins, groups, uses_accounts
from .analysis import compare, find, lookup
from .catalog import COMMANDS
from .changes import changes
from .checks import assurance, columns, evaluate
from .connections import connections
from .editor import read_inventory
from .engine import (
    MAX_BODY,
    SSH,
    BoundNetwork,
    Files,
    Network,
    continuation,
    digest,
    encode,
    recover,
    run,
    verify,
)
from .facts import inventory_facts
from .inventory import identify, read_file, read_json
from .jobs import inspect_result, job_status, preview
from .paths import adjacency, route_candidates
from .preflight import inspect_local
from .workspace import build_lab, build_routing_demo, build_workspace


def _parser():
    parser = argparse.ArgumentParser(prog="relaymap", description="Collect and replay network snapshots")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="action", required=True)
    meraki = sub.add_parser("meraki", help="scoped Dashboard GETs, file import and request evidence")
    choices = meraki.add_subparsers(dest="operation", required=True)
    choices.add_parser("demo", help="run the included offline Dashboard simulation").add_argument(
        "--out", type=Path, required=True)
    for action in ("plan", "import", "collect"):
        adapter = choices.add_parser(action)
        adapter.add_argument("scope", type=Path)
        if action == "import":
            adapter.add_argument("folder", type=Path)
        if action != "plan":
            adapter.add_argument("--out", type=Path, required=True)
    review = choices.add_parser("evidence")
    review.add_argument("snapshot", type=Path)
    review.add_argument("--table", choices=("requests","ports","issues","stacks"), default="requests")
    sub.add_parser("catalog", help="list supported platform and command pairs")
    readiness=sub.add_parser("preflight",help="check local account assignments and trust material without connections")
    readiness.add_argument("inventory",type=Path)
    readiness.add_argument("--known-hosts",type=Path)
    readiness.add_argument("--ca-file",type=Path)
    readiness.add_argument("--continue-from",type=Path)
    readiness.add_argument("--parent-sha256")
    state = sub.add_parser("status", help="read durable progress without contacting devices")
    state.add_argument("run", type=Path)
    reason = sub.add_parser("discovery", help="inspect the evidence for each listed non-seed")
    reason.add_argument("snapshot", type=Path)
    lab = sub.add_parser("lab", help="replay two simulated multi-vendor runs offline")
    lab.add_argument("--out", type=Path, required=True)
    routing = sub.add_parser("routing-demo", help="exercise two overlapping IPv4 routing scopes offline")
    routing.add_argument("--out", type=Path, required=True)
    routing.add_argument("--accounts",action="store_true",help="include example labels and login methods, still offline")
    report = sub.add_parser("workspace", help="make an offline analysis workspace from verified inputs")
    report.add_argument("current", type=Path)
    report.add_argument("--before", type=Path, help="optional baseline snapshot folder")
    report.add_argument("--rules", type=Path, help="optional checks JSON")
    report.add_argument("--out", type=Path, required=True)
    identify_file = sub.add_parser("identify", help="classify an offline version response")
    identify_file.add_argument("file", type=Path)
    connectivity = sub.add_parser("connections", help="show per-device sessions and skipped work")
    connectivity.add_argument("snapshot", type=Path)
    p = sub.add_parser("fields", help="list exact columns from the installed templates")
    p.add_argument("platform")
    p.add_argument("dataset")
    p = sub.add_parser("check", help="evaluate a local rule file against verified parsed evidence")
    p.add_argument("snapshot", type=Path)
    p.add_argument("rules", type=Path)
    p = sub.add_parser("assurance", help="show review candidates from captured observations")
    p.add_argument("snapshot", type=Path)
    facts = sub.add_parser("inventory", help="normalized device, part, address, interface and peer evidence")
    facts.add_argument("snapshot", type=Path)
    facts.add_argument("--table", choices=("devices", "components", "addresses", "interfaces", "peers", "identity_review"))
    p = sub.add_parser("path", help="find a chain of observed neighbor port pairs")
    p.add_argument("snapshot", type=Path)
    p.add_argument("source")
    p.add_argument("target")
    p.add_argument("--one-sided", action="store_true", help="allow links reported from just one device")
    p = sub.add_parser("explain", help="follow captured IPv4 route candidates offline")
    p.add_argument("snapshot", type=Path)
    p.add_argument("source")
    p.add_argument("destination")
    p.add_argument("--vrf")
    p.add_argument("--max-hops", type=int, default=16)
    for action, message in [
        ("plan", "validate inventory and print the collection plan offline"),
        ("collect", "collect from approved addresses using SSH or a verified HTTPS API"),
        ("import", "read offline responses or indexed toolkit captures"),
    ]:
        p = sub.add_parser(action, help=message)
        p.add_argument("inventory", type=Path)
        p.add_argument("--continue-from", type=Path, help="verified interrupted recovery with this exact inventory")
        p.add_argument("--parent-sha256", help="trusted SHA-256 of the recovery snapshot")
        if action == "plan":
            continue
        if action == "collect":
            p.add_argument("--username", help="required for single-password collection, omit for named accounts")
            p.add_argument("--known-hosts", type=Path, help="required for inventories containing SSH")
            p.add_argument("--ca-file", type=Path, help="trusted CA bundle for API devices (PEM)")
            p.add_argument("--login-timeout", type=int, help="separate SSH login deadline in seconds")
            p.add_argument("--timeout", type=int, default=20, help="seconds per exchange (1–600)")
        else:
            p.add_argument("folder", type=Path)
            p.add_argument("--toolkit", action="store_true", help="read indexed Cisco toolkit archives")
        p.add_argument("--out", type=Path, required=True, help="new snapshot directory")
        p.add_argument("--workers", type=int, default=4)
        p.add_argument("--max-bytes", type=int, default=4194304)
    p = sub.add_parser("replay", help="verify digests and regenerate rows and links in memory")
    p.add_argument("snapshot", type=Path)
    p.add_argument("--expected", help="trusted snapshot SHA-256")
    p.add_argument("--report", type=Path, help="write a new report when the original is missing")
    p = sub.add_parser("recover", help="salvage complete commands and device journals offline")
    p.add_argument("snapshot", type=Path)
    p.add_argument("--out", type=Path, required=True)
    for name, help_text in [("compare", "compare exact rows and report coverage gaps"),
                            ("changes", "distinguish changed records, timers, bindings and lost evidence")]:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("before", type=Path)
        p.add_argument("after", type=Path)
    p = sub.add_parser("route", help="longest IPv4 prefix match in captured routes")
    p.add_argument("snapshot", type=Path)
    p.add_argument("device")
    p.add_argument("address")
    p.add_argument("--vrf")
    p = sub.add_parser("find", help="find a value across all captured tables")
    p.add_argument("snapshot", type=Path)
    p.add_argument("term")
    p.add_argument("--offset", type=int, default=0)
    p.add_argument("--limit", type=int, default=200)
    p = sub.add_parser("inspect", help="page a device table and optionally save its verified response bytes")
    p.add_argument("snapshot", type=Path)
    p.add_argument("device")
    p.add_argument("dataset")
    p.add_argument("--offset", type=int, default=0)
    p.add_argument("--limit", type=int, default=100)
    p.add_argument("--raw-out", type=Path, help="new private output file for the captured CLI response")
    p = sub.add_parser("locate", help="correlate ARP and MAC observations without assuming attachment")
    p.add_argument("snapshot", type=Path)
    p.add_argument("query")
    return parser


def _print(data):
    print(json.dumps(data, ensure_ascii=True, indent=2))


def _summary(path, snapshot):
    devices = snapshot["devices"]
    results = [r for d in devices for r in d["results"]]
    ok = sum(r["status"] == "ok" for r in results)
    info = {"snapshot": snapshot["id"], "source": snapshot["source"], "devices": len(devices),
            "requested": len(results), "parsed": ok, "rows": sum(len(r["rows"]) for r in results),
            "observations": len(snapshot["links"]), "gaps": len(results) - ok,
            "sha256": digest(encode(snapshot)), "directory": str(path.resolve())}
    if "continuation" in snapshot:
        info["parent"] = snapshot["continuation"]["parent_id"]
        info["retained"] = len(snapshot["continuation"]["retained"])
    controller = snapshot.get("controller", {})
    if controller:
        info.update(controller_requests=len(controller["requests"]), review_items=len(controller["issues"]),
                    incomplete=controller["incomplete"], halt=controller["halt"])
    _print(info)
    return 0 if ok == len(results) and snapshot["source"] != "recovery" and not controller.get("incomplete") else 2


def _meraki(args):
    from .meraki_capture import check_live, collect, proposal
    from .meraki_contract import parse_scope
    from .meraki_input import Dashboard, Responses
    if args.operation == "demo":
        from .workspace import controller_assets
        with controller_assets() as assets:
            scope = parse_scope(read_json(assets / "scope.json"))
            collect(scope, Responses(assets / "responses"), args.out)
        return _summary(args.out, verify(args.out))
    if args.operation == "evidence":
        snap = verify(args.snapshot)
        if "controller" not in snap:
            raise ValueError("expected a Dashboard snapshot")
        report = snap["controller"]
        _print({"id":snap["id"],"scope":snap["scope"],"incomplete":report["incomplete"],
                args.table:report[args.table]})
        return 2 if report["incomplete"] else 0
    scope = parse_scope(read_json(args.scope))
    if args.operation == "plan":
        _print(proposal(scope))
        return 0
    if args.out.exists():
        raise FileExistsError
    if args.operation == "collect":
        check_live(scope)
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            source = Dashboard(getpass.getpass("Meraki Dashboard read-only bearer token (hidden): "))
    else:
        source = Responses(args.folder)
    collect(scope,source,args.out)
    return _summary(args.out,verify(args.out))


def _bound_source(devices,args,needs_tls):
    """Resolve only the accounts needed by this exact, reviewed continuation."""
    if args.username is not None:
        raise ValueError("omit --username for named accounts and SSH keys")
    retained=()
    if args.continue_from:
        parent,kept=continuation(args.continue_from,devices,expected=args.parent_sha256,
                                 source="network" if needs_tls else "ssh",limit=args.max_bytes)
        args.parent_sha256=parent["parent_sha256"]
        retained=tuple(kept)
    logins={}
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error",getpass.GetPassWarning)
            for group in groups(devices,retained):
                count=len(group.indices)
                targets="1 device" if count==1 else f"{count} devices"
                print(f"Account {group.label}  ·  {group.method}  ·  {targets}",file=sys.stderr)
                print("Username: ",file=sys.stderr,end="",flush=True)
                user=input()
                if group.method==KEY:
                    print("Local OpenSSH key path: ",file=sys.stderr,end="",flush=True)
                    key_file=input()
                    if not key_file:
                        raise ValueError("choose an OpenSSH key file")
                    logins[group.label]=Login(user,getpass.getpass("Key passphrase (hidden, blank if none): "),
                                              key_file=key_file)
                else:
                    logins[group.label]=Login(user,getpass.getpass("Password (hidden): "))
        return BoundNetwork(devices,logins,args.known_hosts,args.timeout,ca_file=args.ca_file,
                            login_timeout=args.login_timeout,retained=retained)
    except BaseException:
        close_logins(logins)
        raise


def _execute(args):
    if args.action == "meraki":
        return _meraki(args)
    if args.action == "routing-demo":
        return _summary(args.out,build_routing_demo(args.out,accounts=args.accounts))
    if args.action == "discovery":
        snap = verify(args.snapshot)
        if "discovery" not in snap:
            raise ValueError("no discovery trail in this earlier format")
        _print({"snapshot": snap["id"], "discovery": snap["discovery"]})
        return 2 if any(r["round"] is None or r["conflicts"] for r in snap["discovery"]) else 0
    if args.action == "status":
        result = job_status(args.run)
        _print(result)
        return 0 if result["state"] == "verified" and not result.get("incomplete") else 2
    if args.action in {"lab", "workspace"}:
        if args.action == "lab":
            info = build_lab(args.out)
        else:
            info = build_workspace(args.current, args.out, before=args.before, rules=args.rules)
        _print({**info, "report": str((args.out / "report.html").resolve())})
        if info.get("checks", {}).get("fail"):
            return 3
        return 2 if info["incomplete"] else 0
    if args.action == "fields":
        _print(list(columns(args.platform, args.dataset)))
        return 0
    if args.action == "changes":
        result = changes(verify(args.before), verify(args.after))
        _print(result)
        return 2 if result["caveats"] else 0
    if args.action == "check":
        snap = verify(args.snapshot)
        result = evaluate(snap, read_json(args.rules))
        _print(result)
        if result["summary"].get("fail"):
            return 3
        return 2 if (result["summary"].get("unknown") or result["source"] == "recovery"
                     or snap.get("controller", {}).get("incomplete")) else 0
    if args.action == "assurance":
        snap = verify(args.snapshot)
        result = assurance(snap)
        _print(result)
        return 2 if (result["gaps"] or result["review"] or result["source"] == "recovery"
                     or snap.get("controller", {}).get("incomplete")) else 0
    if args.action == "inventory":
        snap = verify(args.snapshot)
        facts = inventory_facts(snap)
        _print(facts if not args.table else {"snapshot": snap["id"], args.table: facts[args.table]})
        return 2 if connections(snap)["incomplete"] else 0
    if args.action == "path":
        result = adjacency(verify(args.snapshot), args.source, args.target, one_sided=args.one_sided)
        _print(result)
        return 0 if result["status"] == "reciprocal_chain" else 2
    if args.action == "explain":
        result = route_candidates(verify(args.snapshot), args.source, args.destination, args.vrf, max_hops=args.max_hops)
        _print(result)
        uncertain = any(b["stop"] not in {"connected_route", "local_route"} for b in result["branches"])
        return 2 if result["truncated"] or uncertain or not result["branches"] else 0
    if args.action == "identify":
        _print({"matched_profile": identify(read_file(args.file, MAX_BODY))})
        return 0
    if args.action == "connections":
        result = connections(verify(args.snapshot))
        _print(result)
        return 2 if result["incomplete"] else 0
    if args.action == "catalog":
        _print(COMMANDS)
        return 0
    if args.action == "compare":
        result = compare(verify(args.before), verify(args.after))
        _print(result)
        return 2 if result["not_comparable"] else 0
    if args.action == "inspect":
        result = inspect_result(args.snapshot, args.device, args.dataset, offset=args.offset,
                                limit=args.limit, raw_out=args.raw_out)
        _print(result)
        return 0 if result["status"] == "ok" else 2
    if args.action == "find":
        result = find(verify(args.snapshot), args.term, offset=args.offset, limit=args.limit)
        _print(result)
        return 2 if result["coverage_gaps"] else 0
    if args.action == "locate":
        from .endpoint import locate
        result = locate(verify(args.snapshot), args.query)
        _print(result)
        return 0 if result["status"] == "matched" else 2
    if args.action == "route":
        result = lookup(verify(args.snapshot), args.device, args.address, args.vrf)
        _print(result)
        return 0 if result["status"] == "matched" else 2
    if args.action == "replay":
        replay = verify(args.snapshot, expected=args.expected, check_report=args.report is None)
        if args.report:
            from .engine import write
            from .report import render
            write(args.report, render(replay).encode())
        return _summary(args.snapshot, replay)
    if args.action == "recover":
        recover(args.snapshot, args.out)
        return _summary(args.out, verify(args.out))

    devices = read_inventory(args.inventory)
    if args.parent_sha256 and not args.continue_from:
        raise ValueError("a parent digest requires a continuation")
    if args.action == "plan":
        _print(preview(devices, args.continue_from, expected=args.parent_sha256))
        return 0
    if args.action=="preflight":
        retained=()
        if args.continue_from:
            kind="network" if any(d.transport!="ssh" for d in devices) else "ssh"
            _,kept=continuation(args.continue_from,devices,expected=args.parent_sha256,source=kind)
            retained=tuple(kept)
        assessment=inspect_local(devices,known_hosts=args.known_hosts,ca_file=args.ca_file,retained=retained)
        _print(assessment)
        return 2 if assessment["attention"] else 0
    if args.action == "collect":
        needs_pins = any(d.transport == "ssh" for d in devices)
        needs_tls = any(d.transport != "ssh" for d in devices)
        if needs_pins and (not args.known_hosts or not args.known_hosts.is_file()):
            raise ValueError("a known-hosts file is required for SSH")
        if not needs_tls and args.ca_file:
            raise ValueError("CA bundle requires an HTTPS device")
        if (not 1 <= args.timeout <= 600
                or args.login_timeout is not None and not 1 <= args.login_timeout <= 600):
            raise ValueError("check timeouts")
        if args.out.exists():
            raise FileExistsError
        if uses_accounts(devices):
            source=_bound_source(devices,args,needs_tls)
        else:
            if not args.username or not args.username.strip():
                raise ValueError("--username is required for single-password collection")
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                password = getpass.getpass("Device password (hidden): ")
            if not password:
                raise ValueError("password required")
            if needs_tls:
                source = Network(args.username, password, args.known_hosts, args.timeout,
                                 login_timeout=args.login_timeout, ca_file=args.ca_file)
            else:
                source = SSH(args.username, password, args.known_hosts, args.timeout,
                             login_timeout=args.login_timeout)
    else:
        if args.toolkit and any(d.platform not in {"cisco_ios", "cisco_nxos"} for d in devices):
            raise ValueError("toolkit import requires Cisco profiles")
        source = Files(args.folder, args.toolkit)

    def progress(i, record):
        count = sum(r["status"] == "ok" for r in record["results"])
        print(f"Device {i + 1}  {record['status']}  {count}/{len(record['results'])}", file=sys.stderr)

    run(devices, source, args.out, workers=args.workers, limit=args.max_bytes, progress=progress,
        resume=args.continue_from, expected=args.parent_sha256)
    return _summary(args.out, verify(args.out))


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        return _execute(args)
    except FileExistsError:
        message = "output already exists, choose a new destination"
    except FileNotFoundError:
        message = "required local file or folder missing"
    except (getpass.GetPassWarning, EOFError):
        message = "a terminal with hidden password input is required"
    except KeyboardInterrupt:
        print("Interrupted. Inspect durable receipts with status, then recover into a new folder.", file=sys.stderr)
        return 130
    except ValueError as exc:
        message = str(exc)
    except OSError:
        message = "could not read or write local files"
    print(f"RelayMap error — {message}", file=sys.stderr)
    return 1
