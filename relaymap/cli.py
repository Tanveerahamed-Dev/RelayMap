"""Operator entry points. Only collect opens SSH connections."""

import argparse
import getpass
import json
import sys
import warnings
from pathlib import Path

from . import (
    __version__,
    activity,
    campus_access,
    collection_scope,
    decisions,
    scheduling,
    seed_history,
    site_jobs,
    ssh_response,
    switching,
    timings,
    vedge,
)
from .accounts import KEY, Login, close_logins, groups, uses_accounts
from .analysis import compare, find, lookup
from .catalog import COMMANDS, profile_commands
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
from .identification import VERSION_PROFILES
from .inventory import DETECTABLE, classify, identify, read_file, read_json
from .jobs import inspect_result, job_status, preview
from .meraki_observations import TABLES as DASHBOARD_TABLES
from .meraki_observations import observations
from .paths import adjacency, route_candidates
from .preflight import inspect_local
from .refresh import assert_lineage, context, coverage, freshness, previous
from .refresh import prepare as refresh_selection
from .wireless import TABLES as WIRELESS_TABLES
from .wireless import wireless_facts
from .workspace import (
    build_access_demo,
    build_chassis_demo,
    build_forwarding_demo,
    build_identification_demo,
    build_ip_demo,
    build_lab,
    build_limit_demo,
    build_manager_demo,
    build_routeros_demo,
    build_routing_demo,
    build_scope_demo,
    build_switching_demo,
    build_vedge_demo,
    build_wireless_demo,
    build_workspace,
    build_xr_demo,
)


def _parents(parser):
    parser.add_argument("--ssh-response-seconds",type=int,help="absolute SSH response deadline (1–10800 seconds)")
    parser.add_argument("--ssh-idle-ms",type=int,help="optional maximum silence before or between SSH reads")
    parser.add_argument("--ssh-quiet-ms",type=int,help="silence required after a prompt (100–5000 ms, default 500)")
    parser.add_argument("--job-sha256",help="trusted digest of a portable site job, required for live site collection")
    parser.add_argument("--seed-from",type=Path,help="verified historical basis for additional first-round devices")
    parser.add_argument("--seed-device",action="append",default=[],metavar="DEVICE",help="explicit non-seed name, repeat for each")
    parser.add_argument("--seed-sha256",help="historical seed review digest from plan, required for live use")
    window=parser.add_mutually_exclusive_group()
    window.add_argument("--seed-days",type=int,help="maximum age of version evidence in days")
    window.add_argument("--seed-since",help="earliest version observation date in UTC, YYYY-MM-DD")
    parser.add_argument("--scope-sha256",help="expected digest of a saved filtered inventory")
    parser.add_argument("--limits",type=Path,help="local per-account and site limits JSON")
    parser.add_argument("--workers",type=int,help="overall concurrent device limit (1 to 32, normally 4)")
    original=parser.add_mutually_exclusive_group()
    original.add_argument("--continue-from",type=Path,help="verified interrupted recovery for this inventory")
    original.add_argument("--refresh-from",type=Path,help="verified device snapshot to refresh into a new folder")
    parser.add_argument("--select",action="append",default=[],metavar="DEVICE",help="exact device name, repeat for each selection")
    parser.add_argument("--allow-retained-discovery",action="store_true",
                        help="allow observations from unselected baseline devices to qualify selected non-seeds")
    parser.add_argument("--parent-sha256",help="separately retained digest of the parent snapshot")


def _parser():
    parser = argparse.ArgumentParser(prog="relaymap", description="Collect and replay network snapshots")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--activity",action="store_true",help="stream redacted collection stages to stderr, before a collection subcommand")
    parser.add_argument("--activity-report",type=Path,metavar="FILE.html",help="save a separate offline stage log for this collection")
    sub = parser.add_subparsers(dest="action", required=True)
    from .batch_cli import configure as configure_batch
    configure_batch(sub)
    from .gap_cli import configure as configure_gaps
    configure_gaps(sub)
    from .archive_cli import configure as configure_archive
    configure_archive(sub)
    sources=sub.add_parser("sources",help="trace reviewed CLI and controller bindings offline")
    tasks=sources.add_subparsers(dest="operation",required=True)
    lookup=tasks.add_parser("show",help="return source definitions for a profile and optional key")
    lookup.add_argument("profile")
    lookup.add_argument("dataset",nargs="?")
    matrix=tasks.add_parser("coverage",help="compare exact CLI text to the pinned public family pages")
    matrix.add_argument("--family",help="family label listed by sources coverage")
    matrix.add_argument("--row",type=int,help="one-based row in that family table")
    for operation in ("build","verify"):
        action=tasks.add_parser(operation)
        action.add_argument("--plan",type=Path,help="optional inventory, site job or controller scope")
        if operation=="build":
            action.add_argument("--out",type=Path,required=True)
        else:
            action.add_argument("out",type=Path)
            action.add_argument("--expected",help="source report SHA-256 kept separately")
    timing=sub.add_parser("ssh-reads",help="review recorded SSH response limits, gaps and prompt candidates offline")
    timing.add_argument("run",type=Path)
    timing.add_argument("--expected",help="trusted snapshot SHA-256")
    timing.add_argument("--device",help="exact device name")
    sites=sub.add_parser("sites",help="prepare site jobs and review independently verified returns")
    tasks=sites.add_subparsers(dest="operation",required=True)
    prepare=tasks.add_parser("prepare")
    prepare.add_argument("--site",nargs=3,action="append",required=True,metavar=("SITE","METHOD","INVENTORY"))
    prepare.add_argument("--site-limits",nargs=2,action="append",default=[],metavar=("SITE","LIMITS"))
    prepare.add_argument("--workers",type=int,help="per-collector count from 1 to 32")
    prepare.add_argument("--out",type=Path,required=True)
    review=tasks.add_parser("review")
    review.add_argument("plan",type=Path)
    review.add_argument("--expected",help="digest of the site manifest")
    tasks.add_parser("demo").add_argument("--out",type=Path,required=True)
    for operation in ("build","verify"):
        cmd=tasks.add_parser(operation)
        if operation=="build":
            cmd.add_argument("--out",type=Path,required=True)
        else:
            cmd.add_argument("out",type=Path)
            cmd.add_argument("--expected",help="trusted site review receipt digest")
        cmd.add_argument("--plan",type=Path,help="folder containing manifest and jobs")
        cmd.add_argument("--returns",type=Path,help="folder of returns named by site")
        cmd.add_argument("--plan-sha256",help="trusted manifest digest")
        cmd.add_argument("--run",action="append",nargs=2,default=[],metavar=("LABEL","SNAPSHOT"))
        cmd.add_argument("--pin",action="append",nargs=2,default=[],metavar=("LABEL","SHA256"))
    threshold = sub.add_parser("route-limits", help="review routing table ceilings and summary decisions")
    access=sub.add_parser("access",help="review Cisco AP, DHCP snooping and switch port evidence")
    access_ops=access.add_subparsers(dest="operation",required=True)
    access_ops.add_parser("demo").add_argument("--out",type=Path,required=True)
    view=access_ops.add_parser("evidence")
    view.add_argument("run",type=Path)
    view.add_argument("--table",choices=campus_access.TABLES)
    view.add_argument("--expected",help="trusted snapshot SHA-256")
    limit_ops=threshold.add_subparsers(dest="operation",required=True)
    limit_ops.add_parser("demo").add_argument("--out",type=Path,required=True)
    decisions=limit_ops.add_parser("evidence")
    decisions.add_argument("run",type=Path)
    decisions.add_argument("--expected",help="separately retained snapshot SHA-256")
    ipv4=sub.add_parser("ipv4",help="compare recorded Cisco interface and VRF observations offline")
    ip_ops=ipv4.add_subparsers(dest="operation",required=True)
    ip_ops.add_parser("demo").add_argument("--out",type=Path,required=True)
    evidence_ip=ip_ops.add_parser("evidence")
    evidence_ip.add_argument("run",type=Path)
    evidence_ip.add_argument("--expected",help="separately retained snapshot SHA-256")
    fwd=sub.add_parser("forwarding",help="inspect captured Cisco forwarding tables and compare one destination offline")
    cases=fwd.add_subparsers(dest="operation",required=True)
    cases.add_parser("demo").add_argument("--out",type=Path,required=True)
    for action in ("coverage","lookup"):
        cmd=cases.add_parser(action)
        cmd.add_argument("run",type=Path)
        cmd.add_argument("--expected",help="separately retained snapshot digest")
        if action=="lookup":
            cmd.add_argument("device")
            cmd.add_argument("address")
            cmd.add_argument("--table",choices=("fib","cef_detail"))
    from .junos_chassis import TABLES as CHASSIS_TABLES
    chassis = sub.add_parser("chassis", help="review Junos members, ports, device tables and numbered versions")
    tasks = chassis.add_subparsers(dest="operation", required=True)
    tasks.add_parser("demo").add_argument("--out",type=Path,required=True)
    evidence = tasks.add_parser("evidence")
    evidence.add_argument("run",type=Path)
    evidence.add_argument("--table",choices=CHASSIS_TABLES)
    evidence.add_argument("--expected",help="separately retained snapshot SHA-256")
    from .xr import TABLES as XR_TABLES
    ios_xr = sub.add_parser("xr", help="review IOS XR routing, backup paths and scoped discovery")
    tasks = ios_xr.add_subparsers(dest="operation",required=True)
    tasks.add_parser("demo").add_argument("--out",type=Path,required=True)
    evidence = tasks.add_parser("evidence")
    evidence.add_argument("run", type=Path)
    evidence.add_argument("--expected",help="separately retained snapshot SHA-256")
    evidence.add_argument("--table",choices=XR_TABLES)
    ros=sub.add_parser("routeros",help="inspect MikroTik RouterOS observations offline")
    tasks=ros.add_subparsers(dest="operation",required=True)
    tasks.add_parser("demo").add_argument("--out",type=Path,required=True)
    for operation in ("evidence","route"):
        cmd=tasks.add_parser(operation)
        cmd.add_argument("run",type=Path)
        cmd.add_argument("--expected",help="separately retained snapshot SHA-256")
        if operation=="route":
            cmd.add_argument("device")
            cmd.add_argument("address")
            cmd.add_argument("--context-row",type=int,help="one-based row with the desired routing table and mark")
    seeds=sub.add_parser("seeds",help="inspect evidence for reviewed starts from an earlier direct-device run")
    tasks=seeds.add_subparsers(dest="operation",required=True)
    tasks.add_parser("demo").add_argument("--out",type=Path,required=True)
    query=tasks.add_parser("review")
    query.add_argument("inventory",type=Path)
    query.add_argument("basis",type=Path)
    query.add_argument("--expected",help="separately retained basis snapshot digest")
    window=query.add_mutually_exclusive_group(required=True)
    window.add_argument("--days",type=int)
    window.add_argument("--since",metavar="YYYY-MM-DD")
    query=tasks.add_parser("evidence")
    query.add_argument("run",type=Path)
    query.add_argument("--basis",type=Path,help="replay the original run and independently recheck every selected device")
    query.add_argument("--expected",help="separately retained run digest")
    reference=sub.add_parser("reference",help="compare local IP Fabric exports with a verified snapshot")
    tasks=reference.add_subparsers(dest="operation",required=True)
    for action in ("compare","verify","demo"):
        cmd=tasks.add_parser(action)
        if action=="verify":
            cmd.add_argument("out",type=Path,help="existing comparison directory")
            cmd.add_argument("--expected",help="separately retained receipt SHA-256")
        else:
            cmd.add_argument("--out",required=True,type=Path)
        if action!="demo":
            shape={"nargs":"?"} if action=="verify" else {}
            cmd.add_argument("snapshot",type=Path,**shape)
            cmd.add_argument("inventory",type=Path,help="Device Inventory Search CSV or JSON",**shape)
            cmd.add_argument("--device-json",action="append",default=[],type=Path,help="one device file, repeat in order")
            cmd.add_argument("--snapshot-sha256",help="separately retained snapshot SHA-256")
            cmd.add_argument("--inventory-sha256",help="separately retained inventory SHA-256")
    mode=sub.add_parser("scope",help="reduce device and dataset selections without opening a connection")
    stages=mode.add_subparsers(dest="operation",required=True)
    for operation in ("preview","save","review","evidence","demo"):
        stage=stages.add_parser(operation)
        if operation in ("preview","save"):
            stage.add_argument("inventory",type=Path)
            stage.add_argument("filters",type=Path)
        if operation in ("review","evidence"):
            stage.add_argument("source",type=Path)
            stage.add_argument("--expected",help="scope digest for review or snapshot digest for evidence")
        if operation in ("save","demo"):
            stage.add_argument("--out",type=Path,required=True)
    history=sub.add_parser("history",help="review verified local snapshots together without device access")
    tasks=history.add_subparsers(dest="operation",required=True)
    for name in ("build","demo","verify","trace"):
        task=tasks.add_parser(name)
        if name=="build":
            task.add_argument("source",type=Path)
        if name in ("build","demo"):
            task.add_argument("--out",type=Path,required=True)
        else:
            task.add_argument("folder",type=Path)
            task.add_argument("--source",type=Path,help="independently replay the original snapshot folders")
            task.add_argument("--expected",help="separately retained history digest")
        if name=="trace":
            task.add_argument("query")
    from .apic_cli import configure as configure_apic
    configure_apic(sub)
    from .catalyst_cli import configure
    configure(sub)
    from .manager_analysis import TABLES as MANAGER_TABLES
    manager=sub.add_parser("manager",help="review Cisco SD-WAN Manager records or collect selected read-only tables")
    actions=manager.add_subparsers(dest="operation",required=True)
    for operation in ("demo","plan","import-export","files","collect","evidence"):
        cmd=actions.add_parser(operation)
        if operation in ("plan","files","collect"):
            cmd.add_argument("scope",type=Path)
        if operation in ("files","import-export","evidence"):
            cmd.add_argument("source",type=Path)
        if operation in ("demo","files","import-export","collect"):
            cmd.add_argument("--out",type=Path,required=True)
        if operation=="collect":
            cmd.add_argument("--ca-file",type=Path)
            cmd.add_argument("--timeout",type=int,default=20)
        if operation in ("files","collect"):
            cmd.add_argument("--plan-sha256",help="separately retained digest from manager plan")
        if operation=="evidence":
            cmd.add_argument("--expected",help="separately retained snapshot SHA-256")
            cmd.add_argument("--table",choices=MANAGER_TABLES)
    meraki = sub.add_parser("meraki", help="scoped Dashboard GETs, file import and request evidence")
    choices = meraki.add_subparsers(dest="operation", required=True)
    example=choices.add_parser("demo", help="run the included offline Dashboard simulation")
    example.add_argument("--out", type=Path, required=True)
    example.add_argument("--network",action="store_true",help="use the routing, switching and wireless example")
    for action in ("plan", "import", "collect"):
        adapter = choices.add_parser(action)
        adapter.add_argument("scope", type=Path)
        if action == "import":
            adapter.add_argument("folder", type=Path)
        if action != "plan":
            adapter.add_argument("--out", type=Path, required=True)
    review = choices.add_parser("evidence")
    review.add_argument("snapshot", type=Path)
    review.add_argument("--table", choices=("requests","ports","issues","stacks",*DASHBOARD_TABLES), default="requests")
    review.add_argument("--expected",help="separately retained snapshot SHA-256")
    sub.add_parser("catalog", help="list supported platform and command pairs")
    readiness=sub.add_parser("preflight",help="check local account assignments and trust material without connections")
    readiness.add_argument("inventory",type=Path)
    readiness.add_argument("--known-hosts",type=Path)
    readiness.add_argument("--ca-file",type=Path)
    _parents(readiness)
    parent=sub.add_parser("freshness",help="show current and earlier evidence and optionally verify the parent")
    parent.add_argument("snapshot",type=Path)
    parent.add_argument("--parent",type=Path)
    parent.add_argument("--parent-sha256")
    parent.add_argument("--expected")
    state = sub.add_parser("status", help="read durable progress without contacting devices")
    state.add_argument("run", type=Path)
    schedule=sub.add_parser("schedule",help="verify device slot usage against recorded session limits")
    schedule.add_argument("run",type=Path)
    schedule.add_argument("--expected",help="separately retained snapshot SHA-256")
    timing=sub.add_parser("timings",help="compare acquisition, evidence writes and parsing per device command")
    timing.add_argument("run",type=Path)
    timing.add_argument("--device",help="exact inventory name")
    timing.add_argument("--dataset",help="exact selected dataset")
    timing.add_argument("--expected",help="separately retained snapshot SHA-256")
    reason = sub.add_parser("discovery", help="inspect the evidence for each listed non-seed")
    reason.add_argument("snapshot", type=Path)
    lab = sub.add_parser("lab", help="replay two simulated multi-vendor runs offline")
    lab.add_argument("--out", type=Path, required=True)
    lab.add_argument("--refresh",action="store_true",help="refresh only the core and border in the follow-up")
    lab.add_argument("--site-limits",action="store_true",help="apply the sample account and site ceilings offline")
    routing = sub.add_parser("routing-demo", help="exercise two overlapping IPv4 routing scopes offline")
    routing.add_argument("--out", type=Path, required=True)
    routing.add_argument("--accounts",action="store_true",help="include example labels and login methods, still offline")
    sub.add_parser("vedge-demo",help="inspect simulated Viptela peers and VPN-scoped neighbors").add_argument(
        "--out",type=Path,required=True)
    wan=sub.add_parser("vedge",help="replay vEdge interfaces, ARP, control connections and OMP peers")
    wan.add_argument("run",type=Path)
    wan.add_argument("--table",choices=vedge.TABLES)
    wan.add_argument("--device",help="exact inventory name")
    wan.add_argument("--vpn",help="one VPN ID, interface and ARP tables only")
    wan.add_argument("--expected",help="separately retained snapshot SHA-256")
    wifi = sub.add_parser("wireless-demo", help="replay a simulated AireOS and wired campus offline")
    wifi.add_argument("--out", type=Path, required=True)
    wifi = sub.add_parser("wireless", help="inspect captured AireOS access points, WLANs and controller ports")
    wifi.add_argument("snapshot", type=Path)
    wifi.add_argument("--table", choices=WIRELESS_TABLES)
    report = sub.add_parser("workspace", help="make an offline analysis workspace from verified inputs")
    report.add_argument("current", type=Path)
    report.add_argument("--before", type=Path, help="optional baseline snapshot folder")
    report.add_argument("--rules", type=Path, help="optional checks JSON")
    report.add_argument("--out", type=Path, required=True)
    identify_file = sub.add_parser("identify", help="classify an offline version response")
    identify_file.add_argument("file", type=Path)
    identify_file.add_argument("--candidate",action="append",choices=VERSION_PROFILES,
                               help="limit offline matching to these reviewed profiles, repeat for each")
    identify_file.add_argument("--explain",action="store_true",help="show each parser decision")
    selection=sub.add_parser("identification",help="replay version decisions and the chosen follow-ups")
    selection.add_argument("run",type=Path)
    selection.add_argument("--device",help="exact inventory name")
    selection.add_argument("--expected",help="separately retained snapshot digest")
    sub.add_parser("identification-demo",help="compare eight approved command branches on simulated inputs").add_argument(
        "--out",type=Path,required=True)
    switch = sub.add_parser("switching", help="inspect per-VLAN observations from an offline snapshot")
    switch.add_argument("run", type=Path)
    switch.add_argument("--vlan", required=True, help="one VLAN ID from 1 to 4094")
    switch.add_argument("--source", help="first device of an optional chain")
    switch.add_argument("--target", help="last device of that chain")
    switch.add_argument("--table", choices=("links", "ports", "roots", "coverage"))
    switch.add_argument("--expected", help="separately retained snapshot SHA-256")
    lab_switches = sub.add_parser("switching-demo", help="compare VLANs on simulated switches offline")
    lab_switches.add_argument("--out", type=Path, required=True)
    lab_switches.add_argument("--per-vlan",action="store_true",help="review six conditional requests on IOS and NX-OS")
    audit=sub.add_parser("vlan-queries",help="review each selected spanning-tree request and its VLAN prerequisite")
    audit.add_argument("run",type=Path)
    audit.add_argument("--device",help="exact inventory name")
    audit.add_argument("--vlan",help="one VLAN ID")
    audit.add_argument("--expected",help="separately retained snapshot SHA-256")
    connectivity = sub.add_parser("connections", help="show per-device sessions and skipped work")
    connectivity.add_argument("snapshot", type=Path)
    p = sub.add_parser("fields", help="list exact columns from templates or controller contracts")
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
        _parents(p)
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
    if "collection_scope" in snapshot:
        info.update(collection_scope.summary(collection_scope.bind(snapshot)))
    if "site_job" in snapshot:
        info["site_job"]=snapshot["site_job"]
    from . import forwarding, ip_observations, junos_chassis, route_limit_view
    if ip_observations.available(snapshot):
        ipv4=ip_observations.observations(snapshot)
        info["ipv4"]={key:ipv4[key] for key in ("counts","limited","review")}
    if forwarding.available(snapshot):
        details=forwarding.summary(snapshot)
        info["forwarding"]={k:details[k] for k in ("requested","accepted","incomplete")}
    if junos_chassis.available(snapshot):
        detail=junos_chassis.observations(snapshot,compact=True)
        info["chassis"]={key:detail[key] for key in ("counts","incomplete","review_needed")}
    if campus_access.available(snapshot):
        current_access=campus_access.observations(snapshot,compact=True)
        info["access"]={key:value for key,value in current_access.items() if key not in campus_access.TABLES}
    if route_limit_view.available(snapshot):
        info["route_limits"]=route_limit_view.evidence(snapshot,include_rows=False)
    if "ssh_response" in snapshot.get("settings",{}):
        info["ssh_reads"]=ssh_response.report(snapshot,include_rows=False)
    if "seed_history" in snapshot:
        evidence=seed_history.evidence(snapshot)
        info.update(history_seeds=len(evidence["decisions"]),identity_confirmed=evidence["confirmed"],
                    seed_sha256=evidence["sha256"])
    if "continuation" in snapshot:
        info["parent"] = snapshot["continuation"]["parent_id"]
        info["retained"] = len(snapshot["continuation"]["retained"])
    if "limits" in snapshot.get("settings",{}):
        schedule=scheduling.summary(snapshot)
        info["schedule"]={k:schedule[k] for k in ("state","workers","processed","peak") if k in schedule}
    if "refresh" in snapshot:
        current=coverage(snapshot)
        info.update(**context(snapshot),mixed_times=bool(current["earlier_devices"]),current_coverage=current,
                    selected_devices=current["current_devices"],selected_datasets=current["requested"],
                    selected_parsed=current["parsed"])
    controller = snapshot.get("controller", {})
    if "apic" in snapshot:
        from .apic_model import summary
        info.update(summary(snapshot))
    if "catalyst" in snapshot:
        from .catalyst_model import summary
        info.update(summary(snapshot))
    if "manager" in snapshot:
        manager=snapshot["manager"]
        info.update(receipts=len(manager["receipts"]),withheld=len(manager["withheld"]),
                    unselected=manager["unselected"],incomplete=manager["incomplete"],halt=manager["halt"])
    if controller:
        info.update(controller_requests=len(controller["requests"]), review_items=len(controller["issues"]),
                    incomplete=controller["incomplete"], halt=controller["halt"])
        if "shared" in controller:
            groups=controller["shared"]
            info.update(shared_datasets=len(groups),shared_rows=sum(len(g["rows"]) for g in groups),
                        shared_gaps=sum(g["error"] is not None for g in groups))
    _print(info)
    return 0 if (ok == len(results) and snapshot["source"] != "recovery" and
                 not controller.get("incomplete") and not snapshot.get("manager",{}).get("incomplete")
                 and not snapshot.get("apic", {}).get("incomplete")
                 and not snapshot.get("catalyst", {}).get("incomplete")
                 and not previous(snapshot)) else 2


def _manager(args):
    from . import manager_analysis, manager_contract
    from .manager_capture import collect
    from .manager_input import Export, Manager, Responses
    if args.operation=="evidence":
        record=verify(args.source,expected=args.expected)
        info=manager_analysis.observations(record)
        if args.table:
            for key in manager_analysis.TABLES:
                if key!=args.table:
                    del info[key]
        _print(info)
        return 2 if record["manager"]["incomplete"] or info["counts"]["review"] else 0
    if args.operation=="demo":
        return _summary(args.out,build_manager_demo(args.out))
    if args.operation=="import-export":
        collect(None,Export(args.source),args.out)
        return _summary(args.out,verify(args.out))
    scope=manager_contract.parse_scope(read_json(args.scope))
    proposal=manager_contract.proposal(scope)
    pin=digest(encode(proposal))
    if args.operation=="plan":
        _print({**proposal,"plan_sha256":pin})
        return 0
    if args.plan_sha256 is not None and args.plan_sha256!=pin:
        raise ValueError("Manager plan digest mismatch")
    if args.out.exists():
        raise FileExistsError
    if args.operation=="collect":
        manager_contract.live_host(scope)
        if not 1<=args.timeout<=180:
            raise ValueError("choose an exchange timeout from 1 to 180 seconds")
        print(f"Manager {scope.manager}, port {scope.port}. Inventory and at most {proposal['max_requests']-1} selected GETs.",file=sys.stderr)
        with warnings.catch_warnings():
            warnings.simplefilter("error",getpass.GetPassWarning)
            source=Manager(scope,getpass.getpass("Manager bearer token (hidden): "),ca_file=args.ca_file,timeout=args.timeout)
    else:
        source=Responses(args.source)
    collect(scope,source,args.out)
    return _summary(args.out,verify(args.out))


def _meraki(args):
    from .meraki_capture import check_live, collect, proposal
    from .meraki_contract import parse_scope
    from .meraki_input import Dashboard, Responses
    if args.operation == "demo":
        from .workspace import controller_assets, dashboard_assets
        with (dashboard_assets() if args.network else controller_assets()) as assets:
            scope = parse_scope(read_json(assets / "scope.json"))
            collect(scope, Responses(assets / "responses"), args.out)
        return _summary(args.out, verify(args.out))
    if args.operation == "evidence":
        snap = verify(args.snapshot,expected=args.expected)
        if "controller" not in snap:
            raise ValueError("expected a Dashboard snapshot")
        report = snap["controller"]
        if args.table in DASHBOARD_TABLES:
            detail=observations(snap)
            truncated=args.table in detail["truncated"]
            _print({"id":snap["id"],"scope":snap["scope"],"incomplete":report["incomplete"],
                    "total":detail["totals"][args.table],"truncated":truncated,
                    args.table:detail[args.table]})
            return 2 if report["incomplete"] or truncated else 0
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


def _retained(devices,args,kind,limit=None,*,parent_settings=None,starts=None,assignment=None):
    if args.continue_from:
        info,kept=continuation(args.continue_from,devices,expected=args.parent_sha256,source=kind,limit=limit,
                                parent_settings=parent_settings,starts=starts,assignment=assignment)
        if info.get("refresh",{}).get("allow_retained_discovery"):
            print("This continuation uses retained baseline observations for selected conditional devices.",file=sys.stderr)
    elif args.refresh_from:
        info,kept=refresh_selection(args.refresh_from,devices,args.select,expected=args.parent_sha256,
                                     source=kind,limit=limit,allow_retained=args.allow_retained_discovery,
                                      parent_settings=parent_settings,starts=starts,assignment=assignment)
    else:
        return ()
    args.parent_sha256=info["parent_sha256"]
    return tuple(kept)


def _bound_source(devices,args,retained):
    """Prompt only for current assignments after validation of an optional parent."""
    if args.username is not None:
        raise ValueError("omit --username for named accounts and SSH keys")
    logins=_prompt_logins(devices,retained)
    try:
        return BoundNetwork(devices,logins,args.known_hosts,args.timeout,ca_file=args.ca_file,
                            login_timeout=args.login_timeout,retained=retained,ssh_policy=args.ssh_policy)
    except BaseException:
        close_logins(logins)
        raise


def _prompt_logins(devices,retained):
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
        return logins
    except BaseException:
        close_logins(logins)
        raise


def _execute(args):
    if args.action=="archive":
        from .archive_cli import execute as archive
        return archive(args,_print)
    if args.action=="gaps":
        from .gap_cli import execute as execute_gaps
        return execute_gaps(args,_print)
    if args.action=="batch":
        from .batch_cli import execute as execute_batch
        return execute_batch(args,_print,_prompt_logins)
    if args.action=="sources":
        from . import operation_sources
        if args.operation=="show":
            _print(operation_sources.lookup(args.profile,args.dataset))
        elif args.operation=="coverage":
            from .matrix_coverage import lookup as coverage_lookup
            _print(coverage_lookup(operation_sources.catalog(),family=args.family,position=args.row))
        elif args.operation=="verify":
            _print(operation_sources.verify(args.out,args.plan,expected=args.expected))
        else:
            _print(operation_sources.build(args.out,args.plan))
        return 0
    if args.action=="ssh-reads":
        timing=ssh_response.report(verify(args.run,expected=args.expected),args.device)
        _print(timing)
        return 2 if (timing["unavailable"] or timing["earlier_or_recovered"]
                     or timing["resumed_after_prompt"] or not timing["measured"]) else 0
    if args.action=="sites":
        from . import sites
        if args.operation=="prepare":
            _print(site_jobs.prepare(args.out,args.site,limits=args.site_limits,workers=args.workers))
            return 0
        if args.operation=="review":
            _print(site_jobs.summarize(site_jobs.load(args.plan,args.expected)))
            return 0
        if args.operation=="demo":
            result=sites.demo(args.out)
        else:
            params={"named":args.run,"pins":args.pin,"plan_sha256":args.plan_sha256}
            if args.operation=="verify":
                _print(sites.verify_sites(args.out,args.plan,args.returns,expected=args.expected,**params))
                return 0
            result=sites.build(args.out,args.plan,args.returns,**params)
        _print(result)
        return 2 if result["summary"]["review"] else 0
    if args.action=="route-limits":
        from .route_limit_view import evidence
        if args.operation=="demo":
            return _summary(args.out,build_limit_demo(args.out))
        details=evidence(verify(args.run,expected=args.expected))
        _print(details)
        return 2 if details["incomplete"] else 0
    if args.action=="ipv4":
        from . import ip_observations
        if args.operation=="demo":
            return _summary(args.out,build_ip_demo(args.out))
        result=ip_observations.observations(verify(args.run,expected=args.expected))
        _print(result)
        return 2 if result["review"] else 0
    if args.action=="forwarding":
        from . import forwarding
        if args.operation=="demo":
            return _summary(args.out,build_forwarding_demo(args.out))
        snapshot=verify(args.run,expected=args.expected)
        if args.operation=="coverage":
            result=forwarding.summary(snapshot, qualify_continuation=True)
            _print(result)
            return 2 if result["incomplete"] else 0
        result=forwarding.lookup(snapshot,args.device,args.address,args.table, qualify_continuation=True)
        _print(result)
        return 2 if result["review"] else 0
    if args.action=="chassis":
        from . import junos_chassis
        if args.operation=="demo":
            return _summary(args.out,build_chassis_demo(args.out))
        result=junos_chassis.observations(verify(args.run,expected=args.expected))
        if args.table:
            result={k:v for k,v in result.items() if k not in junos_chassis.TABLES or k==args.table}
        _print(result)
        return 2 if result["review_needed"] else 0
    if args.action=="access":
        if args.operation=="demo":
            return _summary(args.out,build_access_demo(args.out))
        info=campus_access.observations(verify(args.run,expected=args.expected))
        if args.table:
            info={k:v for k,v in info.items() if k not in campus_access.TABLES or k==args.table}
        _print(info)
        return 2 if info["review"] or info["incomplete"] else 0
    if args.action == "xr":
        from . import xr
        if args.operation=="demo":
            return _summary(args.out, build_xr_demo(args.out))
        snapshot=verify(args.run, expected=args.expected)
        data=xr.observations(snapshot)
        if args.table:
            for table in xr.TABLES:
                if table != args.table:
                    del data[table]
        _print(data)
        return 2 if data["incomplete"] else 0
    if args.action=="routeros":
        from . import routeros
        if args.operation=="demo":
            return _summary(args.out,build_routeros_demo(args.out))
        snapshot=verify(args.run,expected=args.expected)
        if args.operation=="route":
            answer=routeros.lookup(snapshot,args.device,args.address,args.context_row)
            _print(answer)
            return 0 if answer["status"]=="matched" and answer["transaction"]=="selected" else 2
        data=routeros.observations(snapshot)
        _print(data)
        return 2 if not data["devices"] or any(d["gaps"] or d["transaction"]!="selected" for d in data["devices"]) else 0
    if args.action=="seeds":
        if args.operation=="demo":
            return _summary(args.out/"after",seed_history.demo(args.out))
        if args.operation=="review":
            data=seed_history.inspect(read_inventory(args.inventory),args.basis,days=args.days,
                                      since=args.since,prior_sha256=args.expected)
            _print(data)
            return 0 if data["counts"].get("eligible") else 2
        data=seed_history.evidence(verify(args.run,expected=args.expected),args.basis)
        _print(data)
        return 0 if data["confirmed"]==len(data["decisions"]) and all(
            r["outcome"]=="complete" for r in data["decisions"]) else 2
    if args.action=="reference":
        from . import reference
        if args.operation=="demo":
            info=reference.build_demo(args.out)
        else:
            inputs=(args.out,args.snapshot,args.inventory,args.device_json)
            anchors={"snapshot_sha256":args.snapshot_sha256,"inventory_sha256":args.inventory_sha256}
            if args.operation=="verify":
                info=reference.verify_reference(*inputs,expected=args.expected,**anchors)
                _print(info)
                return 0
            info=reference.build_reference(*inputs,**anchors)
        _print(info)
        return 2 if info["summary"]["review"] else 0
    if args.action=="vedge-demo":
        return _summary(args.out,build_vedge_demo(args.out))
    if args.action=="vedge":
        if args.vpn is not None and args.table in ("control_connections","omp_peers"):
            raise ValueError("a control table has no verified VPN key")
        report=vedge.observations(verify(args.run,expected=args.expected),args.device,args.vpn)
        if args.table:
            for key in vedge.TABLES:
                if key!=args.table:
                    del report[key]
        _print(report)
        return 2 if not report["devices"] or report["counts"]["review"] else 0
    if args.action=="scope":
        if args.operation=="demo":
            return _summary(args.out,build_scope_demo(args.out))
        if args.operation=="evidence":
            record=verify(args.source,expected=args.expected)
            _print(collection_scope.decisions(record))
            return 0
        if args.operation=="review":
            devices=collection_scope.verify_document(read_json(args.source,collection_scope.FILE_LIMIT),
                                                     args.expected)
        else:
            original=read_inventory(args.inventory)
            if isinstance(original,collection_scope.Selection):
                raise ValueError("start from the original inventory when changing a saved scope")
            devices=collection_scope.prepare(original,read_json(args.filters))
            if args.operation=="save":
                devices=collection_scope.save(devices,args.out)
        _print({**preview(devices),"filters":devices.receipt()["filters"]})
        return 0
    if args.action=="timings":
        snap=verify(args.run,expected=args.expected)
        result=timings.summarize(snap,args.device,args.dataset)
        _print(result)
        current=result["current"]
        return 2 if (result["earlier"] or snap["source"]=="recovery" or any(
                     item["status"]!="ok" for item in result["commands"])
                     or current["responses_measured"]!=current["requested"]) else 0
    if args.action=="schedule":
        snap=verify(args.run,expected=args.expected)
        result=scheduling.summary(snap)
        _print(result)
        return 0 if result["state"]=="verified" else 2
    if args.action=="history":
        from .history import build, demo, result, trace, verify_history
        if args.operation in ("build","demo"):
            model=demo(args.out) if args.operation=="demo" else build(args.source,args.out)
            report=result(model,args.out)
            report["sources_replayed"]=True
        else:
            model=verify_history(args.folder,expected=args.expected,source=args.source)
            report=trace(model,args.query) if args.operation=="trace" else result(model,args.folder)
            report["sources_replayed"]=args.source is not None
        _print(report)
        return 2 if report.get("issues") or report.get("matches")==0 else 0
    if args.action == "apic":
        from .apic_cli import execute
        return execute(args, _print, _summary)
    if args.action == "catalyst":
        from .catalyst_cli import execute
        return execute(args, _print, _summary)
    if args.action == "manager":
        return _manager(args)
    if args.action == "meraki":
        return _meraki(args)
    if args.action=="freshness":
        snap=verify(args.snapshot,expected=args.expected)
        if snap["schema"]!=3:
            raise ValueError("freshness requires a device snapshot with transaction timing")
        if args.parent_sha256 and not args.parent:
            raise ValueError("provide the parent directory as well as its digest")
        parent=None
        if args.parent:
            parent=assert_lineage(verify(args.parent,expected=args.parent_sha256),snap)
        rows=freshness(snap)
        _print({"snapshot":snap["id"],"source":snap["source"],**context(snap),"devices":rows,
                "verified_parent":parent})
        return 2 if snap["source"]=="recovery" or any(r["status"]!="complete" for r in rows
                                                       if r["basis"]!="retained") else 0
    if args.action == "routing-demo":
        return _summary(args.out,build_routing_demo(args.out,accounts=args.accounts))
    if args.action == "wireless-demo":
        return _summary(args.out, build_wireless_demo(args.out))
    if args.action == "wireless":
        snap = verify(args.snapshot)
        wireless = wireless_facts(snap)
        payload = wireless if not args.table else {args.table: wireless[args.table]}
        if args.table in {"wired", "access_points"}:
            payload["wired_summary"] = wireless["wired_summary"]
        _print({"snapshot": snap["id"], "source": snap["source"], **context(snap), **payload})
        return 2 if (not wireless["controllers"] or connections(snap)["incomplete"]
                     or payload.get("wired_summary", {}).get("truncated")) else 0
    if args.action == "discovery":
        snap = verify(args.snapshot)
        if "discovery" not in snap:
            raise ValueError("no discovery trail in this earlier format")
        _print({"snapshot": snap["id"], "discovery": snap["discovery"], **context(snap)})
        return 2 if any((r["round"] is None and r["reason"]!="retained") or r["conflicts"]
                        for r in snap["discovery"]) else 0
    if args.action == "status":
        result = job_status(args.run)
        _print(result)
        return 0 if result["state"] == "verified" and not result.get("incomplete") else 2
    if args.action in {"lab", "workspace"}:
        if args.action == "lab":
            info = build_lab(args.out,refresh=args.refresh,site_limits=args.site_limits)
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
                     or any(snap.get(k, {}).get("incomplete") for k in ("controller", "catalyst", "manager", "apic"))) else 0
    if args.action == "assurance":
        snap = verify(args.snapshot)
        result = assurance(snap)
        _print(result)
        return 2 if (result["gaps"] or result["review"] or result["source"] == "recovery"
                     or any(snap.get(k, {}).get("incomplete") for k in ("controller", "catalyst", "manager", "apic"))) else 0
    if args.action == "inventory":
        snap = verify(args.snapshot)
        facts = inventory_facts(snap)
        _print({**(facts if not args.table else {"snapshot": snap["id"], args.table: facts[args.table]}),
                **context(snap)})
        return 2 if connections(snap)["incomplete"] else 0
    if args.action == "path":
        snap=verify(args.snapshot)
        result = adjacency(snap, args.source, args.target, one_sided=args.one_sided)
        _print({**result,**context(snap)})
        return 0 if result["status"] == "reciprocal_chain" and not previous(snap) else 2
    if args.action == "explain":
        snap=verify(args.snapshot)
        result = route_candidates(snap, args.source, args.destination, args.vrf, max_hops=args.max_hops)
        _print({**result,**context(snap)})
        uncertain = any(b["stop"] not in {"connected_route", "local_route"} for b in result["branches"])
        return 2 if result["truncated"] or uncertain or not result["branches"] or previous(snap) else 0
    if args.action == "identify":
        body=read_file(args.file,MAX_BODY)
        candidates=tuple(args.candidate or DETECTABLE)
        if args.explain:
            item=classify(body,candidates)
            _print({"sha256":digest(body),**item})
            return 2 if item["error"] else 0
        _print({"matched_profile": identify(body,candidates)})
        return 0
    if args.action=="identification-demo":
        return _summary(args.out,build_identification_demo(args.out))
    if args.action == "switching-demo":
        return _summary(args.out, build_switching_demo(args.out,per_vlan=args.per_vlan))
    if args.action == "vlan-queries":
        model = switching.Switching(verify(args.run, expected=args.expected))
        if args.device is not None and args.device not in model.profiles:
            raise ValueError("choose an exact inventory name")
        vlan = switching.policy_vlan(args.vlan) if args.vlan is not None else None
        queries = [q for q in model.queries if (args.device is None or q["device"]==args.device)
                   and (vlan is None or q["vlan"]==vlan)]
        accepted = sum(q["status"]=="ok" for q in queries)
        withheld = sum(q["phase"]=="dependency" for q in queries)
        _print({"snapshot":model.snapshot, "selected":len(queries), "parsed":accepted,
                "withheld":withheld, "queries":queries})
        return 0 if queries and accepted==len(queries) and not any(q["earlier"] for q in queries) else 2
    if args.action == "switching":
        vlan = switching.policy_vlan(args.vlan)
        snap = verify(args.run, expected=args.expected)
        model = switching.Switching(snap)
        data = model.view(vlan, args.source, args.target)
        data["coverage"] = model.coverage
        data.update(context(snap))
        if args.table:
            for key in ("links", "ports", "roots", "coverage"):
                if key != args.table:
                    del data[key]
        _print(data)
        if "path" in data:
            return 0 if data["path"]["status"] == "supported_chain" else 2
        complete = bool(data["counts"]) and set(data["counts"]) == {"supported"}
        return 0 if complete and not data["earlier"] and all(
            row["status"] == "ok" and row["count"] for row in model.coverage
        ) else 2
    if args.action=="identification":
        result=decisions.summary(verify(args.run,expected=args.expected),args.device)
        _print(result)
        return 2 if result["uncertain"] else 0
    if args.action == "connections":
        result = connections(verify(args.snapshot))
        _print(result)
        return 2 if result["incomplete"] else 0
    if args.action == "catalog":
        _print({p: profile_commands(p) for p in COMMANDS})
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
        snap=verify(args.snapshot)
        result = locate(snap, args.query)
        if result["status"] == "matched" and snap.get("continuation", {}).get("retained"):
            earlier = {row["device"] for row in freshness(snap) if row["basis"] == "continued"}
            witnesses = sorted({row["device"] for kind in ("arp", "mac")
                                for row in result[kind] if row["device"] in earlier})
            if witnesses:
                result = {**result, "status": "partial", "continued_witness_devices": witnesses}
        _print({**result,**context(snap)})
        return 0 if result["status"] == "matched" and not previous(snap) else 2
    if args.action == "route":
        snapshot = verify(args.snapshot)
        result = lookup(snapshot, args.device, args.address, args.vrf)
        if result["status"] == "matched" and snapshot.get("continuation", {}).get("retained"):
            if any(row["device"] == args.device and row["basis"] == "continued"
                   for row in freshness(snapshot)):
                result["basis"] = "continued"
        _print(result)
        basis = result.get("basis")
        return 0 if result["status"] == "matched" and basis not in {"retained", "continued"} else 2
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

    job=assignment=None
    if args.inventory.name.casefold().endswith(".site.json") or args.job_sha256 is not None:
        if args.action=="collect" and not args.job_sha256:
            raise ValueError("provide --job-sha256 from the reviewed site manifest before collection")
        job=site_jobs.read_job(args.inventory,args.job_sha256)
        assignment=job.receipt()
        devices=job.devices
        if args.scope_sha256 is not None and (not isinstance(devices,collection_scope.Selection)
                or args.scope_sha256!=devices.receipt()["sha256"]):
            raise ValueError("site job does not match the expected collection scope")
    else:
        devices = read_inventory(args.inventory,scope_sha256=args.scope_sha256)
    limits=scheduling.parse_limits(read_json(args.limits),devices) if args.limits else None
    prior_settings={}
    if args.parent_sha256 and not (args.continue_from or args.refresh_from):
        raise ValueError("a parent digest requires a continuation or refresh")
    if not args.refresh_from and (args.select or args.allow_retained_discovery):
        raise ValueError("--select and --allow-retained-discovery require --refresh-from")
    needs_tls=any(d.transport!="ssh" for d in devices)
    kind="network" if needs_tls else "ssh"
    args.ssh_policy=None
    if any(v is not None for v in (args.ssh_response_seconds,args.ssh_quiet_ms,args.ssh_idle_ms)):
        if args.action=="import" or job and job.method!="live" or not any(d.transport=="ssh" for d in devices):
            raise ValueError("SSH timing requires a live SSH selection")
        args.ssh_policy=ssh_response.limits(getattr(args,"timeout",20),seconds=args.ssh_response_seconds,
                                           quiet=args.ssh_quiet_ms,idle=args.ssh_idle_ms)
    if job:
        mode=(None if args.action=="plan" else
              ("toolkit" if args.toolkit else "files") if args.action=="import" else kind)
        args.workers,limits=job.bind(devices,mode,workers=args.workers,limits=limits,starts=args.seed_from)
    choice=starts=None
    if args.seed_from:
        mode=(None if args.action=="plan" else
              ("toolkit" if args.toolkit else "files") if args.action=="import" else kind)
        data=seed_history.inspect(devices,args.seed_from,days=args.seed_days,since=args.seed_since,source=mode)
        if args.action=="collect" and not args.seed_sha256:
            raise ValueError("supply --seed-sha256 from a reviewed plan before live collection")
        choice=seed_history.choose(args.seed_from,data,args.seed_device,args.seed_sha256)
        starts=seed_history.decision(data,choice.names)
    elif args.seed_device or any(x is not None for x in (args.seed_days,args.seed_since,args.seed_sha256)):
        raise ValueError("select a verified source with --seed-from")
    if args.action == "plan":
        review=preview(devices,args.continue_from,expected=args.parent_sha256,refresh=args.refresh_from,
                       selected=args.select,allow_retained=args.allow_retained_discovery,parent_settings=prior_settings,
                       starts=starts,assignment=assignment)
        if starts:
            review=seed_history.annotate(review,starts)
        if job:
            review={**({"devices":review} if isinstance(review,list) else review),"site_job":assignment}
        if args.ssh_policy:
            review={**({"devices":review} if isinstance(review,list) else review),"ssh_response":args.ssh_policy.record()}
        workers,limits=scheduling.effective(devices,args.workers,limits,prior_settings)
        if limits or args.workers is not None:
            review={**({"devices":review} if isinstance(review,list) else review),
                    "schedule":scheduling.describe(devices,workers,limits)}
        _print(review)
        return 0
    retained=()
    if args.action=="preflight":
        retained=_retained(devices,args,kind,parent_settings=prior_settings,starts=starts,assignment=assignment)
        workers,limits=scheduling.effective(devices,args.workers,limits,prior_settings)
        assessment=inspect_local(devices,known_hosts=args.known_hosts,ca_file=args.ca_file,retained=retained)
        assessment.update(collection_scope.summary(devices))
        if any(d.transport=="ssh" for d in devices):
            assessment["ssh_response"]=(args.ssh_policy or ssh_response.limits(20)).record()
        if job:
            assessment["site_job"]=assignment
        if starts:
            assessment["seed_history"]=starts
        if limits or args.workers is not None:
            assessment["schedule"]=scheduling.describe(devices,workers,limits)
        _print(assessment)
        return 2 if assessment["attention"] else 0
    if args.action == "collect":
        retained=_retained(devices,args,kind,args.max_bytes,parent_settings=prior_settings,starts=starts,assignment=assignment)
        args.workers,limits=scheduling.effective(devices,args.workers,limits,prior_settings)
        if not 1<=args.max_bytes<=MAX_BODY:
            raise ValueError("invalid response size limit")
        needs_pins=any(d.transport=="ssh" and i not in retained for i,d in enumerate(devices))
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
            source=_bound_source(devices,args,retained)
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
                                 login_timeout=args.login_timeout, ca_file=args.ca_file,ssh_policy=args.ssh_policy)
            else:
                source = SSH(args.username, password, args.known_hosts, args.timeout,
                             login_timeout=args.login_timeout,ssh_policy=args.ssh_policy)
    else:
        if args.toolkit and any(d.platform not in {"cisco_ios", "cisco_nxos"} for d in devices):
            raise ValueError("toolkit import requires Cisco profiles")
        source = Files(args.folder, args.toolkit)
        if args.continue_from:
            retained=_retained(devices,args,source.mode,args.max_bytes,starts=starts,assignment=assignment)
        elif args.refresh_from:
            retained=tuple(i for i,d in enumerate(devices) if d.name not in args.select)

    def progress(i, record):
        if args.activity:
            return
        count = sum(r["status"] == "ok" for r in record["results"])
        state="retained" if i in retained else record["status"]
        print(f"Device {i + 1}  {state}  {count}/{len(record['results'])}", file=sys.stderr)

    run(devices, source, args.out, workers=args.workers, limits=limits, limit=args.max_bytes, progress=progress,
        resume=args.continue_from,expected=args.parent_sha256,refresh=args.refresh_from,
        selected=args.select,allow_retained=args.allow_retained_discovery,seed_choice=choice,site_job=job)
    return _summary(args.out, verify(args.out))


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        if args.activity_report is not None:
            from . import activity_report
            return activity_report.execute(args,_execute)
        if args.activity:
            with activity.stream(sys.stderr):
                return _execute(args)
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
