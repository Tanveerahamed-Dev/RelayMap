"""Optional operator window. No connection is opened while preparing a plan."""

import queue
import sys
import tempfile
import threading
import uuid
import webbrowser
from dataclasses import dataclass
from datetime import datetime
from importlib.metadata import files
from pathlib import Path

from . import (
    activity,
    activity_window,
    apic_desktop,
    archive_desktop,
    batch_desktop,
    catalyst_desktop,
    collection_scope,
    gap_desktop,
    history,
    history_dialog,
    limits_dialog,
    manager_desktop,
    scheduling,
    seed_history,
    site_jobs,
    ssh_response,
)
from .accounts import close_logins, groups, uses_accounts
from .editor import edit_inventory, read_inventory
from .engine import (
    SSH,
    BoundNetwork,
    Files,
    Network,
    continuation,
    digest,
    recover,
    run,
    verify,
)
from .inventory import Device, read_file, read_json
from .meraki_capture import check_live, collect, proposal
from .meraki_contract import Scope, parse_scope
from .meraki_editor import edit_scope
from .meraki_input import Dashboard, Responses
from .preflight import inspect_local
from .refresh import coverage
from .refresh import prepare as refresh_selection
from .refresh_dialog import Choice, choose_devices, review
from .storage import local_folder
from .transport import PINS_LIMIT
from .workspace import (
    build_access_demo,
    build_chassis_demo,
    build_forwarding_demo,
    build_identification_demo,
    build_ios_health_demo,
    build_ip_demo,
    build_lab,
    build_limit_demo,
    build_routeros_demo,
    build_routing_demo,
    build_scope_demo,
    build_switching_demo,
    build_vedge_demo,
    build_wireless_demo,
    build_workspace,
    build_xr_demo,
    controller_assets,
    copy_wheel_resources,
    dashboard_assets,
    verify_lab,
)

try:
    import tkinter as tk
    from tkinter import filedialog, simpledialog, ttk
except ImportError:
    tk = None


DEMO, RAW, TOOLKIT, LIVE = "Campus demo", "Response files", "Cisco toolkit", "Live collection"
LAB, ANALYZE = "Change lab", "Compare snapshots"
PAIR, REFERENCE, REFERENCE_DEMO = "RelayMap snapshots", "IP Fabric export", "IP Fabric comparison example"
SITES_DEMO,SITES_PLAN,SITES_BUILD,SITES_NAMED=("Site collection example","Prepare site jobs",
                                                "Review site returns","Combine named snapshots")
SITE_VIEWS=(SITES_DEMO,SITES_PLAN,SITES_BUILD,SITES_NAMED)
SITE_ACTION={SITES_DEMO:"Run example",SITES_PLAN:"Choose sites…",SITES_BUILD:"Review returns",SITES_NAMED:"Choose snapshots…"}
ROUTING_DEMO = "Routing demo"
VEDGE_DEMO = "Viptela SD-WAN"
ROUTEROS_DEMO = "MikroTik RouterOS"
XR_DEMO = "Cisco IOS XR"
LIMIT_DEMO = "Route limits demo"
ACCESS_DEMO = "Cisco access demo"
CHASSIS_DEMO = "Junos chassis demo"
FORWARDING_DEMO = "Forwarding demo"
HEALTH_DEMO = "IOS health demo"
IP_DEMO = "IP interface demo"
ARCHIVES=archive_desktop.NAME
GAPS=gap_desktop.NAME
BATCH=batch_desktop.NAME
SOURCES = "Command sources"
WIRELESS_DEMO = "Wireless campus"
IDENTIFICATION_DEMO = "Profile selection"
SWITCHING_DEMO = "VLAN evidence"
SCOPE = "Collection scope"
MANAGER = manager_desktop.NAME
CATALYST = catalyst_desktop.NAME
APIC = apic_desktop.NAME
RECOVER = "Recover collection"
MERAKI_DEMO, MERAKI_FILES, MERAKI_LIVE = "Meraki demo", "Dashboard files", "Live Dashboard"
CONTROLLER_MODES = {MERAKI_DEMO, MERAKI_FILES, MERAKI_LIVE}
REFRESH_MODES = {RAW,TOOLKIT,LIVE}
REVIEW_REFRESH = "Verify refresh parent"
REVIEW_SEEDS = "Verify prior version evidence"
SEED_DEMO = "Historical seeds example"
HISTORY="Discovery history"
HISTORY_PICK="Use verified snapshots"
MODES = {
    ARCHIVES:(archive_desktop.GUIDE[archive_desktop.ONE],archive_desktop.ACTIONS[archive_desktop.ONE]),
    GAPS:(gap_desktop.TEXT[gap_desktop.DEMO],gap_desktop.ACTION[gap_desktop.DEMO]),
    BATCH:(batch_desktop.TEXT[batch_desktop.DEMO],batch_desktop.ACTION[batch_desktop.DEMO]),
    HEALTH_DEMO: ("Inspect memory pools, a clock marker and two time peers from local Cisco examples. No device connection is made.", "Run example"),
    IP_DEMO: ("Check the address, interface VRF and tunnel label separately. Compare two IOS displays and inspect the source of a disagreement. Offline files only.", "Run example"),
    FORWARDING_DEMO: ("Compare the routing and forwarding entries for a simulated Cisco network. One shortened table is deliberately held out.", "Run example"),
    CHASSIS_DEMO: ("Compare three simulated Junos members and six ports. Two pairs agree. Inspect the separate pair of software records in Chassis.", "Run example"),
    ACCESS_DEMO: ("Follow five simulated access points to controller, DHCP and switch evidence. Two reported ports show conflicting states. No network access.", "Run example"),
    SOURCES: ("Find CLI commands, fields and API sources offline. Choose a plan to highlight its selections or leave it blank for the full catalog.", "Open source browser"),
    LIMIT_DEMO: ("Compare six IPv4 tables on IOS, NX-OS and IOS XR. Two meet their limits and four are held out. This example uses local files.", "Run example"),
    APIC: ("Use Cisco’s synthetic ACI example to compare five endpoint records with their reported paths and three groups. No connection needed.", "Run example"),
    CATALYST: ("Open a simulated Catalyst Center inventory and check two supported links and one conflicting interface owner.", "Run example"),
    MANAGER: ("Read a local export or review a single Manager origin. Device system IPs are not login targets.", "Run example"),
    SCOPE: ("Review exclusions before loading credentials. The example filters six simulated devices offline.", "Run scope demo"),
    HISTORY: ("Review local collection history. Choose one snapshot to inspect or two to compare. No network access.", "Build history"),
    DEMO: ("Four simulated switches. One deliberately missing capture. No network access.", "Run demo"),
    ROUTING_DEMO: ("Open Routing tables. Choose BLUE or RED on edge and trace 198.51.100.55. AMBER is deliberately missing.", "Run demo"),
    LAB: ("Compare two six-device snapshots. Trace the routing change and inspect a missing LLDP capture.", "Run change lab"),
    LIVE: ("Review commands before connecting. SSH requires known hosts. HTTPS uses system trust unless you select a CA.", "Review plan"),
    RAW: ("Choose the parent of the device folders containing dataset text files.", "Import files"),
    TOOLKIT: ("Select the parent of the indexed Cisco device folders. Original hashes are required.", "Import archive"),
    MERAKI_DEMO: ("Explore two simulated networks. Compare reported availability and port state with neighbor evidence.", "Run demo"),
    MERAKI_FILES: ("Select a RelayMap scope and the folder containing per-network Dashboard response files.", "Import files"),
    MERAKI_LIVE: ("Review organization, networks and read-only operations before entering an access token.", "Review scope"),
    RECOVER: ("Recover command or Dashboard request evidence from an interrupted run. No network access.", "Recover offline"),
    ANALYZE: ("Open a verified snapshot with optional baseline and rule files. Original captures remain unchanged.", "Create report"),
}
BLUE, NAVY, MUTED, PALE = "#087869", "#103347", "#52647e", "#e5f5f1"
FONT = ("Segoe UI", 10)


@dataclass(frozen=True)
class Plan:
    mode: str
    devices: tuple[Device, ...]
    source: Path | None
    output: Path
    pins_digest: str = ""
    ca_file: Path | None = None
    ca_digest: str = ""
    resume: Path | None = None
    anchor: str | None = None
    retained: tuple[int, ...] = ()
    local_trust: tuple[str, ...] = ()
    selection: Choice | None = None
    continuation_history: bool | None = None
    workers: int = 4
    limits: scheduling.Limits | None = None
    seed_choice: seed_history.Choice | None = None
    starts: dict | None = None
    job: site_jobs.Job | None = None
    ssh_policy: ssh_response.Policy | None = None


@dataclass(frozen=True)
class ControllerPlan:
    mode: str
    scope: Scope
    source: Path | None
    output: Path


def prepare_controller(mode, config, source, destination):
    if mode not in CONTROLLER_MODES or not config:
        raise ValueError
    scope = parse_scope(read_json(Path(config)))
    if mode == MERAKI_LIVE:
        check_live(scope)
        folder = None
    elif source:
        folder = local_folder(source, strict=True)
    else:
        raise ValueError
    return ControllerPlan(mode, scope, folder, _output(destination))


def _source_demo():
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
    return base / "examples" / "demo"


def _copy_wheel_demo(target):
    copy_wheel_resources(target, "relaymap_examples", r"inventory\.json|responses/[\w-]+/[a-z_]+\.txt",
                         resources=files("relaymap"))


def _output(destination):
    if not destination:
        raise ValueError("choose a destination")
    name = datetime.now().strftime("RelayMap-%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:8]
    return local_folder(destination, strict=True) / name


def _source_kind(mode,devices):
    if mode==LIVE:
        return "network" if any(d.transport!="ssh" for d in devices) else "ssh"
    return {RAW:"files",TOOLKIT:"toolkit"}[mode]


def _site_input(config):
    if Path(config).name.casefold().endswith(".site.json"):
        job=site_jobs.read_job(Path(config))
        return job.devices,job
    return collection_scope.frozen(read_inventory(config)),None


def prepare(mode, config, source, destination, ca_file=None, resume=None, selection=None, options=None,
            seed_choice=None,ssh_policy=None,*,demo_path=None):
    if mode not in MODES or not destination:
        raise ValueError
    if mode == DEMO:
        demo = demo_path or _source_demo()
        config, source = demo / "inventory.json", demo / "responses"
    if not config or not source and mode != LIVE:
        raise ValueError
    devices,job=_site_input(config)
    if mode==LIVE and any(d.transport=="ssh" for d in devices):
        ssh_policy=ssh_response.limits(20) if ssh_policy is None else ssh_response.load(ssh_policy.record())
    elif ssh_policy is not None:
        raise ValueError("SSH response timing requires a live SSH inventory")
    assignment=job.receipt() if job else None
    if job:
        job.bind(devices,_source_kind(mode,devices),starts=seed_choice)
    if seed_choice is not None and mode not in (LIVE,RAW):
        raise ValueError("historical seeds need a direct collection or individual response files")
    starts=seed_history.authorize(devices,seed_choice,_source_kind(mode,devices)) if seed_choice is not None else None
    folder=anchor=history=None
    kept={}
    parent_settings={}
    if selection is not None:
        if resume or mode not in REFRESH_MODES or not isinstance(selection,Choice):
            raise ValueError("invalid refresh selection")
        parent,kept=refresh_selection(selection.folder,devices,selection.names,source=_source_kind(mode,devices),
                                      expected=selection.expected,limit=4<<20,allow_retained=selection.allow_retained,
                                      parent_settings=parent_settings,starts=starts,assignment=assignment)
        anchor=parent["parent_sha256"]
    elif resume and mode in REFRESH_MODES:
        folder = local_folder(resume, strict=True)
        parent,kept = continuation(folder,devices,source=_source_kind(mode,devices),limit=4 << 20,
                                   parent_settings=parent_settings,starts=starts,assignment=assignment)
        anchor=parent["parent_sha256"]
        history=parent.get("refresh",{}).get("allow_retained_discovery")
    if options is not None:
        if mode not in REFRESH_MODES or not isinstance(options,limits_dialog.Options):
            raise ValueError("invalid collection limits")
        workers,limits=options.bind(devices,parent_settings)
    elif job:
        workers,limits=job.workers,job.limits
    else:
        workers,limits=scheduling.effective(devices,parent=parent_settings)
    if job:
        workers,limits=job.bind(devices,_source_kind(mode,devices),workers=workers,limits=limits)
    if mode == TOOLKIT and any(d.platform not in {"cisco_ios", "cisco_nxos"} or d.route_limits for d in devices):
        raise ValueError
    path = Path(source) if source else None
    pins, ca_digest, ca = "", "", None
    pin_bytes=ca_bytes=None
    checks=()
    if mode == LIVE:
        if any(d.transport=="ssh" and i not in kept for i,d in enumerate(devices)):
            if not path:
                raise ValueError("missing trusted host keys")
            pin_bytes=read_file(path, PINS_LIMIT)
            pins = digest(pin_bytes)
        else:
            path = None
        if ca_file and any(d.transport != "ssh" for d in devices):
            ca = Path(ca_file)
            ca_bytes=read_file(ca, 4 << 20)
            ca_digest = digest(ca_bytes)
        inspected=inspect_local(devices,known_hosts=pin_bytes,ca_file=ca_bytes,retained=kept)
        checks=tuple(row["local_trust"] for row in inspected["devices"])
    else:
        path = local_folder(path, strict=True)
    out=local_folder(destination,strict=True)/job.site if job else _output(destination)
    if job and out.exists(follow_symlinks=False):
        raise FileExistsError
    return Plan(mode,devices,path,out,pins,ca,ca_digest,folder,anchor,tuple(kept),checks,selection,
                history,workers,limits,seed_choice,starts,job,ssh_policy)


def preview(plan):
    if isinstance(plan, apic_desktop.Plan):
        return apic_desktop.describe(plan)
    if isinstance(plan, catalyst_desktop.Plan):
        return catalyst_desktop.describe(plan)
    if isinstance(plan,manager_desktop.Plan):
        return manager_desktop.describe(plan)
    if isinstance(plan, ControllerPlan):
        review = proposal(plan.scope)
        return "\n".join([
            "Dashboard HTTPS   ·   " + review["hostname"] + "   ·   system certificate trust",
            "Organization   " + plan.scope.organization,
            "Networks   " + ", ".join(plan.scope.networks),
            "OAuth read scopes   " + ", ".join(review["oauth_scopes"]),
            f"Up to {review['max_devices']} devices and {review['max_requests']} requests.",
            "No automatic redirect or retry. No connection to reported addresses.",
            "", "Selected operations", *("   " + op for op in plan.scope.operations),
            "", "Organization requests", *("GET " + path for path in review["organization_requests"]),
            "", "Conditional GET paths for assigned devices or listed networks",
            *review["conditional_requests"],
        ])
    lines = [f"Overall limit  ·  {plan.workers} concurrent device transactions"]
    if plan.ssh_policy:
        policy=plan.ssh_policy
        idle=f"{policy.idle_ms} ms" if policy.idle_ms else "total only"
        lines.append(f"SSH response  ·  total {policy.total_ms} ms  ·  silence {idle}  ·  prompt wait {policy.quiet_ms} ms")
        lines.append("SSH login and HTTPS exchanges keep their separate 20 second limits.")
    if plan.job:
        lines.extend([f"Site job  ·  {plan.job.site}  ·  {plan.job.method}",
                      "Batch  "+plan.job.batch,"Job SHA-256  "+plan.job.digest,"Destination  "+str(plan.output)])
    if plan.starts:
        basis=plan.starts["basis"]
        window=(f'{plan.starts["days"]} days' if plan.starts["days"] else "since "+plan.starts["since"]+" UTC")
        lines.extend([f"Historical seeds  ·  {len(plan.starts['selected'])} chosen  ·  {window}",
                      "Basis SHA-256  "+basis["sha256"],"Selection SHA-256  "+plan.starts["sha256"],
                      "Version must confirm the prior profile and hardware serial before follow-ups."])
    if isinstance(plan.devices,collection_scope.Selection):
        review=plan.devices.review()
        lines.extend([f"Filtered inventory  ·  {review['active_devices']} active  ·  {review['excluded_devices']} excluded",
                      f"{review['removed_selections']} selections removed across all profiles",
                      f"Scope SHA-256  {review['sha256']}"])
        for item in review["entries"]:
            if item["state"]=="excluded":
                lines.append("    Excluded  "+item["device"]+"  ·  "+", ".join(item["reasons"]))
            elif item["state"]=="reduced":
                lines.append("    Reduced  "+item["device"]+"  ·  "+", ".join(
                    r["profile"]+"/"+r["dataset"] for r in item["omitted"]))
    if plan.limits:
        if plan.limits.per_account is not None:
            lines.append(f"Per account  ·  {plan.limits.per_account} across all sites")
        for site in plan.limits.sites:
            lines.append(f"Site {site.name}  ·  {site.limit} at once  ·  {len(site.devices)} listed")
    lines.append("")
    sites={name:s.name for s in plan.limits.sites for name in s.devices} if plan.limits else {}
    if plan.selection:
        choice=plan.selection
        lines.extend([f"Selective refresh  ·  {len(choice.names)} selected  ·  {len(plan.retained)} retained",
                      f"Parent SHA-256  {plan.anchor}",
                      ("Earlier neighbor and routing evidence may qualify selected targets."
                       if choice.allow_retained else "Discovery uses selected transactions only."),""])
    assigned=uses_accounts(plan.devices)
    if assigned:
        lines.append(f"{len(groups(plan.devices,plan.retained))} active account groups. One method per device.")
    if plan.local_trust:
        from .preflight import VALID
        attention=sum(v not in VALID for i,v in enumerate(plan.local_trust) if i not in plan.retained)
        lines.extend([f"Local trust check   ·   {attention} need attention",
                      "No connections made. Peer identity and account access are untested.", ""])
    if plan.resume:
        if plan.continuation_history is not None:
            lines.append("Continuing a selective refresh. "+(
                "Retained baseline observations may qualify the selected conditional devices."
                if plan.continuation_history else "Unselected baseline observations cannot trigger new work."))
        lines.extend([f"Continuation from {plan.resume.name} • {len(plan.retained)} devices retained",
                      "Interrupted devices restart from their first command. In-flight delivery is uncertain.",
                      f"Recovery SHA-256 {plan.anchor}", ""])
    if any(d.transport != "ssh" for d in plan.devices):
        lines.append("TLS trust • " + (plan.ca_file.name if plan.ca_file else "system root certificates"))
    if any("version" in d.datasets and d.platform in ("auto", "cisco_nxos") for d in plan.devices):
        lines.append("Review Nexus 9000 7.0(3)I7(4) targets. The version command may hang on this release.")
    for index, device in enumerate(plan.devices):
        if index in plan.retained:
            lines.append(f"{device.name}   {device.host}   Retain previous transaction. No new session.")
            continue
        plan_entry = device.preview()
        label = "seed" if device.seed else "only via " + ", ".join(plan_entry["via"])
        guard=plan.starts["selected"].get(device.name) if plan.starts else None
        if guard:
            label="historical seed · check serial "+guard["serial"]
        lines.append(f"{device.name}   {device.host}   port {device.port}   {device.platform}   {label}   {device.transport}")
        if device.name in sites:
            lines.append(f"    Site {sites[device.name]}")
        if assigned:
            lines.append(f"    Account {device.account}   ·   {device.auth_method}")
        if plan.local_trust:
            lines.append("    Local trust   ·   "+plan.local_trust[index].replace("_"," "))
        if "https_post" in plan_entry:
            lines.append("    HTTPS POST " + plan_entry["https_post"] + " once per command")
        if device.disable_paging:
            lines.append("    Session setup • " + plan_entry["session_setup"])
            if device.platform == "juniper_junos":
                lines.append("    Junos also disables restart-on-upgrade for this session.")
        if device.require_vlan_layout:
            lines.append("    Preserve the original VLAN and applicable switchport display checks.")
        if device.confirm_platform:
            lines.append("    Stop after the first command unless the profile is confirmed.")
        conditions=plan_entry.get("requires_observed_vrf",{})
        active=plan_entry.get("requires_active_vlan",{})
        ceilings=plan_entry.get("route_limits",{})
        for key,command in device.commands.items():
            suffix = "   ·   Only if VRF "+conditions[key]+" is confirmed" if key in conditions else ""
            if guard and key!="version":
                suffix+="   ·   Only after identity confirmation"
            if key in active:
                suffix += "   ·   Only if VLAN "+active[key]+" is active"
            if key in ceilings:
                from .route_limit_dialog import LABELS
                limits_text = ", ".join(f"{k.upper()} ≤ {v}" for k,v in ceilings[key].items())
                suffix += "   ·   Summary required, "+limits_text+" ("+LABELS[device.platform]+")"
            lines.append("    " + command + suffix)
        for profile, branch in plan_entry.get("after_identification", {}).items():
            if branch:
                lines.append("    Only for " + profile)
                lines.extend("        " + command for command in branch.values())
            elif device.branches:
                lines.append("    Only for " + profile+" · Version only")
        lines.append("")
    return "\n".join(lines)


def worker(events, stop, *, request=None, plan=None, credentials=None, existing=None):
    """Worker never touches Tk. Only display-safe status and counts cross the queue."""
    error = "Check the inventory, input files and local destination folder."
    def timing(summary):
        if summary:
            events.put(("refresh_summary",(summary["current_devices"],summary["earlier_devices"],
                                            summary["requested"]-summary["parsed"])))
    def indexing(done,total):
        events.put(("history_progress",(done,total)))
        if stop.is_set():
            raise InterruptedError
    def comparison(folder, receipt):
        summary=receipt["summary"]
        events.put(("comparison",(folder,summary["paired"],summary["inventory"],summary["review"])))
    temp = None
    try:
        if existing is None and plan is None and request[0]==ARCHIVES:
            error="Check the original archives, review digest and local output folder. No connections made."
            archive_desktop.process(events,stop,request[1],_output)
            return
        if existing is None and plan is None and request[0]==GAPS:
            gap_desktop.process(events,stop,request[1],_output)
            return
        if existing is None and plan is None and request[0]==BATCH:
            batch_desktop.process(events,stop,request,credentials,_output)
            return
        if existing is None and plan is None and request[0]==SOURCES:
            from . import operation_sources
            if stop.is_set():
                raise InterruptedError
            error="Check the installed sources, optional plan and local destination."
            folder=_output(request[2])
            events.put(("checking_sources",None))
            stats=operation_sources.build(folder,request[1] or None,stop=stop)
            events.put(("sources_ready",(folder,stats)))
            return
        if existing is None and plan is None and request[0] in SITE_VIEWS:
            from . import sites
            if stop.is_set():
                raise InterruptedError
            method,destination,inputs=request
            out=_output(destination)
            error="Check site labels, collection method, original site inventories, session limits and destination."
            if method==SITES_PLAN:
                report=site_jobs.prepare(out,**inputs)
                events.put(("site_prepared",(out,report)))
                return
            error="Check site folders, inventory receipts, source selections and available storage."
            if method==SITES_DEMO:
                report=sites.demo(out,stop=stop,progress=indexing)
            else:
                if method==SITES_BUILD and not (inputs["plan_root"] and inputs["returns"]):
                    raise ValueError
                report=sites.build(out,stop=stop,progress=indexing,**inputs)
            if stop.is_set():
                raise InterruptedError
            events.put(("checking",None))
            error="The site review changed during verification. Check the selected sources."
            proof=sites.verify_sites(out,stop=stop,expected=report["sha256"],**inputs)
            events.put(("site_ready",(out,proof["summary"])))
            return
        if existing is None and plan is None and request[0]==REVIEW_SEEDS:
            error="Select an intact earlier run from the same collection method, current inventory and a valid time window."
            _,mode,config,folder,days,since=request
            if stop.is_set() or mode not in (LIVE,RAW):
                raise InterruptedError
            devices=collection_scope.frozen(read_inventory(config))
            original=local_folder(folder,strict=True)
            result=seed_history.inspect(devices,original,days=days,since=since,source=_source_kind(mode,devices))
            events.put(("seed_review",(original,result)))
            return
        if existing is None and plan is None and request[0]==SEED_DEMO:
            error="Could not replay the historical seed example. Check the installation and destination."
            if stop.is_set():
                raise InterruptedError
            out=_output(request[3])
            snapshot=seed_history.demo(out,stop=stop)
            tables=[r for d in snapshot["devices"] for r in d["results"]]
            events.put(("verified",(out/"after",sum(r["status"]=="ok" for r in tables),len(tables))))
            return
        if existing is None and plan is None and request[0] in {REFERENCE,REFERENCE_DEMO}:
            from .reference import build_demo, build_reference, verify_reference
            error="Check the verified snapshot, Device Inventory Search export, optional device JSON files and destination."
            if stop.is_set():
                raise InterruptedError
            kind,folder,source,destination,details=request
            out=_output(destination)
            if kind==REFERENCE_DEMO:
                receipt=build_demo(out,stop=stop)
                data=()
            else:
                if not folder or not source:
                    raise ValueError
                data=(local_folder(folder,strict=True),Path(source),tuple(Path(p) for p in details))
                receipt=build_reference(out,*data)
            if stop.is_set():
                raise InterruptedError
            error="Cannot verify this comparison. Check the original files and the new report."
            events.put(("checking",None))
            comparison(out,verify_reference(out,*data,expected=receipt["receipt_sha256"]))
            return
        if existing is None and (isinstance(plan, apic_desktop.Plan) or
                                 plan is None and request[0] == APIC):
            if stop.is_set():
                raise InterruptedError
            error = "Check the APIC selection, source and CA file. Example addresses are offline only."
            if plan is None:
                _, kind, config, source, destination, ca = request
                plan = apic_desktop.prepare(kind, _output(destination), config, source, ca)
                if plan.kind == apic_desktop.LIVE:
                    events.put(("review", plan))
                    return
            error = "APIC stopped. Check the reviewed scope, CA file, output location and source."
            apic_desktop.run(plan, credentials, stop, events)
            existing = plan.output
        if existing is None and (isinstance(plan, catalyst_desktop.Plan) or
                                 plan is None and request[0] == CATALYST):
            if stop.is_set():
                raise InterruptedError
            error = "Check the Catalyst Center scope, source and trust files. Example addresses are offline only."
            if plan is None:
                _, kind, config, source, destination, ca = request
                plan = catalyst_desktop.prepare(kind, _output(destination), config, source, ca)
                if plan.kind == catalyst_desktop.LIVE:
                    events.put(("review", plan))
                    return
            error = "Catalyst Center stopped. Check the reviewed scope, trust files, output location and source."
            catalyst_desktop.run(plan, credentials, stop, events)
            existing = plan.output
        if existing is None and (isinstance(plan,manager_desktop.Plan) or
                                 plan is None and request[0]==MANAGER):
            if stop.is_set():
                raise InterruptedError
            error="Check the Manager scope, source, local trust and output folder. Simulation addresses are offline only."
            if plan is None:
                _,kind,config,source,destination,ca=request
                plan=manager_desktop.prepare(kind,_output(destination),config,source,ca)
                if plan.kind==manager_desktop.LIVE:
                    events.put(("review",plan))
                    return
            error="Manager collection stopped. Check the reviewed scope, trust files and selected source."
            manager_desktop.run(plan,credentials,stop,events)
            existing=plan.output
        if existing is None and plan is None and request[0]==HISTORY:
            error="Check the history folder, local output location and size limits."
            if stop.is_set():
                raise InterruptedError
            out=_output(request[3])
            if request[2] is True:
                history.demo(out,stop=stop,progress=indexing)
                original=out/"snapshots"
            else:
                if not request[1]:
                    raise ValueError
                original=local_folder(request[1],strict=True)
                history.build(original,out,stop=stop,progress=indexing)
            model=history.verify_history(out)
            events.put(("history_ready",history_dialog.summarize_book(out,original,model)))
            return
        if existing is None and plan is None and request[0]==HISTORY_PICK:
            error="Cannot verify this selection. Check that the original snapshots and report are unchanged."
            _,book,source,indices,destination=request
            if stop.is_set():
                raise InterruptedError
            original=local_folder(source,strict=True)
            if book.source is not None and original!=book.source:
                raise ValueError
            verified=history.verify_history(book.folder,expected=book.expected,
                         source=None if book.source else original,stop=stop,progress=indexing)
            current_book=history_dialog.summarize_book(book.folder,book.source,verified)
            if (current_book!=book or len(indices) not in (1,2)
                    or any(type(i) is not int or not 0<=i<len(book.records) for i in indices)):
                raise ValueError
            rows=[book.records[i] for i in indices]
            if len(rows)==1:
                folder,snapshot=history.resolve_source(original,rows[0])
                present=[r for d in snapshot["devices"] for r in d["results"]]
                if "refresh" in snapshot:
                    timing(coverage(snapshot))
                if "controller" in snapshot:
                    data=snapshot["controller"]
                    events.put(("dashboard_summary",(len(data["requests"]),len(data["issues"]),
                                                      data["halt"],data["incomplete"])))
                events.put(("verified",(folder,sum(r["status"]=="ok" for r in present),len(present))))
            else:
                out=_output(destination)
                info=history.compare_sources(original,rows[0],rows[1],out)
                timing(info.get("current_coverage"))
                events.put(("verified",(out,info["parsed"],info["requested"])))
            return
        if existing is None and plan is None and request[0]==REVIEW_REFRESH:
            error="Choose a sealed device snapshot with the same inventory and collection method."
            mode,config,folder=request[1:]
            devices,_job=_site_input(config)
            baseline=review(local_folder(folder,strict=True),devices,_source_kind(mode,devices))
            if stop.is_set():
                raise InterruptedError
            events.put(("refresh_review",baseline))
            return
        if existing is None and plan is None and request[0] in (
            ROUTING_DEMO, WIRELESS_DEMO, IDENTIFICATION_DEMO, SWITCHING_DEMO, SCOPE, VEDGE_DEMO, ROUTEROS_DEMO, XR_DEMO, LIMIT_DEMO, ACCESS_DEMO, CHASSIS_DEMO, FORWARDING_DEMO, HEALTH_DEMO, IP_DEMO
        ):
            if stop.is_set():
                raise InterruptedError
            error = "Check the installed demonstration and local destination."
            folder = _output(request[3])
            events.put(("starting",folder))
            if request[0] == SCOPE:
                data = build_scope_demo(folder,stop=stop)
            elif request[0] == VEDGE_DEMO:
                data = build_vedge_demo(folder,stop=stop)
            elif request[0]==ROUTEROS_DEMO:
                data=build_routeros_demo(folder,stop=stop)
            elif request[0] == XR_DEMO:
                data = build_xr_demo(folder, stop=stop)
            elif request[0] == LIMIT_DEMO:
                data = build_limit_demo(folder, stop=stop)
            elif request[0] == HEALTH_DEMO:
                data = build_ios_health_demo(folder, stop=stop)
            elif request[0] == IP_DEMO:
                data = build_ip_demo(folder, stop=stop)
            elif request[0] == FORWARDING_DEMO:
                data = build_forwarding_demo(folder, stop=stop)
            elif request[0] == CHASSIS_DEMO:
                data = build_chassis_demo(folder, stop=stop)
            elif request[0] == ACCESS_DEMO:
                data = build_access_demo(folder, stop=stop)
            elif request[0] == SWITCHING_DEMO:
                data = build_switching_demo(folder, stop=stop, per_vlan=request[1]=="scoped")
            elif request[0] == IDENTIFICATION_DEMO:
                data=build_identification_demo(folder,stop=stop)
            elif request[0] == WIRELESS_DEMO:
                data = build_wireless_demo(folder, stop=stop)
            else:
                data = build_routing_demo(folder,stop=stop,accounts=request[1] is True)
            rows = [r for d in data["devices"] for r in d["results"]]
            events.put(("verified",(folder,sum(r["status"]=="ok" for r in rows),len(rows))))
            return
        if existing is None and (isinstance(plan, ControllerPlan) or
                                 plan is None and request[0] in CONTROLLER_MODES):
            if stop.is_set():
                raise InterruptedError
            if plan is None:
                error = "Check the Dashboard scope JSON, response folder and destination. Demo scope is offline only."
                if request[0] == MERAKI_DEMO:
                    extended = len(request)>4 and request[4] is True
                    with (dashboard_assets() if extended else controller_assets()) as assets:
                        demo = prepare_controller(MERAKI_DEMO, assets / "scope.json", assets / "responses", request[3])
                        events.put(("starting", demo.output))
                        collect(demo.scope, Responses(demo.source), demo.output, stop=stop)
                        existing = demo.output
                else:
                    plan = prepare_controller(*request)
                    if plan.mode == MERAKI_LIVE:
                        events.put(("review", plan))
                        return
            if plan is not None:
                if plan.mode == MERAKI_LIVE:
                    error = "Dashboard collection cancelled. Check the reviewed scope and read-only access token."
                    if not credentials or len(credentials) != 1:
                        raise ValueError
                    source = Dashboard(credentials[0])
                else:
                    source = Responses(plan.source)
                error = "Check free space, response files and permissions in the selected destination."
                events.put(("starting", plan.output))
                collect(plan.scope, source, plan.output, stop=stop,
                        progress=lambda n, op: events.put(("dashboard_progress", (n, op))))
                existing = plan.output
        if existing is None and plan is None and request[0] == RECOVER:
            if not request[1] or stop.is_set():
                raise ValueError
            original = local_folder(request[1], strict=True)
            existing = _output(request[3])
            error = "Recovery unavailable. Check for an unsealed run with intact response files and receipts."
            recover(original, existing)
        if existing is not None:
            folder = local_folder(existing, strict=True)
            if (folder/"sites.sha256").exists(follow_symlinks=False):
                from . import sites
                error="For an external site review, verify the original returns via the CLI or review them again. Check example inputs for changes."
                proof=sites.verify_sites(folder,stop=stop)
                events.put(("site_ready",(folder,proof["summary"])))
                return
            if (folder/"receipt.sha256").exists(follow_symlinks=False):
                from .reference import verify_reference
                error="For an external IP Fabric comparison, reselect the original files in Compare snapshots. Check example files for changes."
                comparison(folder,verify_reference(folder))
                return
            if (folder/"history.json").exists(follow_symlinks=False):
                error="History verification failed. Check the local catalog and report."
                model=history.verify_history(folder)
                events.put(("history_ready",history_dialog.summarize_book(folder,None,model)))
                return
            if (folder / "workspace.json").exists(follow_symlinks=False):
                error = "Reopen the original snapshots in Compare snapshots, or select an intact change lab."
                info = verify_lab(folder)
                timing(info.get("current_coverage"))
                events.put(("verified", (folder, info["parsed"], info["requested"])))
                return
        if existing is None and plan is None and request[0] in {LAB, ANALYZE}:
            if stop.is_set():
                raise InterruptedError
            out = _output(request[3])
            if request[0] == LAB:
                error = "Could not verify the change lab resources. Check the installation and destination."
                info = build_lab(out,stop=stop,refresh=request[1] is True,
                                 site_limits=len(request)>4 and request[4] is True)
            else:
                error = "Select a verified current run, a distinct optional baseline and a valid rule file."
                if not request[1]:
                    raise ValueError
                current = local_folder(request[1], strict=True)
                baseline = local_folder(request[2], strict=True) if request[2] else None
                if current == baseline:
                    raise ValueError
                rules = Path(request[4]) if request[4] else None
                info = build_workspace(current, out, before=baseline, rules=rules)
            timing(info.get("current_coverage"))
            events.put(("verified", (out, info["parsed"], info["requested"])))
            return
        if existing is None:
            if plan is None:
                if request[0] == DEMO and not _source_demo().is_dir():
                    temp = tempfile.TemporaryDirectory()
                    _copy_wheel_demo(Path(temp.name))
                if len(request) > 5 and request[5]:
                    error = "Check the recovery folder, original inventory, session settings and input source."
                if len(request)>6 and request[6]:
                    error="Check the selected devices, verified parent, original inventory and trust files."
                if len(request)>7 and request[7]:
                    error="Check the inventory, trust files and source. Review session limits again if the inventory changed."
                if len(request)>8 and request[8]:
                    error="Check the original historical run, seed window, inventory, source and trust files. Clear seeds to reset the selection."
                if len(request)>9 and request[9]:
                    error="Check the live SSH inventory and trust files. Reset SSH timing for an HTTPS-only inventory."
                if request[1] and Path(request[1]).name.casefold().endswith(".site.json"):
                    error="Check the site file and assigned method. Choose a parent without an existing site folder. The job sets its own limits and starting devices."
                plan = prepare(*request, demo_path=Path(temp.name) if temp else None)
                if plan.mode == LIVE:
                    events.put(("review", plan))
                    return
            if plan.mode == LIVE:
                error = "Connection cancelled. Check the account, known hosts and certificate bundle."
                if (not credentials or not all(credentials)
                        or plan.source and digest(read_file(plan.source, PINS_LIMIT)) != plan.pins_digest
                        or plan.ca_file and digest(read_file(plan.ca_file, 4 << 20)) != plan.ca_digest):
                    raise ValueError
                if uses_accounts(plan.devices):
                    if not isinstance(credentials,dict):
                        raise ValueError
                    source=BoundNetwork(plan.devices,credentials,plan.source,20,ca_file=plan.ca_file,
                                        retained=plan.retained,ssh_policy=plan.ssh_policy)
                elif any(d.transport != "ssh" for d in plan.devices):
                    source = Network(*credentials, plan.source, 20, ca_file=plan.ca_file,ssh_policy=plan.ssh_policy)
                else:
                    source = SSH(*credentials, plan.source, 20,ssh_policy=plan.ssh_policy)
                if (source.mode in {"network", "ssh"} and
                        (source.ca_digest != plan.ca_digest or source.pins_digest != plan.pins_digest)):
                    raise ValueError("trust input changed")
            else:
                source = Files(plan.source, plan.mode == TOOLKIT)
            if stop.is_set():
                raise InterruptedError
            total, count = len(plan.devices), 0

            def progress(_index, _record):
                nonlocal count
                count += 1
                events.put(("progress", (count, total)))
                if stop.is_set():
                    raise InterruptedError

            error = "Collection stopped. Check free space, permissions and the source files."
            local_folder(plan.output.parent, strict=True)
            events.put(("starting", plan.output))
            pick=plan.selection
            run(plan.devices, source, plan.output, progress=progress, stop=stop,workers=plan.workers,limits=plan.limits,
                resume=plan.resume,expected=plan.anchor,refresh=pick.folder if pick else None,
                selected=pick.names if pick else (),allow_retained=pick.allow_retained if pick else False,
                seed_choice=plan.seed_choice,site_job=plan.job)
            existing = plan.output
        error = "Verification failed. Check the snapshot files and collector version."
        events.put(("checking", None))
        folder = local_folder(existing, strict=True)
        snapshot = verify(folder)
        if "ssh_response" in snapshot.get("settings",{}):
            readings=ssh_response.report(snapshot,include_rows=False)
            if readings["resumed_after_prompt"]:
                events.put(("ssh_attention",readings["resumed_after_prompt"]))
        results = [r for d in snapshot["devices"] for r in d["results"]]
        parsed = sum(r["status"] == "ok" for r in results)
        if "refresh" in snapshot:
            timing(coverage(snapshot))
        if "controller" in snapshot:
            data = snapshot["controller"]
            events.put(("dashboard_summary", (len(data["requests"]), len(data["issues"]),
                                              data["halt"], data["incomplete"])))
        if "manager" in snapshot:
            data=snapshot["manager"]
            events.put(("manager_summary",(len(data["receipts"]),data["halt"],data["incomplete"])))
        if "apic" in snapshot:
            data = snapshot["apic"]
            events.put(("apic_summary", (len(data["objects"]),len(data["review"]),data["halt"],data["incomplete"])))
        if "catalyst" in snapshot:
            data = snapshot["catalyst"]
            events.put(("catalyst_summary", (len(data["receipts"]), data["review"], data["halt"], data["incomplete"])))
        events.put(("verified", (folder, parsed, len(results))))
    except InterruptedError:
        events.put(("error", "Stopped. No report opened." if request and request[0] in (HISTORY,HISTORY_PICK,REFERENCE,REFERENCE_DEMO,SOURCES,ARCHIVES)
                    else "Stopped. Open Recover collection to inspect saved work."))
    except (OSError, ValueError, TypeError, LookupError, ImportError, RuntimeError, ArithmeticError, MemoryError):
        events.put(("error", error))
    finally:
        if isinstance(credentials,dict):
            close_logins(credentials)
        if temp:
            temp.cleanup()


def approve(root, plan):
    controller = isinstance(plan, (ControllerPlan,manager_desktop.Plan,catalyst_desktop.Plan,apic_desktop.Plan))
    catalyst = isinstance(plan, catalyst_desktop.Plan)
    apic = isinstance(plan, apic_desktop.Plan)
    if not controller and plan.job:
        digest_text=simpledialog.askstring("Check site assignment",
            f"Site {plan.job.site} · Batch {plan.job.batch[:12]}\nEnter the job SHA-256 from the separately reviewed manifest.",
            parent=root)
        if not digest_text or digest_text.strip().lower()!=plan.job.digest:
            return None
    if not controller and uses_accounts(plan.devices):
        from .account_dialog import approve_accounts
        return approve_accounts(root,plan,preview(plan))

    class Review(simpledialog.Dialog):
        def body(self, frame):
            heading = ("Cisco APIC    ·    Read-only HTTPS" if apic else
                       "Cisco Catalyst Center    ·    Read-only HTTPS" if catalyst else
                       "Cisco SD-WAN Manager    ·    Read-only HTTPS" if isinstance(plan,manager_desktop.Plan) else
                       f"{len(plan.scope.networks)} networks    ·    Cisco Meraki Dashboard" if controller else
                       f"{len(plan.devices)} listed devices    ·    Review connection limits")
            ttk.Label(frame, text=heading,
                      font=("Segoe UI", 11, "bold")).grid(row=0, columnspan=2, sticky="w", pady=6)
            text = tk.Text(frame, width=78, height=15, font=("Consolas", 10), wrap="word", fg=NAVY)
            scroll = ttk.Scrollbar(frame, command=text.yview)
            text.configure(yscrollcommand=scroll.set)
            text.grid(row=1, columnspan=2, sticky="ew")
            scroll.grid(row=1, column=2, sticky="ns")
            text.insert("1.0", preview(plan))
            text.configure(state="disabled")
            self.note = ttk.Label(frame, text="Use an authorized read-only account. Credentials last for this run only.")
            self.note.grid(row=2, columnspan=2, sticky="w", pady=10)
            self.secret = ttk.Entry(frame, show="*", exportselection=False)
            self.user = None if controller else ttk.Entry(frame)
            token_label = "APIC session cookie value" if apic else "Access token" if catalyst else "Bearer token"
            fields = ((token_label, self.secret),) if controller else (("Username", self.user), ("Password", self.secret))
            for i, (label, field) in enumerate(fields, 3):
                ttk.Label(frame, text=label).grid(row=i, sticky="w")
                field.grid(row=i, column=1, sticky="ew", pady=4)
            frame.columnconfigure(1, weight=1)
            return self.secret if controller else self.user

        def buttonbox(self):
            bar = ttk.Frame(self)
            bar.pack(fill="x", padx=12, pady=10)
            ttk.Button(bar, text="Connect and collect", command=self.ok).pack(side="right")
            ttk.Button(bar, text="Cancel", command=self.cancel).pack(side="right", padx=8)
            self.bind("<Escape>", self.cancel)

        def validate(self):
            if (controller or self.user.get().strip()) and self.secret.get():
                return True
            text = "Enter an existing APIC session cookie value." if apic else "Enter the read-only access token." if controller else "Enter both a username and a password to connect."
            self.note.configure(text=text, foreground="#a23d14")
            return False

        def apply(self):
            self.result = (self.secret.get(),) if controller else (self.user.get().strip(), self.secret.get())
            self.secret.delete(0, "end")

    dialog = Review(root, title="Review live collection")
    credentials, dialog.result = dialog.result, None
    return credentials


class Desktop:
    def __init__(self, root):
        self.root, self.busy = root, False
        self.events = queue.Queue()
        root.title("RelayMap  |  Network collection")
        root.configure(bg=NAVY)
        root.protocol("WM_DELETE_WINDOW", lambda: self.cancel() if self.busy else root.destroy())
        root.resizable(True, True)
        root.minsize(840, 466)
        root.option_add("*Font", FONT)
        root.columnconfigure(1, weight=1)
        root.rowconfigure(0, weight=1)
        sidebar = tk.Frame(root, bg=NAVY)
        sidebar.grid(row=0, column=0, sticky="nsew")
        scroller = tk.Canvas(sidebar, bg=NAVY, bd=0, highlightthickness=0, yscrollincrement=20)
        scroll = ttk.Scrollbar(sidebar, orient="vertical", command=scroller.yview)
        scroller.pack(side="left", fill="both", expand=True)
        scroller.configure(yscrollcommand=scroll.set)
        rail = tk.Frame(scroller, bg=NAVY, padx=12, pady=12)
        slot = scroller.create_window(0, 0, window=rail, anchor="nw")
        self.rail_canvas = scroller
        tk.Label(rail, text="RelayMap", font=("Segoe UI", 20, "bold"), fg="white",
                 bg=NAVY, padx=9).pack(anchor="w", pady=(0, 6))
        self.evidence_review_button = tk.Button(
            rail, text="Evidence review…", width=20, anchor="w", relief="flat", bd=0, padx=10, pady=5,
            bg="#254852", fg="white", activebackground="#23605f", activeforeground="white",
            command=self.open_evidence_review,
        )
        self.evidence_review_button.pack(fill="x", pady=(0, 5))
        self.application_evidence_button = tk.Button(
            rail, text="Application evidence…", width=20, anchor="w", relief="flat", bd=0, padx=10, pady=5,
            bg="#254852", fg="white", activebackground="#23605f", activeforeground="white",
            command=self.open_application_evidence,
        )
        self.application_evidence_button.pack(fill="x", pady=(0, 5))
        self.project_transfer_button = tk.Button(
            rail, text="Project transfer…", width=20, anchor="w", relief="flat", bd=0, padx=10, pady=5,
            bg="#254852", fg="white", activebackground="#23605f", activeforeground="white",
            command=self.open_project_transfer,
        )
        self.project_transfer_button.pack(fill="x", pady=(0, 5))
        self.diagnostic_button = tk.Button(
            rail, text="Reachability evidence…", width=20, anchor="w", relief="flat", bd=0, padx=10, pady=5,
            bg="#254852", fg="white", activebackground="#23605f", activeforeground="white",
            command=self.open_reachability_diagnostic,
        )
        self.diagnostic_button.pack(fill="x", pady=(0, 5))
        self.saved_topology_button = tk.Button(
            rail, text="Saved topology…", width=20, anchor="w", relief="flat", bd=0, padx=10, pady=5,
            bg="#254852", fg="white", activebackground="#23605f", activeforeground="white",
            command=self.open_saved_topology,
        )
        self.saved_topology_button.pack(fill="x", pady=(0, 5))
        self.tabs = {}
        for label, actions in (("EXPLORE", (DEMO, ARCHIVES, LAB, ROUTING_DEMO, LIMIT_DEMO, ACCESS_DEMO, CHASSIS_DEMO, FORWARDING_DEMO, HEALTH_DEMO, IP_DEMO, MERAKI_DEMO)), ("DEVICES", (BATCH,GAPS,SOURCES,LIVE, RAW, TOOLKIT,SCOPE)),
                               ("CONTROLLERS", (MERAKI_LIVE, MERAKI_FILES,MANAGER,CATALYST,APIC)),
                               ("ANALYZE", (HISTORY, ANALYZE, RECOVER))):
            tk.Label(rail, text=label, bg=NAVY, fg="#aec7d1", padx=10,
                     font=("Segoe UI", 8, "bold")).pack(anchor="w", pady=(9, 3))
            for name in actions:
                button = tk.Button(rail, text=name, width=20, anchor="w", relief="flat", bd=0, padx=10, pady=3,
                                   activebackground="#23605f", activeforeground="white",
                                   command=lambda m=name: self.select(m))
                button.pack(fill="x", pady=1)
                self.tabs[name] = button
        tk.Label(rail, text="Local workspace", bg=NAVY, fg="#a4d4cf", padx=10,
                 font=("Segoe UI", 9)).pack(anchor="w", side="bottom", pady=(14, 0))
        rail.update_idletasks()
        scroller.configure(width=rail.winfo_reqwidth(), height=min(rail.winfo_reqheight(), 655))

        def resize_sidebar(_event):
            width, height = rail.winfo_reqwidth(), rail.winfo_reqheight()
            available = scroller.winfo_height()
            scroller.itemconfigure(slot, width=width, height=max(available, height))
            scroller.configure(scrollregion=(0, 0, width, max(available, height)))
            if available < height:
                if not scroll.winfo_manager():
                    scroll.pack(side="right", fill="y")
            else:
                scroll.pack_forget()
                scroller.yview_moveto(0)

        def reveal_tab(event):
            top = scroller.canvasy(0)
            y = event.widget.winfo_y()
            if y < top or y + event.widget.winfo_height() > top + scroller.winfo_height():
                scroller.yview_moveto(max(0, y - 24) / max(rail.winfo_reqheight(), 1))

        scroller.bind("<Configure>", resize_sidebar)
        for widget in (scroller, rail, *rail.winfo_children()):
            widget.bind("<MouseWheel>", lambda e: scroller.yview_scroll(-2 if e.delta > 0 else 2, "units"))
        for item in (self.evidence_review_button, self.application_evidence_button, self.project_transfer_button,
                     self.diagnostic_button, self.saved_topology_button, *self.tabs.values()):
            item.bind("<FocusIn>", reveal_tab)
        frame = tk.Frame(root, bg="white", padx=26, pady=23)
        frame.grid(row=0, column=1, sticky="nsew")
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(8, weight=1)
        header = tk.Frame(frame, bg="white")
        header.grid(row=0, columnspan=3, sticky="ew", pady=(0, 14))
        self.open = ttk.Button(header, text="Open snapshot…", command=self.open_snapshot)
        self.open.pack(side="right")
        self.edit = ttk.Button(header, text="Build inventory…", command=self.edit_devices)
        self.edit.pack(side="right", padx=6)
        self.selections={}
        self.seeds={}
        self.seed_button=ttk.Button(frame,text="History seeds…",command=self.choose_seeds)
        self.seed_button.grid(row=1,column=2,sticky="e")
        self.ssh_policy=None
        self.ssh_button=ttk.Button(frame,text="SSH timing…",command=self.configure_ssh)
        self.ssh_button.grid(row=1,column=1,sticky="e",padx=8)
        self.seed_example=ttk.Button(frame,text="Run historical seeds example",command=lambda:self.start(seed_demo=True))
        self.seed_example.grid(row=5,column=0,columnspan=2,sticky="w")
        self.limits={}
        self.limits_button=ttk.Button(header,text="Session limits…",command=self.choose_limits)
        self.refresh_button=ttk.Button(header,text="Selective refresh…",command=self.choose_refresh)
        self.book=None
        self.history_button=ttk.Button(header,text="Use snapshots…",command=self.choose_history)
        self.headline = tk.Label(frame, bg="white", fg=NAVY, font=("Segoe UI", 18, "bold"))
        self.headline.grid(row=1, columnspan=3, sticky="w")
        self.info = tk.Label(frame, bg="white", fg=MUTED, wraplength=524, justify="left")
        self.info.grid(row=2, columnspan=3, sticky="w", pady=(4, 18))
        self.values = {key: tk.StringVar(root) for key in ("inventory", RAW, TOOLKIT, LIVE, "ca", "out",
                                                         "current", "before", "rules", "resume", "interrupted",
                                                         "scope", MERAKI_FILES,HISTORY,
                                                         "manager_scope","manager_file","manager_folder","manager_ca",
                                                         "catalyst_scope","catalyst_folder","catalyst_ca",
                                                         "apic_scope","apic_file","apic_folder","apic_ca",
                                                           "ref_inventory","ref_files","site_plan","site_returns","source_plan",
                                                           "batch_plan","batch_folder","batch_parent","batch_previous","batch_digest","batch_approval",
                                                           "gap_input","gap_prior","gap_original","gap_plan","gap_receipt","gap_view","gap_final","gap_new","gap_current")}
        self.values.update({k:tk.StringVar(root) for k in (
            "archive_source","archive_before","archive_review","archive_digest")})
        self.archive_kind=tk.StringVar(root,archive_desktop.ONE)
        self.archive_picker=ttk.Combobox(frame,textvariable=self.archive_kind,
                    values=tuple(archive_desktop.ACTIONS),state="readonly",width=35)
        self.archive_picker.grid(row=3,column=1,columnspan=2,sticky="ew",pady=6)
        self.archive_picker.bind("<<ComboboxSelected>>",lambda _:self.select(ARCHIVES))
        self.archive_names=tk.BooleanVar(root,False)
        self.archive_toggle=ttk.Checkbutton(header,variable=self.archive_names,text="Include device labels")
        self.values["out"].set(str(Path.home()))
        self.ref_files=()
        self.comparison_kind=tk.StringVar(root,PAIR)
        self.comparison_label=tk.Label(frame,text="Compare with",bg="white",fg=NAVY,anchor="w")
        self.comparison_label.grid(row=3,column=0,sticky="w",pady=6)
        self.comparison_picker=ttk.Combobox(frame,textvariable=self.comparison_kind,
                                              values=(PAIR,REFERENCE,REFERENCE_DEMO,*SITE_VIEWS),state="readonly",width=36)
        self.comparison_picker.grid(row=3,column=1,columnspan=2,sticky="ew",pady=6)
        self.comparison_picker.bind("<<ComboboxSelected>>",lambda _:self.select(ANALYZE))
        self.gap_kind=tk.StringVar(root,gap_desktop.DEMO)
        self.gap_picker=ttk.Combobox(frame,textvariable=self.gap_kind,values=gap_desktop.OPTIONS,state="readonly",width=34)
        self.gap_picker.grid(row=3,column=1,columnspan=2,sticky="ew",pady=6)
        self.gap_picker.bind("<<ComboboxSelected>>",lambda _:self.select(GAPS))
        self.batch_kind=tk.StringVar(root,batch_desktop.DEMO)
        self.batch_picker=ttk.Combobox(frame,textvariable=self.batch_kind,values=batch_desktop.OPTIONS,state="readonly",width=34)
        self.batch_picker.grid(row=3,column=1,columnspan=2,sticky="ew",pady=6)
        self.batch_picker.bind("<<ComboboxSelected>>",lambda _:self.select(BATCH))
        self.batch_frames={}
        self.batch_position=ttk.Combobox(frame,state="readonly",width=27)
        self.batch_position.grid(row=6,column=1,sticky="ew",padx=8,pady=4)
        self.batch_position.bind("<<ComboboxSelected>>",lambda _:self.show_activity())
        self.batch_note=tk.Label(frame,text="Source activity",bg="white",fg=NAVY,anchor="w")
        self.batch_note.grid(row=6,column=0,sticky="w")
        self.manager_kind=tk.StringVar(root,manager_desktop.DEMO)
        self.manager_label=tk.Label(frame,text="Data source",bg="white",fg=NAVY,anchor="w")
        self.manager_label.grid(row=3,column=0,sticky="w",pady=6)
        self.manager_picker=ttk.Combobox(frame,textvariable=self.manager_kind,values=manager_desktop.KINDS,
                                          state="readonly",width=36)
        self.manager_picker.grid(row=3,column=1,columnspan=2,sticky="ew",pady=6)
        self.manager_picker.bind("<<ComboboxSelected>>",lambda _:self.select(MANAGER))
        self.apic_kind = tk.StringVar(root, apic_desktop.DEMO)
        self.apic_picker = ttk.Combobox(frame, textvariable=self.apic_kind, values=apic_desktop.KINDS,
                                        state="readonly", width=36)
        self.apic_picker.grid(row=3, column=1, columnspan=2, sticky="ew", pady=6)
        self.apic_picker.bind("<<ComboboxSelected>>", lambda _: self.select(APIC))
        self.catalyst_kind = tk.StringVar(root, catalyst_desktop.DEMO)
        self.catalyst_picker = ttk.Combobox(frame, textvariable=self.catalyst_kind,
                                            values=catalyst_desktop.KINDS, state="readonly", width=36)
        self.catalyst_picker.grid(row=3, column=1, columnspan=2, sticky="ew", pady=6)
        self.catalyst_picker.bind("<<ComboboxSelected>>", lambda _: self.select(CATALYST))
        self.scope_example=tk.BooleanVar(root,True)
        self.scope_toggle=tk.Checkbutton(frame,text="Use six simulated devices and example filters",
                          variable=self.scope_example,anchor="w",bg="white",fg=NAVY,
                          command=lambda:self.select(SCOPE))
        self.scope_toggle.grid(row=3,columnspan=3,sticky="w")
        self.account_example=tk.BooleanVar(root,False)
        self.account_toggle=tk.Checkbutton(frame,text="Include example account groups (offline)",
                                           variable=self.account_example,anchor="w",bg="white",fg=NAVY)
        self.account_toggle.grid(row=4,columnspan=3,sticky="w")
        self.vedge_example=tk.BooleanVar(root,False)
        self.vedge_toggle=tk.Checkbutton(frame,text="Explore vEdge control connections and VPNs",
                         variable=self.vedge_example,anchor="w",bg="white",fg=NAVY,
                         command=lambda:self.select(ROUTING_DEMO))
        self.vedge_toggle.grid(row=5,columnspan=3,sticky="w")
        self.routeros_example=tk.BooleanVar(root,False)
        self.routeros_toggle=tk.Checkbutton(frame,text="Explore MikroTik RouterOS neighbors and routing marks",
                         variable=self.routeros_example,anchor="w",bg="white",fg=NAVY,
                         command=lambda:self.select(ROUTING_DEMO))
        self.routeros_toggle.grid(row=6,columnspan=3,sticky="w")
        self.xr_example = tk.BooleanVar(root, False)
        self.xr_toggle = tk.Checkbutton(frame, text="Explore IOS XR routing and scoped discovery",
                         variable=self.xr_example, anchor="w", bg="white", fg=NAVY,
                         command=lambda:self.select(ROUTING_DEMO))
        self.xr_toggle.grid(row=3, columnspan=3, sticky="w")
        self.wireless_example = tk.BooleanVar(root,False)
        self.profile_example=tk.BooleanVar(root,False)
        self.switching_example=tk.BooleanVar(root,False)
        self.query_example=tk.BooleanVar(root,False)
        self.query_toggle=tk.Checkbutton(frame,text="Review individual VLAN queries on IOS and NX-OS",
                         variable=self.query_example,anchor="w",bg="white",fg=NAVY,
                         command=lambda:self.select_demo(self.query_example))
        self.query_toggle.grid(row=3,columnspan=3,sticky="w")
        self.wireless_toggle = tk.Checkbutton(frame,text="Explore wireless controllers and access points",
                          variable=self.wireless_example,anchor="w",bg="white",fg=NAVY,
                          command=lambda:self.select_demo(self.wireless_example))
        self.wireless_toggle.grid(row=4,columnspan=3,sticky="w")
        self.profile_toggle=tk.Checkbutton(frame,text="Review automatic profile selection",
                         variable=self.profile_example,anchor="w",bg="white",fg=NAVY,
                         command=lambda:self.select_demo(self.profile_example))
        self.profile_toggle.grid(row=5,columnspan=3,sticky="w")
        self.switching_toggle=tk.Checkbutton(frame,text="Compare VLAN paths and spanning-tree evidence",
                         variable=self.switching_example,anchor="w",bg="white",fg=NAVY,
                         command=lambda:self.select_demo(self.switching_example))
        self.switching_toggle.grid(row=6,columnspan=3,sticky="w")
        self.network_example=tk.BooleanVar(root,False)
        self.network_toggle=tk.Checkbutton(frame,text="Explore routing, wireless and stack evidence",
                           variable=self.network_example,anchor="w",bg="white",fg=NAVY,
                           command=lambda:self.select(MERAKI_DEMO))
        self.network_toggle.grid(row=4,columnspan=3,sticky="w")
        self.partial_lab=tk.BooleanVar(root,False)
        self.partial_toggle=tk.Checkbutton(frame,text="Refresh only the core and border in the second run",
                                           variable=self.partial_lab,anchor="w",bg="white",fg=NAVY)
        self.partial_toggle.grid(row=4,columnspan=3,sticky="w")
        self.limit_lab=tk.BooleanVar(root,False)
        self.limit_toggle=tk.Checkbutton(frame,text="Limit simultaneous work by site and account",
                                          variable=self.limit_lab,anchor="w",bg="white",fg=NAVY)
        self.limit_toggle.grid(row=5,columnspan=3,sticky="w")
        self.history_example=tk.BooleanVar(root,True)
        self.history_toggle=tk.Checkbutton(frame,text="Use five simulated snapshots",variable=self.history_example,
                           command=lambda:self.select(HISTORY),anchor="w",bg="white",fg=NAVY)
        self.history_toggle.grid(row=3,columnspan=3,sticky="w")
        self.source_input=None
        self.use_selected=ttk.Button(frame,command=self.use_selected_plan)
        self.use_selected.grid(row=4,column=1,sticky="w",padx=8,pady=6)
        self.fields = []
        for i in range(5):
            widgets = (tk.Label(frame, bg="white", fg=NAVY, anchor="w"),
                       ttk.Entry(frame, state="readonly", width=37), ttk.Button(frame, text="Browse…"))
            for j, widget in enumerate(widgets):
                widget.grid(row=3+i, column=j, sticky="ew", pady=6, padx=8 if j==1 else 0, ipady=2)
            self.fields.append(widgets)
        self.tip = tk.Label(frame, text="Each run creates a new folder. Keep network evidence in a private location.",
                            wraplength=510, justify="left", bg="white", fg=MUTED)
        self.tip.grid(row=8, columnspan=3, sticky="sw", pady=(18, 12))
        self.activity_board=None
        self.last_board=None
        self.activity_popup=None
        self.activity_key=None
        self.activity_button=ttk.Button(frame,text="Activity…",command=self.show_activity)
        self.activity_button.grid(row=8,column=2,sticky="se",pady=(12,12))
        self.activity_button.grid_remove()
        self.gauge = ttk.Progressbar(frame)
        self.gauge.grid(row=9, columnspan=3, sticky="ew")
        self.status = tk.Label(frame, fg=NAVY, bg="white", justify="left", wraplength=350, anchor="w")
        self.status.grid(row=10, columnspan=2, sticky="w", pady=(14, 0))
        self.action = tk.Button(frame, bg=BLUE, fg="white", activebackground=NAVY,
                                activeforeground="white", relief="flat", padx=14, pady=9, command=self.start)
        self.action.grid(row=10, column=2, sticky="e", pady=(14, 0))
        # Row 8 takes the spare height. At a small window size the five live
        # input rows used to consume all of it and hide the activity control.
        self.compact=None
        def resize_collection(event):
            small=event.height<585
            if small==self.compact:return
            self.compact=small
            frame.configure(pady=9 if small else 23)
            header.grid_configure(pady=(0,5 if small else 14))
            self.info.grid_configure(pady=(2,6) if small else (4,18))
            for widgets in self.fields:
                for widget in widgets:
                    # Preserve fields removed by the selected mode.
                    shown=bool(widget.grid_info())
                    widget.grid_configure(pady=2 if small else 6)
                    if not shown:widget.grid_remove()
            self.tip.grid_configure(pady=(4,5) if small else (18,12))
            for widget in (self.action,self.status):
                widget.grid_configure(pady=(6 if small else 14,0))
        frame.bind("<Configure>",resize_collection)
        self.select(DEMO)

    def select_demo(self, selected):
        for choice in (self.profile_example, self.wireless_example, self.switching_example, self.query_example):
            if choice is not selected:
                choice.set(False)
        self.select(DEMO)

    def use_selected_plan(self):
        if self.busy or self.mode!=SOURCES or not self.source_input:
            return
        self.values["source_plan"].set(self.values[self.source_input[0]].get())
        self.select(SOURCES)

    def select(self, mode):
        if mode==SOURCES:
            last=getattr(self,"mode",None)
            if last in REFRESH_MODES or last==SCOPE:
                self.source_input=("inventory","Use selected inventory")
            elif last==BATCH and self.batch_kind.get()==batch_desktop.RUN:
                self.source_input=("batch_plan","Use selected batch")
            elif last in (MERAKI_FILES,MERAKI_LIVE):
                self.source_input=("scope","Use selected Dashboard scope")
            elif last==MANAGER and self.manager_kind.get() in (manager_desktop.FOLDER,manager_desktop.LIVE):
                self.source_input=("manager_scope","Use selected Manager scope")
            elif last==APIC and self.apic_kind.get() in (apic_desktop.FILES, apic_desktop.LIVE):
                self.source_input=("apic_scope","Use selected APIC scope")
            elif last==CATALYST and self.catalyst_kind.get()!=catalyst_desktop.DEMO:
                self.source_input=("catalyst_scope","Use selected Catalyst scope")
            elif last!=SOURCES:
                self.source_input=None
        if (mode==SOURCES and self.source_input and self.values[self.source_input[0]].get()
                and not self.values["source_plan"].get()):
            self.use_selected.configure(text=self.source_input[1])
            self.use_selected.grid()
        else:
            self.use_selected.grid_remove()
        self.mode = mode
        if mode==LIVE:
            self.ssh_button.grid()
        else:
            self.ssh_button.grid_remove()
        if mode in (LIVE,RAW):
            self.seed_button.configure(text="Clear seeds" if mode in self.seeds else "History seeds…")
            self.seed_button.grid()
        else:
            self.seed_button.grid_remove()
        if mode==HISTORY:
            self.history_toggle.grid()
            self.seed_example.grid()
            if self.book and self.book.records:
                self.history_button.pack(side="right",padx=3)
            else:
                self.history_button.pack_forget()
        else:
            self.history_toggle.grid_remove()
            self.seed_example.grid_remove()
            self.history_button.pack_forget()
        if mode==LAB:
            self.partial_toggle.grid()
            self.limit_toggle.grid()
        else:
            self.partial_toggle.grid_remove()
            self.limit_toggle.grid_remove()
        if mode in REFRESH_MODES:
            self.refresh_button.pack(side="right",padx=3)
            self.limits_button.configure(text="Limits set…" if self.limits.get(mode) else "Session limits…")
            self.limits_button.pack(side="right",padx=3)
        else:
            self.refresh_button.pack_forget()
            self.limits_button.pack_forget()
        choice=self.selections.get(mode)
        if choice:
            self.refresh_button.configure(text="Clear refresh")
            self.tip.configure(text=f"Refreshing {len(choice.names)} of {choice.total} · Parent {choice.folder.name}\n"+
                               ("Earlier discovery evidence permitted." if choice.allow_retained
                                else "Discovery uses selected transactions only."))
        else:
            self.refresh_button.configure(text="Selective refresh…")
            self.tip.configure(text="Each run creates a new folder. Keep network evidence in a private location.")
        if mode==ROUTING_DEMO:
            if self.routeros_example.get() or self.xr_example.get():
                self.vedge_toggle.grid_remove()
            else:
                self.vedge_toggle.grid()
            if self.vedge_example.get() or self.xr_example.get():
                self.routeros_toggle.grid_remove()
            else:
                self.routeros_toggle.grid()
            if self.vedge_example.get() or self.routeros_example.get():
                self.xr_toggle.grid_remove()
            else:
                self.xr_toggle.grid()
            if self.vedge_example.get() or self.routeros_example.get() or self.xr_example.get():
                self.account_toggle.grid_remove()
            else:
                self.account_toggle.grid()
        else:
            self.account_toggle.grid_remove()
            self.vedge_toggle.grid_remove()
            self.routeros_toggle.grid_remove()
            self.xr_toggle.grid_remove()
        self.edit.configure(text="Build scope…" if mode in CONTROLLER_MODES else "Build inventory…")
        if mode==MANAGER:
            self.edit.configure(text="Build Manager plan…")
        elif mode == CATALYST:
            self.edit.configure(text="Build Catalyst plan…")
        elif mode == APIC:
            self.edit.configure(text="Build APIC plan…")
        for key, button in self.tabs.items():
            button.configure(bg="#1f5b5b" if key == mode else NAVY, fg="white" if key == mode else "#d7e8ef")
        self.headline.configure(text=mode)
        self.info.configure(text=MODES[mode][0])
        self.status.configure(text="Ready for review" if mode in (LIVE, MERAKI_LIVE) else "Offline  ·  Ready")
        self.gauge.configure(value=0)
        self.action.configure(text=MODES[mode][1])
        if mode in REFRESH_MODES and self.values["inventory"].get().casefold().endswith(".site.json"):
            self.seed_button.grid_remove()
            self.limits_button.pack_forget()
            self.tip.configure(text="Site job selected. Starting devices and session limits come from this job. A new folder named for the site will be created under the destination.")
        elif mode in self.seeds:
            selection=self.seeds[mode]
            self.info.configure(text=f"Additional first-round devices · {len(selection.names)}. "
                                "The selected version response must match the prior platform and hardware serial. "
                                "Clear seeds to return to the original start list.")
        if mode==ROUTING_DEMO and self.vedge_example.get():
            self.headline.configure(text=VEDGE_DEMO)
            self.info.configure(text="Open SD-WAN to compare two control records for one OMP peer. Find the same IP in VPNs 10 and 20. One target stays outside the observed VPN. No network access.")
            self.action.configure(text="Run vEdge demo")
        if mode==ROUTING_DEMO and self.routeros_example.get():
            self.headline.configure(text=ROUTEROS_DEMO)
            self.info.configure(text="Follow neighbor and ARP observations to two devices. Compare routing marks for the same destination. No network access.")
            self.action.configure(text="Run RouterOS demo")
        if mode==ROUTING_DEMO and self.xr_example.get():
            self.headline.configure(text=XR_DEMO)
            self.info.configure(text="Open IOS XR. Check why held-01 received no session. Compare 203.0.113.77 in red and blue. Uses only local files.")
            self.action.configure(text="Run IOS XR demo")
        if mode==MERAKI_DEMO:
            self.network_toggle.grid()
            if self.network_example.get():
                self.info.configure(text="Replay 28 simulated Dashboard responses. Open Network evidence to inspect device, stack and network records. No network access.")
        else:
            self.network_toggle.grid_remove()
        if mode == DEMO:
            self.wireless_toggle.grid()
            self.profile_toggle.grid()
            self.switching_toggle.grid()
            self.query_toggle.grid()
            if self.query_example.get():
                self.headline.configure(text="VLAN queries")
                self.info.configure(text="Open VLAN queries to review six planned requests. Two are deliberately withheld. Use VLAN paths to compare two links. No network access.")
                self.action.configure(text="Run query demo")
            if self.switching_example.get():
                self.headline.configure(text=SWITCHING_DEMO)
                self.info.configure(text="Five simulated switches. Open VLAN paths to compare VLAN 10 and 20 between core-01 and access-01. No network access.")
                self.action.configure(text="Run VLAN demo")
            if self.profile_example.get():
                self.headline.configure(text=IDENTIFICATION_DEMO)
                self.info.configure(text="Eight device profiles and one mixed response. Open Identification to review each decision. No network access.")
                self.action.configure(text="Run profile demo")
            if self.wireless_example.get():
                self.headline.configure(text=WIRELESS_DEMO)
                self.info.configure(text="Simulated AireOS controller and two switches. Choose Explore wireless in the report to inspect four APs. No network access.")
                self.action.configure(text="Run wireless demo")
        else:
            self.wireless_toggle.grid_remove()
            self.profile_toggle.grid_remove()
            self.switching_toggle.grid_remove()
            self.query_toggle.grid_remove()
        entries = [("inventory", "Inventory JSON / CSV"), (mode, "SSH known hosts" if mode == LIVE else "Input folder"),
                   ("ca", "HTTPS CA (optional)"), ("resume", "Recovery (optional)"), ("out", "Save under")]
        if mode==MANAGER:
            self.manager_label.grid()
            self.manager_picker.grid()
            method=self.manager_kind.get()
            entries=[(None,""),("manager_scope" if method in (manager_desktop.FOLDER,manager_desktop.LIVE) else None,"Manager scope JSON"),
                     ("manager_file" if method==manager_desktop.FILE else None,"DevNet export JSON"),
                     ("manager_folder" if method==manager_desktop.FOLDER else "manager_ca" if method==manager_desktop.LIVE else None,
                      "Responses" if method==manager_desktop.FOLDER else "HTTPS CA (optional)"),("out","Save under")]
            if method==manager_desktop.DEMO:
                self.info.configure(text="Four simulated devices, seven BFD observations and three history rows. Open Manager tables to compare directions. No connection needed.")
            elif method==manager_desktop.LIVE:
                self.action.configure(text="Review Manager plan")
                self.info.configure(text="Only the specified Manager receives HTTPS GET requests. Review the full inventory request and conditional paths before supplying a token.")
                self.tip.configure(text="The original inventory response may include all visible systems. Save evidence privately.")
            else:
                self.action.configure(text="Import offline")
                self.info.configure(text="Read a local Cisco DevNet export or the saved JSON files listed in a Manager plan. No network connection is made.")
        else:
            self.manager_picker.grid_remove()
            self.manager_label.grid_remove()
        if mode == CATALYST:
            self.manager_label.grid()
            self.catalyst_picker.grid()
            method = self.catalyst_kind.get()
            live = method == catalyst_desktop.LIVE
            files = method == catalyst_desktop.FILES
            entries = [(None, ""), ("catalyst_scope" if live or files else None, "Scope JSON"),
                       ("catalyst_folder" if files else "catalyst_ca" if live else None,
                        "Responses" if files else "HTTPS CA (optional)"), (None, ""), ("out", "Save under")]
            if live:
                self.action.configure(text="Review Catalyst plan")
                self.status.configure(text="Ready for review")
                self.info.configure(text="Use an existing token with one reviewed Catalyst Center origin. The response can include the entire inventory.")
                self.tip.configure(text="The device and interface limits stop oversized collections. They do not select particular devices.")
            elif files:
                self.action.configure(text="Import offline")
                self.info.configure(text="Read saved JSON pages and counts. No token or network access is required.")
        else:
            self.catalyst_picker.grid_remove()
        if mode == APIC:
            self.manager_label.grid()
            self.apic_picker.grid()
            method = self.apic_kind.get()
            live = method == apic_desktop.LIVE
            files = method == apic_desktop.FILES
            single = method == apic_desktop.FILE
            entries = [(None,""),("apic_scope" if live or files else None,"APIC scope JSON"),
                       ("apic_file" if single else "apic_folder" if files else "apic_ca" if live else None,
                        "ACI export JSON" if single else "Responses" if files else "HTTPS CA (optional)"),
                       (None,""),("out","Save under")]
            if live:
                self.action.configure(text="Review APIC plan")
                self.status.configure(text="Ready for review")
                self.info.configure(text="Review fixed GETs for one controller before entering an existing APIC session value. A class can include every visible object.")
            elif single or files:
                self.action.configure(text="Import offline")
                self.info.configure(text="Read one saved export with nested policy or a folder of selected class responses. No network access.")
            self.tip.configure(text="The tenant list GET has no policy children. Only the local export can match an endpoint path to group configuration.")
        else:
            self.apic_picker.grid_remove()
        if mode==SCOPE:
            self.scope_toggle.grid()
            example=self.scope_example.get()
            entries=[(None,""),(None if example else "inventory","Original inventory"),
                     (None,""),(None,""),("out" if example else None,"Save under")]
            if not example:
                self.action.configure(text="Edit filters…")
                self.info.configure(text="Limit an existing inventory by IP, device or dataset. Review the reduced plan and save a separate local file. No connections are made.")
                self.tip.configure(text="The saved plan includes the original inventory. Keep it private. Use the new JSON in Response files or Live collection.")
        else:
            self.scope_toggle.grid_remove()
        if mode == ANALYZE:
            self.comparison_label.grid()
            self.comparison_picker.grid()
            kind=self.comparison_kind.get()
            if kind in SITE_VIEWS:
                self.headline.configure(text="Site collections")
                self.info.configure(text={
                    SITES_DEMO:"Two simulated locations share one login address. A third site has no results. Inspect all three in the combined report.",
                    SITES_PLAN:"Prepare one file for each site. Assign inventory, collection method and optional limits. No devices are contacted.",
                    SITES_BUILD:"Match returns to their original job digests. Each site folder must have the exact site label under the returns folder.",
                    SITES_NAMED:"Review existing snapshots with separate site labels. Labels supplied here do not establish a prior assignment."
                }[kind])
                self.action.configure(text=SITE_ACTION[kind])
                entries=[(None,"")]*4+[("out","Save under")]
                if kind==SITES_BUILD:
                    entries[1:3]=[("site_plan","Site plan folder"),("site_returns","Returns folder")]
                self.tip.configure(text="Keep plans and reports private. Separate sites can reuse the same login address without sharing credentials or routing evidence.")
            elif kind==REFERENCE_DEMO:
                self.action.configure(text="Run example")
                self.info.configure(text="Six simulated devices. Compare hardware serials and login addresses, then inspect a conflicting ARP entry. No network access.")
                entries=[(None,"")]*4+[("out","Save under")]
            elif kind==REFERENCE:
                self.info.configure(text="Compare one RelayMap snapshot with a local IP Fabric inventory CSV or JSON export. Device JSON files are optional. No network access.")
                self.tip.configure(text="Keep the original files for verification. The report contains device evidence. Save it privately.")
                entries=[(None,""),("current","RelayMap snapshot"),("ref_inventory","IP Fabric inventory"),
                         ("ref_files","Device JSON (optional)"),("out","Save under")]
            else:
                entries = [(None,""),("current", "Current snapshot"), ("before", "Baseline (optional)"),
                           ("rules", "Checks (optional)"), ("out", "Save under")]
        else:
            self.comparison_label.grid_remove()
            self.comparison_picker.grid_remove()
        if mode == RECOVER:
            entries = [("interrupted", "Interrupted run"), (None, ""), (None, ""), (None, ""), ("out", "Save under")]
        if mode==HISTORY:
            demo=self.history_example.get()
            entries=[(None,""),(None if demo else HISTORY,"Snapshot folder"),(None,""),(None,""),("out","Save under")]
            self.action.configure(text="Run example" if demo else "Build history")
            if self.book:
                self.tip.configure(text=f"Last history · {len(self.book.records)} verified snapshots · {self.book.folder.name}\n"+
                                   "Use snapshots opens one original run or compares two after verifying them again.")
            else:
                self.tip.configure(text="Choose a folder of related runs. The report is saved separately. Real network history is sensitive.")
        if mode in CONTROLLER_MODES:
            entries = [("scope", "Dashboard scope JSON"), (MERAKI_FILES if mode == MERAKI_FILES else None, "Responses"),
                       (None, ""), (None, ""), ("out", "Save under")]
        if mode==BATCH:
            self.manager_label.grid()
            self.batch_picker.grid()
            selected=self.batch_kind.get()
            self.info.configure(text=batch_desktop.TEXT[selected])
            self.action.configure(text=batch_desktop.ACTION[selected])
            self.edit.configure(text="Build batch…")
            self.tip.configure(text="Each source keeps its own evidence. Keep the entire batch private. Approval applies only to the reviewed plans.")
            entries=batch_desktop.entries(selected)
        else:
            self.batch_picker.grid_remove()
        if mode==GAPS:
            self.manager_label.grid()
            self.gap_picker.grid()
            selected=self.gap_kind.get()
            self.info.configure(text=gap_desktop.TEXT[selected])
            self.action.configure(text=gap_desktop.ACTION[selected])
            self.edit.configure(text="Choose inventory…")
            self.tip.configure(text="Review missing tables offline. Load a verified job separately to use the device collector.")
            entries=gap_desktop.entries(selected)
        else:
            self.gap_picker.grid_remove()
        self.archive_toggle.pack_forget()
        if mode==ARCHIVES:
            selected=self.archive_kind.get()
            self.manager_label.grid()
            self.archive_picker.grid()
            self.info.configure(text=archive_desktop.GUIDE[selected])
            self.action.configure(text=archive_desktop.ACTIONS[selected])
            self.tip.configure(text="No connections. Keep archive evidence private. Preserve archive.sha256 separately.")
            self.edit.configure(text="Clear inputs")
            entries=archive_desktop.fields(selected)
            if selected in (archive_desktop.ONE,archive_desktop.PAIR):
                self.archive_toggle.pack(side="right",padx=4)
        else:
            self.archive_picker.grid_remove()
        if mode==SOURCES:
            entries=[("source_plan","Plan (optional)"),(None,""),(None,""),(None,""),("out","Save under")]
            self.tip.configure(text="Use an inventory, site job, batch or controller scope. Reports show selected VRF and VLAN values. Keep plan reports private.")
        self.activity_controls()
        for (key, title), widgets in zip(entries, self.fields, strict=True):
            if (key is None or (mode in (DEMO, LAB, ROUTING_DEMO, LIMIT_DEMO, ACCESS_DEMO, CHASSIS_DEMO, FORWARDING_DEMO, HEALTH_DEMO, IP_DEMO, MERAKI_DEMO) and key != "out")
                    or (mode != LIVE and key == "ca") or (choice and key=="resume")):
                for widget in widgets:
                    widget.grid_remove()
                continue
            for widget in widgets:
                widget.grid()
            label, entry, button = widgets
            label.configure(text=title)
            entry.configure(textvariable=self.values[key],
                            state="normal" if key in {"ca", "before", "rules", "resume", "scope","manager_ca","catalyst_ca","apic_ca","batch_digest","batch_approval","archive_digest",*gap_desktop.DIGESTS} else "readonly")
            button.configure(text="Clear files" if key=="ref_files" and self.ref_files else "Browse…",
                             command=lambda k=key: self.pick(k))
            if key=="source_plan" and self.values[key].get():
                button.configure(text="Clear plan")
            if key=="archive_before" and self.values[key].get() and self.archive_kind.get()!=archive_desktop.PAIR:
                button.configure(text="Clear earlier",command=self.clear_archive_before)
            if key in ("batch_digest","batch_approval","archive_digest",*gap_desktop.DIGESTS):
                button.configure(text="Clear",command=lambda k=key:self.values[k].set(""))

    def clear_archive_before(self):
        self.values["archive_before"].set("")
        self.values["archive_digest"].set("")
        self.select(ARCHIVES)

    def edit_devices(self):
        if self.mode==ARCHIVES:
            for key in ("archive_source","archive_before","archive_review","archive_digest"):
                self.values[key].set("")
            self.archive_names.set(False)
            self.select(ARCHIVES)
            return
        if self.mode==GAPS:
            self.pick("gap_input")
            if self.values["gap_input"].get():
                self.gap_kind.set(gap_desktop.BUILD)
                self.select(GAPS)
            return
        if self.mode==BATCH:
            plan=batch_desktop.build(self.root)
            if plan:
                self.values["batch_plan"].set(str(plan))
                self.batch_kind.set(batch_desktop.RUN)
                self.select(BATCH)
                self.status.configure(text="Batch saved. No connections opened.")
            return
        if self.mode==SOURCES:
            path=edit_inventory(self.root,"")
            if path:
                self.values["source_plan"].set(str(path))
                self.select(SOURCES)
                self.status.configure(text="Inventory saved for offline review. No connection made.")
            return
        if self.mode == APIC:
            path = apic_desktop.edit(self.root, self.values["apic_scope"].get())
            if path:
                self.values["apic_scope"].set(str(path))
                if self.apic_kind.get() in (apic_desktop.DEMO,apic_desktop.FILE):
                    self.apic_kind.set(apic_desktop.FILES)
                self.select(APIC)
                self.status.configure(text="APIC plan saved. No connection made.")
            return
        if self.mode == CATALYST:
            path = catalyst_desktop.edit(self.root, self.values["catalyst_scope"].get())
            if path:
                self.values["catalyst_scope"].set(str(path))
                if self.catalyst_kind.get() == catalyst_desktop.DEMO:
                    self.catalyst_kind.set(catalyst_desktop.FILES)
                self.select(CATALYST)
                self.status.configure(text="Catalyst Center plan saved. No connection made.")
            return
        if self.mode==MANAGER:
            path=manager_desktop.edit(self.root,self.values["manager_scope"].get())
            if path:
                self.values["manager_scope"].set(str(path))
                if self.manager_kind.get() in (manager_desktop.DEMO,manager_desktop.FILE):
                    self.manager_kind.set(manager_desktop.FOLDER)
                self.select(MANAGER)
                self.status.configure(text="Manager plan saved. No connection made.")
            return
        if self.mode in CONTROLLER_MODES:
            path = edit_scope(self.root, self.values["scope"].get())
            if path:
                self.values["scope"].set(str(path))
                if self.mode == MERAKI_DEMO:
                    self.select(MERAKI_FILES)
                self.status.configure(text="Scope saved. No connections opened.")
            return
        path = edit_inventory(self.root, self.values["inventory"].get())
        if path:
            self.values["inventory"].set(str(path))
            if self.mode not in (LIVE, RAW, TOOLKIT, SCOPE):
                self.select(LIVE)
            self.status.configure(text="Inventory saved. No connections opened.")

    def pick(self, key):
        if key in ("archive_source","archive_before","archive_review"):
            path=(filedialog.askdirectory(parent=self.root,mustexist=True) if key=="archive_review"
                  else filedialog.askopenfilename(parent=self.root,filetypes=(("TAR archives","*.tar"),("All files","*"))))
            if path:
                self.values[key].set(path)
                self.values["archive_digest"].set("")
                self.select(ARCHIVES)
            return
        if key=="source_plan":
            value="" if self.values[key].get() else filedialog.askopenfilename(parent=self.root)
            self.values[key].set(value)
            self.select(SOURCES)
            return
        if key=="ref_files":
            if self.ref_files:
                self.ref_files=()
            else:
                self.ref_files=tuple(filedialog.askopenfilenames(parent=self.root,title="Choose device JSON files"))
            self.values[key].set(f"{len(self.ref_files)} selected" if self.ref_files else "")
            self.select(ANALYZE)
            return
        if key in ("inventory", LIVE, "ca", "rules", "scope","manager_scope","manager_file","manager_ca","ref_inventory","batch_plan",
                   "catalyst_scope","catalyst_ca","apic_scope","apic_file","apic_ca","gap_input"):
            path = filedialog.askopenfilename(parent=self.root)
        else:
            path = filedialog.askdirectory(parent=self.root, mustexist=True)
        if path:
            self.values[key].set(path)
            if key in gap_desktop.CLEARS:
                self.values[gap_desktop.CLEARS[key]].set("")
            if key=="batch_folder":
                self.values["batch_digest"].set("")
                self.values["batch_approval"].set("")
            if key=="inventory" and self.mode in REFRESH_MODES:
                self.select(self.mode)

    def edit_filters(self):
        from .scope_dialog import choose
        if not self.values["inventory"].get():
            self.pick("inventory")
        path=self.values["inventory"].get()
        if not path:
            return
        try:
            result=choose(self.root,Path(path))
        except (TypeError,ValueError,OSError) as exc:
            self.status.configure(text=str(exc) if isinstance(exc,ValueError) else "Check the original inventory.")
            return
        if result:
            self.values["inventory"].set(str(result))
            self.select(RAW)
            self.status.configure(text="Scope saved. Choose a response folder or review the plan in Live collection.")

    def configure_ssh(self):
        if self.busy or self.mode!=LIVE:
            return
        from .ssh_dialog import choose
        selection=choose(self.root,self.ssh_policy)
        if selection is not None:
            self.ssh_policy=None if selection==ssh_response.limits(20) else selection
            self.ssh_button.configure(text="Timing set…" if self.ssh_policy else "SSH timing…")
            self.status.configure(text=f"SSH · {selection.total_ms} ms total · {selection.quiet_ms} ms prompt wait")

    def choose_seeds(self):
        from .seed_dialog import window
        if self.mode not in (RAW,LIVE) or self.busy:
            return
        if self.mode in self.seeds:
            del self.seeds[self.mode]
            self.select(self.mode)
            self.status.configure(text="Original starting devices restored.")
            return
        if not self.values["inventory"].get():
            self.pick("inventory")
        if not self.values["inventory"].get():
            return
        folder=filedialog.askdirectory(parent=self.root,mustexist=True,title="Choose the verified earlier device run")
        if not folder:
            return
        bounds=window(self.root)
        if bounds:
            self.start(seed_review=(folder,*bounds))

    def choose_limits(self):
        if self.mode not in REFRESH_MODES or self.busy:
            return
        if not self.values["inventory"].get():
            self.pick("inventory")
        config=self.values["inventory"].get()
        if not config:
            return
        try:
            devices=collection_scope.frozen(read_inventory(Path(config)))
            options=limits_dialog.choose(self.root,devices,self.limits.get(self.mode))
        except (OSError,ValueError,TypeError):
            self.status.configure(text="Check the local inventory before assigning limits.")
            return
        if options is None:
            return
        if options.workers is None and options.limits is None:
            self.limits.pop(self.mode,None)
            message="Using inherited limits or defaults."
        else:
            self.limits[self.mode]=options
            message="Session limits set for this mode and inventory."
        self.select(self.mode)
        self.status.configure(text=message)

    def choose_refresh(self):
        if self.mode not in REFRESH_MODES or self.busy:
            return
        if self.mode in self.selections:
            del self.selections[self.mode]
            self.select(self.mode)
            self.status.configure(text="Refresh cleared. A full run is selected.")
            return
        if self.values["resume"].get():
            self.status.configure(text="Clear the recovery field to select a refresh parent.")
            return
        if not self.values["inventory"].get():
            self.pick("inventory")
        if not self.values["inventory"].get():
            return
        folder=filedialog.askdirectory(parent=self.root,mustexist=True,title="Verify the original device snapshot")
        if folder:
            self.start(refresh_parent=folder)

    def open_evidence_review(self):
        if not self.busy:
            from .evidence_panel import open_evidence_review

            open_evidence_review(self.root)

    def open_application_evidence(self):
        if not self.busy:
            from .application_panel import open_application_evidence

            open_application_evidence(self.root)

    def open_project_transfer(self):
        if not self.busy:
            from .project_transfer_panel import open_project_transfer

            open_project_transfer(self.root)

    def open_reachability_diagnostic(self):
        if not self.busy:
            from .diagnostic_panel import open_reachability_diagnostic

            open_reachability_diagnostic(self.root)

    def open_saved_topology(self):
        if not self.busy:
            from .saved_topology_panel import open_saved_topology

            open_saved_topology(self.root)

    def open_snapshot(self):
        path = filedialog.askdirectory(parent=self.root, mustexist=True, title="Verify and open snapshot")
        if path:
            self.start(existing=Path(path))

    def choose_history(self):
        if self.busy or not self.book:
            return
        chosen=history_dialog.choose(self.root,self.book)
        if not chosen:
            return
        source=self.book.source
        if not source:
            source=filedialog.askdirectory(parent=self.root,mustexist=True,title="Verify the original snapshot folder")
        if source:
            self.start(history_request=(HISTORY_PICK,self.book,source,chosen,self.values["out"].get()))

    def cancel(self):
        self.stop.set()
        self.action.configure(state="disabled")
        self.status.configure(text="Stopping after the current operation…")

    def start(self, existing=None,refresh_parent=None,history_request=None,seed_review=None,seed_demo=False):
        if self.busy:
            self.cancel()
            return
        if self.mode==SCOPE and not self.scope_example.get() and existing is None and history_request is None:
            self.edit_filters()
            return
        archive_request=None
        if self.mode==ARCHIVES and existing is None:
            archive_request=archive_desktop.choose(self)
            if archive_request is None:
                return
        gap_request=None
        if self.mode==GAPS and existing is None:
            gap_request=gap_desktop.request(self)
            if gap_request is None:
                self.status.configure(text="Cancelled. No job loaded.")
                return
        site_request=None
        if self.mode==ANALYZE and existing is None and self.comparison_kind.get() in SITE_VIEWS:
            method=self.comparison_kind.get()
            options={}
            if method in (SITES_PLAN,SITES_NAMED):
                from .site_dialog import choose
                options=choose(self.root,named=method==SITES_NAMED)
                if not options:
                    return
            if method==SITES_BUILD:
                options={"plan_root":self.values["site_plan"].get(),"returns":self.values["site_returns"].get()}
            site_request=(method,self.values["out"].get(),options)
        self.busy, self.stop, self.running_path = True, threading.Event(), None
        self.activity_board=activity.Board()
        self.activity_key=None
        self.use_selected.configure(state="disabled")
        self.controller_summary = None
        self.manager_summary=None
        self.catalyst_summary = None
        self.apic_summary = None
        self.ssh_attention=0
        self.manager_picker.configure(state="disabled")
        self.catalyst_picker.configure(state="disabled")
        self.apic_picker.configure(state="disabled")
        self.comparison_picker.configure(state="disabled")
        self.batch_picker.configure(state="disabled")
        self.gap_picker.configure(state="disabled")
        self.archive_picker.configure(state="disabled")
        self.archive_toggle.configure(state="disabled")
        self.seed_button.configure(state="disabled")
        self.ssh_button.configure(state="disabled")
        self.seed_example.configure(state="disabled")
        self.routeros_toggle.configure(state="disabled")
        self.xr_toggle.configure(state="disabled")
        self.refresh_summary=None
        for widget in [self.open,self.edit,self.evidence_review_button,self.application_evidence_button,self.refresh_button,self.partial_toggle,self.account_toggle,self.vedge_toggle,self.wireless_toggle,self.query_toggle,
                       self.history_button,self.history_toggle,self.limits_button,self.limit_toggle,self.network_toggle,self.profile_toggle,self.switching_toggle,self.scope_toggle,
                       *self.tabs.values(), *(row[2] for row in self.fields)]:
            widget.configure(state="disabled")
        self.action.configure(text="Stop")
        self.status.configure(text="Checking local files…")
        self.gauge.configure(value=0)
        request = (self.mode, self.values["inventory"].get(), self.values.get(self.mode, self.values["out"]).get(),
                   self.values["out"].get(), self.values["ca"].get(),
                   self.values["resume"].get() if self.mode in REFRESH_MODES else "",self.selections.get(self.mode))
        assigned=(self.mode in REFRESH_MODES and self.values["inventory"].get().casefold().endswith(".site.json"))
        if not assigned and self.mode in self.limits:
            request=(*request,self.limits[self.mode])
        if not assigned and self.mode in self.seeds:
            request=(*request[:7],self.limits.get(self.mode),self.seeds[self.mode])
        if self.mode==LIVE and self.ssh_policy:
            request=(*request,*(None for _ in range(9-len(request))),self.ssh_policy)
        if archive_request:
            request=(ARCHIVES,archive_request)
        elif gap_request:
            request=(GAPS,gap_request)
        elif site_request:
            request=site_request
        elif seed_demo:
            request=(SEED_DEMO,"","",self.values["out"].get())
        elif seed_review:
            request=(REVIEW_SEEDS,self.mode,self.values["inventory"].get(),*seed_review)
        elif history_request:
            request=history_request
        elif self.mode==BATCH:
            digest_key="batch_approval" if self.batch_kind.get()==batch_desktop.RECOVER else "batch_digest"
            request=(BATCH,self.batch_kind.get(),*(self.values[k].get() for k in (
                "batch_plan","batch_folder","batch_previous" if self.batch_kind.get()==batch_desktop.VERIFY_PAIR else "batch_parent",digest_key,"out")))
            if self.batch_kind.get() in (batch_desktop.DEMO,batch_desktop.REPEAT_DEMO) and existing is None:
                self.batch_frames.clear()
                self.activity_controls()
        elif self.mode == APIC:
            method = self.apic_kind.get()
            key = "apic_file" if method == apic_desktop.FILE else "apic_folder"
            request = (APIC, method, self.values["apic_scope"].get(), self.values[key].get(),
                       self.values["out"].get(), self.values["apic_ca"].get())
        elif self.mode == CATALYST:
            request = (CATALYST, self.catalyst_kind.get(), self.values["catalyst_scope"].get(),
                       self.values["catalyst_folder"].get(), self.values["out"].get(), self.values["catalyst_ca"].get())
        elif self.mode==MANAGER:
            method=self.manager_kind.get()
            source="manager_file" if method==manager_desktop.FILE else "manager_folder"
            request=(MANAGER,method,self.values["manager_scope"].get(),self.values[source].get(),
                     self.values["out"].get(),self.values["manager_ca"].get())
        elif self.mode==SCOPE:
            request=(SCOPE,True,"",self.values["out"].get())
        elif self.mode == DEMO and self.query_example.get():
            request=(SWITCHING_DEMO,"scoped","",self.values["out"].get())
        elif self.mode == DEMO and self.switching_example.get():
            request=(SWITCHING_DEMO,True,"",self.values["out"].get())
        elif self.mode == DEMO and self.profile_example.get():
            request=(IDENTIFICATION_DEMO,True,"",self.values["out"].get())
        elif self.mode == DEMO and self.wireless_example.get():
            request=(WIRELESS_DEMO,True,"",self.values["out"].get())
        elif self.mode==HISTORY:
            request=(HISTORY,self.values[HISTORY].get(),self.history_example.get(),self.values["out"].get())
        elif refresh_parent:
            request=(REVIEW_REFRESH,self.mode,self.values["inventory"].get(),refresh_parent)
        elif self.mode==LAB:
            request=(LAB,self.partial_lab.get(),"",self.values["out"].get())
            if self.limit_lab.get():
                request=(*request,True)
        elif self.mode == ANALYZE:
            if self.comparison_kind.get()==PAIR:
                request = (ANALYZE, *(self.values[k].get() for k in ("current", "before", "out", "rules")))
            else:
                request=(self.comparison_kind.get(),self.values["current"].get(),
                         self.values["ref_inventory"].get(),self.values["out"].get(),self.ref_files)
        elif self.mode == RECOVER:
            request = (RECOVER, self.values["interrupted"].get(), "", self.values["out"].get())
        elif self.mode==SOURCES:
            request=(SOURCES,self.values["source_plan"].get(),self.values["out"].get())
        elif self.mode in (LIMIT_DEMO,ACCESS_DEMO,CHASSIS_DEMO,FORWARDING_DEMO,HEALTH_DEMO,IP_DEMO):
            request = (self.mode, False, "", self.values["out"].get())
        elif self.mode == ROUTING_DEMO:
            request=((XR_DEMO,False,"",self.values["out"].get()) if self.xr_example.get()
                     else (ROUTEROS_DEMO,False,"",self.values["out"].get()) if self.routeros_example.get()
                      else (VEDGE_DEMO,False,"",self.values["out"].get()) if self.vedge_example.get()
                     else (ROUTING_DEMO,self.account_example.get(),"",self.values["out"].get()))
        elif self.mode in CONTROLLER_MODES:
            request = (self.mode, self.values["scope"].get(), self.values[MERAKI_FILES].get(), self.values["out"].get())
            if self.mode==MERAKI_DEMO and self.network_example.get():
                request=(*request,True)
        self.launch(request=request, existing=existing)

    def launch(self, **kwargs):
        threading.Thread(target=activity.run_with, args=(self.activity_board,worker,self.events,self.stop),kwargs=kwargs).start()
        self.root.after(80, self.poll)

    def activity_controls(self):
        mixed=self.mode==BATCH
        visible=mixed and self.batch_frames and self.batch_kind.get() in (batch_desktop.DEMO,batch_desktop.RUN,batch_desktop.SELECT,batch_desktop.REPEAT_DEMO)
        if visible:
            old=self.batch_position.current()
            values=[f"{k} · {activity_window.NAMES.get(v.frame().provider,'Preparing')}" for k,v in self.batch_frames.items()]
            self.batch_position.configure(values=values)
            self.batch_position.current(old if 0<=old<len(values) else 0)
            self.batch_position.grid()
            self.batch_note.grid()
        else:
            self.batch_position.grid_remove()
            self.batch_note.grid_remove()
        if visible or (not mixed and self.last_board is not None):
            self.tip.grid_configure(columnspan=2)
            self.tip.configure(wraplength=420)
            self.activity_button.master.rowconfigure(8,minsize=self.activity_button.winfo_reqheight()+8)
            self.activity_button.grid(pady=4)
            self.activity_button.configure(text=("Activity…" if self.busy else "Last activity…"))
        else:
            self.activity_button.grid_remove()
            self.tip.grid_configure(columnspan=3)
            self.tip.configure(wraplength=510)

    def show_activity(self):
        board=self.last_board
        if self.mode==BATCH:
            index=self.batch_position.current()
            if index<0 or index>=len(self.batch_frames):return
            board=list(self.batch_frames.values())[index]
        if board is None:return
        popup=self.activity_popup
        if popup is None or not popup.window.winfo_exists():
            self.activity_popup=activity_window.Window(self.root,board)
        else:
            popup.use(board)
            popup.window.deiconify()
            popup.window.lift()
        name=self.batch_position.get() if self.mode==BATCH else "Collection activity"
        self.activity_popup.window.title("RelayMap · "+name)

    def activity_tick(self):
        if self.activity_board is None:return
        view=self.activity_board.frame()
        if not view.run and not view.degraded:return
        if self.last_board is not self.activity_board:
            self.last_board=self.activity_board
            self.activity_controls()
            if self.activity_popup is not None and self.activity_popup.window.winfo_exists():
                self.activity_popup.use(self.last_board)
                self.activity_popup.window.title("RelayMap · Collection activity")
        self.activity_button.configure(text="Activity…" if view.phase=="collecting" else "Last activity…")
        key=(view.sequence,view.elapsed_ms//500,view.degraded)
        if self.stop.is_set() or key==self.activity_key:return
        self.activity_key=key
        text=activity_window.status(view)
        if text:self.status.configure(text=text)

    def poll(self):
        self.activity_tick()
        while not self.events.empty():
            kind, data = self.events.get_nowait()
            if kind in ("gap_pick","gap_ready","gap_done"):
                return gap_desktop.event(self,kind,data)
            if kind=="batch_progress":
                number,stage,done,processed,accepted,frame=data
                if frame.run:
                    if number not in self.batch_frames:
                        self.batch_frames[number]=batch_desktop.Latest(frame)
                        self.activity_controls()
                    else:
                        self.batch_frames[number].value=frame
                if not self.stop.is_set():
                    self.status.configure(text=f"Source {number} · {stage} · {done} sources finished\n{accepted} accepted of {processed} steps")
                continue
            if kind=="batch_check":
                self.status.configure(text="Replaying individual source receipts…")
                continue
            if kind=="batch_previous":
                self.values["batch_previous"].set(str(data))
                continue
            if kind=="batch_need_pair":
                if self.stop.is_set():return self.finish("Stopped before verification.")
                old,required=data
                folders=[]
                for label,needed in zip(("repeated","previous"),required,strict=True):
                    folder=None
                    if needed:
                        folder=filedialog.askdirectory(parent=self.root,title=f"Original interrupted folder for the {label} batch",mustexist=True)
                        if not folder:return self.finish("Cancelled. No connections opened.")
                    folders.append(folder)
                return self.launch(request=(BATCH,batch_desktop.PAIR_INPUTS,*old[2:],*folders))
            if kind=="batch_need_original":
                if self.stop.is_set():return self.finish("Stopped before review.")
                folder=filedialog.askdirectory(parent=self.root,title="Choose the original interrupted batch",mustexist=True)
                if not folder:return self.finish("Cancelled. No connections opened.")
                return self.launch(request=(BATCH,batch_desktop.PICK,data[2],data[3],folder,data[5],data[6]))
            if kind=="batch_repeat_pick":
                if self.stop.is_set():return self.finish("Stopped before review.")
                stage,prior=data
                names=batch_desktop.choose_sources(self.root,prior)
                if not names:return self.finish("Cancelled. No connections opened.")
                self.status.configure(text="Checking selected jobs and the previous result…")
                return self.launch(request=(*stage,names))
            if kind=="batch_example_input":
                self.values["batch_plan"].set(str(data))
                continue
            if kind in ("batch_review","batch_credentials") and not self.stop.is_set():
                plan,out=data
                try:
                    if kind=="batch_review":
                        choice=batch_desktop.approve(self.root,plan)
                        if choice==batch_desktop.EXPLAIN:
                            self.status.configure(text="Building an offline command and field reference…")
                            return self.launch(request=(BATCH,batch_desktop.EXPLAIN,plan,out))
                        if choice is not True:
                            return self.finish("Cancelled. No connections opened.")
                        if plan.live:
                            self.status.configure(text="Rechecking the approved jobs before credentials…")
                            return self.launch(request=(BATCH,batch_desktop.CHECK_LIVE,plan,out))
                        answers={}
                    else:
                        answers=batch_desktop.credentials(self.root,plan)
                except (OSError,TypeError,ValueError):
                    return self.finish("Review unavailable. Recheck the plan and trust files.")
                if answers is None:return self.finish("Cancelled. No connections opened.")
                self.status.configure(text="Verifying the reviewed sources before collection…")
                self.batch_frames.clear()
                self.activity_controls()
                return self.launch(request=(BATCH,batch_desktop.PROCEED,plan,out),credentials=answers)
            if kind=="batch_done":
                folder,summary,stamp,method=data
                self.gauge.configure(value=1,maximum=1)
                if method==batch_desktop.RECOVER:
                    self.values["batch_parent"].set(self.values["batch_folder"].get())
                    self.batch_kind.set(batch_desktop.CHECK_COPY)
                    self.select(BATCH)
                self.values["batch_folder"].set(str(folder))
                self.values["batch_digest"].set(stamp)
                opened=False
                if not self.stop.is_set():
                    try:opened=webbrowser.open_new_tab((folder/"report.html").as_uri())
                    except (webbrowser.Error,OSError,RuntimeError,ValueError):pass
                reason="Stopped" if self.stop.is_set() else "Review needed" if summary["review"] else "Verified"
                if method==batch_desktop.VERIFY_PAIR and not self.stop.is_set():reason+=" · Parent checked"
                return self.finish(f"{summary['reports']}/{summary['jobs']} sources · {reason}"+
                                   ("\n" if opened else "\nOpen report.html in ")+folder.name)
            if kind == "starting":
                self.running_path = data
                continue
            if kind == "dashboard_progress":
                if not self.stop.is_set():
                    self.status.configure(text=f"{data[0]} requests processed\n{data[1]}")
                continue
            if kind == "dashboard_summary":
                self.controller_summary = data
                continue
            if kind=="manager_summary":
                self.manager_summary=data
                continue
            if kind == "apic_progress":
                if not self.stop.is_set():
                    self.status.configure(text=f"{data[0]} processed\n{data[1]}")
                continue
            if kind == "apic_summary":
                self.apic_summary = data
                continue
            if kind == "catalyst_summary":
                self.catalyst_summary = data
                continue
            if kind=="ssh_attention":
                self.ssh_attention=data
                continue
            if kind=="refresh_summary":
                self.refresh_summary=data
                continue
            if kind == "progress":
                if not self.stop.is_set():
                    self.gauge.configure(value=data[0], maximum=data[1])
                    self.status.configure(text=f"Processed {data[0]} of {data[1]} devices")
                continue
            if kind=="history_progress":
                if not self.stop.is_set():
                    self.gauge.configure(value=data[0],maximum=data[1])
                    title="Sites" if self.mode==ANALYZE else "History"
                    self.status.configure(text=f"{title} · {data[0]} of {data[1]} steps")
                continue
            if kind=="archive_progress":
                if not self.stop.is_set():
                    role,index,total=data
                    self.gauge.configure(value=index,maximum=total)
                    self.status.configure(text=f"{role.capitalize()} archive · {index} of {total} device records")
                continue
            if kind == "checking":
                self.status.configure(text="Checking snapshot integrity…")
                continue
            if kind=="checking_sources":
                self.status.configure(text="Checking installed commands and parser sources…")
                continue
            if self.stop.is_set():
                if self.running_path and (self.running_path/"preparing.json").exists(follow_symlinks=False):
                    return self.finish("Stopped before collection. Start the refresh again from the parent.")
                if self.running_path and kind != "verified":
                    self.values["interrupted"].set(str(self.running_path))
                    return self.finish("Stopped. Use Recover collection for this run.")
                return self.finish("Stopped. No report opened.")
            if kind in ("archive_done","archive_output"):
                return archive_desktop.finish(self,kind,data)
            if kind=="seed_review":
                from .seed_dialog import choose
                try:
                    choice=choose(self.root,*data)
                except (OSError,ValueError):
                    return self.finish("Seed approval unavailable. Check the original folder.")
                if not choice:
                    return self.finish("Cancelled. No history used.")
                self.seeds[self.mode]=choice
                self.select(self.mode)
                return self.finish(f"Historical seeds · {len(choice.names)} selected · No connection made")
            if kind=="refresh_review":
                selected=choose_devices(self.root,data,self.selections.get(self.mode))
                if not selected:
                    return self.finish("Selection cancelled. No collection started.")
                self.selections[self.mode]=selected
                self.select(self.mode)
                return self.finish(f"Refresh ready · {len(selected.names)} of {selected.total} selected")
            if kind=="site_prepared":
                from .site_dialog import receipts
                folder,report=data
                self.values["site_plan"].set(str(folder))
                self.finish(f"{report['sites']} site jobs prepared · No connections\n{folder.name}")
                receipts(self.root,folder,report)
                return
            if kind=="sources_ready":
                folder,stats=data
                self.gauge.configure(value=1,maximum=1)
                try:
                    opened=webbrowser.open_new_tab((folder/"report.html").as_uri())
                except (webbrowser.Error,OSError,RuntimeError,ValueError):
                    opened=False
                return self.finish(f"{stats['fixed']} CLI selections · {stats['get']} GETs · No connections"+
                                   ("\n" if opened else "\nOpen report.html in ")+folder.name)
            if kind=="site_ready":
                folder,stats=data
                self.gauge.configure(value=1,maximum=1)
                try:
                    opened=webbrowser.open_new_tab((folder/"report.html").as_uri())
                except (webbrowser.Error,OSError,RuntimeError,ValueError):
                    opened=False
                result="Review coverage" if stats["review"] else "Verified"
                return self.finish(f"{stats['reports']}/{stats['sites']} site reports · {result}"+
                                   ("\n" if opened else "\nOpen report.html in ")+folder.name)
            if kind=="comparison":
                folder,paired,total,review=data
                self.gauge.configure(value=1,maximum=1)
                try:
                    opened=webbrowser.open_new_tab((folder/"report.html").as_uri())
                except (webbrowser.Error,OSError,RuntimeError,ValueError):
                    opened=False
                result="Review comparison" if review else "Values agree"
                return self.finish(f"{paired}/{total} paired  ·  {result}"+
                                   ("\n" if opened else "\nOpen report.html in ")+folder.name)
            if kind=="history_ready":
                self.book=data
                self.select(HISTORY)
                self.gauge.configure(value=1,maximum=1)
                try:
                    opened=webbrowser.open_new_tab((data.folder/"report.html").as_uri())
                except (webbrowser.Error,OSError,RuntimeError,ValueError):
                    opened=False
                status="Sources checked" if data.source else "Saved report checked"
                return self.finish(f"{status} · {len(data.records)} runs · {data.issues} input notes"+
                                   ("" if opened else "\nOpen report.html in "+data.folder.name))
            if kind == "review":
                credentials = approve(self.root, data)
                if not credentials:
                    return self.finish("Cancelled before connection.")
                self.status.configure(text="Collecting the reviewed scope…")
                return self.launch(plan=data, credentials=credentials)
            if kind == "verified":
                folder, ok, total = data
                if self.mode in (LIVE, RAW, TOOLKIT) and self.running_path:
                    self.values["resume"].set("")
                self.gauge.configure(value=1, maximum=1)
                try:
                    opened = webbrowser.open_new_tab((folder / "report.html").as_uri())
                except (webbrowser.Error, OSError, ValueError, RuntimeError):
                    opened = False
                gap = "1 gap" if total - ok == 1 else f"{total - ok} gaps"
                summary = f"Evidence checked  ·  {ok}/{total} parsed  ·  {gap}"
                if self.refresh_summary:
                    current,prior,gaps=self.refresh_summary
                    summary=f"{current} selected  ·  {prior} earlier  ·  {gaps} current gaps"
                if self.controller_summary:
                    count, issues, halt, incomplete = self.controller_summary
                    state = "Stopped" if halt else "Partial coverage" if incomplete else "Evidence checked"
                    summary = f"{state}  ·  {count} requests  ·  {issues} review items  ·  {gap}"
                if self.manager_summary:
                    count,halt,incomplete=self.manager_summary
                    state="Stopped" if halt else "Partial coverage" if incomplete else "Evidence checked"
                    summary=f"{state}  ·  {count} receipts  ·  {gap}"
                if self.apic_summary:
                    count, issues, halt, incomplete = self.apic_summary
                    state = "Stopped" if halt else "Review needed" if incomplete else "Evidence checked"
                    summary = f"{state}  ·  {count} objects  ·  {issues} review items"
                if self.catalyst_summary:
                    count, issues, halt, incomplete = self.catalyst_summary
                    state = "Stopped" if halt else "Review needed" if incomplete else "Evidence checked"
                    summary = f"{state}  ·  {count} receipts  ·  {issues} review items  ·  {gap}"
                if self.ssh_attention:
                    summary+=f"\nReview SSH responses · {self.ssh_attention} resumed"
                return self.finish(summary + ("\n" if opened else "\nOpen report.html in ") + folder.name)
            if self.running_path:
                self.values["interrupted"].set(str(self.running_path))
            return self.finish(data)
        self.root.after(80, self.poll)

    def finish(self, message):
        self.busy = False
        self.activity_tick()
        self.activity_board=None
        self.use_selected.configure(state="normal")
        self.activity_controls()
        for widget in [self.open,self.edit,self.evidence_review_button,self.application_evidence_button,self.refresh_button,self.partial_toggle,self.account_toggle,self.vedge_toggle,self.wireless_toggle,self.query_toggle,
                       self.history_button,self.history_toggle,self.limits_button,self.limit_toggle,self.network_toggle,self.profile_toggle,self.switching_toggle,self.scope_toggle,
                       *self.tabs.values(), *(row[2] for row in self.fields)]:
            widget.configure(state="normal")
        self.action.configure(text=MODES[self.mode][1], state="normal")
        self.manager_picker.configure(state="readonly")
        self.catalyst_picker.configure(state="readonly")
        self.apic_picker.configure(state="readonly")
        self.comparison_picker.configure(state="readonly")
        self.batch_picker.configure(state="readonly")
        self.gap_picker.configure(state="readonly")
        self.archive_picker.configure(state="readonly")
        self.archive_toggle.configure(state="normal")
        if self.mode==ARCHIVES:
            self.action.configure(text=archive_desktop.ACTIONS[self.archive_kind.get()])
        if self.mode==GAPS:
            self.action.configure(text=gap_desktop.ACTION[self.gap_kind.get()])
        if self.mode==BATCH:
            self.action.configure(text=batch_desktop.ACTION[self.batch_kind.get()])
        self.seed_button.configure(state="normal")
        self.ssh_button.configure(state="normal")
        self.seed_example.configure(state="normal")
        self.routeros_toggle.configure(state="normal")
        self.xr_toggle.configure(state="normal")
        if self.mode==ANALYZE and self.comparison_kind.get()==REFERENCE_DEMO:
            self.action.configure(text="Run example")
        if self.mode==ANALYZE and self.comparison_kind.get() in SITE_VIEWS:
            self.action.configure(text=SITE_ACTION[self.comparison_kind.get()])
        if self.mode==MANAGER and self.manager_kind.get()!=manager_desktop.DEMO:
            self.action.configure(text="Review Manager plan" if self.manager_kind.get()==manager_desktop.LIVE else "Import offline")
        if self.mode == APIC and self.apic_kind.get() != apic_desktop.DEMO:
            self.action.configure(text="Review APIC plan" if self.apic_kind.get()==apic_desktop.LIVE else "Import offline")
        if self.mode == CATALYST and self.catalyst_kind.get() != catalyst_desktop.DEMO:
            self.action.configure(text="Review Catalyst plan" if self.catalyst_kind.get()==catalyst_desktop.LIVE else "Import offline")
        if self.mode==ROUTING_DEMO and self.vedge_example.get():
            self.action.configure(text="Run vEdge demo")
        if self.mode==ROUTING_DEMO and self.routeros_example.get():
            self.action.configure(text="Run RouterOS demo")
        if self.mode==ROUTING_DEMO and self.xr_example.get():
            self.action.configure(text="Run IOS XR demo")
        if self.mode==SCOPE and not self.scope_example.get():
            self.action.configure(text="Edit filters…")
        if self.mode==DEMO and self.wireless_example.get():
            self.action.configure(text="Run wireless demo")
        if self.mode==DEMO and self.profile_example.get():
            self.action.configure(text="Run profile demo")
        if self.mode==DEMO and self.switching_example.get():
            self.action.configure(text="Run VLAN demo")
        if self.mode==DEMO and self.query_example.get():
            self.action.configure(text="Run query demo")
        if self.mode==HISTORY and self.history_example.get():
            self.action.configure(text="Run example")
        self.status.configure(text=message)


def main():
    if tk is None:
        raise RuntimeError("The optional desktop launcher needs Python with Tk support.")
    root = tk.Tk()
    Desktop(root)
    root.mainloop()


if __name__ == "__main__":
    main()
