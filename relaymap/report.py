"""Generate a self-contained, data-only snapshot or two-run operator view."""

import json
from functools import lru_cache
from importlib.resources import files

from . import (
    BRANCHED,
    CATALYST,
    HISTORY_SEEDS,
    SWITCHING,
    TIMED,
    campus_access,
    collection_scope,
    decisions,
    forwarding,
    ip_observations,
    junos_chassis,
    legacy_report,
    route_limit_view,
    scheduling,
    seed_history,
    ssh_response,
    switching,
    timings,
    vedge,
    xr,
)
from .changes import changes
from .checks import assurance, columns, evaluate, validate_rules
from .connections import connections
from .expanded import COMMANDS as EXPANDED
from .facts import inventory_facts
from .meraki_observations import observations
from .pages import PagedRows, route_index
from .refresh import freshness
from .scopes import decision, name_of
from .topology import circuits
from .wireless import wireless_facts

# Keep the source of the immutable 0.1 report available for verification.
_GRAPH = legacy_report._GRAPH
_SEARCH = legacy_report._SEARCH.replace(r"{4}\.)", r"{4}[.-])")


@lru_cache
def _asset(name):
    return (files("relaymap") / "ui" / name).read_text(encoding="utf-8")


def _select(row, keys):
    return {k: row[k] for k in keys.split() if k in row}


def _routes(device, result):
    if result["status"] != "ok" or (result["dataset"] not in {"routes", "route_detail"}
                                    and not name_of(result["dataset"])):
        return []
    entries = []
    for i, row in enumerate(result["rows"], 1):
        entry = route_index(device["platform"], row, i)
        if entry:
            entries.append(entry)
    return entries


def _project(snapshot, checks):
    data = legacy_report._project(snapshot)
    data.update(_select(snapshot, "schema original_source recovered_from"))
    if "site_job" in snapshot:
        data["site_job"]=snapshot["site_job"]
    if "collection_scope" in snapshot:
        data["collection_scope"]=collection_scope.decisions(snapshot)
    if xr.available(snapshot):
        data["xr"] = xr.observations(snapshot, compact=True)
    if route_limit_view.available(snapshot):
        data["route_limits"]=route_limit_view.evidence(snapshot)
    if ip_observations.available(snapshot):
        data["ipv4"]=ip_observations.observations(snapshot)
    if forwarding.available(snapshot):
        data["forwarding"] = forwarding.summary(snapshot)
    if junos_chassis.available(snapshot):
        data["chassis"]=junos_chassis.observations(snapshot,compact=True)
    if campus_access.available(snapshot):
        data["access"]=campus_access.observations(snapshot,compact=True)
    if any(d["platform"]=="mikrotik_routeros" for d in snapshot["devices"]):
        from .routeros import observations as routeros_observations
        data["routeros"]=routeros_observations(snapshot,compact=True)
    wan=vedge.preview(snapshot)
    if wan:
        data["vedge"]=wan
    if snapshot.get("schema") == 3:
        data["discovery"] = snapshot.get("discovery", [])
        if not snapshot.get("provider") and snapshot.get("versions",{}).get("relaymap") in HISTORY_SEEDS:
            data["rounds"]=True
            if "seed_history" in snapshot:
                data["history_seeds"]=seed_history.evidence(snapshot)
    if "limits" in snapshot.get("settings",{}):
        data["schedule"]=scheduling.summary(snapshot)
    if "ssh_response" in snapshot.get("settings",{}):
        data["ssh_reads"]=ssh_response.report(snapshot)
    if not snapshot.get("provider") and snapshot.get("versions",{}).get("relaymap") in TIMED:
        data["timings"]=timings.summarize(snapshot,include_rows=False)
    if snapshot.get("versions",{}).get("relaymap") in BRANCHED:
        choices=decisions.decisions(snapshot)
        if choices:
            data["identification"]=choices
    if snapshot.get("versions",{}).get("relaymap") in SWITCHING and switching.available(snapshot):
        data["switching"] = switching.Switching(snapshot).preview()
    if "refresh" in snapshot:
        data["refresh"]=_select(snapshot["refresh"],"parent_id parent_sha256 parent_finished selected allow_retained_discovery")
        data["freshness"]=freshness(snapshot)
    if snapshot.get("provider") == "meraki":
        data["provider"] = "meraki"
        data["scope"] = snapshot["scope"]
        data["controller"] = snapshot["controller"]
        if "shared" in data["controller"]:
            data["network_tables"]=observations(snapshot)
    if snapshot.get("provider")=="sdwan_manager":
        from .manager_analysis import observations as manager_tables
        data["provider"]="sdwan_manager"
        data["manager"]={**snapshot["manager"],"selection":snapshot["scope"],
                         "view":manager_tables(snapshot,compact=True)}
    if snapshot.get("provider") == "apic":
        data.update(provider=snapshot["provider"], scope=snapshot["scope"],
                    apic=snapshot["apic"], plan_sha256=snapshot["plan_sha256"])
    if snapshot.get("provider") == "catalyst_center":
        data.update(provider=snapshot["provider"], scope=snapshot["scope"],
                    catalyst=snapshot["catalyst"], plan_sha256=snapshot["plan_sha256"])
    if snapshot.get("continuation"):
        parent = snapshot["continuation"]
        data["continuation"] = {
            "id": parent["parent_id"], "sha256": parent["parent_sha256"],
            "retained": [snapshot["devices"][int(i)]["name"] for i in sorted(parent["retained"], key=int)]}
    for original, device in zip(snapshot["devices"], data["devices"], strict=True):
        device.update(_select(original, "port depth started finished elapsed_ms declared_platform transport seed"))
        if "controller" in data:
            device.update(_select(original, "networkId organizationId"))
        for raw, result in zip(original["results"], device["results"], strict=True):
            if "cdp_context" in raw:
                result["cdp_context"] = raw["cdp_context"]
            if "health_context" in raw:
                result["health_context"] = raw["health_context"]
            if "ipv4_context" in raw:
                result["ipv4_context"]=raw["ipv4_context"]
            if "forwarding_proof" in raw:
                result["forwarding_proof"]=raw["forwarding_proof"]
            if "backup_rows" in raw:
                result["backup_rows"] = raw["backup_rows"]
            result.update(_select(raw, "captured phase delivery elapsed_ms http_status processing"))
            if name_of(raw["dataset"]):
                result["routing_scope"]=decision(original["platform"],raw["dataset"],original["results"])
            if "controller" in data or "manager" in data:
                result.update(_select(raw, "operation request source_rows"))
            if "catalyst" in data or "apic" in data:
                result.update(_select(raw, "request source_rows digest_kind"))
            if raw.get("api"):
                result["api"] = _select(raw["api"], "request_sha256 response_sha256")
            if raw["rows"]:
                result["columns"] = columns(original["platform"], raw["dataset"])
            if isinstance(raw["rows"], PagedRows):
                result["pages"] = raw["rows"].embedded()
                result["rows"] = []
                continue
            routes = _routes(original, raw)
            if routes:
                result["route_index"] = routes
    for raw, link in zip(snapshot["links"], data["links"], strict=True):
        link.update(_select(raw, "row local_port_source sha256"))
        if "controller" in data:
            link.update(_select(raw, "reported_source"))
        if raw.get("support"):
            link["support"] = _select(raw["support"], "dataset row sha256")
    facts = inventory_facts(snapshot)
    wireless = wireless_facts(snapshot)
    if wireless["controllers"]:
        data["wireless"] = wireless
    report = assurance(snapshot, facts, wireless=wireless)
    sessions = connections(snapshot)
    for item in sessions["devices"]:
        if item["setup"] is not None:
            item["setup"] = _select(item["setup"], "command delivery elapsed_ms sha256")
    data.update(facts=facts, connections=sessions, circuits=circuits(data["links"]),
                assurance=report, checks=evaluate(snapshot, checks) if checks is not None else None)
    return data


def workspace(snapshot, baseline=None, *, checks=None, reference=None):
    """Call only with verified records. No raw CLI, auth headers or source paths."""
    if checks is not None:
        validate_rules(checks)
    snapshots = [snapshot] if baseline is None else [baseline, snapshot]
    packed_size = sum(r["rows"].byte_count for item in snapshots for d in item["devices"]
                      for r in d["results"] if isinstance(r["rows"], PagedRows))
    if packed_size > 256 << 20:
        raise ValueError("split the report, more than 256 MiB of packed table content")
    payload = {"runs": [_project(item, checks) for item in snapshots],
               "changes": changes(baseline, snapshot) if baseline is not None else None}
    if reference is not None:
        if baseline is not None or reference["snapshot"]["id"] != snapshot["id"]:
            raise ValueError("reference requires a single matching snapshot")
        payload["reference"] = reference
    # Both fresh and replayed records render identically. Keep the native
    # display column order separately from canonical JSON object key order.
    data = json.dumps(payload, ensure_ascii=True, sort_keys=True, allow_nan=False, separators=(",", ":"))
    data = data.replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026")
    style = _asset("workspace.css")
    modules = ("base.js", "tables.js", "topology.js", "analysis.js", "workspace.js")
    script = "'use strict';\n" + _SEARCH + "\n".join(_asset(name) for name in modules)
    markup = _asset("workspace.html")
    if any(record.get("provider") == "meraki" for record in snapshots):
        script += "\n" + _asset("controller.js")
        style += "\n" + _asset("receipts.css")
        if any("network_tables" in item for item in payload["runs"]):
            script += "\n" + _asset("dashboard.js")
            style += "\n" + _asset("dashboard.css")
    elif any(record["schema"] >= 3 for record in snapshots):
        script += "\n" + _asset("receipts.js")
        style += "\n" + _asset("receipts.css")
    if any("routing_scope" in r for s in payload["runs"] for d in s["devices"] for r in d["results"]):
        # Older reports are compared byte-for-byte during replay. Substitute
        # the selector only in workspaces that actually include named queries.
        old = "const table=byName.get(name).results.find(r=>r.dataset==='routes'||r.dataset==='route_detail');"
        choice = "routeBranches(source.value,value,vrf.value.trim()||null)"
        owners = "const matches=reason?[]:addresses.get(via)||[];"
        owner_links = "...step.matches.slice(0,4).map("
        if any(script.count(line)!=1 for line in (old,choice,owners,owner_links)):
            raise RuntimeError("workspace route selector changed")
        script = script.replace(old,"const table=scopedTable(byName.get(name),scope);")
        script = script.replace(owners,"const matches=scopedOwners(table,instance,reason?[]:addresses.get(via)||[]);")
        script = script.replace(owner_links,"...otherOwnerLinks(step.matches),"+owner_links)
        script = script.replace(choice,"routeBranches(source.value,value,vrf.value.trim()==='@unnamed'?'':vrf.value.trim()||null)")
        if any(record.get("provider")=="meraki" for record in snapshots):
            # A comparison with a controller includes two distinct receipt types.
            script += "\n"+_asset("receipts.js").replace("if (d.name!==name ||","if (snapshot.controller || d.name!==name ||")
        script += "\n" + _asset("scopes.js")
        style += "\n" + _asset("scopes.css")
    if any(s["connections"].get("accounts") for s in payload["runs"]):
        script += "\n" + _asset("accounts.js")
    if any("refresh" in item for item in snapshots):
        if any("controller" in item for item in snapshots) and _asset("receipts.js").splitlines()[0] not in script:
            script += "\n"+_asset("receipts.js").replace("if (d.name!==name ||","if (snapshot.controller || d.name!==name ||")
        script += "\n"+_asset("refresh.js")
        style += "\n"+_asset("refresh.css")
    if any(d["platform"] in EXPANDED for item in snapshots for d in item["devices"]):
        # Preserve the original bytes for earlier releases' snapshot verifiers.
        for old, replacement, expected in (
            ("[a-f0-9]{12}|", "[a-f0-9]{12}|[a-f0-9]{6}-[a-f0-9]{6}|", 2),
            ("mac(r.mac_address||r.destination_address)", "mac(r.mac_address||r.destination_address||r.mac)", 1),
            ("port:r.interface||r.port_id}", "port:r.interface||r.port_id||r.port}", 1),
            ("const ports=r.destination_port||r.ports", ("if (r.address_not_valid) {"
             "gaps.push({...base,reason:'invalid_mac_observation'});return;}"
             "const ports=r.destination_port||r.ports"), 1),
        ):
            if script.count(old) != expected:
                raise RuntimeError("workspace endpoint binding changed")
            script = script.replace(old, replacement)
        script += "\n" + _asset("expanded.js")
    if any("wireless" in item for item in payload["runs"]):
        script += "\n" + _asset("wireless.js")
        style += "\n" + _asset("wireless.css")
    if any("schedule" in item for item in payload["runs"]):
        script += "\n" + _asset("schedule.js")
        style += "\n" + _asset("schedule.css")
    if any("timings" in item for item in payload["runs"]):
        script += "\n" + _asset("timings.js")
        style += "\n" + _asset("timings.css")
    if any("identification" in item for item in payload["runs"]):
        script += "\n" + _asset("identification.js")
        style += "\n" + _asset("identification.css")
    if any("switching" in item for item in payload["runs"]):
        script += "\n" + _asset("switching.js")
        style += "\n" + _asset("switching.css")
        if any(item.get("switching",{}).get("queries") for item in payload["runs"]):
            script += "\n" + _asset("vlan-queries.js")
    if any("collection_scope" in item for item in payload["runs"]):
        script += "\n" + _asset("collection-scope.js")
        style += "\n" + _asset("collection-scope.css")
    if any("vedge" in item or "manager" in item for item in payload["runs"]):
        # Keep VPN records visible without treating their addresses as owners
        # of a next hop in an unrelated IPv4 routing instance.
        for old,new in (
            ("port:r.interface||r.port_id",
             "vpn:d.platform==='cisco_viptela'?r.vpn:null,port:d.platform==='cisco_viptela'?r.name:r.interface||r.port_id"),
            ("col('Routing instance','vrf'),inspectCol],arp,",
             "col('Routing instance','vrf'),col('VPN','vpn'),inspectCol],arp,"),
            ("for (const record of run.facts.addresses) {",
             "for (const record of run.facts.addresses) { if (record.vpn!=null) continue;"),
        ):
            if script.count(old)!=1:
                raise RuntimeError("unexpected vEdge endpoint or routing binding")
            script=script.replace(old,new)
        if any("vedge" in item for item in payload["runs"]):
            script+="\n"+_asset("vedge.js")
            style+="\n"+_asset("vedge.css")
    if any("manager" in item for item in payload["runs"]):
        script=script.replace("['Login address',device.host]",
                              "[source.manager?'System IP':'Login address',device.host]")
        script=script.replace("if (d.name!==name || !d.results.some","if (snapshot.manager || d.name!==name || !d.results.some")
        script=script.replace("if (snapshot.controller || d.name!==name ||","if (snapshot.manager || snapshot.controller || d.name!==name ||")
        script+="\n"+_asset("manager.js")
        style+="\n"+_asset("manager.css")
    if any(item.get("rounds") for item in payload["runs"]):
        script += "\n" + _asset("rounds.js")
        style += "\n" + _asset("rounds.css")
    if any("routeros" in item for item in payload["runs"]):
        for old,new in (
            ("ok.some(r=>['lldp','cdp'].includes(r.dataset))",
             "ok.some(r=>['lldp','cdp','ip_neighbors'].includes(r.dataset))"),
            ("if (hardware) candidates.add(hardware);",
             ("if(d.platform==='mikrotik_routeros'&&!rosArp(r)){gaps.push({...base,reason:'unconfirmed_arp'});return;}"
              "if (hardware) candidates.add(hardware);")),
            ("const ports=r.destination_port||r.ports",
             ("if(d.platform==='mikrotik_routeros'&&!rosHost(r)){gaps.push({...base,reason:'local_or_invalid_bridge_host'});return;}"
              "const ports=r.destination_port||r.ports")),
            ("domain:r.bridge_domain_id","domain:d.platform==='mikrotik_routeros'?r.bridge:r.bridge_domain_id"),
            ("col('Protocol','protocol'),col('Neighbor'",
             "col('Source type','protocol',r=>r.protocol==='IP_NEIGHBORS'?'RouterOS neighbor':r.protocol),col('Neighbor'"),
        ):
            if script.count(old)!=1:
                raise RuntimeError("unexpected RouterOS workspace binding")
            script=script.replace(old,new)
        script += "\n" + _asset("routeros.js")
        style += "\n" + _asset("routeros.css")
    if reference is not None:
        script += "\n" + _asset("reference.js")
        style += "\n" + _asset("reference.css")
    if any("site_job" in item for item in payload["runs"]):
        script += "\n"+_asset("site-source.js")
    if any("ssh_reads" in item for item in payload["runs"]):
        script += "\n"+_asset("ssh-reads.js")
        style += "\n"+_asset("ssh-reads.css")
    if (any(item.get("provider") in ("catalyst_center", "sdwan_manager", "apic")
            and item.get("collector") in CATALYST for item in snapshots)
            and not any(item.get("provider") == "meraki" for item in snapshots)):
        # The click must consult the selected provider at the time of the event.
        # Dashboard installs a separate handler. Preserve the original scripts
        # on older snapshots because their reports verify byte for byte.
        listener = "$('details').addEventListener('click',snapshotInfo);"
        if script.count(listener) != 1:
            raise RuntimeError("unexpected details binding")
        script = script.replace(listener, "$('details').addEventListener('click',()=>snapshotInfo());")
    if any("catalyst" in item for item in payload["runs"]):
        if "function attachRawProof()" in script:
            # A controller projection does not have a per-device raw CLI file.
            script = script.replace("if (d.name!==name ||", "if (snapshot.catalyst || d.name!==name ||")
            script = script.replace("if (snapshot.manager || d.name!==name ||",
                                    "if (snapshot.catalyst || snapshot.manager || d.name!==name ||")
            script = script.replace("if (snapshot.controller || d.name!==name ||",
                                    "if (snapshot.catalyst || snapshot.controller || d.name!==name ||")
            script = script.replace("if (snapshot.manager || snapshot.controller || d.name!==name ||",
                                    "if (snapshot.catalyst || snapshot.manager || snapshot.controller || d.name!==name ||")
        bindings = {
            "'Login address',device.host]": "source.catalyst?'Management address':'Login address',device.host]",
            "panel.append(meta,element('code','SHA-256   '+": (
                "panel.append(meta,element('code',(result.digest_kind==='projection'?'Projection SHA-256   ':'SHA-256   ')+"),
            "if (result.api) panel.append(": (
                "const centerHolder=source.catalyst?element('div'):null;\n"
                "    if (centerHolder) panel.append(centerHolder);\n    if (result.api) panel.append("),
            "grid(list,bar,fields.map(k=>col(k,k)),items);": (
                "if (centerHolder) centerTrace(centerHolder,result,items,runIndex);\n"
                "      grid(list,bar,fields.map(k=>col(k,k)),items);"),
            "addTab('Session','@session')": "addTab(source.catalyst?'Identity':'Session','@session')",
            "const items=r.evidence.slice(0,3).map(": (
                "if(run.catalyst&&r.source_request) return button('Inspect →',()=>centerIssue(r));\n"
                "      const items=r.evidence.slice(0,3).map("),
            "['Login or verified API result',session.authenticated": (
                "[source.catalyst?'Direct device login':'Login or verified API result',session.authenticated"),
        }
        for old, new in bindings.items():
            if script.count(old) != 1:
                raise RuntimeError("unexpected Catalyst Center evidence template")
            script = script.replace(old, new)
        script += "\n" + _asset("catalyst.js")
        style += "\n" + _asset("catalyst.css")
    if any("xr" in item for item in payload["runs"]):
        # Older HTML verifies byte-for-byte. Keep these additions local to
        # snapshots containing XR tables. Filter only after longest prefix.
        bindings = {
            "if (!winners.length) {stop('no_captured_match');continue;}": (
                "if (!winners.length) {stop('no_captured_match');continue;}\n"
                "    if(table.backup_rows?.length){const withheld=new Set(table.backup_rows);"
                "winners=winners.filter(r=>!withheld.has(r[0]));"
                "if(!winners.length){stop('backup_only');continue;}}"),
            "if (hardware) candidates.add(hardware);": (
                "if(d.platform==='cisco_xr'&&(r.state!=='Dynamic'||r.type!=='ARPA'||!hardware||"
                "hardware==='00:00:00:00:00:00'||(Number.parseInt(hardware.slice(0,2),16)&1)))"
                "{gaps.push({...base,reason:'unconfirmed_arp'});return;}"
                "if (hardware) candidates.add(hardware);"),
            "if (result.api) panel.append(": (
                "if(result.backup_rows?.length) xrBackupMessage(panel,result,focusRow);\n"
                "    if (result.api) panel.append("),
            "body.append(inspectBoth);": (
                "body.append(inspectBoth);\n  if (r.before_backup_rows) xrRoleChanges(body,r);"),
            "col('Change','kind',r=>badge(r.kind))": (
                "col('Change','kind',r=>r.before_backup_rows?stack(badge(r.kind),'FRR evidence changed'):badge(r.kind))"),
        }
        for old,new in bindings.items():
            if script.count(old)!=1:
                raise RuntimeError("unexpected XR report template")
            script=script.replace(old,new)
        script+="\n"+_asset("xr.js")
        style+="\n"+_asset("xr.css")
    if any("route_limits" in item for item in payload["runs"]):
        script+="\n"+_asset("route-limits.js")
        style+="\n"+_asset("route-limits.css")
    if any("access" in item for item in payload["runs"]):
        script+="\n"+_asset("campus-access.js")
        style+="\n"+_asset("campus-access.css")
    if any("apic" in item for item in payload["runs"]):
        # Preserve existing report bytes whenever APIC is absent.
        bindings = {
            "'Login address',device.host]": "source.apic?'OOB management':'Login address',device.host]",
            "'Session','@session')": "source.apic?'Identity':'Session','@session')",
            "'Login or verified API result',session.authenticated": (
                "source.apic?'Direct device login':'Login or verified API result',session.authenticated"),
            "label(result.command),'command'": (
                "source.apic?(aciSource(source)==='apic_export'?'Local export':"
                "aciSource(source)==='apic_files'?'File reference · '+label(result.command):label(result.command)):"
                "label(result.command),'command'"),
            "if (result.api) panel.append(": (
                "const aciHolder=source.apic?element('div',null,'aciTools'):null;\n"
                "    if(aciHolder)panel.append(aciHolder);\n    if (result.api) panel.append("),
            "grid(list,bar,fields.map(k=>col(k,k)),items);": (
                "if(aciHolder)aciTrace(aciHolder,result,items,runIndex);\n"
                "      grid(list,bar,fields.map(k=>col(k,k)),items);"),
            "const items=r.evidence.slice(0,3).map(": (
                "if(run.apic&&r.objects?.length)return button('Inspect →',()=>aciIssue({reason:r.detail,evidence:r.objects}));\n"
                "      const items=r.evidence.slice(0,3).map("),
        }
        if not any("catalyst" in item for item in payload["runs"]):
            bindings["panel.append(meta,element('code','SHA-256   '+"] = (
                "panel.append(meta,element('code',(source.apic?'Projection SHA-256   ':'SHA-256   ')+")
        if "function attachRawProof()" in script:
            bindings["d.name!==name || !d.results.some"] = "snapshot.apic || d.name!==name || !d.results.some"
        for old, new in bindings.items():
            if script.count(old) != 1:
                raise RuntimeError("unexpected APIC report template")
            script = script.replace(old,new)
        script += "\n"+_asset("apic.js")
        style += "\n"+_asset("apic.css")
    if any("chassis" in item for item in payload["runs"]):
        script+="\n"+_asset("junos-chassis.js")
        style+="\n"+_asset("junos-chassis.css")
    if any("forwarding" in item for item in payload["runs"]):
        bindings = {
            "if (result.api) panel.append(": (
                "const ffMarkers=result.forwarding_proof?element('div'):null;\n"
                "    if(ffMarkers){panel.append(ffMarkers);ffInspectMarkers(ffMarkers,result,[]);}\n"
                "    if (result.api) panel.append("),
            "grid(list,bar,fields.map(k=>col(k,k)),items);": (
                "if(ffMarkers)ffInspectMarkers(ffMarkers,result,items);\n"
                "      grid(list,bar,fields.map(k=>col(k,k)),items);"),
            "body.append(inspectBoth);": (
                "body.append(inspectBoth);\n  if(r.forwarding_markers)ffChange(body,r);"),
        }
        for old,new in bindings.items():
            if script.count(old)!=1:
                raise RuntimeError("unexpected forwarding report template")
            script=script.replace(old,new)
        script+="\n"+_asset("forwarding.js")
        style+="\n"+_asset("forwarding.css")
    if any("ipv4" in item for item in payload["runs"]):
        bindings={
            "if (result.api) panel.append(": (
                "const ipaBox=result.ipv4_context?element('div',null,'ipaContext'):null;\n"
                "    if(ipaBox)panel.append(ipaBox);\n"
                "    if (result.api) panel.append("),
            "grid(list,bar,fields.map(k=>col(k,k)),items);": (
                "if(ipaBox){ipaBox.replaceChildren();ipContextMessage(ipaBox,result,focusRow);}\n"
                "      grid(list,bar,fields.map(k=>col(k,k)),items);"),
            "body.append(inspectBoth);": (
                "body.append(inspectBoth);\n  if(r.address_context_changes)ipContextChange(body,r);"),
        }
        for old,new in bindings.items():
            if script.count(old)!=1:
                raise RuntimeError("unexpected IP interface report template")
            script=script.replace(old,new)
        script+="\n"+_asset("ip-interfaces.js")
        style+="\n"+_asset("ip-interfaces.css")
    if any("health_context" in r for s in payload["runs"] for d in s["devices"] for r in d["results"]):
        bindings = {
            "if (result.api) panel.append(": (
                "if(result.health_context)iosHealthEvidence(panel,result);\n"
                "    if (result.api) panel.append("),
            "body.append(inspectBoth);": (
                "body.append(inspectBoth);\n  if(r.health_context_changes)iosHealthChange(body,r);"),
        }
        for old, new in bindings.items():
            if script.count(old) != 1:
                raise RuntimeError("unexpected IOS health report template")
            script = script.replace(old, new)
        script += "\n" + _asset("ios-health.js")
    if any("cdp_context" in r for s in payload["runs"] for d in s["devices"] for r in d["results"]):
        bindings = {
            "if (result.api) panel.append(": (
                "const cdpRoles=result.cdp_context?cdpEvidence(panel,result,device.platform):null;\n"
                "    if (result.api) panel.append("),
            "result.rows.filter(r=>!filter.value||Object.values(r).some(match))": (
                "result.rows.filter(r=>!filter.value||Object.values(r).some(match)"
                "||cdpRoles&&Object.values(cdpRoles.get(r)).some(match))"),
            "grid(list,bar,fields.map(k=>col(k,k)),items);": (
                "grid(list,bar,cdpRoles?cdpColumns(fields,cdpRoles):fields.map(k=>col(k,k)),items);"),
            "body.append(inspectBoth);": (
                "body.append(inspectBoth);\n  if(r.cdp_address_changes)cdpChange(body,r);"),
        }
        for old, new in bindings.items():
            if script.count(old) != 1:
                raise RuntimeError("unexpected CDP report template")
            script = script.replace(old, new)
        script += "\n" + _asset("ios-cdp.js")
    if packed_size:
        initializer = "const payload = JSON.parse($('snapshot').textContent);"
        if script.count(initializer) != 1:
            raise RuntimeError("workspace initializer changed")
        script = ("'use strict';\nfunction showWorkspace(payload) {\n" + script.replace(initializer, "") +
                  "\n}\n" + _asset("pages.js"))
        markup = ('<div class="notice" id="loading" role="status">Opening local tables…</div>'
                  '<div id="workspaceApp" hidden>' + markup + '</div>')
    policy = ("default-src 'none'; base-uri 'none'; form-action 'none'; "
              f"script-src 'sha256-{legacy_report._hash(script)}'; "
              f"style-src 'sha256-{legacy_report._hash(style)}'")
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{policy}">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<title>RelayMap · Network inventory</title>'
        f'<style>{style}</style></head><body>{markup}'
        f'<script id="snapshot" type="application/json">{data}</script>'
        f'<script>{script}</script></body></html>\n'
    )


def render(snapshot):
    if snapshot.get("schema", 1) == 1:
        return legacy_report.render(snapshot)
    return workspace(snapshot)
