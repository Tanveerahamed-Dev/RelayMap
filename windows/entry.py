"""Shared PyInstaller entry point for the operator window and CLI."""

import sys
import tempfile
from pathlib import Path

from relaymap import cli, desktop


def check_desktop():
    """Check the bundled Tk runtime and demo without opening a browser or connecting."""
    import tkinter as tk
    from importlib.resources import files

    import paramiko

    from relaymap.archive_cisco import template_files as offline_templates
    from relaymap.catalog import all_templates
    from relaymap.connections import connections
    from relaymap.decisions import decisions
    from relaymap.engine import Files, run, verify
    from relaymap.history import build as build_history
    from relaymap.history import verify_history
    from relaymap.inventory import read_json
    from relaymap.manager_analysis import observations as manager_view
    from relaymap.meraki_capture import collect
    from relaymap.meraki_contract import parse_scope
    from relaymap.meraki_input import Responses
    from relaymap.meraki_observations import observations
    from relaymap.paths import route_candidates
    from relaymap.reference import build_demo as reference_demo
    from relaymap.reference import verify_reference
    from relaymap.routeros import lookup as routeros_lookup
    from relaymap.scheduling import summary
    from relaymap.seed_history import demo as seed_demo
    from relaymap.seed_history import evidence as seed_evidence
    from relaymap.sites import demo as site_demo
    from relaymap.sites import verify_sites
    from relaymap.switching import Switching
    from relaymap.timings import summarize
    from relaymap.vedge import observations as vedge_report
    from relaymap.wireless import wireless_facts
    from relaymap.workspace import (
        build_catalyst_demo,
        build_identification_demo,
        build_ios_health_demo,
        build_lab,
        build_limit_demo,
        build_manager_demo,
        build_routeros_demo,
        build_routing_demo,
        build_scope_demo,
        build_switching_demo,
        build_vedge_demo,
        build_wireless_demo,
        build_xr_demo,
        controller_assets,
        dashboard_assets,
        verify_lab,
    )

    if not paramiko.Transport:
        raise RuntimeError("Missing SSH transport")
    for name in sorted(set(all_templates()) | offline_templates()):
        if "Value " not in (files("ntc_templates") / "templates" / name).read_text(encoding="utf-8"):
            raise RuntimeError("Missing bundled template")

    root = tk.Tk()
    root.withdraw()
    try:
        desktop.Desktop(root)
        root.update_idletasks()
        with tempfile.TemporaryDirectory() as destination:
            health = build_ios_health_demo(Path(destination) / "health")
            tables = health["devices"][0]["results"]
            if ([(r["dataset"], len(r["rows"])) for r in tables] != [("memory", 3), ("clock", 1), ("ntp", 2)]
                    or tables[1]["health_context"][0]["state"] != "asterisk"
                    or tables[2]["health_context"][1]["state"] != "reach_zero"):
                raise RuntimeError("Unexpected IOS health evidence")
            plan = desktop.prepare(desktop.DEMO, "", "", destination)
            run(plan.devices, Files(plan.source), plan.output)
            snapshot = verify(plan.output)
            results = [r for device in snapshot["devices"] for r in device["results"]]
            if (len(results), sum(r["status"] == "ok" for r in results),
                    sum(len(r["rows"]) for r in results), len(snapshot["links"])) != (20, 19, 48, 6):
                raise RuntimeError("Unexpected bundled demo results")
            sites=Path(destination)/"sites"
            combined=site_demo(sites)
            if (combined!=verify_sites(sites) or combined["summary"]["reports"]!=2
                    or combined["summary"]["devices"]!=10 or combined["summary"]["planned"]!=14
                    or combined["summary"]["addresses"]!=1):
                raise RuntimeError("Unexpected site coverage or overlap")
            seed_folder=Path(destination)/"seed-history"
            ros=build_routeros_demo(Path(destination)/"routeros")
            if ([d["depth"] for d in ros["devices"]]!=[0,1,1,None]
                    or len(ros["links"])!=3
                    or not routeros_lookup(ros,"quay-01","203.0.113.140",4)["matches"][0]["blackhole"]):
                raise RuntimeError("Unexpected RouterOS observations")
            seed_result=seed_demo(seed_folder)
            selected=seed_evidence(seed_result,seed_folder/"before")
            if (selected["confirmed"]!=1 or selected["decisions"][1]["after_version"]!=0
                    or selected["decisions"][1]["error"]!="history_serial_changed"
                    or [d["depth"] for d in seed_result["devices"]]!=[0,0,None,None,0,None]):
                raise RuntimeError("Unexpected historical seed decisions")
            comparison=Path(destination)/"reference"
            receipt=reference_demo(comparison)
            if (receipt!=verify_reference(comparison) or receipt["summary"]["paired"]!=3
                    or receipt["summary"]["arp"]["agree"]!=2 or not receipt["summary"]["review"]):
                raise RuntimeError("Unexpected reference comparison")
            folder = Path(destination) / "change-lab"
            info = build_lab(folder)
            if (verify_lab(folder) != info or info["changes"].get("rows_changed") != 6
                    or info["checks"] != {"pass": 3, "fail": 1, "unknown": 2}):
                raise RuntimeError("Paired demo or intent checks differ from expected results")
            subset=Path(destination)/"refresh-lab"
            sample=build_lab(subset,refresh=True,site_limits=True)
            if (verify_lab(subset)!=sample or sample["changes"].get("not_refreshed")!=32
                    or sample["lineage"]["retained_verified"]!=4):
                raise RuntimeError("Selective refresh differs from expected results")
            before=verify(subset/"before")
            after=verify(subset/"after")
            if (summary(before)["peak"]!=3 or summary(after)["processed"]!=2
                    or summarize(after)["earlier"]!=32 or summarize(after)["current"]["responses_measured"]!=19):
                raise RuntimeError("Unexpected slot or command timing evidence")
            timeline=Path(destination)/"timeline"
            record=build_history(subset,timeline)
            if (verify_history(timeline,source=subset)!=record or len(record["runs"])!=2
                    or record["endpoints"]!=6 or record["issues"]
                    or record["runs"][1]["parent"]["state"]!="matched"):
                raise RuntimeError("Offline history or parent verification failed")
            dashboard = Path(destination) / "dashboard"
            with controller_assets() as assets:
                scope = parse_scope(read_json(assets / "scope.json"))
                collect(scope, Responses(assets / "responses"), dashboard)
            model = verify(dashboard)
            evidence = model["controller"]
            if (len(model["devices"]), len(evidence["requests"]), len(evidence["issues"])) != (4, 18, 3):
                raise RuntimeError("Unexpected bundled controller results")
            harbor=Path(destination)/"harbor"
            with dashboard_assets() as assets:
                scope=parse_scope(read_json(assets/"scope.json"))
                collect(scope,Responses(assets/"responses"),harbor)
            network=verify(harbor)
            tables=observations(network)
            if (network["controller"]["incomplete"] or len(network["controller"]["requests"])!=28
                    or len(network["controller"]["shared"])!=6 or len(tables["static_routes"])!=4
                    or len(tables["wireless"])!=3 or len(tables["aggregations"])!=4
                    or sum(r["relation"]=="subnet_candidate" for r in tables["static_routes"])!=3):
                raise RuntimeError("Unexpected network and stack observations")
            scoped=build_routing_demo(Path(destination)/"routing")
            manager_result=manager_view(build_manager_demo(Path(destination)/"manager"))
            from relaymap.xr import observations as xr_observations
            xr_run = build_xr_demo(Path(destination)/"xr")
            from relaymap.route_limit_view import evidence as route_limit_evidence
            summary = route_limit_evidence(build_limit_demo(Path(destination)/"limits"))
            if (summary["selected"],summary["accepted"],summary["withheld"]) != (6,2,4):
                raise RuntimeError("Unexpected route-limit decisions")
            xr = xr_observations(xr_run)
            if (xr["outcomes"].get("backup")!=1 or xr["outcomes"].get("recorded_trigger")!=3
                    or xr["counts"]["neighbors"]!=8 or xr["gaps"]!=2):
                raise RuntimeError("Unexpected IOS XR observations")
            center = build_catalyst_demo(Path(destination) / "catalyst")
            if (len(center["devices"]) != 3 or len(center["links"]) != 2
                    or len(center["catalyst"]["receipts"]) != 10 or center["catalyst"]["review"] != 4):
                raise RuntimeError("Unexpected Catalyst Center observations")
            if (manager_result["total_rows"]!=37 or manager_result["reciprocal_pairs"]!=3
                    or manager_result["mirrored_pairs"]!=2 or manager_result["counts"]["review"]!=6):
                raise RuntimeError("Unexpected Manager observations")
            wan=build_vedge_demo(Path(destination)/"vedge")
            observations_wan=vedge_report(wan)
            if (observations_wan["counts"]!={"interfaces":6,"arp":6,"control_connections":7,
                                             "omp_peers":5,"coverage":8,"review":3}
                    or observations_wan["omp_peers"][0]["related_count"]!=2
                    or [d["depth"] for d in wan["devices"]]!=[0,0,1,None]):
                raise RuntimeError("Unexpected Viptela peer or neighbor decisions")
            limited=build_scope_demo(Path(destination)/"filtered")
            from relaymap.collection_scope import decisions as scope_decisions
            report=scope_decisions(limited)
            if (report["original_selections"]!=51 or report["active_selections"]!=31
                    or report["excluded_devices"]!=2 or report["active_devices"]!=4
                    or sum(x["parsed"] for x in report["entries"])!=31):
                raise RuntimeError("Unexpected collection filter outcome")
            switched=Switching(build_switching_demo(Path(destination)/"switching"))
            per_vlan=Switching(build_switching_demo(Path(destination)/"query",per_vlan=True))
            if (len(per_vlan.queries)!=6 or sum(q["status"]=="ok" for q in per_vlan.queries)!=4
                    or sum(q["phase"]=="dependency" for q in per_vlan.queries)!=2
                    or per_vlan.view(10,"core-01","leaf-02")["path"]["links"]!=[1]
                    or per_vlan.view(20,"core-01","leaf-02")["path"]["links"]!=[2]):
                raise RuntimeError("Unexpected per-VLAN decisions")
            first=switched.view(10,"core-01","access-01")
            second=switched.view(20,"core-01","access-01")
            if (first["counts"]!={"supported":2,"conflict":1,"unknown":1,"blocked":1}
                    or first["path"]["devices"]!=["core-01","relay-01","access-01"]
                    or second["path"]["devices"]!=["core-01","access-01"]):
                raise RuntimeError("Unexpected switching evidence")
            identities=decisions(build_identification_demo(Path(destination)/"identification"))
            if (len(identities)!=9 or len({d["selected"] for d in identities if d["selected"]})!=8
                    or sum(len(d["followups"]) for d in identities)!=14
                    or identities[-1]["state"]!="withheld" or identities[-1]["followups"]):
                raise RuntimeError("Unexpected conditional profile outcome")
            campus=build_wireless_demo(Path(destination)/"wireless")
            wifi=wireless_facts(campus)
            captures=[r for d in campus["devices"] for r in d["results"]]
            if (len(captures)!=24 or any(r["status"]!="ok" for r in captures)
                    or sum(len(r["rows"]) for r in captures)!=55
                    or [len(wifi[key]) for key in ("access_points","wlans","wired","review")]!=[4,3,8,4]):
                raise RuntimeError("Unexpected wireless observations")
            groups=connections(build_routing_demo(Path(destination)/"accounts",accounts=True))
            if len(groups.get("accounts",[]))!=3 or groups["attempted"]!=0 or groups["authenticated"]!=0:
                raise RuntimeError("Unexpected offline account assignments")
            for vrf,owner in (("BLUE","blue-gw"),("RED","red-gw")):
                branch,=route_candidates(scoped,"edge","198.51.100.55",vrf)["branches"]
                if (branch["device"],branch["stop"])!=(owner,"connected_route"):
                    raise RuntimeError("Unexpected scoped routing chain")
    finally:
        root.destroy()


if __name__ == "__main__":
    if sys.argv[1:] == ["--check-desktop"]:
        check_desktop()
    elif sys.argv[1:] == ["--check-evidence-desktop"]:
        raise SystemExit(cli.main(["evidence-desktop-check"]))
    elif Path(sys.executable).stem.casefold() == "relaymap":
        desktop.main()
    else:
        raise SystemExit(cli.main())
