"""Fresh-process CLI replay gate for a source tree, installed wheel, or Windows build."""

import argparse
import hashlib
import json
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def stage_installed_examples(destination):
    """Reject editable source and check the wheel's own RECORD before staging."""
    from importlib.metadata import distribution

    require(sys.flags.isolated, "Run the installed gate with python -I")
    dist = distribution("relaymap")
    records = {entry.as_posix() for entry in dist.files or ()}
    require({"relaymap/__init__.py", "relaymap/cli.py", "relaymap_examples/inventory.json"} <= records,
            "Install a non-editable RelayMap wheel first")

    import relaymap
    from relaymap.workspace import copy_wheel_resources

    require(Path(relaymap.__file__).resolve() == dist.locate_file("relaymap/__init__.py").resolve(),
            "The module and wheel metadata disagree")
    copy_wheel_resources(destination / "demo", "relaymap_examples",
                         r"(?:inventory\.json|responses/[\w-]+/[a-z_]+\.txt)")
    copy_wheel_resources(destination / "identification", "relaymap_identification",
                         r"responses/(?:floor-01|metro-01)/version\.txt")
    copy_wheel_resources(destination / "apic", "relaymap_apic", r"sample_export\.json")
    copy_wheel_resources(destination / "xr", "relaymap_xr",
                         r"responses/metro-01/(?:vrfs|ip_interfaces|arp|bgp_vrf_summary)\.txt")
    copy_wheel_resources(destination / "lab", "relaymap_lab",
                         r"(?:(?:evidence-review|coverage-census|vendor-endpoints|vendor-endpoint-review|saved-command-review)\.json"
                         r"|vendor-endpoints/(?:eos|nexus)-local/(?:arp|mac)\.txt|acl-review\.(?:txt|json)"
                         r"|service-(?:network|question|bindings-template)\.json"
                         r"|service-network/service-(?:east|west|return)/(?:interfaces|routes)\.txt"
                         r"|(?:policy-interface|acl-reference-template|ios-bundle|nxos-bundle|eos-bundle)\.json"
                         r"|(?:vlan-chain|port-vlan|port-vlan-compare|lldp-pair)-review\.json"
                         r"|port-vlan-change(?:\.json|/(?:before|after)/lab-leaf/(?:[a-z]+|stp\.10)\.txt)"
                         r"|cdp-pair(?:-review\.json|\.json|/island-(?:west|east)/cdp\.txt)"
                         r"|before/(?:floor-01|core-01)/(?:version|interfaces|arp|mac|lldp|routes)\.txt"
                         r"|why-plan-scopes\.json|why-plan-scope-inputs/edge-01/(?:interfaces|vrfs|routes\.BLUE|route_summary\.(?:BLUE|RED))\.txt"
                         r"|migration-(?:plan-template|source|target)\.json"
                         r"|migration-source/nexus-local/(?:arp|mac|ports|switchports)\.txt"
                         r"|ios-trunk-display\.txt|topology-(?:inventory|review)\.json"
                         r"|topology-captures/(?:(?:floor-0[12]|core-01)/lldp|island-(?:east|west)/cdp|core-01/interfaces)\.txt"
                         r"|diagnostic-port-comparison-(?:request|expectations)\.json"
                         r"|diagnostic-return-(?:(?:network|request|expectations)\.json|drop\.txt"
                         r"|network/fabric-[abc]/(?:fib|interfaces|routes)\.txt)"
                         r"|diagnostic-(?:(?:network|request|expectations)\.json|acl\.txt|network/fabric-[ab]/(?:[a-z]+|stp\.10)\.txt)"
                         r"|policy-interface/policy-gateway/ip_interfaces\.txt|ios-bundle/floor-bundle/bundles\.txt"
                         r"|eos-bundle/eos-bundle/bundles\.txt"
                         r"|nxos-bundle/nexus-bundle/(?:bundles|switchports)\.txt"
                         r"|switchport-endpoint(?:\.json|/nexus-local/(?:arp|mac|switchports)\.txt))")
    copy_wheel_resources(destination / "ip-interfaces", "relaymap_ip_interfaces",
                         r"(?:ipv6-rib-example\.txt|ipv6-cache/(?:targets\.json|responses/edge-cache/ipv6_neighbors\.txt))")
    copy_wheel_resources(destination / "switching", "relaymap_switching", r"responses/core-01/(?:ports|switchports)\.txt")
    copy_wheel_resources(destination / "forwarding", "relaymap_forwarding",
                         r"path/(?:inventory\.json|responses/[\w-]+/[a-z_]+\.txt)")


def inspect_worker(folder, *, valid):
    """Use Open snapshot's worker, not a mocked Tk window."""
    from relaymap import desktop

    events = queue.Queue()
    desktop.worker(events, threading.Event(), existing=folder)
    history = list(events.queue)
    require(history, "Open snapshot emitted no result")
    if valid:
        require(history[-1] == ("verified", (folder.resolve(), 19, 20)),
                "Desktop worker lost the partial result")
    else:
        require(history[-1][0] == "error" and not any(k == "verified" for k, _ in history),
                "Desktop worker accepted modified evidence")


def check_saved_review(invoke, walkthrough, stages, questions):
    """Check detached inputs and a moved six-question project across processes."""
    before, after = walkthrough / "before", walkthrough / "after"
    pins = ("--before", before, "--expected", stages["after"]["sha256"],
            "--before-expected", stages["before"]["sha256"])
    facts = json.loads(invoke(0, "inventory", after, "--evidence", "--device", "floor-01",
                              "--table", "addresses", "--expected", stages["after"]["sha256"]))
    row, = facts["rows"]
    witness = row["receipt"]
    devices = json.loads((after / "snapshot.json").read_bytes())["devices"]
    index, = (i for i, device in enumerate(devices) if device["name"] == "floor-01")
    raw = after / "raw" / f"{index}-interfaces.bin"
    require(facts["status"] == "qualified" and facts["expected_digest_checked"] is True
            and row["qualifies"] and row["value"]["address"] == "192.0.2.11"
            and row["value"]["interface"] == "Vlan10" and witness["row"] == 1
            and witness["origin_snapshot"] == stages["after"]["id"]
            and witness["sha256"] == row["value"]["sha256"] == digest(raw),
            "Normalized fact lost its saved source")
    out = walkthrough.with_name("detached review")
    made = json.loads(invoke(2, "evidence-review", "create", after, questions, "--out", out, *pins))
    require(made["counts"] == {"recorded": 3, "needs_review": 3}
            and made["expected_run_checked"] and made["expected_baseline_checked"]
            and digest(out / "request.json") == digest(questions), "Questions or run anchors changed")
    moved = walkthrough.with_name("relocated review")
    out.rename(moved)
    original = {p.name: digest(p) for p in moved.iterdir()}
    verified = ("evidence-review", "verify", moved, after, *pins, "--expected-review")
    opened = json.loads(invoke(2, *verified, made["review_sha256"]))
    require(opened["integrity"] == "verified" and opened["expected_review_checked"]
            and opened["expected_run_checked"] and opened["expected_baseline_checked"]
            and opened["counts"] == made["counts"]
            and opened["review_sha256"] == made["review_sha256"] == original["review.json"]
            and opened["report_sha256"] == made["report_sha256"] == original["index.html"],
            "Reopened project differs from the detached inputs")
    invoke(1, *verified, stages["before"]["sha256"], error=b"saved review digest mismatch")
    require({p.name: digest(p) for p in moved.iterdir()} == original, "Reopening modified the review")
    roots = {"review": moved, "current": after, "baseline": before}
    anchors = {"review": made["review_sha256"], "current": stages["after"]["sha256"],
               "baseline": stages["before"]["sha256"]}
    return opened["counts"], check_transfer(invoke, roots, anchors)


def check_transfer(invoke, sources, pins):
    """A correctly transported mixed review is not a fully recorded review."""
    def tree(folder):
        return {p.relative_to(folder): None if p.is_dir() else digest(p) for p in folder.rglob("*")}

    original = {role: tree(source) for role, source in sources.items()}
    bundle = sources["review"].with_name("Field evidence.zip")
    export = ("project-transfer", "export", sources["review"], sources["current"],
              "--baseline", sources["baseline"], "--expected-current", pins["current"],
              "--expected-baseline", pins["baseline"], "--out", bundle, "--expected-review")
    invoke(1, *export, pins["current"], error=b"saved review differs")
    require(not bundle.exists(), "A failed source pin left an archive")
    sent = json.loads(invoke(0, *export, pins["review"]))
    archive, index = sent["archive_sha256"], sent["index_sha256"]
    require(sent["integrity"] == "verified" and sent["anchors"] == pins and digest(bundle) == archive
            and sent["counts"] == {"recorded": 3, "needs_review": 3}
            and len({archive, index, *pins.values()}) == 5, "Transfer lost an anchor or changed the review")
    with ZipFile(bundle) as z:
        require(z.testzip() is None and len(z.namelist()) == sent["entries"] + 1
                and hashlib.sha256(z.read("project.json")).hexdigest() == index
                and all(z.getinfo(role + "/tables/").is_dir() for role in ("current", "baseline")),
                "Missing project index or empty table folders")

    target = bundle.with_name("opened evidence")
    reopen = ("project-transfer", "reopen", bundle, "--out", target, "--expected-archive")
    invoke(1, *reopen, index, error=b"transfer archive digest mismatch")
    require(not target.exists(), "The project index was accepted as an archive digest")
    opened = json.loads(invoke(0, *reopen, archive))
    moved = target.with_name("moved field evidence")
    target.rename(moved)
    verify = ("project-transfer", "verify", moved, "--expected-index")
    invoke(1, *verify, archive, error=b"transferred project index differs")
    empty = moved / "current" / "tables"
    detached = moved.with_name("detached empty folder")
    require(not any(empty.iterdir()), "The synthetic current table directory is no longer empty")
    empty.rename(detached)
    try:
        invoke(1, *verify, index, error=b"missing a required file or folder")
    finally:
        detached.rename(empty)
    restored = json.loads(invoke(0, *verify, index))
    require(opened["archive_sha256"] == digest(bundle) == archive and digest(moved / "project.json") == index
            and all(restored[k] == opened[k] == sent[k] for k in ("integrity", "counts", "anchors", "index_sha256"))
            and Path(restored["report"]) == moved / "review" / "index.html"
            and all(tree(moved / role) == tree(source) == original[role] for role, source in sources.items()),
            "The moved transfer differs from its original pinned runs or review")
    return {"counts": restored["counts"], "moved_project": "verified", "swapped_pins": "rejected",
            "empty_directories": "required", "source_bytes": "unchanged"}


def check_switchport(invoke, work, examples):
    """An unlisted VLAN is a complete field read, not an observed forwarding outcome."""
    inventory = examples / "switchport-endpoint.json"
    samples = examples / "switchport-endpoint"
    device = "nexus-local"
    run = work / "switchport snapshot"
    saved = json.loads(invoke(0, "import", inventory, samples, "--out", run))
    anchor = digest(run / "snapshot.json")
    require(saved["sha256"] == anchor and saved["parsed"] == saved["requested"] == 3,
            "The packaged switchport example is incomplete")

    def read(code, root, pin, port, vlan, *extra):
        result = json.loads(invoke(code, "switchport-evidence", root, device, port, vlan, "--expected", pin, *extra))
        require(result["expected_digest_checked"] and result["basis"] == "current"
                and result["port"] == port and result["vlan"] == vlan, "Switchport scope changed")
        return result

    for vlan, membership in ((381, "listed"), (382, "unlisted")):
        result = read(0, run, anchor, "Ethernet1/17", vlan)
        audit = result["raw_audit"]
        witness = audit["witness"]
        require(result["status"] == "recorded_switchport_membership" and audit["membership"] == membership
                and witness["row_number"] == 1 and witness["source_line"] == 7
                and witness["source_field"] == "trunking_vlans"
                and result["receipt"]["sha256"] == digest(samples / device / "switchports.txt"),
                "Expected an exact saved allowed-field reading")
    scope = ("--endpoint", "198.51.100.82", "--arp-context", "default")
    paired = read(0, run, anchor, "Ethernet1/17", 381, *scope)["association"]
    mismatch = read(2, run, anchor, "Ethernet1/18", 381, *scope)
    wrong = read(2, run, anchor, "Ethernet1/17", 381, *scope[:-1], "wrong")
    require(paired["status"] == "recorded_local_label_correspondence"
            and (paired["learned_label"], paired["switchport_label"]) == ("Eth1/17", "Ethernet1/17")
            and mismatch["reason"] == "exact_local_ethernet_labels_do_not_correspond"
            and wrong["reason"] == "endpoint_scope_unqualified", "Independent endpoint scope was lost")
    invoke(1, "switchport-evidence", run, device, "Ethernet1/17", 381, "--expected", "0" * 64,
           error=b"snapshot digest mismatch")

    # Keep the original bytes untouched. Change only the declared list in a second synthetic capture.
    changed = work / "synthetic changed field"
    (changed / device).mkdir(parents=True)
    for name in ("arp.txt", "mac.txt", "switchports.txt"):
        body = (samples / device / name).read_bytes()
        if name == "switchports.txt":
            require(body.count(b"10,20,381") == 1, "The supported trunk sample changed")
            body = body.replace(b"10,20,381", b"10,20")
        (changed / device / name).write_bytes(body)
    alternative = work / "changed field snapshot"
    created = json.loads(invoke(0, "import", inventory, changed, "--out", alternative))
    conflict = read(2, alternative, created["sha256"], "Ethernet1/17", 381, *scope)
    require(conflict["raw_audit"]["membership"] == "unlisted"
            and conflict["reason"] == "learned_vlan_not_listed_in_saved_switchport_field"
            and conflict["association"]["status"] == "inconclusive"
            and conflict["association"]["endpoint_observation"]["status"] == "scoped_candidate"
            and digest(run / "snapshot.json") == anchor,
            "Matching port labels must not override a missing allowed VLAN")
    return {"trunk_field": {"381": "listed", "382": "unlisted"}, "paired_labels": ["Eth1/17", "Ethernet1/17"],
            "wrong_port": "held", "wrong_context": "held", "unlisted_learned_vlan": "held"}


def check_service_binding(invoke, work, examples):
    """Use declared identities, never a destination IP alone, to select the saved service."""
    replies = examples / "service-network"
    folder = work / "service network"
    saved = json.loads(invoke(0, "import", examples / "service-network.json", replies, "--out", folder))
    pin = digest(folder / "snapshot.json")
    require(saved["sha256"] == pin and saved["parsed"] == saved["requested"] == 6,
            "The packaged service route and interface inputs are incomplete")
    template = json.loads((examples / "service-bindings-template.json").read_bytes())
    template["snapshot"] = saved["snapshot"]
    bindings = work / "Pinned service bindings.json"
    # Include the UTF-8 signature and CRLF that Windows PowerShell can write. Pin the actual file bytes.
    bindings.write_bytes((json.dumps(template, indent=2) + "\n").replace("\n", "\r\n").encode("utf-8-sig"))
    binding_pin = digest(bindings)
    first = examples / "service-question.json"
    original = json.loads(first.read_bytes())

    def ask(code, number, question):
        page = work / f"Private service {number}.html"
        args = ("application-evidence", folder, bindings, question, "--expected", pin,
                "--expected-bindings", binding_pin, "--expected-question", digest(question))
        answer = json.loads(invoke(code, *args, "--report", page))
        body = page.read_bytes()
        require(all(value.encode("ascii") in body for value in (
                    pin, binding_pin, digest(question), template["bindings"][number - 1]["workload"]))
                and b"<script" not in body.lower() and str(work).encode("utf-8") not in body,
                "Private service HTML lost a pin, exposed a path or added a script")
        if number == 1:
            nested = folder / "raw" / "Not allowed.html"
            invoke(1, *args, "--report", nested, error=b"outside the input snapshot")
            invoke(1, *args, "--report", page)
            require(not nested.exists() and page.read_bytes() == body, "Rejected service output wrote a file")
        elif number == 3:
            require(b"No route directions are attached" in body, "Cross-scope service HTML implied a route")
        require(answer["input_pins"] == {
                    "snapshot_sha256": pin, "expected_snapshot_checked": True,
                    "bindings_file_sha256": binding_pin, "expected_bindings_checked": True,
                    "question_file_sha256": digest(question), "expected_question_checked": True}
                and answer["identity"]["status"] == "declared_binding_selected"
                and answer["identity"]["row_number"] == number
                and answer["identity"]["binding"] == template["bindings"][number - 1]
                and not answer["routing_uses_service_fields"]
                and {"policy_enforcement", "reachability", "delivery", "service_health"} <= set(answer["unestablished"]),
                "Service identity, route scope or exact input pin changed")
        return answer

    orders = ask(0, 1, first)
    require(orders["status"] == "recorded_service_rib_pair" and orders["selection"] == {
                "revision": "practice-r1", "workload": "training-portal", "service": "orders",
                "protocol": "tcp", "port": 443}, "The declared orders service changed")
    for leg, expected in (("forward", [("service-west", 2), ("service-east", 1)]),
                          ("return", [("service-east", 2), ("service-return", 1), ("service-west", 1)])):
        direction = orders["routing"][leg]
        branch, = direction["branches"]
        require(direction["pair_status"] == "recorded_rib_direction" and branch["stop"] == "connected_route"
                and [(s["device"], s["row"]) for s in branch["steps"]] == expected
                and all(s["sha256"] == digest(replies / s["device"] / "routes.txt") for s in branch["steps"]),
                "The independently recorded " + leg + " route witnesses changed")
    for number, workload in ((2, "training-reports"), (3, "training-shadow")):
        selection = {**original["selection"], "workload": workload, "service": "metrics", "port": 8443}
        question = work / f"Metric selection {number}.json"
        question.write_bytes(json.dumps({**original, "selection": selection}).encode("utf-8"))
        answer = ask(0 if number == 2 else 2, number, question)
        require(answer["selection"] == selection and answer["identity"]["binding"]["address"]
                == orders["identity"]["binding"]["address"] == "203.0.113.42", "Shared IP binding changed")
        if number == 2:
            require(answer["status"] == "recorded_service_rib_pair" and answer["routing"] == orders["routing"],
                    "The transport changed an address-only route hypothesis")
        else:
            require(answer["status"] == "inconclusive" and answer["routing"] is None
                    and answer["reason"] == "cross_scope_routing_unmodeled", "Different scopes were merged")
    for position, message in enumerate((b"snapshot", b"application bindings", b"application question")):
        pins = [pin, binding_pin, digest(first)]
        pins[position] = "0" * 64
        refused = work / f"Unverified service {position}.html"
        invoke(1, "application-evidence", folder, bindings, first, "--expected", pins[0],
               "--expected-bindings", pins[1], "--expected-question", pins[2], "--report", refused,
               error=message + b" digest mismatch")
        require(not refused.exists(), "A failed service pin left a report")
    return {"same_address_distinct_services": True, "forward_rows": 2, "return_rows": 3,
            "cross_scope": "held", "wrong_input_pins_rejected": 3, "private_reports": 3}


def check_vendor_endpoints(invoke, work, examples):
    """Same IP, MAC and VLAN; separate local observations, scope and freshness."""
    inventory, replies = examples / "vendor-endpoints.json", examples / "vendor-endpoints"
    questions = examples / "vendor-endpoint-review.json"
    source, review = work / "two vendors", work / "vendor questions"
    saved = json.loads(invoke(0, "import", inventory, replies, "--out", source))
    anchor = digest(source / "snapshot.json")
    require(saved["requested"] == saved["parsed"] == 4 and saved["sha256"] == anchor,
            "Expected four packaged ARP and MAC replies")
    address = "198.51.100.82"

    def locate(code, folder, pin, device, context):
        data = json.loads(invoke(code, "locate", folder, address, "--scope-device", device,
                                 "--scope-vlan", 381, "--scope-vrf", context, "--expected", pin))
        require(data.pop("expected_digest_checked") and data["device"] == device and data["query"] == address
                and data["vlan"] == 381 and data["vrf_requested"] == context and data["fdb_vrf_observed"] is None,
                "The local scope changed or an FDB context was invented")
        return data

    direct = []
    for device, profile, vrf, port, lines in (("nexus-local", "cisco_nxos", "default", "Eth1/17", (4, 3)),
                                              ("eos-local", "arista_eos", "Site.Blue", "Et14/2", (3, 5))):
        result = locate(0, source, anchor, device, vrf)
        direct.append(result)
        require(result["basis"] == "current" and result["platform"] == profile
                and result["arp_vrf_observed"] == vrf and result["status"] == "scoped_candidate"
                and result["candidate"] == {"mac": "02:00:00:fe:00:82", "port": port}
                and result["raw_audit"]["status"] == "qualified" and not result["evidence_gaps"],
                "An endpoint crossed device, profile or ARP scope")
        for dataset, line in zip(("arp", "mac"), lines):
            reply = replies / device / (dataset + ".txt")
            receipt, = (r for r in result["coverage"] if r["dataset"] == dataset)
            witness, = result["raw_audit"][dataset]["witnesses"]
            require(receipt["sha256"] == digest(reply) and witness["row_number"] == 1
                    and witness["line_number"] == line, "Raw or parsed vendor evidence moved")
    held = locate(2, source, anchor, "eos-local", "default")
    require(held["status"] == "inconclusive" and held["candidate"] is None
            and held["arp_vrf_observed"] == "Site.Blue"
            and held["evidence_gaps"] == [{"reason": "arp_scope_mismatch", "dataset": "arp"}],
            "The Nexus context was incorrectly admitted for EOS")

    made = json.loads(invoke(2, "evidence-review", "create", source, questions, "--expected", anchor,
                             "--out", review))
    expected = {"recorded": 2, "needs_review": 1}
    run, project = work / "moved observations", work / "moved vendor review"
    source.rename(run)
    review.rename(project)

    def hashes():
        return {f.relative_to(work): digest(f) for root in (run, project) for f in root.rglob("*") if f.is_file()}

    original = hashes()
    pin = digest(project / "review.json")
    verify = ("evidence-review", "verify", project, run, "--expected", anchor, "--expected-review")
    opened = json.loads(invoke(2, *verify, pin))
    rows = json.loads((project / "review.json").read_bytes())["questions"]
    require(opened["integrity"] == "verified" and opened["expected_review_checked"] and opened["expected_run_checked"]
            and opened["review_sha256"] == made["review_sha256"] == pin
            and opened["report_sha256"] == made["report_sha256"] == digest(project / "index.html")
            and opened["counts"] == made["counts"] == expected
            and [row["request"] for row in rows] == json.loads(questions.read_bytes())["questions"]
            and [row["evidence"] for row in rows] == [*direct, held],
            "The detached project disagrees with independently pinned local answers")
    page = (project / "index.html").read_bytes().lower()
    require(all(text in page for text in (b"eth1/17", b"et14/2", b"site.blue", b"arp scope mismatch",
                                        b"fdb vrf is unprinted")) and b"dynamic 0 f f" not in page,
            "The HTML lost an evidence limit or copied a raw row")
    invoke(1, *verify, anchor, error=b"saved review digest mismatch")

    newer = work / "selective endpoint"
    updated = json.loads(invoke(2, "import", inventory, replies, "--refresh-from", run, "--parent-sha256", anchor,
                                "--select", "nexus-local", "--out", newer))
    require(updated["mixed_times"] and updated["parsed"] == 4
            and updated["current_coverage"] == {"current_devices": 1, "earlier_devices": 1,
                                                "requested": 2, "parsed": 2}
            and updated["sha256"] == digest(newer / "snapshot.json"),
            "Mixed-time coverage did not distinguish selected from retained inputs")
    current = locate(0, newer, updated["sha256"], "nexus-local", "default")
    older = locate(2, newer, updated["sha256"], "eos-local", "Site.Blue")
    require(current["basis"] == "current" and current["candidate"] == direct[0]["candidate"]
            and older["basis"] == "retained" and older["origin_snapshot_sha256"] == anchor
            and older["candidate"] is None and older["evidence_gaps"] == [{"reason": "earlier_or_recovered", "dataset": None}]
            and hashes() == original, "Retained evidence became current, or the original files changed")
    return {"review": expected, "local_ports": [entry["candidate"]["port"] for entry in direct],
            "wrong_context": "held", "retained": "held", "moved_inputs": "verified"}


def check_forwarding_example(invoke, work, example):
    """The packaged inventory must exist even in a clean checkout or wheel."""
    saved = work / "two node run"
    run = json.loads(invoke(0, "forwarding", "path-demo", "--out", saved))
    require(run["requested"] == run["parsed"] == 5 and run["sha256"] == digest(saved / "snapshot.json"),
            "Incomplete two-device forwarding example")
    destination = "198.51.100.74"

    def path(folder, pin, code, *, both=True):
        extra = ("--select", "fabric-b=fib") if both else ()
        view = json.loads(invoke(code, "forwarding", "path", folder, "fabric-a", destination,
                                 "--vrf", "default", "--select", "fabric-a=fib", *extra, "--expected", pin))
        require(view["expected_digest_checked"] is True, "Unchecked forwarding pin")
        return view

    view = path(saved, run["sha256"], 0)
    hops = view["hops"]
    require(view["status"] == "recorded_rib_fib_path" and view["raw_rib_status"] == "qualified"
            and view["raw_fib_status"] == "qualified" and view["raw_owner_audit"]["status"] == "qualified"
            and [(h["device"], h["route_receipt"]["row"], h["forwarding_receipt"]["row"])
                 for h in hops] == [("fabric-a", 2, 1), ("fabric-b", 1, 2)]
            and all(h["destination"] == destination and h["raw_rib_audit"]["status"] == "qualified"
                    for h in hops), "The two source ordinals or original destination changed")
    incomplete = path(saved, run["sha256"], 2, both=False)
    require(incomplete["status"] == "inconclusive"
            and "forwarding_selection_missing" in incomplete["evidence_gaps"],
            "One local FIB match qualified the whole path")

    # Alter only a temporary input *before* import. A valid snapshot digest
    # must not turn a partial printed path count into complete raw evidence.
    replies = work / "partial replies"
    for device, keys in (("fabric-a", ("routes", "fib")), ("fabric-b", ("interfaces", "routes", "fib"))):
        (replies / device).mkdir(parents=True)
        for key in keys:
            source = example / "responses" / device / (key + ".txt")
            body = source.read_bytes()
            if device == "fabric-a" and key == "routes":
                marker = b"198.51.100.0/24, ubest/mbest: 1/0"
                require(body.count(marker) == 1, "Missing synthetic path count")
                body = body.replace(marker, marker[:-3] + b"2/0")
            (replies / device / source.name).write_bytes(body)
    altered = work / "partial run"
    partial = json.loads(invoke(0, "import", example / "inventory.json", replies, "--out", altered))
    held = path(altered, partial["sha256"], 2)
    require(held["status"] == "inconclusive" and held["parsed_status"] == "parsed_rib_fib_path"
            and held["raw_rib_status"] == "mismatch" and held["hops"][0]["status"] == "inconclusive"
            and held["hops"][0]["raw_rib_audit"]["reason"] == "declared_count_mismatch",
            "An uncorroborated printed route count qualified the saved path")
    return {"recorded": view["status"], "omitted_selection": incomplete["status"],
            "partial_reply": held["status"]}


def check_acl_pair(invoke, work, lab):
    """A reviewed display is not the source of the saved interface reference."""
    device, name = "policy-gateway", "REVIEW-LAB"
    run, samples = work / "policy source", lab / "policy-interface"
    saved = json.loads(invoke(0, "import", lab / "policy-interface.json", samples, "--out", run))
    pin, display = digest(run / "snapshot.json"), lab / "acl-review.txt"
    raw = samples / device / "ip_interfaces.txt"
    ref = json.loads(invoke(0, "acl-reference", run, device, "GigabitEthernet0/0", name,
                            "--direction", "inbound", "--expected", pin))
    observed = ref["raw_audit"]["observation"]
    require(saved["sha256"] == pin and ref.pop("expected_digest_checked") is True
            and ref["status"] == "recorded_reference" and ref["receipt"]["sha256"] == digest(raw)
            and (observed["native_row"], observed["line_number"], observed["common_line"]) == (1, 6, 5)
            and observed["line_sha256"] == hashlib.sha256(raw.read_bytes().splitlines()[5]).hexdigest(),
            "The saved interface name lost its original line or reply digest")
    template = json.loads((lab / "acl-reference-template.json").read_bytes())
    reply_pin = digest(display)

    def probe(label, code, **changes):
        declaration = work / (label + ".json")
        content = {**template, "snapshot": saved["snapshot"], **changes}
        declaration.write_bytes((json.dumps(content) + "\n").encode())
        pins = (pin, digest(declaration), reply_pin)
        args = ("acl-saved-evidence", run, declaration, display)

        def flags(values):
            return ("--expected", values[0], "--expected-declaration", values[1], "--expected-display", values[2])

        answer = json.loads(invoke(code, *args, *flags(pins)))
        require(answer["input_pins"] == {"snapshot_sha256": pin, "declaration_sha256": pins[1],
                                        "reviewed_display_sha256": reply_pin}
                and "policy_enforcement" in answer["unestablished"], "A saved selection became an applied policy")
        if code == 0:
            for i, source in enumerate((b"snapshot", b"ACL review declaration", b"reviewed ACL display")):
                bad = list(pins)
                bad[i] = "0" * 64
                invoke(1, *args, *flags(bad), error=source + b" digest mismatch")
        return answer

    exact = probe("reviewed reference", 0)
    rule = exact["model"]["decision"]
    require(exact["status"] == "reviewed_reference_and_model" and exact["reference"] == ref
            and exact["model"]["status"] == "modeled_deny" and (rule["sequence"], rule["line"]) == (10, 2)
            and rule["line_sha256"] == hashlib.sha256(display.read_bytes().splitlines()[1]).hexdigest(),
            "The separate ACL display no longer supports the reviewed rule")
    outgoing = probe("other direction", 2, direction="outgoing")
    partial = probe("different expected rules", 2, expected_sequences=[10, 20, 40])
    require(outgoing["reason"] == "saved_reference_unqualified" and outgoing["model"] == exact["model"]
            and outgoing["reference"]["raw_audit"]["observation"]["state"] == "not_set"
            and partial["reason"] == "saved_display_model_unqualified" and partial["reference"] == ref
            and partial["model"]["decision"] is None, "One qualified half repaired the other half")
    return {"reference_line": 6, "separate_model_line": 2, "independent_wrong_pins_rejected": 3,
            "wrong_direction": "held", "wrong_expected_rules": "held"}


def check_bundles(invoke, work, lab):
    """A saved LACP member token is not a physical attachment or a traffic decision."""
    result = {}
    for platform, device, group, line, members in (
            ("ios", "floor-bundle", 12, 6, ["Gi1/0/1", "Gi1/0/2"]),
            ("nxos", "nexus-bundle", 17, 11, ["Eth1/17", "Eth1/18"]),
            ("eos", "eos-bundle", 21, 16, ["Et13/1", "Et14/1"])):
        base = lab / (platform + "-bundle")
        run = work / (platform + " bundle")
        saved = json.loads(invoke(0, "import", base.with_suffix(".json"), base, "--out", run))
        anchor = digest(run / "snapshot.json")
        logical = f"Po{group}"
        # EOS prints a label, not a group number. Its flags have different meanings.
        printed_group, state, marker = (None, "U", "PG+") if platform == "eos" else (group, "SU", "P")
        args = ("bundle-evidence", run, device, logical, "--expected", anchor)
        plain = json.loads(invoke(0, *args))
        audit, record = plain["raw_audit"], plain["raw_audit"]["witness"]
        require(anchor == saved["sha256"] and plain["expected_digest_checked"]
                and plain["status"] == "recorded_bundle_members" and plain["basis"] == "current"
                and plain["receipt"]["sha256"] == digest(base / device / "bundles.txt")
                and audit["raw_count"] == audit["parsed_count"] == 2 and audit["match_count"] == 1
                and (record["group"], record["bundle_name"], record["bundle_status"],
                     record["bundle_protocol"], record["line_number"]) == (printed_group, logical, state, "LACP", line)
                and [(m["position"], m["interface"], m["status"], m["line_number"]) for m in record["members"]]
                == [(i, port, marker, line) for i, port in enumerate(members, 1)],
                "The saved group or ordered member receipts changed")
        result[logical] = members
        if platform == "ios":
            require(audit["declared_groups"] == audit["declared_aggregators"] == 2, "Lost IOS totals")
            continue
        if platform == "eos":
            down = json.loads(invoke(2, "bundle-evidence", run, device, "Po19", "--expected", anchor))
            held = json.loads(invoke(2, *args, "--switchport", "Po21", "--vlan", 381))
            require(record["row_number"] == 2 and record["bundle_protocol_state"] == "a"
                    and audit["declared_channels_in_use"] == audit["declared_aggregators"]
                    == audit["observed_channels_in_use"] == 1
                    and down["reason"] == "selected_bundle_not_eligible" and down["raw_audit"]["witness"] is None
                    and held["reason"] == "bundle_switchport_join_not_supported_for_profile"
                    and held["raw_audit"]["witness"] == record
                    and held["switchport_context"]["switchport_evidence"] is None,
                    "An EOS down row or unsupported switchport join qualified")
            continue
        same = json.loads(invoke(0, *args, "--switchport", "port-channel17", "--vlan", 381))
        field = same["switchport_context"]["switchport_evidence"]
        other = json.loads(invoke(2, *args, "--switchport", "port-channel23", "--vlan", 381))
        routed = json.loads(invoke(2, "bundle-evidence", run, device, "Po23", "--expected", anchor))
        require(record["bundle_type"] == "Eth" and same["raw_audit"] == audit
                and same["status"] == "recorded_bundle_and_saved_vlan_field"
                and same["switchport_context"]["label_basis"] == "nxos_po_and_port_channel"
                and (field["port"], field["vlan"], field["raw_audit"]["membership"]) == ("port-channel17", 381, "listed")
                and field["raw_audit"]["witness"]["source_line"] == 7
                and field["receipt"]["sha256"] == digest(base / device / "switchports.txt")
                and other["reason"] == "same_bundle_label_not_established"
                and other["switchport_context"]["switchport_evidence"] is None
                and routed["reason"] == "selected_bundle_not_eligible", "An unsupported Nexus label qualified")
        invoke(1, *args[:-1], "0" * 64, error=b"snapshot digest mismatch")
    return {"members": result, "same_number_field": "listed", "different_number": "held",
            "routed": "held", "eos_down": "held", "eos_switchport": "held"}


def check_cdp_pair(invoke, work, lab):
    """Both local/remote labels and both explicit management roles are mandatory."""
    run, review = work / "IOS pair", work / "IOS review"
    source, peer = "island-west", "island-east"
    a, b = "GigabitEthernet1/0/7", "GigabitEthernet0/4"
    saved = json.loads(invoke(0, "import", lab / "cdp-pair.json", lab / "cdp-pair", "--out", run))
    pin = digest(run / "snapshot.json")
    pair = json.loads(invoke(0, "cdp-port-evidence", run, source, peer, "--expected", pin))
    require(saved["sha256"] == pin and saved["parsed"] == saved["requested"] == 2
            and pair.pop("expected_digest_checked") and pair["status"] == "recorded_reciprocal_ios_cdp_detail"
            and pair["edge"] == {"from": source, "from_port": a, "to": peer, "to_port": b},
            "The IOS CDP selection lost an explicit port or receipt")
    sides = [(source, a, b, "entry_differs"), (peer, b, a, "explicit")]
    for item, (device, local, remote, role) in zip(pair["inputs"], sides, strict=True):
        witness = item["raw_audit"]["witness"]
        reply = lab / "cdp-pair" / device / "cdp.txt"
        require(item["device"] == device and item["status"] == "recorded_ios_cdp_detail_ports"
                and item["receipt"]["sha256"] == item["table_receipt"]["sha256"] == digest(reply)
                and witness == {"row_number": 1, "local_port": local, "remote_port": remote, "local_line": 5,
                                "remote_line": 5, "name_line": 1, "entry_line": 3, "management_line": 13,
                                "address_state": role} and item["receipt"]["row"] == 1,
                "CDP labels must retain their own rows and address roles, not the address values")
    made = json.loads(invoke(0, "evidence-review", "create", run, lab / "cdp-pair-review.json",
                             "--expected", pin, "--out", review))
    question, = json.loads((review / "review.json").read_bytes())["questions"]
    require(made["counts"] == {"recorded": 1, "needs_review": 0} and question["evidence"] == pair,
            "The saved CDP review lost a receipt")
    checked = json.loads(invoke(0, "evidence-review", "verify", review, run,
                                "--expected", pin, "--expected-review", made["review_sha256"]))
    require(checked["integrity"] == "verified" and checked["counts"] == made["counts"],
            "The saved CDP pair did not reopen with its original pins")
    return {"review": made["counts"], "edge": pair["edge"], "address_roles": [side[3] for side in sides]}


def check_lldp_pair(invoke, run, pin, examples):
    """Read both Port IDs; a two-hop campus path is not one detailed edge."""
    source, target = "floor-02", "core-01"
    pair = json.loads(invoke(0, "lldp-port-evidence", run, source, target, "--expected", pin))
    require(pair.pop("expected_digest_checked") and pair["status"] == "recorded_reciprocal_lldp_detail"
            and pair["edge"] == {"from": source, "from_port": "Gi1/0/24", "to": target, "to_port": "Eth1/2"},
            "The detailed LLDP pair lost its exact Port IDs")
    for item, expected in zip(pair["inputs"], [(source, 1, 2, 4), (target, 2, 19, 18)], strict=True):
        row = item["raw_audit"]["witness"]
        require((item["device"], row["row_number"], row["local_line"], row["remote_line"]) == expected
                and item["table_receipt"]["sha256"] == digest(examples / "demo/responses" / expected[0] / "lldp.txt"),
                "A detailed Port ID is not bound to its own saved lines")
    project = run.with_name("edge labels")
    made = json.loads(invoke(2, "evidence-review", "create", run, examples / "lab/lldp-pair-review.json",
                             "--expected", pin, "--out", project))
    direct, other = json.loads((project / "review.json").read_bytes())["questions"]
    require(made["counts"] == {"recorded": 1, "needs_review": 1} and direct["evidence"] == pair
            and other["evidence"]["reason"] == "requires_one_exact_selected_edge"
            and other["evidence"]["selected_hop_count"] == 2 and other["evidence"]["inputs"] == [],
            "A two-hop selection was mistaken for one LLDP port pair")
    return {"review": made["counts"], "edge": pair["edge"], "reply_lines": [[2, 4], [19, 18]]}


def check_condition_delta(invoke, lab, before, after, base, current):
    """Equal totals must not hide two different recorded values."""
    request = lab / "diagnostic-port-comparison-request.json"
    rules = lab / "diagnostic-port-comparison-expectations.json"
    q, c = digest(request), digest(rules)
    report = before.parent / "four separate conditions.html"

    def receipts():
        return {p: (digest(p), p.stat().st_mtime_ns) if p.is_file() else None
                for folder in (before, after) for p in folder.rglob("*")}

    def compare(second, b, a):
        return ("diagnostic-expectations-compare", before, second, request, rules,
                "--before-expected", b, "--after-expected", a, "--expected-request", q, "--expected-conditions", c)

    original = receipts()
    invoke(1, *compare(after, current, base), "--report", report, error=b"snapshot digest mismatch")
    require(base != current and not report.exists(), "Swapped snapshot pins produced a comparison")
    duplicate = json.loads(invoke(2, *compare(before, base, base)))
    require(duplicate["status"] == "inconclusive" and duplicate["reason"] == "same_snapshot_id",
            "A second reference to the same run became a second observation")
    pair = json.loads(invoke(0, *compare(after, base, current), "--report", report))
    rows = pair["conditions"]
    require(pair["status"] == "recorded_condition_comparison"
            and [pair[side]["snapshot_sha256"] for side in ("before", "after")] == [base, current]
            and pair["diagnostic_request_sha256"] == q and pair["conditions_file_sha256"] == c
            and pair["before"]["counts"] == pair["after"]["counts"] == {
                "total": 4, "met": 2, "mismatch": 1, "unknown": 1}
            and [{k: r[k] for k in ("id", "field", "expected")} for r in rows]
            == json.loads(rules.read_bytes())["conditions"], "The comparison changed the reviewed inputs")
    require([(r["field"], r["before"]["actual"], r["after"]["actual"], r["comparison"]["value_relation"])
             for r in rows] == [
                 ("port_status", "connected", "connected", "same_recorded_value"),
                 ("vlan_membership", "listed", "unlisted", "different_recorded_value"),
                 ("stp_state", "BLK", "FWD", "different_recorded_value"),
                 ("forward_rib", None, None, None)]
            and rows[-1]["availability"] == "known_in_neither" and rows[-1]["comparison"]["status"] == "inconclusive",
            "An unknown became a match, or equal totals hid a changed field")
    page = report.read_text(encoding="utf-8")
    require(all(p in page for p in (base, current, q, c, pair["conditions_sha256"], "Device 01",
                                   "Same counts, different evidence.", "No readiness or live reachability verdict."))
            and not any(s in page.lower() for s in ("<script", "lab-leaf", "simlab0059", "192.0.2.94", "192.0.2.95"))
            and (os.name == "nt" or not report.stat().st_mode & 0o077) and receipts() == original,
            "The private comparison lost a pin, exposed a source label or altered saved inputs")
    return {"each": pair["before"]["counts"], "different": [r["field"] for r in rows[1:3]],
            "unknown_both": rows[-1]["field"], "same_input": duplicate["status"]}


def check_trunk(invoke, work, lab):
    source = lab / "ios-trunk-display.txt"
    original = digest(source)
    observations = {}
    fields = ("allowed", "allowed_active", "stp_forwarding_not_pruned")
    for vlan, listed in ((10, 3), (20, 2), (40, 1), (50, 0)):
        saved = json.loads(invoke(0, "ios-trunk-evidence", source, "Po12", vlan, "--expected", original))
        row = saved["witness"]
        require(saved["status"] == "qualified" and saved["source"] == {"sha256": original, "bytes": source.stat().st_size}
                and (row["port"], row["port_kind"], row["vlan"], row["native_vlan"]) == ("Po12", "bundle_label", vlan, 1),
                "Saved trunk source or literal port selection changed")
        observations[str(vlan)] = [row[key]["membership"] for key in fields]
        for index, name in enumerate(fields):
            require(row[name] == {"membership": "listed" if index < listed else "unlisted",
                                  "line_number": 6 + index * 4, "explicit_empty": False},
                    "Printed VLAN fields were merged or assigned the wrong line")
    invoke(1, "ios-trunk-evidence", source, "Po12", 0, "--expected", original, error=b"VLAN from 1 to 4094")
    clipped = work / "Clipped trunk.txt"
    clipped.write_bytes(source.read_bytes().rstrip(b"\r\n"))
    invoke(1, "ios-trunk-evidence", clipped, "Po12", 10, "--expected", original,
           error=b"saved IOS trunk display digest mismatch")
    held = json.loads(invoke(2, "ios-trunk-evidence", clipped, "Po12", 10, "--expected", digest(clipped)))
    require(held["reason"] == "unterminated_line" and held["witness"] is None and digest(source) == original,
            "An incomplete display became a negative VLAN observation")
    return {"Po12": observations, "fields_in_order": list(fields),
            "lines": [6, 10, 14], "clipped": "held", "wrong_digest": "rejected"}


def check_topology(invoke, work, lab, *, worker):
    files = (lab / "topology-inventory.json", lab / "topology-captures")
    questions = lab / "topology-review.json"
    run, review = work / "Selected run", work / "Selected pairs"
    imported = json.loads(invoke(2, "import", *files, "--out", run))
    pin = digest(run / "snapshot.json")
    require(imported["sha256"] == pin and (imported["parsed"], imported["requested"]) == (6, 7),
            "The deliberate missing topology reply changed")
    created = json.loads(invoke(2, "evidence-review", "create", run, questions, "--expected", pin, "--out", review))
    anchor = digest(review / "review.json")
    require(created["review_sha256"] == anchor and created["counts"] == {"recorded": 5, "needs_review": 2},
            "The reviewed selection lost held questions")
    report = work / "Selected topology.html"
    args = ("evidence-topology", review, run, "--expected", pin, "--report", report)
    invoke(1, *args, "--expected-review", pin)
    require(not report.exists(), "Wrong review pin allowed a report")
    result = json.loads(invoke(0, *args, "--expected-review", anchor))
    rows = result["selected_questions"]
    require(result["review_sha256"] == anchor and result["run"]["sha256"] == pin
            and result["counts"] == {"questions": 7, "topology_questions": 6, "drawable": 3, "evidence_only": 1,
                                     "needs_review": 2, "not_selected": 1, "nodes": 4, "drawable_edges": 2,
                                     "conflicting_ports": 0}
            and [q["id"] for q in rows] == [q["id"] for q in json.loads(questions.read_bytes())["questions"]]
            and [q["status"] for q in rows] == ["drawable"] * 3 + ["needs_review", "evidence_only",
                                                                   "needs_review", "not_selected"],
            "A held, legacy or unselected question disappeared or became drawable")
    lldp, reverse, cdp, hops, *_ = rows
    edges = {edge["id"]: [(p["device"], p["port"]) for p in edge["endpoints"]] for edge in result["drawable_edges"]}
    require(len(edges) == len(result["drawable_edges"]) == 2 and lldp["edge_id"] == reverse["edge_id"] and hops["selected_hop_count"] == 2
            and all(q["edge_id"] is None for q in rows[3:])
            and edges[lldp["edge_id"]] == [("core-01", "Eth1/2"), ("floor-02", "Gi1/0/24")]
            and edges[cdp["edge_id"]] == [("island-east", "GigabitEthernet0/4"), ("island-west", "GigabitEthernet1/0/7")]
            and [(r["raw_lines"]["local_line"], r["raw_lines"]["remote_line"]) for r in lldp["locators"]] == [(2, 4), (19, 18)]
            and [r["raw_lines"]["management_line"] for r in cdp["locators"]] == [13, 13],
            "Reviewed endpoint labels, duplicate direction or detailed receipts changed")
    html = report.read_text(encoding="utf-8")
    require(pin in html and anchor in html and "<script" not in html.lower()
            and html.count("<line ") == html.count("data-edge=") == 2
            and all(f'<a href="#question-{i}" tabindex="0"' in html and f'data-edge="{i}"' in html for i in (1, 3))
            and html.count('<article id="question-') == len(rows)
            and all(f'<li><a href="#question-{i}">' in html and f'<article id="question-{i}"' in html for i in range(1, 8))
            and (os.name != "posix" or report.stat().st_mode & 0o777 == 0o600),
            "Private diagram, full question list or evidence targets changed")
    partial, later = work / "Selective refresh", work / "Selective review"
    updated = json.loads(invoke(2, "import", *files, "--refresh-from", run, "--parent-sha256", pin,
                                "--select", "core-01", "--select", "floor-01", "--out", partial))
    baseline = ("--before", run, "--before-expected", pin)
    new = json.loads(invoke(2, "evidence-review", "create", partial, questions, "--expected", updated["sha256"],
                            *baseline, "--out", later))
    selected = ("evidence-topology", later, partial, "--expected", updated["sha256"], "--expected-review", new["review_sha256"])
    invoke(1, *selected)
    held = json.loads(invoke(2, *selected, *baseline))
    require(held["status"] == "no_drawable_selected_edges" and held["drawable_edges"] == []
            and held["baseline"]["sha256"] == pin and held["run"]["sha256"] == updated["sha256"] != pin
            and "link_origin_retained" in held["selected_questions"][0]["evidence_gaps"]
            and digest(run / "snapshot.json") == pin and digest(review / "review.json") == anchor,
            "An earlier reciprocal observation became current")
    current = (review, run, anchor, pin)
    earlier = (later, partial, new["review_sha256"], updated["sha256"])
    return {"review": created["counts"], "selected": result["counts"], "earlier_edges": 0, "missing_baseline": "rejected",
            "controller": inspect_topology(rows, current, earlier) if worker else "not called separately"}


def inspect_topology(rows, current, earlier):
    """Read the genuine app controller on the same anchors as the packaged CLI."""
    from relaymap import saved_topology_panel as panel

    def read(selection, baseline=None):
        review, run, review_pin, pin = selection
        fields = {"review": str(review), "run": str(run), "review_sha": review_pin, "run_sha": pin}
        if baseline:
            fields.update(baseline=str(baseline[1]), baseline_sha=baseline[3])
        events, cycle = queue.SimpleQueue(), panel._Cycle()
        panel._worker(cycle.begin(fields), events)
        view, status = cycle.finish(events.get_nowait())
        if view:
            require(review_pin in view.limits and pin in view.limits
                    and [q.title for q in view.questions] == [f"Q{i} · {row['id']}" for i, row in enumerate(rows, 1)],
                    "The controller changed the selected questions or source pins")
        return view, status

    now, heading = read(current)
    expected = ["Two current reciprocal details"] * 3 + ["Needs review", "Saved evidence only",
                                                         "Needs review", "Outside topology selection"]
    require(now and "2 qualifying saved pairs" in heading and [q.state for q in now.questions] == expected
            and "Gi1/0/24" in now.questions[0].details and "Eth1/2" in now.questions[0].details
            and "Explicit management match" in now.questions[2].details, "Incomplete topology controller receipts")
    previous, heading = read(earlier, current)
    require(previous and "0 qualifying saved pairs" in heading and current[3] in previous.limits
            and "Retained from an earlier run" in previous.questions[4].details
            and read(earlier)[0] is None, "Retained topology became current or lost its baseline")
    return "seven questions and earlier evidence checked without Tk"


def check_migration(invoke, work, examples):
    import csv

    lab = examples / "lab"
    left, right = work / "Migration source", work / "Migration target"
    for role, captured, root, count in (("source", lab / "migration-source", left, 4),
                                       ("target", examples / "switching/responses", right, 2)):
        saved = json.loads(invoke(0, "import", lab / f"migration-{role}.json", captured, "--out", root))
        require(saved["sha256"] == digest(root / "snapshot.json") and saved["parsed"] == saved["requested"] == count,
                f"The migration {role} run is incomplete")
    source, target = digest(left / "snapshot.json"), digest(right / "snapshot.json")
    spec = json.loads((lab / "migration-plan-template.json").read_bytes())
    spec.update(source_snapshot_sha256=source, target_snapshot_sha256=target)

    def inventory():
        return {p: digest(p) if p.is_file() else None for folder in (left, right) for p in folder.rglob("*")}

    initial = inventory()
    for name in ("Stock", "Withheld"):
        plan, table, page = (work / f"{name} migration.{extension}" for extension in ("json", "csv", "html"))
        if name == "Withheld":
            spec["rows"][0]["id"] = "lab-198.51.100.82"
            spec["rows"][0]["source"]["l2_scope"] = "198.51.100.82"
            spec["rows"][0]["target"]["l2_scope"] = "02:00:00:fe:00:82"
        plan.write_bytes(json.dumps(spec, indent=2).replace("\n", "\r\n").encode("utf-8-sig"))
        pin = digest(plan)
        base = ("migration-worksheet", left, right, plan)
        args = (*base, "--source-expected", source, "--target-expected", target, "--expected-plan", pin)
        if name == "Stock":
            invoke(1, *base, "--source-expected", target, "--target-expected", source, "--expected-plan", pin,
                   "--csv", table, error=b"both exact role snapshot digests")
            invoke(1, *args[:-1], source, "--report", page, error=b"migration plan digest mismatch")
            invoke(1, *args, "--csv", table, "--report", page, error=b"choose only one new worksheet output")
            require(not table.exists() and not page.exists(), "A refused selection wrote a worksheet")
            for folder, key, ext in ((left, "--csv", "csv"), (right, "--report", "html")):
                invoke(1, *args, key, folder / f"Not here.{ext}", error=b"outside both original snapshot folders")
        raw = invoke(2, *args, "--csv", table)
        require(invoke(2, *args, "--report", page) == raw, "Output choice changed the worksheet JSON")
        result = json.loads(raw)
        first, second = result["rows"]
        require(result["status"] == second["status"] == "needs_review"
                and first["status"] == "reviewed_fields_recorded"
                and (result["counts"]["reviewed_fields_recorded"], result["counts"]["needs_review"]) == (1, 1)
                and [r["id"] for r in result["rows"]] == [r["id"] for r in spec["rows"]]
                and (result["source"]["sha256"], result["target"]["sha256"], result["plan_file_sha256"]) == (source, target, pin)
                and first["source_endpoint"]["local_label_kind"] == "selected_trunk_local_learned_label"
                and first["declared_relation"]["equivalence"] == "not_established"
                and second["target"]["switchport_membership"]["value"]["membership"] == "unlisted",
                "Declared roles, trunk witness or unlisted VLAN changed meaning")
        bindings = {"Source saved run SHA-256": source, "Target saved run SHA-256": target,
                    "Plan file SHA-256": pin, "Canonical plan SHA-256": result["plan_sha256"]}
        with table.open(encoding="utf-8-sig", newline="") as stream:
            rows = list(csv.DictReader(stream, strict=True))
        require(table.read_bytes().startswith(b"\xef\xbb\xbf") and [r["Plan row ordinal"] for r in rows] == ["1", "2"]
                and all(r[k] == v for r in rows for k, v in bindings.items())
                and all(not value.lstrip().startswith(("=", "+", "-", "@")) for r in rows for value in r.values())
                and [rows[0][key] for key in ("Source status port", "Source recorded port mode", "Source VLAN declared",
                                              "Target status port", "Target VLAN declared", "L2 equivalence")]
                == ["Eth1/17", "trunk", "381", "Gi1/0/1", "20", "Not established"]
                and "not a physical endpoint or cable landing" in rows[0]["Source learned label meaning"]
                and "membership line 7" in rows[0]["Source VLAN field receipt"]
                and rows[1]["Target selected VLAN in saved field"] == "unlisted", "Unsafe or incomplete CSV values")
        html = page.read_text(encoding="utf-8")
        require("<script" not in html.lower() and all(v in html for v in bindings.values()), "Unbound worksheet HTML")
        for key, path in (("--csv", table), ("--report", page)):
            content = path.read_bytes()
            require(b"198.51.100.82" not in content and b"02:00:00:fe:00:82" not in content
                    and b"CABLE-LAB-02" in content and (name != "Withheld" or b"Address-like label withheld" in content)
                    and (os.name != "posix" or path.stat().st_mode & 0o777 == 0o600), "Worksheet disclosure or missing held row")
            if name == "Stock":
                invoke(1, *args, key, path)
                alias = work / ("Existing alias" + path.suffix)
                os.link(path, alias)
                invoke(1, *args, key, alias)
                require(path.read_bytes() == alias.read_bytes() == content, "An existing worksheet or alias changed")
        require(digest(plan) == pin and inventory() == initial, "Worksheet export changed the plan or saved inputs")
    return {"parsed": [4, 2], "rows": {"reviewed_fields_recorded": 1, "needs_review": 1},
            "source_label": "trunk_only", "address_labels": "withheld", "csv_html_same_json": True,
            "wrong_roles_and_dual_output": "rejected", "originals": "unchanged"}


def check_port_delta(invoke, work, lab):
    before, after = work / "port before", work / "port after"
    pins = []
    for side, target in (("before", before), ("after", after)):
        run = json.loads(invoke(0, "import", lab / "port-vlan-change.json", lab / "port-vlan-change" / side,
                                "--out", target))
        pins.append(digest(target / "snapshot.json"))
        require(run["sha256"] == pins[-1] and run["parsed"] == run["requested"] == 5,
                "One saved port selection is incomplete")
    base, current = pins
    args = ("port-vlan-compare", before, after, "lab-leaf", "Eth1/2", 10,
            "--switchport", "Ethernet1/2", "--dataset", "stp.10")
    invoke(1, *args, "--before-expected", current, "--after-expected", base, error=b"snapshot digest mismatch")
    view = json.loads(invoke(0, *args, "--before-expected", base, "--after-expected", current))
    require(view.pop("before_expected_checked") and view.pop("after_expected_checked")
            and view["continuity"]["status"] == "reported_identity_matches"
            and view["changed_fields"] == ["vlan_membership", "stp_role", "stp_state"], "Unbound port comparison")
    for side, expected in [("before", ("listed", "Altn", "BLK")), ("after", ("unlisted", "Root", "FWD"))]:
        fields = view[side]["printed_fields"]
        require((fields["port_status"], fields["mode"]) == ("connected", "trunk")
                and (fields["vlan_membership"], fields["stp_role"], fields["stp_state"]) == expected,
                "A printed STP state replaced a separate VLAN membership field")
    review, moved = work / "port comparison", work / "moved comparison"
    selection = ("--before", before, "--before-expected", base, "--expected", current)
    made = json.loads(invoke(0, "evidence-review", "create", after, lab / "port-vlan-compare-review.json",
                             *selection, "--out", review))
    review.rename(moved)
    opened = json.loads(invoke(0, "evidence-review", "verify", moved, after, *selection,
                               "--expected-review", made["review_sha256"]))
    require(opened["counts"] == {"recorded": 1, "needs_review": 0}
            and json.loads((moved / "review.json").read_bytes())["questions"][0]["evidence"] == view
            and opened["report_sha256"] == made["report_sha256"] == digest(moved / "index.html"),
            "The moved project no longer reports the exact pair")
    return {"changed_fields": view["changed_fields"], "swapped_pins": "rejected", "moved_review": "verified",
            "conditions": check_condition_delta(invoke, lab, before, after, base, current)}


def inspect_diagnostic(run, request, acl, pins):
    """Run the shipped diagnostic form and worker, without a GUI."""
    from relaymap import diagnostic_panel as panel

    def read(acl_pin):
        action = panel._make_action({"snapshot": str(run), "snapshot_sha": pins[0],
                                     "request": str(request), "request_sha": pins[1],
                                     "acl": str(acl), "acl_sha": acl_pin})
        events = queue.SimpleQueue()
        panel._worker(action, events)
        return events.get_nowait()

    require(isinstance(read(pins[1]), panel._Failure), "The diagnostic panel accepted the wrong ACL pin")
    view = read(pins[2])
    require(isinstance(view, panel._View) and "No combined verdict" in view.heading, "No scoped diagnostic")
    overview, forward, reverse, local, model = view.tabs
    require("Return RIB: Held" in overview and "Vlan10" in forward and "Eth1/2" not in forward
            and "Held" in reverse and "BLK" in local and "Eth1/2" in local
            and "Modeled deny" in model and pins[2] in model, "A diagnostic tab changed the evidence scope")
    return "five tabs checked without Tk"


def inspect_conditions(result, rules, report, pins):
    declared = json.loads(rules.read_bytes())["conditions"]
    questions = [{k: row[k] for k in ("id", "field", "expected")} for row in result["conditions"]]
    require(questions == declared, "The condition IDs, order or declared expectations changed")
    page = report.read_text(encoding="utf-8")
    positions = [page.find(row["id"]) for row in declared]
    require(positions[0] >= 0 and positions == sorted(set(positions)), "HTML condition order differs")
    keys = ["snapshot_sha256", "diagnostic_request_sha256"]
    if len(pins) == 3:
        keys.append("independent_acl_display_sha256")
    canonical, raw = result["conditions_sha256"], digest(rules)
    require([result[key] for key in keys] == pins and result["conditions_file_sha256"] == raw
            and canonical != raw and len(canonical) == 64 and all(pin in page for pin in [*pins, raw, canonical])
            and "This is not network readiness" in page and "<script" not in page.lower()
            and (os.name == "nt" or not report.stat().st_mode & 0o077),
            "Saved condition report did not retain independent pins and privacy")


def check_conditions(invoke, run, request, acl, pins, rules, report):
    def command(rule_pin):
        return ("diagnostic-expectations", run, request, rules, "--expected", pins[0],
                "--expected-request", pins[1], "--expected-conditions", rule_pin,
                "--acl-display", acl, "--expected-acl", pins[2], "--report", report)

    invoke(1, *command(pins[1]), error=b"condition set digest mismatch")
    require(not report.exists(), "Wrong condition pin wrote a report")
    rule_pin = digest(rules)
    result = json.loads(invoke(2, *command(rule_pin)))
    rows = {r["field"]: (r["state"], r["basis"], r["actual"]) for r in result["conditions"]}
    require(result["status"] == "recorded_condition_mismatch"
            and result["counts"] == {"total": 7, "met": 3, "mismatch": 2, "unknown": 2}
            and len(result["conditions"]) == 7 and rows == {
                "forward_rib": ("met", "recorded", "recorded"), "return_rib": ("unknown", None, None),
                "forward_rib_fib": ("met", "recorded", "matched_recorded_observations"),
                "vlan_membership": ("met", "projection", "listed"), "stp_state": ("mismatch", "recorded", "BLK"),
                "acl_decision": ("mismatch", "modeled_only", "deny"), "forward_egress_port": ("unknown", None, None)},
            "Unknown conditions must not become observed differences or approval")
    inspect_conditions(result, rules, report, pins)
    before = digest(report)
    invoke(1, *command(rule_pin), error=b"output already exists")
    require(digest(report) == before, "A repeated check replaced a saved report")
    return result["counts"]


def check_diagnostic_return(invoke, work, lab):
    """The third router appears only in the independently selected return direction."""
    inventory, original = lab / "diagnostic-return-network.json", lab / "diagnostic-return-network"
    request, rules = lab / "diagnostic-return-request.json", lab / "diagnostic-return-expectations.json"
    variant = shutil.copytree(original, work / "alternate input")
    shutil.copyfile(lab / "diagnostic-return-drop.txt", variant / "fabric-c/fib.txt")
    a, b, c = "fabric-a", "fabric-b", "fabric-c"
    matched = "matched_recorded_observations"
    results = {}
    for name, inputs, held in (("both", original, False), ("alternate", variant, True)):
        run, report = work / name, work / (name + " conditions.html")
        saved = json.loads(invoke(0, "import", inventory, inputs, "--out", run))
        pins = [digest(run / "snapshot.json"), digest(request)]
        require(saved["parsed"] == saved["requested"] == 9 and saved["sha256"] == pins[0],
                "The saved directional exercise needs all nine inputs")
        args = ("--expected", pins[0], "--expected-request", pins[1])
        answer = json.loads(invoke(0, "reachability-diagnostic", run, request, *args))
        links = {r["kind"]: r for r in answer["correlations"]}
        require(answer["schema"] == 2 and links["forward_rib_fib"]["status"] == matched
                and links["return_rib_fib"]["status"] == ("inconclusive" if held else matched)
                and answer["unestablished"]["actual_return_delivery"] == "not_evaluated"
                and "packet_dropped" not in answer, "A saved display was promoted to a packet verdict")
        for side, target, rows in (
            ("forward", "198.51.100.74", [(a, 2, 1), (b, 1, 2)]),
            ("return", "203.0.113.42", [(b, 2, 3), (c, 2, 3 if held else 1), (a, 3, 3)]),
        ):
            rib, fib = (answer["layers"][side + suffix] for suffix in ("_rib", "_fib"))
            hops = fib["evidence"]["hops"]
            branch, = rib["evidence"]["branches"]
            require(rib["state"] == "recorded" and fib["evidence"]["destination"] == target
                    and [(s["device"], s["route_receipt"]["row"]) for s in branch["steps"]]
                    == [(device, route) for device, route, _ in rows],
                    "The directional RIB selection changed")
            for hop, (device, route, lookup) in zip(hops, rows, strict=True):
                r, f = hop["route_receipt"], hop["forwarding_receipt"]
                require((hop["device"], hop["destination"], hop["vrf"], r["row"], f["row"])
                        == (device, target, "default", route, lookup)
                        and r["sha256"] == digest(inputs / device / "routes.txt")
                        and f["sha256"] == digest(inputs / device / "fib.txt"),
                        "A hop referred to a different direction, row or file")
            if held and side == "return":
                require(fib["state"] == "held" and "selected_prefix_mismatch" in fib["reasons"]
                        and not links["return_rib_fib"]["receipts"], "The alternate saved prefix was promoted")
            else:
                require(fib["state"] == "recorded" and links[side + "_rib_fib"]["receipts"],
                        "A qualified directional witness was lost")
        checks = json.loads(invoke(2 if held else 0, "diagnostic-expectations", run, request, rules, *args,
                                   "--expected-conditions", digest(rules), "--report", report))
        inspect_conditions(checks, rules, report, pins)
        unknown = [r["field"] for r in checks["conditions"] if r["state"] == "unknown"]
        require(unknown == (["return_fib", "return_rib_fib"] if held else [])
                and checks["counts"] == {"total": 6, "met": 6 - len(unknown), "mismatch": 0, "unknown": len(unknown)},
                "Only the return FIB and its link can be unresolved here")
        results[name] = checks["counts"]
    return results


def check_diagnostic(invoke, work, lab, *, worker):
    """The SVI example has one eligible correlation and no packet verdict."""
    run, report = work / "diagnostic capture", work / "private diagnostic.html"
    request, acl = lab / "diagnostic-request.json", lab / "diagnostic-acl.txt"
    saved = json.loads(invoke(0, "import", lab / "diagnostic-network.json", lab / "diagnostic-network",
                              "--out", run))
    pins = [digest(file) for file in (run / "snapshot.json", request, acl)]
    require(saved["sha256"] == pins[0] and saved["parsed"] == saved["requested"] == 11,
            "Missing packaged diagnostic response")

    def args(snapshot, question, display):
        return ("reachability-diagnostic", run, request, "--expected", snapshot,
                "--expected-request", question, "--acl-display", acl, "--expected-acl", display, "--report", report)

    for index in range(3):
        wrong = pins.copy()
        wrong[index] = pins[(index + 1) % 3]
        invoke(1, *args(*wrong), error=b"digest mismatch")
        require(not report.exists(), "A rejected diagnostic wrote a report")
    result = json.loads(invoke(0, *args(*pins)))
    states = {"forward_rib": "recorded", "return_rib": "held", "forward_fib": "recorded",
              "detailed_lldp": "recorded", "local_port_vlan": "recorded", "acl_model": "modeled_only"}
    layers = result["layers"]
    require(result["status"] == "diagnostic_report"
            and [result[k] for k in ("snapshot_sha256", "request_sha256", "acl_display_sha256")] == pins
            and result["counts"] == {"recorded": 4, "held": 1, "not_selected": 0, "modeled_only": 1}
            and {k: v["state"] for k, v in layers.items()} == states, "A held or modeled layer was promoted")
    matched, link, port = result["correlations"]
    model = layers["acl_model"]["evidence"]
    require((matched["kind"], matched["status"]) == ("forward_rib_fib", "matched_recorded_observations")
            and bool(matched["receipts"]) and link["status"] == port["status"] == "inconclusive"
            and layers["forward_rib"]["evidence"]["branches"][0]["steps"][0]["interfaces"] == ["Vlan10"]
            and layers["detailed_lldp"]["evidence"]["edge"]["from_port"] == "Eth1/2"
            and layers["local_port_vlan"]["evidence"]["printed_fields"]["stp_state"] == "BLK"
            and model["status"] == "modeled_deny" and model["decision"]["sequence"] == 10
            and result["unestablished"]["live_reachability"] == "not_evaluated"
            and set(result["unestablished"].values()) == {"not_evaluated"} and "reachable" not in result,
            "A saved SVI, physical label, model or selected RIB branch became a packet verdict")
    page = report.read_text(encoding="utf-8")
    require(all(pin in page for pin in pins) and "No combined verdict." in page
            and "default-src 'none'" in page and "<script" not in page.lower()
            and (os.name == "nt" or not report.stat().st_mode & 0o077),
            "Missing diagnostic anchors or non-private local report")
    return {"parsed": saved["parsed"], "layers": result["counts"], "matched": [matched["kind"]],
            "return_rib": states["return_rib"], "packet_delivery": "not_evaluated",
            "wrong_pins_rejected": 3, "html": "checked",
            "conditions": check_conditions(invoke, run, request, acl, pins, lab / "diagnostic-expectations.json",
                                           work / "reviewed conditions.html"),
            "worker": inspect_diagnostic(run, request, acl, pins) if worker else "not called separately"}


def check_port_vlan(invoke, work, lab):
    """Two listed VLANs on one saved trunk can have different printed STP states."""
    run, project = work / "per VLAN", work / "port fields"
    saved = json.loads(invoke(2, "switching-demo", "--per-vlan", "--out", run))
    pin = digest(run / "snapshot.json")
    require(saved["sha256"] == pin and (saved["parsed"], saved["requested"]) == (14, 16),
            "The per-VLAN example lost its deliberate gaps")
    questions = lab / "port-vlan-review.json"
    made = json.loads(invoke(2, "evidence-review", "create", run, questions, "--expected", pin, "--out", project))
    opened = json.loads(invoke(2, "evidence-review", "verify", project, run, "--expected", pin,
                               "--expected-review", made["review_sha256"]))
    rows = json.loads((project / "review.json").read_bytes())["questions"]
    require(made["expected_run_checked"] and opened["expected_run_checked"] and opened["expected_review_checked"]
            and opened["counts"] == made["counts"] == {"recorded": 2, "needs_review": 1}
            and [r["qualification"] for r in rows] == ["recorded", "recorded", "needs_review"]
            and rows[2]["evidence"]["stp_dataset"] == "stp.30" and rows[2]["evidence"]["printed_fields"] is None,
            "The missing third display was substituted or the saved review changed")
    device, = (i for i, d in enumerate(json.loads((run / "snapshot.json").read_bytes())["devices"])
               if d["name"] == "leaf-02")
    replies = set()
    for row, vlan, role, state in ((rows[0], 10, "Altn", "BLK"), (rows[1], 20, "Root", "FWD")):
        view = json.loads(invoke(0, "port-vlan-evidence", run, "leaf-02", "Eth1/2", vlan,
                                 "--switchport", "Ethernet1/2", "--dataset", f"stp.{vlan}", "--expected", pin))
        require(view.pop("expected_digest_checked") is True and view == row["evidence"]
                and view["printed_fields"] == {"port_status": "connected", "port_status_vlan_field": "trunk",
                    "mode": "trunk", "vlan_membership": "listed", "stp_role": role, "stp_state": state},
                "The saved port and VLAN observations diverged from the selected question")
        for child, dataset in (("port_status", "ports"), ("switchport", "switchports"), ("stp", f"stp.{vlan}")):
            source = view[child + "_evidence"]
            require(source["basis"] == "current" and source["receipt"]["dataset"] == dataset
                    and source["receipt"]["sha256"] == digest(run / "raw" / f"{device}-{dataset}.bin"),
                    "A field is not bound to its own current reply")
        stp = view["stp_evidence"]
        witness = stp["raw_audit"]["witness"]
        require((witness["row_number"], witness["line_number"]) == (2, 12), "Changed STP row or line")
        replies.add(stp["receipt"]["sha256"])
    require(len(replies) == 2, "The two VLANs reused the same STP reply")
    return {"review": opened["counts"], "states": {"10": "Altn/BLK", "20": "Root/FWD"}, "missing_30": "held"}


def check_vlan_chain(invoke, work, lab):
    """Check the selected path, not an alternative picked to evade a gap."""
    run = work / "switching records"
    saved = json.loads(invoke(0, "switching-demo", "--out", run))
    pin = digest(run / "snapshot.json")
    require(saved["sha256"] == pin and saved["parsed"] == saved["requested"] == 27, "Incomplete switching demo")
    device_order = [d["name"] for d in json.loads((run / "snapshot.json").read_bytes())["devices"]]

    def raw(device, dataset):
        return digest(run / "raw" / f"{device_order.index(device)}-{dataset}.bin")

    args = ("switchport-evidence", run, "core-01", "Gi1/0/1")
    for vlan, expected in ((20, "listed"), (381, "unlisted")):
        field = json.loads(invoke(0, *args, vlan, "--expected", pin))
        witness = field["raw_audit"]["witness"]
        require(field["expected_digest_checked"] and field["raw_audit"]["membership"] == expected
                and field["receipt"]["sha256"] == raw("core-01", "switchports")
                and (witness["admin_mode_line"], witness["mode_line"], witness["source_line"]) == (3, 4, 11),
                "The IOS administrative, operational and allowed fields changed")
    join = json.loads(invoke(2, *args, 20, "--expected", pin, "--endpoint", "192.0.2.1", "--arp-context", "default"))
    require(join["reason"] == "explicit_arp_context_endpoint_join_is_nxos_only",
            "An IOS switchport was used as a Nexus endpoint join")

    def chain(code, destination, *options):
        answer = json.loads(invoke(code, "vlan-chain-evidence", run, "core-01", destination, 20,
                                   "--expected", pin, *options))
        require(answer.pop("expected_digest_checked") is True and answer["snapshot"] == saved["snapshot"],
                "Unbound VLAN question")
        for hop in answer["hops"]:
            receipts = hop["adjacency"]["witnesses"]
            require({r["direction"] for r in receipts} == {"forward", "reverse"}
                    and all(r["qualifies"] and r["basis"] == "current"
                            and r["receipt"]["sha256"] == raw(r["source"], "lldp") for r in receipts),
                    "A reciprocal neighbor receipt was lost")
            for side in (hop["left"], hop["right"]):
                member = side["membership"]
                require(member["raw_audit"]["membership"] == "listed"
                        and member["receipt"]["sha256"] == raw(side["device"], "switchports"),
                        "The selected switchport was not bound to its own display")
        return answer

    direct = chain(0, "access-01")
    mismatch = chain(2, "nexus-01")
    limited = chain(2, "nexus-01", "--max-hops", 1)
    first, = direct["hops"]
    _, last = mismatch["hops"]
    require(direct["status"] == "recorded_vlan_field_chain" and direct["uniform_native_vlan"] == 1
            and (first["from_port"], first["to_port"]) == ("Gi1/0/2", "Gi1/0/1")
            and last["right"]["port_label_basis"] == "nxos_eth_and_ethernet"
            and [last[side]["native_vlan"] for side in ("left", "right")] == [1, 20]
            and mismatch["status"] == "inconclusive"
            and {"reason": "recorded_native_vlans_disagree", "hop": 2, "side": None} in mismatch["evidence_gaps"]
            and limited["reason"] == "selected_chain_hop_limit" and limited["hops"] == [],
            "A native VLAN conflict or an exceeded hop limit qualified a path")
    questions, initial = lab / "vlan-chain-review.json", work / "chain answers"
    made = json.loads(invoke(2, "evidence-review", "create", run, questions, "--expected", pin, "--out", initial))
    project = work / "moved chain answers"
    initial.rename(project)
    review = digest(project / "review.json")
    flags = ("evidence-review", "verify", project, run, "--expected", pin, "--expected-review")
    opened = json.loads(invoke(2, *flags, review))
    rows = json.loads((project / "review.json").read_bytes())["questions"]
    counts = {"recorded": 1, "needs_review": 2}
    require(made["expected_run_checked"] and opened["expected_run_checked"] and opened["expected_review_checked"]
            and opened["review_sha256"] == made["review_sha256"] == review
            and opened["report_sha256"] == made["report_sha256"] == digest(project / "index.html")
            and made["counts"] == opened["counts"] == counts
            and [r["qualification"] for r in rows] == ["recorded", "needs_review", "needs_review"]
            and [r["evidence"] for r in rows] == [direct, mismatch, limited], "Saved VLAN review diverged")
    invoke(1, *flags, pin, error=b"saved review digest mismatch")
    return {"review": counts, "moved_review": "verified", "disagreeing_native_fields": [1, 20],
            "hop_limit": "held", "ios_allowed_line": 11, "ios_endpoint_join": "held"}


def check_acl(invoke, lab):
    reply, question = lab / "acl-review.txt", lab / "acl-review.json"
    reply_pin, question_pin = digest(reply), digest(question)
    args = ("acl-explain", reply, question)
    modeled = json.loads(invoke(0, *args, "--expected", reply_pin, "--expected-question", question_pin))
    line_pin = hashlib.sha256(reply.read_bytes().splitlines()[1]).hexdigest()
    require(modeled["status"] == "modeled_deny" and modeled["source"]["sha256_matches"]
            and modeled["expected_question_checked"] and modeled["question_sha256"] == question_pin
            and modeled["closure"]["observed_sequences"] == [10, 20, 30]
            and modeled["decision"] == {"action": "deny", "kind": "first_recorded_match",
                                        "sequence": 10, "line": 2, "line_sha256": line_pin},
            "The modeled ACL decision lost its first-match witness")
    require(all(modeled["outcome_scope"][key] == "unverified" for key in
                ("attachment", "enforcement", "nat", "state", "reachability", "return_path")),
            "A local ACL result asserted operational verification")
    held = json.loads(invoke(2, *args, "--expected-question", question_pin))
    require(held["status"] == "inconclusive" and held["decision"] is None
            and held["advisory_match"]["sequence"] == 10, "An unpinned ACL became a decision")
    invoke(1, *args, "--expected", "0" * 64, "--expected-question", question_pin, error=b"reply digest mismatch")
    invoke(1, *args, "--expected", reply_pin, "--expected-question", "0" * 64, error=b"question digest mismatch")
    require((digest(reply), digest(question)) == (reply_pin, question_pin), "Packaged ACL inputs changed")
    return {"status": modeled["status"], "sequence": modeled["decision"]["sequence"],
            "no_reply_pin": held["status"], "wrong_reply_and_question_pins": "rejected"}


def check_ipv6_cache(invoke, work, example):
    saved = work / "Saved IPv6 cache"
    result = json.loads(invoke(0, "import", example / "targets.json", example / "responses", "--out", saved))
    pin = result["sha256"]
    require(digest(saved / "snapshot.json") == pin and result["parsed"] == result["requested"] == 1,
            "Incomplete IPv6 cache example")
    moved = work / "Reopened IPv6 cache"
    saved.rename(moved)
    raw = example / "responses" / "edge-cache" / "ipv6_neighbors.txt"
    args = ("ipv6-neighbor-evidence", moved, "edge-cache")
    for interface, mac, row, state in (("Vl6", "02:00:00:ab:12:01", 1, "STALE"),
                                       ("Vl7", "02:00:00:ab:12:02", 2, "REACH")):
        view = json.loads(invoke(0, *args, "fe80::2", "--interface", interface, "--expected", pin))
        ref, = view["raw_audit"]["witnesses"]
        require(view["status"] == "recorded_neighbor_observation" and view["expected_digest_checked"]
                and view["vrf"] is None and view["receipt"]["sha256"] == digest(raw)
                and (ref["mac_address"], ref["row_number"], ref["line_number"], ref["state"]) == (mac, row, row + 1, state),
                "The same link-local address lost its literal interface or raw witness")
    for address, interface, reason in (("fe80::2", "Vlan6", "no_captured_match"),
                                       ("2001:db8:10::2", "GigabitEthernet0/0/2", "incomplete")):
        held = json.loads(invoke(2, *args, address, "--interface", interface, "--expected", pin))
        require(held["reason"] == reason and held["expected_digest_checked"], "Unproven IPv6 neighbor was inferred")
    invoke(1, *args, "fe80::2", "--interface", "Vl6", "--expected", "0" * 64, error=b"snapshot digest mismatch")
    return {"literal_interfaces": ["Vl6", "Vl7"], "different_macs": True, "vrf": None, "incomplete_held": True}


def check_ipv6(invoke, reply):
    pin = digest(reply)
    options = ("--scope", "default", "--expected", pin)
    route = json.loads(invoke(0, "ipv6-rib", reply, "2001:db8:200::19", *options))
    path, = route["paths"]
    require(route["expected_digest_checked"] and route["status"] == "recorded_ipv6_route"
            and route["scope_observed"] == "default" and route["prefix"] == "2001:db8:200::/64"
            and (path["via"], path["interface"], path["link_local_next_hop"]) == ("fe80::2", "Ethernet0/1", True)
            and (path["prefix_line"], path["via_line"]) == (8, 9), "IPv6 witness lost its scope or line")
    held = json.loads(invoke(2, "ipv6-rib", reply, "2001:db8:300::1", *options))
    require(held["expected_digest_checked"] and held["status"] == "inconclusive"
            and held["evidence_gaps"] == ["egress_interface_not_printed"], "Missing IPv6 egress was inferred")
    invoke(1, "ipv6-rib", reply, "2001:db8:200::19", "--scope", "default", "--expected", "0" * 64,
           error=b"reply digest mismatch")
    invoke(1, "ipv6-rib", reply, "::1", *options, error=b"loopback")
    require(digest(reply) == pin, "The IPv6 display changed")
    return {"status": route["status"], "missing_egress": held["status"], "wrong_pin": "rejected"}


def check_coverage_transition(invoke, lab, stages, requirements, scope_pin):
    first = stages["before"]["sha256"]
    file_pin = digest(requirements)

    def arguments(stage, pins):
        return ("coverage-compare", lab / "before", lab / stage, requirements,
                "--before-expected", pins[0], "--after-expected", pins[1],
                "--expected-requirements", pins[2], "--expected-requirements-file", pins[3])

    for stage, covered in (("after", 5), ("selective", 0)):
        last = stages[stage]["sha256"]
        pins = (first, last, scope_pin, file_pin)
        target = lab.with_name("coverage " + stage + ".html")
        report = json.loads(invoke(0, *arguments(stage, pins), "--report", target))
        page = target.read_bytes()
        require(all(pin.encode() in page for pin in pins) and b"floor-03" in page
                and b"<script" not in page.lower() and str(lab).encode() not in page
                and (os.name == "nt" or target.stat().st_mode & 0o077 == 0), "Unsafe or unbound comparison report")
        invoke(1, *arguments(stage, pins), "--report", target)
        require(target.read_bytes() == page, "An existing comparison report was replaced")
        require(report["status"] == "recorded_availability_comparison" and report["input_pins"] == {
                    "before_sha256": first, "after_sha256": last, "requirements_file_sha256": file_pin,
                    "expected_requirements_checked": True, "expected_requirements_file_checked": True}
                and report["requirements_sha256"] == scope_pin and report["counts"]["required_inputs"] == 6
                and report["before"]["counts"]["covered_inputs"] == 6
                and report["after"]["counts"]["covered_inputs"] == covered,
                "Reviewed inputs or scope changed between runs")
        changed = [(row["device"], item["after"]["dataset"], item["after"]["state"],
                    item["attribution"]["status"])
                   for row in report["requirements"] for item in row["inputs"]
                   if item["availability_transition"] == "current_only_before"]
        if stage == "after":
            require(changed == [("floor-03", "arp", "missing", "covered_input_no_longer_recorded")],
                    "The coverage change no longer identifies the exact missing ARP input")
        else:
            require(len(changed) == 6 and all(item[2:] == ("retained", "unattributed") for item in changed),
                    "Earlier evidence became a current or attributed change")
    duplicate = json.loads(invoke(2, *arguments("before", (first, first, scope_pin, file_pin))))
    require(duplicate["status"] == "inconclusive", "A run compared with itself was admitted")
    for i, reason in enumerate((b"snapshot", b"snapshot", b"reviewed coverage requirements",
                                b"coverage requirements file")):
        pins = [first, stages["after"]["sha256"], scope_pin, file_pin]
        pins[i] = "0" * 64
        blocked = lab.with_name(f"unbound comparison {i}.html")
        invoke(1, *arguments("after", pins), "--report", blocked, error=reason + b" digest mismatch")
        require(not blocked.exists(), "A failed comparison pin left a report")
    return {"missing": "floor-03/arp", "retained_unattributed": 6,
            "wrong_input_pins_rejected": 4, "private_reports": 2}


def check_apic_projection(invoke, work, original):
    """Locate children independently in the packaged fictional APIC export, not a controller."""
    sample = original.read_bytes()
    require(hashlib.sha256(sample).hexdigest() == "7c56a65ad342747881ae63ca071fbcf224dec9268c8c5d12d854fd98ab559927",
            "The synthetic APIC export digest changed")
    roots, rows, counts = json.loads(sample)["imdata"], [], {}

    def walk(objects, prefix=(), parent=None):
        for n, value in enumerate(objects, 1):
            (kind, data), = value.items()
            counts[kind] = counts.get(kind, 0) + 1
            position = (*prefix, n)
            rows.append((kind, parent, position, data["attributes"]))
            walk(data.get("children", ()), position, kind)

    walk(roots)
    require((len(roots), len(rows), len(counts)) == (36, 65, 30), "The APIC fixture shape changed")
    folder, page = work / "ACI export", work / "ACI projection.html"
    made = json.loads(invoke(2, "apic", "demo", "--out", folder))
    pin = digest(folder / "snapshot.json")
    require(made["sha256"] == pin, "The APIC demo lost its original snapshot hash")
    folder = folder.rename(work / "Moved ACI")
    before = {p: digest(p) for p in folder.rglob("*") if p.is_file()}
    command = ("apic", "projection-receipt", folder, "--receipt", 1, "--expected")
    query = (*command, pin, "--object", 34)
    body = invoke(0, *query, "--input", original)
    require(invoke(0, *query, "--input", original, "--report", page) == body,
            "A report changed the selected APIC receipt")
    view = json.loads(body)
    run, receipt = view["run"], view["receipt"]
    envelope, projection = folder / "requests/1.json", folder / "projections/1.json"
    journal = json.loads(envelope.read_bytes())
    require(view["status"] == "bound_original_projection" and view["original"] == {"status": "matched_original", "bytes": len(sample)}
            and run["snapshot_sha256"] == pin and run["source"] == "apic_export" and run["incomplete"] is True
            and receipt["sample"] is True and (receipt["input_objects"], receipt["stored_objects"]) == (36, 65)
            and receipt["input_sha256"] == digest(original) and receipt["projection_sha256"] == digest(projection)
            and receipt["envelope_file_sha256"] == digest(envelope)
            and receipt["receipt_sha256"] == run["chain_tail_sha256"] == journal["sha256"]
            and receipt["previous_receipt_sha256"] == run["capture_plan_sha256"] == journal["previous"]
            and run["scope_plan_sha256"] != run["capture_plan_sha256"]
            and len({pin, digest(original), digest(projection), digest(envelope), journal["sha256"]}) == 5,
            "APIC receipt, projected table, journal and original file pins were conflated")
    coverage = receipt["class_coverage"]
    require(len(coverage) == 30 and all(c["state"] == "observed" for c in coverage)
            and {c["class"]: c["objects"] for c in coverage} == counts, "APIC class counts differ from the actual export")

    def check_object(record, number):
        kind, parent, location, fields = rows[number - 1]
        require(record == {"number": number, "projection_number": number, "class": kind,
                           "schema_parent": parent, "source_position": list(location), "present_fields": list(fields)},
                "APIC source position, schema parent or attribute names changed")

    check_object(view["object"], 34)
    other = invoke(0, *command, pin, "--object", 55, "--input", original)
    check_object(json.loads(other)["object"], 55)
    text = page.read_text(encoding="utf-8")
    require(all(term in text for term in ("fvRsBd", "fvAEPg", "tnFvBDName", pin, digest(original), digest(projection)))
            and all(v not in text + body.decode() + other.decode() for v in ("Web-BD", "198.51.100.10", "ExampleCorp",
                                                                             str(folder), str(original), "<script"))
            and (os.name != "posix" or page.stat().st_mode & 0o777 == 0o600), "APIC report leaked data or lost source pins")
    future = json.loads(invoke(2, "apic", "projection-receipt", folder, "--receipt", 2, "--expected", pin,
                               "--input", work / "Does not exist.json"))
    require(future["reason"] == "receipt_outside_plan" and future["receipt"] is None and future["object"] is None
            and future["original"] == {"status": "not_compared", "bytes": None}, "An unplanned APIC receipt used an original")
    partial = json.loads(invoke(2, *query))
    missed = json.loads(invoke(2, *command, pin, "--object", 66, "--input", original))
    require(partial["status"] == "projected_receipt_only" and partial["original"]["status"] == "not_supplied"
            and partial["object"] == view["object"] and missed["reason"] == "object_outside_capture"
            and missed["object"] is None, "An absent APIC original or object was promoted")
    # A different byte sequence of the same length is not the submitted file.
    changed = work / "Changed export.json"
    changed.write_bytes(sample.replace(b"Web-BD", b"Web-XX"))
    require(len(sample) == changed.stat().st_size and digest(changed) != digest(original), "Need an equal-length APIC control")
    refused, nested, saved = work / "Refused projection.html", folder / "Report.html", digest(page)
    require(not invoke(1, *query, "--input", changed, "--report", refused).strip(),
            "A changed original disclosed an APIC body")
    require(not refused.exists(), "A changed original produced an APIC report")
    require(not invoke(1, *command, digest(projection), "--input", original, "--report", refused).strip(),
            "A wrong snapshot digest disclosed an APIC body")
    invoke(1, *query, "--input", original, "--report", nested)
    invoke(1, *query, "--input", original, "--report", page)
    require(not refused.exists() and not nested.exists() and digest(page) == saved and original.read_bytes() == sample
            and before == {p: digest(p) for p in folder.rglob("*") if p.is_file()}, "Unsafe APIC report output")
    # Use the same node-only input twice. Only an explicit LLDP file can establish a verified zero here.
    prepared, plan = work / "ACI inputs", work / "ACI scope.json"
    prepared.mkdir()
    nodes = [obj for obj in roots if "fabricNode" in obj]
    source, empty = prepared / "fabricNode.json", prepared / "lldpAdjEp.json"
    source.write_text(json.dumps({"imdata": nodes, "totalCount": str(len(nodes))}), encoding="utf-8")
    empty.write_bytes(b'{"imdata":[],"totalCount":"0"}\n')
    plan.write_text(json.dumps({"controller": "192.0.2.90", "port": 443, "classes": ["fabricNode", "lldpAdjEp"]}),
                    encoding="utf-8")
    for args, number, reply, state, count in (
        (("import-export", source), 1, source, "not_observed_in_export", None),
        (("files", plan, prepared), 2, empty, "verified_empty", 0),
    ):
        run_dir = work / ("ACI " + args[0])
        data = json.loads(invoke(0, "apic", *args, "--out", run_dir))
        proof = json.loads(invoke(0, "apic", "projection-receipt", run_dir, "--receipt", number,
                                  "--expected", data["sha256"], "--input", reply))
        saved_receipt = proof["receipt"]
        require(proof["status"] == "bound_original_projection" and data["sha256"] == digest(run_dir / "snapshot.json")
                and saved_receipt["input_sha256"] == digest(reply)
                and saved_receipt["stored_objects"] == (0 if number == 2 else len(nodes))
                and [r for r in saved_receipt["class_coverage"] if r["class"] == "lldpAdjEp"]
                == [{"class": "lldpAdjEp", "state": state, "objects": count}], "Missing APIC class read as verified zero")
    return {"top_level": 36, "stored": 65, "classes": 30, "positions": [[24, 4, 1, 1], [26]],
            "lldp_export": "not_observed_in_export", "lldp_file": "verified_empty", "future": "not_compared",
            "without_input": "projected_receipt_only", "incomplete": True, "changed_original": "rejected"}


def check_saved_reply_bytes(invoke, work, examples):
    """Equal file lengths do not identify the same saved response or parse state."""
    source = examples / "lab" / "before" / "floor-01"
    original = (source / "arp.txt").read_bytes()
    lines = original.splitlines()
    require(len(lines) == 3 and not original.startswith(b"\xef\xbb\xbf"), "The ARP example needs three lines without a BOM")
    fixture = work / "Raw reply variants"
    folder = fixture / "replies" / "floor-01"
    folder.mkdir(parents=True)
    shutil.copyfile(source / "version.txt", folder / "version.txt")
    inventory = fixture / "inventory.json"
    inventory.write_text(json.dumps({"devices": [{"name": "floor-01", "host": "192.0.2.11", "platform": "cisco_ios",
                                                 "datasets": ["version", "arp"]}]}), encoding="utf-8")
    crlf = b"\r\n".join(lines) + b"\r\n"
    bom = b"\xef\xbb\xbf" + b"\n".join(lines) + b"\n"
    require(len(crlf) == len(bom) == 249 and crlf != bom, "Need distinct same-size local controls")
    results = []
    for name, payload, code in (("Windows lines", crlf, 0), ("BOM prefix", bom, 2)):
        (folder / "arp.txt").write_bytes(payload)
        run = fixture / name
        summary = json.loads(invoke(code, "import", inventory, folder.parent, "--out", run))
        pin, raw = digest(run / "snapshot.json"), run / "raw" / "0-arp.bin"
        row = json.loads(invoke(code, "saved-command-receipt", run, "floor-01", "arp", "--expected", pin, "--native-row", "2"))
        saved = row["saved_result"]
        require(row["snapshot_sha256"] == summary["sha256"] == pin
                and saved["raw_sha256"] == digest(raw) and raw.read_bytes() == payload,
                "The raw reply changed during parsing or rejection")
        results.append(row)
    first, second = results
    require(first["reason"] == "parsed_saved_body" and first["native_table"]["row_number"] == 2
            and second["reason"] == "body_not_accepted" and second["native_table"] is None
            and second["saved_result"]["reason"] == "unrecognized_output"
            and first["saved_result"]["raw_sha256"] != second["saved_result"]["raw_sha256"]
            and first["installed_reader"]["configured_templates"] == second["installed_reader"]["configured_templates"],
            "Equal-size ARP controls did not distinguish the reply from its reader")
    forbidden = fixture / "Wrong snapshot.html"
    invoke(1, "saved-command-receipt", fixture / "BOM prefix", "floor-01", "arp", "--expected", first["snapshot_sha256"],
           "--report", forbidden)
    require(not forbidden.exists() and (source / "arp.txt").read_bytes() == original,
            "The mismatched pin wrote output or changed the packaged ARP example")
    return {"bytes_each": len(crlf), "crlf": "parsed", "bom_lf": "held", "wrong_run_pin": "rejected"}


def check_private_selector(invoke, run, pin, *, worker):
    """Keep the authored selector in exact JSON, never echo it in the saved receipt presentations."""
    key, warning = "routes.192.0.2.19", "Address-like dataset label withheld"
    question = {"kind": "command_receipt", "id": "private-selector", "device": "floor-01", "dataset": key}
    request, review = run.with_name("Private selector.json"), run.with_name("Private selector review")
    request.write_text(json.dumps({"schema": 1, "questions": [question]}), encoding="utf-8")
    page = run.with_name("Private selector.html")
    direct = json.loads(invoke(2, "saved-command-receipt", run, "floor-01", key, "--expected", pin, "--report", page))
    created = json.loads(invoke(2, "evidence-review", "create", run, request, "--expected", pin, "--out", review))
    row, = json.loads((review / "review.json").read_bytes())["questions"]
    require(created["counts"] == {"recorded": 0, "needs_review": 1}
            and row["request"]["dataset"] == key and digest(request) == digest(review / "request.json")
            and all(value["reason"] == "dataset_not_indexed_fixed" and value["selection"]["dataset"] == key
                    and value["saved_result"] is value["native_table"] is None for value in (direct, row["evidence"])),
            "A private selector was rewritten or substituted for another table")
    outputs = [page.read_text(encoding="utf-8"), (review / "index.html").read_text(encoding="utf-8")]
    if worker:
        from relaymap.evidence_panel import _project

        outputs.append(_project(row).detail)
    require(all(warning in text and "192.0.2.19" not in text for text in outputs),
            "An address-like dataset escaped into an operator display")


def check_reader_project(invoke, run, questions, pin, individual, *, worker):
    """The original reply bytes travel with a project, not in the field-name cards."""
    def tree(root):
        return {p.relative_to(root): None if p.is_dir() else digest(p) for p in root.rglob("*")}

    review = run.with_name("Reader review")
    counts = {"recorded": 2, "needs_review": 1}
    missing = b"separately kept run or review SHA-256"
    create = ("evidence-review", "create", run, questions, "--out", review)
    invoke(1, *create, error=missing)
    require(not review.exists(), "An unpinned reader request created output")
    made = json.loads(invoke(2, *create, "--expected", pin))
    prior = tree(review)
    review_pin, report_pin = digest(review / "review.json"), digest(review / "index.html")
    require(made["counts"] == counts and made["expected_run_checked"] and made["review_sha256"] == review_pin
            and made["report_sha256"] == report_pin and digest(review / "request.json") == digest(questions),
            "The shipped reader request or detached review changed")
    doc = json.loads((review / "review.json").read_bytes())
    cards = doc["questions"]
    require(doc["schema"] == 2 and doc["run"]["sha256"] == pin and doc["baseline"] is None
            and [(c["request"]["id"], c["qualification"]) for c in cards]
            == [("arp-row-2", "recorded"), ("nx-mac-table", "recorded"), ("ios-routes-not-selected", "needs_review")],
            "The reader review must keep all three authored questions in order")
    for card in cards:
        request = card["request"]
        record = individual[request["device"], request["dataset"]]
        # The detached form omits only the application release label. All
        # remaining evidence must equal the independently tested CLI selection.
        reader = {k: v for k, v in record["installed_reader"].items() if k != "installed_relaymap_version"}
        require(card["evidence"] == {**record, "installed_reader": reader}, "Detached reader evidence changed")
    arp, mac, routes = (c["evidence"] for c in cards)
    table = mac["native_table"]
    require((table["row_count"], table["row_number"], table["recorded_nonempty_fields"]) == (2, None, None)
            and routes["reason"] == "dataset_not_selected" and routes["saved_result"] is routes["native_table"] is None
            and routes["installed_reader"]["catalog_command"] is None, "A table-only or unselected card borrowed a row")
    reader = arp["installed_reader"]
    raw = arp["saved_result"]["raw_sha256"]
    page = (review / "index.html").read_text(encoding="utf-8")
    hidden = ("0-arp.bin", "0200.0000.0001", "192.0.2.1", "Vlan10", str(run))
    require(all(value in page for value in (raw, reader["source_index_sha256"], reader["configured_templates"][0]["sha256"],
                                           "One-based saved result position 3", "Selected one-based native row 2;",
                                           "Nonempty native field name: ip_address"))
            and not any(v in page or v in json.dumps(doc) for v in hidden), "A saved reader card lost pins or showed raw values")
    if worker:
        from relaymap.evidence_panel import _project

        selected, whole, absent = (_project(c).detail for c in cards)
        require(raw in selected and "Selected one-based native row 2;" in selected
                and not any(v in selected for v in hidden) and "Saved native table rows: 2" in whole
                and "Selected one-based native row" not in whole + absent, "Reader detail panes mixed row and table evidence")
    verify = ("evidence-review", "verify", review, run)
    invoke(1, *verify, error=missing)
    anchors = ("--expected", pin, "--expected-review", review_pin)
    opened = json.loads(invoke(2, *verify, *anchors))
    bundle = run.with_name("Saved replies.zip")
    sent = json.loads(invoke(0, "project-transfer", "export", review, run, "--expected-current", pin,
                             "--expected-review", review_pin, "--out", bundle))
    index, archive = sent["index_sha256"], sent["archive_sha256"]
    require(len({pin, review_pin, index, archive}) == 4 and digest(bundle) == archive
            and sent["anchors"] == {"current": pin, "review": review_pin, "baseline": None}
            and sent["counts"] == counts, "A mixed saved reader project lost an independent anchor")
    moved = run.with_name("Moved reader project")
    target = run.with_name("Reopened reader project")
    bundle = bundle.rename(bundle.with_name("Moved replies.zip"))
    original_run = run.rename(run.with_name("Parked reader input"))
    original_review = review.rename(review.with_name("Parked reader cards"))
    try:
        invoke(0, "project-transfer", "reopen", bundle, "--out", target, "--expected-archive", archive)
        target.rename(moved)
        checked = json.loads(invoke(0, "project-transfer", "verify", moved, "--expected-index", index))
        located = json.loads(invoke(2, "evidence-review", "verify", moved / "review", moved / "current", *anchors))
    finally:
        original_review.rename(review)
        original_run.rename(run)
    require(checked["anchors"] == sent["anchors"] and checked["counts"] == counts and digest(moved / "project.json") == index
            and all(r["integrity"] == "verified" and r["expected_review_checked"] and r["expected_run_checked"]
                    and (r["counts"], r["review_sha256"], r["report_sha256"]) == (counts, review_pin, report_pin)
                    for r in (opened, located))
            and digest(bundle) == archive and tree(review) == tree(moved / "review") == prior
            and tree(run) == tree(moved / "current") and not (moved / "baseline").exists(),
            "Moving the whole reader project changed saved inputs or cards")
    return {"counts": counts, "unpinned": "rejected", "moved": "byte_exact", "baseline": None,
            "selector": "exact_json_withheld_display"}


def inspect_saved_reply(folder, pin, raw, template, fields):
    """Use the installed inspector worker and stale-result guard without opening Tk."""
    from relaymap.saved_command_receipt_panel import _Cycle, _Failure, _View, _worker

    form = {"folder": str(folder), "expected": pin, "device": "floor-01", "dataset": "arp", "row": "2"}
    cycle, results = _Cycle(), queue.Queue()
    action = cycle.start(form)
    _worker(action, results)
    view, _ = cycle.finish(results.get_nowait())
    require(isinstance(view, _View) and view.heading.startswith("Recorded native receipt") and len(view.tabs) == 3,
            "The installed inspector lost an accepted reply")
    saved, reader, native = view.tabs
    require(pin in saved and raw in saved and template in reader and "not a physical line): 2" in native
            and all(f"• {field}" in native for field in fields)
            and all(value not in "\n".join(view.tabs) for value in ("floor-01", "192.0.2.1", "0200.0000.0001", "Vlan10")),
            "The inspector mixed receipts or exposed saved values")
    cycle.change()
    require(cycle.view is None, "A changed selector retained the prior reply")
    active = cycle.start(form)
    require(active == action and cycle.start(form) is None, "The inspector started an overlapping read")
    cycle.change()
    require(cycle.finish(view)[0] is None and cycle.view is None, "A late inspector result replaced a changed selection")
    _worker(cycle.start({**form, "expected": raw}), results)
    failed = results.get_nowait()
    require(isinstance(failed, _Failure) and cycle.finish(failed)[0] is None, "A reply pin qualified a snapshot")
    return "three_tabs_without_tk"


def check_saved_replies(invoke, work, examples, *, worker):
    """Check fifteen exact saved response files independently of the installed reader metadata."""
    if worker:
        from importlib.resources import files

        index = files("relaymap").joinpath("source-index.json")
        templates = files("ntc_templates").joinpath("templates")
    else:
        index = examples.parent / "relaymap" / "source-index.json"
        templates = examples.parent / "ntc_templates" / "templates"
    data = json.loads(index.read_bytes())
    fixed = {(entry["profile"], entry["dataset"]): entry for entry in data["fixed"]}
    resources = hashlib.sha256(index.read_bytes()).hexdigest()
    original, run = work / "Reader practice", work / "Moved readers"
    demo = json.loads(invoke(0, "saved-command-demo", "--out", original))
    pin = digest(original / "snapshot.json")
    require((demo["devices"], demo["parsed"], demo["requested"], demo["rows"], demo["sha256"]) == (3, 15, 15, 35, pin),
            "The packaged reader example changed")
    original.rename(run)

    def fingerprints():
        return {p: digest(p) for p in run.rglob("*") if p.is_file()}

    before = fingerprints()
    devices = (
        ("floor-01", "cisco_ios", {"version": 1, "interfaces": 3, "arp": 2, "mac": 3, "lldp": 1}),
        ("metro-01", "cisco_xr", {"version": 1, "vrfs": 3, "ip_interfaces": 3, "arp": 3, "bgp_vrf_summary": 2}),
        ("core-01", "cisco_nxos", {"version": 1, "interfaces": 2, "arp": 6, "mac": 2, "routes": 2}),
    )
    command, page = "saved-command-receipt", work / "Reader receipt.html"
    control, individual = "not_run", {}
    for position, (device, platform, counts) in enumerate(devices):
        for ordinal, (key, count) in enumerate(counts.items(), 1):
            source = examples / "lab" / "before"
            if device == "metro-01":
                source = examples / ("identification" if key == "version" else "xr") / "responses"
            raw = digest(source / device / (key + ".txt"))
            query = (command, run, device, key, "--expected", pin)
            arp = device == "floor-01" and key == "arp"
            if arp:
                query += ("--native-row", "2")
            out = invoke(0, *query)
            record, entry = json.loads(out), fixed[platform, key]
            saved, reader, native = (record[k] for k in ("saved_result", "installed_reader", "native_table"))
            require((record["snapshot_sha256"], record["status"], record["profile"]["effective"])
                    == (pin, "recorded_native_receipt", platform)
                    and record["profile"]["selection"] == ("auto_selected" if position == 0 else "declared_only")
                    and (saved["device_index"], saved["result_number"], saved["delivery"], saved["phase"])
                    == (position, ordinal, "offline", "parsed")
                    and saved["raw_sha256"] == raw == digest(run / "raw" / f"{position}-{key}.bin")
                    and native["row_count"] == count, "A selected fixed reply lost its scope, file or native table")
            actual = [{"name": item["name"], "sha256": hashlib.sha256(templates.joinpath(item["name"]).read_bytes()).hexdigest()}
                      for item in entry["templates"]]
            require(reader["entry_id"] == f"fixed/{platform}/{key}" and reader["source_index_sha256"] == resources
                    and reader["ntc_index_line"] == entry["index_line"] and reader["catalog_command"] == entry["command"]
                    and reader["ntc_index_match"] == ("full" if entry["index_full_match"] else "prefix")
                    and reader["command_binding"] == "observed_files_literal" and actual and reader["configured_templates"] == actual
                    and reader["resource_scope"] == "installed_configuration_not_execution_trace",
                    "The installed catalog, configured template bytes or reader boundary changed")
            if arp or (device, key) == ("core-01", "mac"):
                individual[device, key] = record
            if not arp:
                continue
            fields = ["protocol", "ip_address", "age", "mac_address", "type", "interface"]
            template, = (item["sha256"] for item in actual)
            require(native["row_number"] == 2 and native["recorded_nonempty_fields"] == fields
                    and len({pin, raw, resources, template}) == 4, "The second saved ARP row or independent pins changed")
            require(invoke(0, *query, "--report", page) == out, "The reader report changed its CLI response")
            body = page.read_text(encoding="utf-8")
            require(all(value in body for value in (pin, raw, resources, template, *fields))
                    and all(value not in body for value in ("floor-01", "192.0.2.1", "0200.0000.0001", "Vlan10", "<script", str(run)))
                    and all(value not in out for value in (b"192.0.2.1", b"0200.0000.0001", b"Vlan10"))
                    and (os.name != "posix" or page.stat().st_mode & 0o777 == 0o600),
                    "The reader report exposed values or lost the selected evidence")
            page_pin = digest(page)
            invoke(1, *query, "--report", page)
            nested, wrong = run / "Nested.html", work / "Wrong pin.html"
            invoke(1, *query, "--report", nested)
            invoke(1, command, run, device, key, "--expected", raw, "--report", wrong)
            require(digest(page) == page_pin and not nested.exists() and not wrong.exists(), "Unsafe saved receipt output")
            if worker:
                control = inspect_saved_reply(run, pin, raw, template, fields)
    for device, key, extra, reason in (
        ("floor-01", "routes", (), "dataset_not_selected"),
        ("metro-01", "routes.red", (), "dataset_not_indexed_fixed"),
        ("floor-01", "arp", ("--native-row", "3"), "native_row_out_of_range"),
    ):
        held = json.loads(invoke(2, command, run, device, key, "--expected", pin, *extra))
        require(held["reason"] == reason and not (held["native_table"] or {}).get("row_number")
                and (bool(extra) or held["saved_result"] is None), "A held selection borrowed another result")
        if reason == "dataset_not_selected":
            individual[device, key] = held
    check_private_selector(invoke, run, pin, worker=worker)
    project = check_reader_project(invoke, run, examples / "lab" / "saved-command-review.json", pin, individual, worker=worker)
    require(before == fingerprints(), "The reader modified its saved inputs")
    proof = {"parsed": 15, "native_rows": 35, "keys_per_profile": 5, "held": 3, "worker": control,
             "journal_position": 3, "selected_row": 2, "raw_pin_as_run": "rejected"}
    return proof, project


def check_plan_reports(invoke, lab, stages, examples):
    """A private report must leave the machine-readable decision and its source unchanged."""
    work = lab.parent
    named, auto = work / "Named scopes", work / "Auto selection"
    inputs = examples / "why-plan-scope-inputs"
    selection = json.loads(invoke(2, "import", examples / "why-plan-scopes.json", inputs, "--out", named))
    branch = json.loads(invoke(2, "identification-demo", "--out", auto))
    pin = digest(named / "snapshot.json")
    require((selection["parsed"], selection["requested"], selection["sha256"]) == (5, 8, pin)
            and (branch["parsed"], branch["requested"], branch["sha256"]) == (22, 23, digest(auto / "snapshot.json")),
            "Saved planning inputs changed")
    retained = lab / "selective"

    def inventory():
        return {p: digest(p) for root in (named, auto, retained) for p in root.rglob("*") if p.is_file()}

    original = inventory()

    def inspect(code, root, device, goal, anchor, scope=None):
        page = work / f"{scope or device} plan.html"
        query = ("why-plan", root, device, goal, "--expected", anchor, *(("--vrf", scope) if scope else ()))
        body = invoke(code, *query)
        require(invoke(code, *query, "--report", page) == body, "HTML export changed the decision JSON")
        view, text = json.loads(body), page.read_text(encoding="utf-8")
        require(view["expected_digest_checked"] and "snapshot_sha256" not in view and anchor in text
                and str(root) not in text and "<script" not in text.lower()
                and (os.name != "posix" or page.stat().st_mode & 0o777 == 0o600), "Unbound planning report")
        return view, {row["dataset"]: row for row in view["tables"]}, text

    for name, code in (("BLUE", 0), ("RED", 2), ("AMBER", 2), ("NEW", 2)):
        view, tables, text = inspect(code, named, "edge-01", "ipv4-rib", pin, name)
        route = tables["routes." + name]
        if name == "NEW":
            require(view["dependencies"] == [] and route["plan"] == "not_planned"
                    and route["planned_command"] is None and route["receipt"] is None,
                    "An unselected scope acquired a command")
            continue
        scope, count = view["dependencies"]
        proof = text.split('data-prerequisite="named_vrf"', 1)[1].split("</article>", 1)[0]
        gate = text.split('data-prerequisite="route_count"', 1)[1].split("</article>", 1)[0]
        require((scope["kind"], count["kind"]) == ("named_vrf", "route_count"), "Prerequisite order changed")
        raw = named / "raw" / f"0-routes.{name}.bin"
        if name == "BLUE":
            reply = digest(inputs / "edge-01/routes.BLUE.txt")
            require(route["coverage"] == "parsed" and route["receipt"]["row_count"] == 2
                    and digest(raw) == route["receipt"]["sha256"] == reply and reply in text,
                    "The accepted route reply lost its original bytes or native rows")
        else:
            require(route["coverage"] == "skipped" and route["receipt"]["sha256"] is None and not raw.exists(),
                    "A skipped named table acquired a reply")
        if name == "AMBER":
            require(scope["state"] == "withheld" and scope["reason"] == "vrf_not_observed"
                    and count["state"] == "not_evaluated" and count["reason"] == "named_vrf_prerequisite_withheld"
                    and count["detail"] is None and "native prerequisite row" not in proof
                    and "No observed count is available" in gate and "Observed BGP count" not in gate
                    and "Observed total count" not in gate, "An unvisited count gate became a measurement")
            continue
        row, total, bgp, limits = (1, 2, 2, {"total": 2, "bgp": 2}) if name == "BLUE" else (2, 80004, 80001, {"bgp": 40000})
        typed = count["detail"]
        require(scope["state"] == "accepted" and scope["detail"]["row"] == row
                and f"One-based native prerequisite row (not a physical line): <code>{row}</code>" in proof
                and (typed["scope"], typed["unit"], typed["total"], typed["bgp"], typed["limits"])
                == (name, "networks_and_subnets", total, bgp, limits)
                and (count["state"], count["reason"]) == (("accepted", None) if name == "BLUE" else ("withheld", "bgp_route_limit"))
                and typed["summary_sha256"] == count["receipt"]["sha256"] == digest(inputs / "edge-01" / f"route_summary.{name}.txt")
                and typed["summary_sha256"] in gate and "<dt>Count unit</dt><dd>Networks and subnets</dd>" in gate,
                "Named prerequisite ordinal, count scope or summary receipt changed")
        for key, value in (("Observed total count", total), ("Observed BGP count", bgp),
                           ("Configured total limit", limits.get("total")), ("Configured BGP limit", limits["bgp"])):
            expected = "Not configured" if value is None else f"<code>{value:,}</code>"
            require(f"<dt>{key}</dt><dd>{expected}" in gate, "A count was confused with its limit")

    earlier, rows, text = inspect(2, retained, "floor-02", "endpoint", stages["selective"]["sha256"])
    require(earlier["basis"] == "retained" and rows["arp"]["coverage"] == "parsed"
            and "Retained earlier" in text and "Earlier origin snapshot SHA-256" in text,
            "Earlier inputs qualified as current")
    detected, rows, text = inspect(2, auto, "floor-01", "endpoint", branch["sha256"])
    require(detected["profile"]["selection"] == "auto_selected" and detected["profile"]["accepted_version_match"] == "cisco_ios"
            and rows["arp"]["coverage"] == "parsed" and rows["mac"]["planned_command"] is None
            and rows["mac"]["receipt"] is None and "No command selected" in text and "No saved attempt record" in text,
            "Auto selection filled an unplanned MAC input")
    base = ("why-plan", named, "edge-01", "ipv4-rib", "--vrf", "BLUE")
    denied, nested, existing = work / "Refused plan.html", named / "Not inside.html", work / "BLUE plan.html"
    prior = digest(existing)
    invoke(1, *base, "--report", denied, error=b"saved snapshot requires a separate lowercase SHA-256")
    invoke(1, *base, "--expected", branch["sha256"], "--report", denied, error=b"snapshot digest mismatch")
    invoke(1, *base, "--expected", pin, "--report", nested, error=b"outside the original snapshot")
    invoke(1, *base, "--expected", pin, "--report", existing)
    require(not denied.exists() and not nested.exists() and digest(existing) == prior and inventory() == original,
            "A refused plan export wrote to protected files")
    return {"named_inputs": [5, 8], "native_rows": {"BLUE": 1, "RED": 2}, "unit": "networks_and_subnets",
            "bgp_observation_and_limit": {"BLUE": [2, 2], "RED": [80001, 40000], "AMBER": None},
            "unplanned": "NEW", "auto_without_mac": "held", "retained": "held", "same_cli_bytes": True}


def check_saved_scope(invoke, lab, stages, requirements):
    before = stages["before"]["sha256"]
    after = stages["after"]["sha256"]
    selected = json.loads(invoke(0, "why-plan", lab / "before", "floor-01", "endpoint", "--expected", before))
    profile = selected["profile"]
    require(selected["expected_digest_checked"] and selected["status"] == "inputs_recorded"
            and (profile["declared"], profile["effective"], profile["selection"]) == ("cisco_ios", "cisco_ios", "declared")
            and profile["family_evidence"]["family"] == "ios-xe", "Version evidence replaced the declared profile")
    held = json.loads(invoke(2, "why-plan", lab / "after", "floor-03", "endpoint", "--expected", after))
    require(held["expected_digest_checked"] and held["status"] == "inconclusive"
            and any(item.get("dataset") == "arp" for item in held["evidence_gaps"]), "Missing ARP was not surfaced")

    # Derive the declared denominator independently of observations in the run.
    expected = [{"device": "border-01", "goal": "ipv4-rib", "scope": "default"},
                {"device": "floor-01", "goal": "endpoint", "scope": None},
                {"device": "floor-03", "goal": "endpoint", "scope": None}]
    canonical = json.dumps(expected, separators=(",", ":"), sort_keys=True).encode("ascii")
    scope_pin = hashlib.sha256(canonical).hexdigest()
    covered = []
    for stage, code in (("before", 0), ("after", 2), ("selective", 2)):
        report = json.loads(invoke(code, "coverage-census", lab / stage, requirements,
                                   "--expected", stages[stage]["sha256"], "--expected-requirements", scope_pin))
        require(report["expected_digest_checked"] and report["expected_requirements_checked"]
                and report["requirements_sha256"] == scope_pin and report["requirements_file_sha256"] == digest(requirements)
                and report["counts"]["required_inputs"] == 6, "Required coverage scope changed")
        covered.append(report["counts"]["covered_inputs"])
    require(covered == [6, 5, 0], "Missing or earlier inputs counted as current")
    invoke(1, "coverage-census", lab / "before", requirements, "--expected-requirements", "0" * 64,
           error=b"requirements digest mismatch")

    manifest = lab.parent / "Capability scope.json"
    choices = [{"label": label, "folder": (Path(lab.name) / stage).as_posix(),
                "expected_sha256": stages[stage]["sha256"]}
               for label, stage in (("Before", "before"), ("Alias", "before"), ("After", "after"))]
    manifest.write_text(json.dumps({"schema": 1, "snapshots": choices}), encoding="utf-8")
    anchor = digest(manifest)
    target = manifest.with_name("Capability evidence.html")
    matrix = json.loads(invoke(0, "capability-matrix", manifest, "--expected-manifest", anchor, "--report", target))
    counts = matrix["counts"]
    require(matrix["status"] == "recorded_matrix" and matrix["expected_manifest_checked"]
            and matrix["input_manifest_sha256"] == anchor and digest(manifest) == anchor
            and {item["sha256"] for item in matrix["input_pins"]} == {before, after}
            and (counts["input_labels"], counts["unique_snapshots"], counts["aliases"]) == (3, 2, 1)
            and 0 < counts["direct_recorded_cells"] < counts["catalog_declared_cells"]
            and any(row["state"] == "not_exercised" for row in matrix["direct"]),
            "Capability aliases, observations or declarations were conflated")
    page = target.read_bytes()
    require(before.encode("ascii") in page and after.encode("ascii") in page and b"Alias" in page
            and b"<script" not in page.lower() and str(lab).encode("utf-8") not in page,
            "Capability HTML lost a pin, copied a local path or added a script")
    bad = manifest.with_name("Wrong manifest.html")
    invoke(1, "capability-matrix", manifest, "--expected-manifest", "0" * 64, "--report", bad,
           error=b"manifest digest mismatch")
    nested = lab / "before" / "Nested.html"
    invoke(1, "capability-matrix", manifest, "--expected-manifest", anchor, "--report", nested,
           error=b"outside all input snapshot")
    require(not bad.exists() and not nested.exists() and target.read_bytes() == page,
            "Rejected capability output changed files")
    transition = check_coverage_transition(invoke, lab, stages, requirements, scope_pin)
    return {"plans": check_plan_reports(invoke, lab, stages, requirements.parent),
            "comparison": transition, "profile_selection": profile["selection"], "covered_inputs": covered, "required_inputs": 6,
            "unique_snapshots": counts["unique_snapshots"], "aliases": counts["aliases"], "offline_report": "checked"}


def check_evidence_modes(invoke, folder, questions):
    """Run actual frozen/source subcommands, not just parser imports."""
    lab = json.loads(invoke(3, "lab", "--out", folder))
    require(lab["checks"] == {"pass": 3, "fail": 1, "unknown": 2},
            "The test lab must keep its deliberate failure")
    before, after = folder / "before", folder / "after"
    pins = {before: lab["baseline"]["sha256"], after: lab["current"]["sha256"]}
    require(all(digest(run / "snapshot.json") == pin for run, pin in pins.items()),
            "Lab pins differ from saved runs")

    def query(expected_exit, expected_status, verb, run, *args):
        data = json.loads(invoke(expected_exit, verb, run, *args, "--expected", pins[run]))
        require(data["status"] == expected_status and data["expected_digest_checked"] is True,
                f"{verb} used the wrong evidence or status")
        return data

    endpoint = query(0, "scoped_candidate", "locate", before, "192.0.2.1",
                     "--scope-device", "floor-01", "--scope-vlan", 10)
    require(endpoint["candidate"] == {"mac": "02:00:00:00:00:01", "port": "Gi1/0/24"}
            and endpoint["raw_audit"]["status"] == "qualified", "Missing scoped IOS witness")
    route = query(0, "candidate", "explain", before, "border-01", "198.51.100.55", "--evidence")
    require(len(route["branches"]) == 1
            and route["branches"][0]["evidence_status"] == "recorded_candidate",
            "Expected a single bound RIB candidate")
    pair = query(2, "inconclusive", "route-pair", before, "border-01", "203.0.113.42",
                 "core-01", "198.51.100.55", "--source-vrf", "default", "--destination-vrf", "default")
    require(pair["forward"]["pair_status"] == "recorded_rib_direction"
            and pair["return"]["pair_status"] == "inconclusive"
            and "return_scope_unconfirmed" in pair["evidence_gaps"],
            "The unsupported return direction was lost")
    chain = query(0, "recorded_adjacency", "path", before, "core-01", "floor-02", "--evidence")
    witnesses = chain["hops"][0]["witnesses"]
    require({w["direction"] for w in witnesses if w["qualifies"]} == {"forward", "reverse"},
            "Missing reciprocal neighbor reports")
    lost = query(2, "inconclusive", "path", after, "core-01", "lab-01", "--evidence")
    require("no_observed_chain" in lost["evidence_gaps"], "Missing reply promoted to a path")
    invoke(1, "explain", before, "border-01", "198.51.100.55", "--evidence",
           "--expected", pins[after], error=b"snapshot digest mismatch")
    walkthrough = folder.with_name("evidence review")
    built = json.loads(invoke(0, "evidence-lab", "--out", walkthrough))
    moved = folder.with_name("moved evidence review")
    walkthrough.rename(moved)
    opened = json.loads(invoke(0, "evidence-lab", "--verify", moved, "--expected", built["sha256"]))
    require(opened["integrity"] == "verified" and opened["expected_digest_checked"] is True
            and opened["stages"] == built["stages"]
            and opened["sha256"] == digest(moved / "review.json") == built["sha256"]
            and opened["report_sha256"] == digest(moved / "index.html") == built["report_sha256"],
            "Relocated evidence review is not reproducible")
    parsed = [opened["stages"][k]["parsed"] for k in ("before", "after", "selective")]
    require(parsed == [51, 49, 51], "Unexpected saved lab coverage")
    review, transfer = check_saved_review(invoke, moved, opened["stages"], questions)
    return {"walkthrough": opened["integrity"], "parsed_stages": parsed,
            "review": review, "transfer": transfer,
            "scope": check_saved_scope(invoke, moved, opened["stages"], questions.with_name("coverage-census.json")),
            "endpoint": endpoint["status"], "route": route["status"],
            "forward": pair["forward"]["pair_status"], "return": pair["return"]["pair_status"],
            "neighbor": chain["status"], "missing_neighbor": lost["status"],
            "wrong_lab_pin": "rejected"}


def check_release(portable=None, *, installed=False):
    """Use no caller data: import only the distribution's synthetic examples."""
    with tempfile.TemporaryDirectory(prefix="RelayMap offline ") as temp:
        work = Path(temp).resolve()
        if installed:
            require(portable is None, "Choose one release format")
            run_from = work
            command = [sys.executable, "-I", "-B", "-m", "relaymap"]
            examples = work / "packaged examples"
            stage_installed_examples(examples)
            result = {"mode": "installed", "tk": "not run", "desktop_worker": "checked"}
        elif portable is None:
            # Same entry point as the Windows launcher, not a frozen executable.
            run_from = ROOT
            command = [sys.executable, "-B", "-m", "windows.entry"]
            examples = ROOT / "examples"
            result = {"mode": "source", "tk": "not run", "desktop_worker": "checked"}
        else:
            require(os.name == "nt", "Run --portable on the Windows qualification host")
            run_from = work  # No checkout files on the program's working-directory path.
            folder = Path(portable).resolve(strict=True)
            cli, gui = folder / "RelayMap-CLI.exe", folder / "RelayMap.exe"
            require(cli.is_file() and gui.is_file(), "Both executable files are required")
            command = [str(cli)]
            examples = folder / "_internal" / "examples"
            result = {"mode": "portable", "cli_sha256": digest(cli), "gui_sha256": digest(gui),
                      "tk": "hidden self-check", "desktop_worker": "not called separately"}

        def invoke(code, *args, error=None, env=None):
            proc = subprocess.run(
                command + list(map(str, args)), cwd=run_from,
                stdin=subprocess.DEVNULL, capture_output=True, timeout=180, check=False, env=env,
            )
            require(proc.returncode == code,
                    f"{args[0]} expected exit {code}, got {proc.returncode}: {proc.stderr[-500:]!r}")
            if error is not None:
                require(not proc.stdout.strip() and error in proc.stderr,
                        f"{args[0]} rejected for the wrong reason: {proc.stderr[-500:]!r}")
            if args[0] in ("why-plan", "saved-command-receipt", "saved-command-demo", "apic") and code in (0, 2):
                require(not proc.stderr, "A saved query produced error text")
            return proc.stdout

        if portable is not None:
            invoke(0, "--check-desktop")
        if sys.platform == "linux":
            env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
            check = json.loads(invoke(1, "evidence-desktop-check", env=env))
            require(check["status"] == "unavailable" and check["reason"] == "local_tk_display_required"
                    and check["stages"] == [] and check["windows_tk"] is False,
                    "A headless run must not qualify a desktop")
            result["no_display_probe"] = check["status"]
        result["version"] = invoke(0, "--version").decode("ascii").strip()
        reply = examples / "identification" / "responses" / "floor-01" / "version.txt"
        identity = json.loads(invoke(0, "identify", reply, "--family-evidence"))
        require(identity["matched_profile"] == "cisco_ios"
                and identity["family_evidence"]["family"] == "ios-xe"
                and identity["family_evidence"]["state"] == "observed"
                and identity["sha256"] == digest(reply), "Wrong build or unbound IOS XE evidence")

        result["lab"] = check_evidence_modes(invoke, work / "change lab",
                                             examples / "lab" / "evidence-review.json")
        result["saved_replies"], result["reader_project"] = check_saved_replies(invoke, work, examples, worker=portable is None)
        result["reader_bytes"] = check_saved_reply_bytes(invoke, work, examples)
        result["apic_projection"] = check_apic_projection(invoke, work, examples / "apic" / "sample_export.json")
        result["switchport"] = check_switchport(invoke, work, examples / "lab")
        result["service"] = check_service_binding(invoke, work, examples / "lab")
        result["vendor_endpoints"] = check_vendor_endpoints(invoke, work, examples / "lab")
        result["acl"] = check_acl(invoke, examples / "lab")
        result["acl_pair"] = check_acl_pair(invoke, work, examples / "lab")
        result["bundles"] = check_bundles(invoke, work, examples / "lab")
        result["port_vlan"] = check_port_vlan(invoke, work, examples / "lab")
        result["ios_trunk"] = check_trunk(invoke, work, examples / "lab")
        result["topology"] = check_topology(invoke, work, examples / "lab", worker=portable is None)
        result["migration"] = check_migration(invoke, work, examples)
        result["port_delta"] = check_port_delta(invoke, work, examples / "lab")
        result["cdp_pair"] = check_cdp_pair(invoke, work, examples / "lab")
        result["diagnostic"] = check_diagnostic(invoke, work, examples / "lab", worker=portable is None)
        result["diagnostic_return"] = check_diagnostic_return(invoke, work, examples / "lab")
        result["vlan_chain"] = check_vlan_chain(invoke, work, examples / "lab")
        result["ipv6"] = check_ipv6(invoke, examples / "ip-interfaces" / "ipv6-rib-example.txt")
        result["ipv6_cache"] = check_ipv6_cache(invoke, work, examples / "ip-interfaces" / "ipv6-cache")
        result["forwarding"] = check_forwarding_example(invoke, work, examples / "forwarding" / "path")
        campus = examples / "demo"
        original = work / "first run"
        saved = json.loads(invoke(2, "import", campus / "inventory.json", campus / "responses",
                                  "--out", original))
        expected = {"source": "files", "devices": 4, "requested": 20, "parsed": 19,
                    "rows": 48, "observations": 6, "gaps": 1}
        require(all(saved[k] == v for k, v in expected.items()), "Unexpected campus coverage")
        # Pin independently of the seals in the directory; change its name after the writer exits.
        anchor = digest(original / "snapshot.json")
        require(saved["sha256"] == anchor, "Saved digest and snapshot differ")
        moved = work / "second session"
        original.rename(moved)
        pinned = ("replay", moved, "--expected", anchor)
        reopened = json.loads(invoke(2, *pinned))
        require(reopened == {**saved, "directory": str(moved)}, "Reopened result differs")
        if portable is None:
            inspect_worker(moved, valid=True)
        result["lldp_pair"] = check_lldp_pair(invoke, moved, anchor, examples)
        alternate = work / "regenerated.html"
        report = moved / "report.html"
        require(json.loads(invoke(2, *pinned, "--report", alternate)) == reopened
                and alternate.read_bytes() == report.read_bytes(), "Report not reproducible")

        wrong = ("0" if anchor[0] != "0" else "1") + anchor[1:]
        invoke(1, "replay", moved, "--expected", wrong, error=b"snapshot digest mismatch")
        raw = moved / "raw" / "0-arp.bin"
        require(raw.read_bytes() == (campus / "responses" / "core-01" / "arp.txt").read_bytes(),
                "Missing raw ARP witness")
        for target, message in ((raw, b"response digest mismatch"),
                                (report, b"report differs from replay")):
            initial = target.read_bytes()
            try:
                target.write_bytes(bytes([initial[0] ^ 1]) + initial[1:])
                invoke(1, *pinned, error=message)
                if portable is None:
                    inspect_worker(moved, valid=False)
            finally:
                target.write_bytes(initial)
        require(json.loads(invoke(2, *pinned)) == reopened, "Restore did not recover the same run")
        if portable is None:
            inspect_worker(moved, valid=True)
        return {**result, "snapshot_sha256": anchor, "report_sha256": digest(report),
                "coverage": expected, "rejected": ["wrong anchor", "altered ARP", "altered report"]}


class ReleaseReopenTests(unittest.TestCase):
    def test_source_entrypoint_across_processes(self):
        self.assertEqual(check_release()["mode"], "source")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--portable", type=Path, help="trusted Windows folder containing both EXEs")
    mode.add_argument("--installed", action="store_true", help="test the active non-editable wheel; use python -I")
    selected = parser.parse_args()
    print(json.dumps(check_release(selected.portable, installed=selected.installed), indent=2))
