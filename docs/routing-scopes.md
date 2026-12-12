# Collect IPv4 routes by VRF

A **virtual routing and forwarding instance** (VRF) has a separate routing table. An address alone may identify different destinations in different VRFs. RelayMap keeps each selected response separate, including the command, source bytes, timestamp, parser fields, coverage and digest.

Try the [four-device simulation](../examples/routing/README.md). Choose **Routing tables**, click the BLUE label for `edge`, then trace `198.51.100.55`. Switch to RED to see the other captured next hop.

![The BLUE routing candidate with links to the route and interface evidence](routing.png)

## Select named tables

In **Build inventory**, choose an explicit Cisco IOS, Cisco NX-OS, [Cisco IOS XR](ios-xr.md) or Arista EOS profile. Enter comma-separated names in **Route VRFs**. The editor adds the VRF inventory prerequisite. Review both the initial command and the conditional requests in **Review plan**.

The following is a **RelayMap-local** inventory excerpt. All addresses are examples. The `routes.BLUE` syntax is a local selection. Raw commands and HTTP fields are never accepted here.

```json
{
  "devices": [
    {
      "name": "edge", "host": "192.0.2.1", "platform": "cisco_ios",
      "datasets": ["vrfs", "routes.BLUE", "routes.RED"]
    },
    {
      "name": "blue-gw", "host": "192.0.2.2", "platform": "cisco_nxos",
      "datasets": ["vrfs", "ip_interfaces", "routes.BLUE"],
      "seed": false, "via": ["route_next_hop.BLUE"]
    }
  ]
}
```

Use `relaymap plan INVENTORY` to inspect the exact command text offline. The plan lists conditional keys under `requires_observed_vrf`. For file import, use `DEVICE/vrfs.txt` and `DEVICE/routes.BLUE.txt` under the input directory. Use the matching case. The collector skips reading a named response when the earlier VRF observation is ineligible. Indexed Cisco toolkit capture of this new selector has no verified mapping, so the toolkit adapter rejects it.

### Operation evidence

The named IPv4 operation on IOS, NX-OS and EOS is `show ip route vrf NAME`. The verified XR form is `show route vrf NAME`. Here `NAME` represents one approved identifier. The table links to the source for each family. The preceding VRF-list command and the exact NTC columns differ.

| Explicit profile | Inventory request and name column | Named route reference | Expected scope marker |
| --- | --- | --- | --- |
| `cisco_xr` | [`show vrf all detail`](profiles.md#cisco_xr), `vrf` | [IP Fabric XR matrix](https://matrix.ipfabric.io/8.2.0/family/200121761) | [Single VRF section](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_ip_route/cisco_xr_show_ip_route_vrf.raw) |
| `cisco_ios` | [`show vrf detail`](profiles.md#cisco_ios), `vrf` | [Cisco IOS XE 17.x IP Routing Configuration Guide](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/ip-routing/b-ip-routing.pdf#page=429) and [command reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_pi/command/iri-cr-book/iri-cr-s1.html) | [Routing Table](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_route) |
| `cisco_nxos` | [`show vrf`](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/programmability/cisco-nexus-9000-series-nx-os-programmability-guide-106x.pdf#page=82), `name` | [Cisco Nexus 9000 NX-OS 10.3(x) example](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/103x/configuration/label-switching/cisco-nexus-9000-series-nx-os-label-switching-configuration-guide-103x.pdf#page=141) | [IP Route Table for VRF](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_nxos/show_ip_route) |
| `arista_eos` | [`show vrf`](https://www.arista.com/assets/data/pdf/user-manual/EOS-User-Manual.pdf#page=2104), `vrf` | [Arista EOS IPv4 reference](https://www.arista.com/en/um-eos/eos-ipv4) and [command syntax](https://www.arista.com/assets/data/pdf/user-manual/EOS-User-Manual.pdf#page=2288) | [VRF, or VRF name](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/arista_eos/show_ip_route) |

The [source templates](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates) and [corresponding YAML cases](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests) supply the checked fields. The Nexus inventory name must appear exactly once with `state` equal to `Up`. On IOS, IOS XR and EOS, a single matching name confirms only that it was observed in the inventory. Routing enablement remains uncertain. Unsupported syntax, empty sections and mismatched scope labels produce gaps.

**Local safety limits** — Up to 32 distinct names per list, each 1–32 ASCII letters, digits, underscores or hyphens, starting with a letter or digit. `a`, `al`, `all`, `default`, `global`, `null` and `undefined` are excluded regardless of case. Selection rejects wildcards, operators, separators and case-folded duplicates. The inventory must request `vrfs` before every named route dataset. The regular `routes` selection is unchanged. No named scope is added by default.

## What happens on the wire

1. The collector runs the inventory command through the approved [SSH session](sessions.md) or, on the supported Nexus and EOS profiles, the existing [HTTPS command transport](vendor-api.md).
2. It requires one uniquely matching, case-exact observed name. A missing, rejected or ambiguous prerequisite sends no route request. The command uses only the validated name from the reviewed plan. Discovered strings cannot become commands.
3. It requires one scope heading in the received text, a nonempty valid parse and matching `vrf` on every row. A contradicted response stays in the evidence folder with its digest and supplies no routes. Other independent selections remain eligible.
4. Replay recomputes the dependency from the earlier response, including during recovery. The named response uses its own raw evidence and [paged results](large-tables.md) when needed. The API transports retain their independent request and response hashes.

From 0.24 onward the [SSH and device HTTPS sessions](../tests/test_named_dispatch.py) also read and validate their own VRF inventory before dispatching a named route. An early request, second use or request without an eligible response is rejected. Separate sessions cannot share that result. Older Python callers could bypass this ordering when operating a session directly. The ordinary launcher and CLI already required the earlier observation.

XR accepts only a single matching table. The [XR integrity checks](../tests/test_xr_integrity.py) cover backup markers, multi-section replies, named heading conflicts and continuation rows. These constraints do not establish forwarding reachability.

### Optional route count check

An [optional per-table limit](route-limits.md) adds a summary before a full table. Named summaries are available for IOS and NX-OS. The VRF prerequisite applies to both the count and the full read. XR count limits cover the unqualified table only. Unqualified summary data cannot authorize a named read. A withheld table supplies no next-hop evidence.

## Optional next-hop discovery

A non-seed can opt in to a specific named table using `route_next_hop.BLUE` in its **own** `via` list. The **VRF triggers** field adds these choices in the editor. Review the other enabled evidence sources as well. Multiple sources are alternatives. Deselect the default LLDP and CDP choices if the named table should be the only trigger.

This selection only matches a literal listed target IP in an accepted `routes.BLUE` result. The generic `route_next_hop` rule does not read the new named datasets. Direct and local routes and distinct next-hop VRFs do not activate a named rule. The [discovery trail](discovery.md) records the source, dataset, address column, row and digest. A next-hop address alone does not establish device identity.

## Look up the evidence

```powershell
uv run --locked relaymap routing-demo --out runs/routing
uv run --locked relaymap inspect runs/routing edge routes.BLUE
uv run --locked relaymap discovery runs/routing
uv run --locked relaymap route runs/routing edge 198.51.100.55 --vrf BLUE
uv run --locked relaymap explain runs/routing edge 198.51.100.55 --vrf RED
uv run --locked relaymap fields cisco_ios routes.BLUE
```

A lookup with multiple possible scopes requires a choice. When a regular unlabeled capture coexists with named captures, `@unnamed` is a local lookup label for the rows with an empty VRF value. It is never sent to a device. Two responses covering the same named scope are reported as overlapping. No longest-prefix lookup uses a union of distinct VRFs.

When all candidate interface observations have explicit scope labels, a named trace considers the matching VRF and retains excluded observations separately. Multiple matching owners, unconfirmed scope, explicit VRF transitions and unresolved next hops stop the affected branch. Reusing a VRF name across devices cannot establish tenant equivalence. Routing decisions, ACLs, active FIB state and end-to-end forwarding remain unverified.

## Verification

The focused tests use synthetic SSH and TLS servers on loopback only. With the same pinned NTC checkout and PyYAML as the [parser corpus check](profiles.md#reproduce), the optional test compares ten selected named sections with 105 reference rows. The source files include multi-VRF transcripts. Testing an extracted section cannot establish that any exact live command produces that transcript on a particular release. The empty IOS section is deliberately declined.

```powershell
uv run --locked python -m unittest tests.test_scopes tests.test_scope_wire
uv run --locked python -m tests.verify_route_samples PATH_TO_NTC_CLONE
uv run --no-project --isolated --with playwright python tests/check_routing_browser.py runs/routing
```

The browser test requires Chromium. The demo intentionally returns code 2 for the skipped AMBER selection.
