# Collect and inspect Cisco IOS XR

Use the explicit `cisco_xr` profile for a reviewed SSH plan or a folder of saved responses. The default selection still consists of version, hardware inventory, interfaces, LLDP, CDP and VRF inventory. Fifteen additional requests are opt-in. Use the [XR command catalog](profiles.md#cisco_xr) for the exact literals, references and template index rows. The [full evidence table](#evidence-by-selection) distinguishes documented syntax from the sample layouts used here.

**Qualification** — The examples use public transcripts, synthetic variations and loopback SSH. There was no connection to a physical router or licensed IP Fabric runtime. Hardware support, release compatibility, on-box authorization, paging behavior, neighbor identity and forwarding remain unverified.

## Open the example

In Windows choose **Routing demo**, check **Explore IOS XR routing and scoped discovery**, then select **Run IOS XR demo**. Open **IOS XR → Discovery** and select `held-01`. Or run these RelayMap commands from a source checkout.

```powershell
$run = uv run --locked relaymap xr demo --out runs/xr | ConvertFrom-Json
uv run --locked relaymap xr evidence runs/xr --expected $run.sha256 --table encounters
uv run --locked relaymap discovery runs/xr
Invoke-Item -LiteralPath .\runs\xr\report.html
```

The [five-device simulation](../examples/xr/README.md) has 15 accepted selections of 17, with 37 parsed records. The return code is 2 because the example deliberately includes a withheld device and missing VRF. No remote sessions are opened.

![IOS XR discovery report showing a backup next hop, a different OSPF scope and a BGP row without a numeric count](ios-xr.png)

One address can appear in several records with different meanings. Here the address of `held-01` appears in three places.

| Observation | Decision |
| --- | --- |
| Route in red | The next hop has the printed fast reroute backup mark. It cannot activate a conditional device. |
| OSPF neighbor in green | The device accepts OSPF evidence from red only. |
| BGP peer in red | The final cell contains a text state. The scoped trigger requires a numeric prefix count. |

Three other entries did qualify. Open each source row and check the VRF inventory reference. Only the earliest bounded set of trigger records is retained. A matching address without a recorded trigger is insufficient to claim which observation caused a later session.

## Compare the same destination

Open **Routes**, keep `metro-01` selected and enter `203.0.113.77`. Choose **Compare**, then **Trace this VRF**.

![IOS XR scoped lookup with independent red and blue next hops and the skipped gold table](xr-routes.png)

| Selection | Evidence |
| --- | --- |
| No VRF selected | Several tables were selected. The CLI requires a choice. |
| `red` | The ordinary next hop is `192.0.2.2`. Row 2 is a marked backup. Row 3 is the ordinary path. |
| `blue` | The next hop is `192.0.2.12`. The same prefix has a different owner here. |
| `gold` | The VRF was absent from the observed inventory. The collector withheld the request. |

```powershell
uv run --locked relaymap route runs/xr metro-01 203.0.113.77
uv run --locked relaymap route runs/xr metro-01 203.0.113.77 --vrf red
uv run --locked relaymap explain runs/xr metro-01 203.0.113.77 --vrf blue
uv run --locked relaymap inspect runs/xr metro-01 routes.red --offset 1 --limit 1
uv run --locked relaymap xr evidence runs/xr --table neighbors
```

The unqualified lookup returns 2. Red lookup and blue trace return 0 for these simulation records. The evidence command retains the capture's partial status. The operator can inspect the matching row regardless of the lookup's conclusion.

## Plan a collection

1. Use **Build inventory** to list approved devices. Choose `cisco_xr` and select only the required datasets. Under **Route VRFs** enter names such as `red, blue`. The editor includes the VRF inventory before the requests. Read the [scope guide](routing-scopes.md) for spelling, character and count limits.
2. For an optional non-seed, clear **Start with this device**. The **VRF triggers** entry accepts comma-separated route names or the local forms `ospf.red` and `bgp.red`. A bare name such as `blue` selects the `route_next_hop.blue` rule. Deselect other sources if these should be the only triggers.
3. Keep inventories, verified known-host pins and raw responses outside any public repository. Preview the [session credentials and exact command list](operator.md). Review target device versions with the network owner before any live run.

The following example commands run on local files.

```powershell
uv run --locked relaymap plan examples/xr/inventory.json
$copy = uv run --locked relaymap import examples/xr/inventory.json examples/xr/responses --out runs/xr-import | ConvertFrom-Json
uv run --locked relaymap replay runs/xr-import --expected $copy.sha256
```

RelayMap-local dataset names, selectors, `backup_rows`, evidence coordinates and statuses describe this collector's records. They are never added as fields to a vendor command or API. An explicit [identification branch](profile-branches.md) can choose fixed tables after a matching version response. Named VRF requests require the explicit XR profile.

### What earns a trigger

- Only a previously listed non-seed with the exact observed IP and a matching permitted source can enter a later round. The source poll must produce an accepted table. An advertised name never introduces a command or target.
- The new scoped OSPF and BGP rules require one case-exact VRF from the same device's parsed `vrfs` table. Case-only disagreements and duplicates block the trigger. Generic BGP and OSPF selectors ignore these multi-VRF records.
- Scoped OSPF uses the reported neighbor address. It requires a full adjacency indication. The interface cross-check in **Peers** also requires an exact VRF, process ID and interface name. A short interface spelling is never expanded to create a match. The interface check informs review and does not independently authorize discovery.
- Scoped BGP requires an observed numeric prefix count, including zero. Text remains a state. No state is fabricated from a count. Each peer carries both its VRF record number and its one-based list position. An empty group has no peer evidence.
- ARP address matching uses observed dynamic ARPA records with a usable unicast MAC. Local interface, incomplete, all-zero and multicast records stay out of device triggers and endpoint assignments. The ARP format supplies no VRF column. No routing instance is inferred from an interface label.
- A named route request depends on a matching inventory entry. The lower-level SSH transport independently enforces the prerequisite and one use per selected table. The same guard applies to the existing IOS, NX-OS and EOS selections and to NX-API and eAPI where supported. These are local guardrails against out-of-order callers.

### Routing evidence and limitations

The [IP Fabric matrix](https://matrix.ipfabric.io/8.2.0/family/200121761) lists the unqualified and VRF route spellings. The [NTC example with named sections](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_ip_route/cisco_xr_show_ip_route_vrf.raw) provides the scope heading, continuation format and `(!)` legend. The [expected YAML](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_ip_route/cisco_xr_show_ip_route_vrf.yml) has no separate backup flag. RelayMap checks each physical row and preserves marked positions alongside the original parsed columns. Replay reconstructs them from the stored bytes. History and change comparisons detect a changed assignment even if the parsed rows are unchanged.

The longest prefix is chosen within one table before excluding the backups at that prefix. If only marked rows remain, the result is unknown. The collector never substitutes a less specific default route. A cross-VRF next-hop annotation in this XR layout is held out because it can occupy the parser's interface column. A multi-VRF response cannot satisfy a single named request. A single-prefix detailed response cannot establish a complete routing table.

## Evidence by selection

The [command catalog](profiles.md#cisco_xr) ties the exact strings to Cisco's published option grammar or an exact IP Fabric matrix entry. The XR index and paired response fixtures are pinned to NTC Templates 9.1.0. Field names come from the selected templates. RelayMap exposes their keys in lowercase. The accepted-row counts below describe fixture results. They make no statement about how many rows a real device would return.

| Selection and command reference | NTC 9.1.0 index | Field and sample sources | Whole-file checks |
| --- | --- | --- | --- |
| [`arp`](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/ip-addresses/b-ip-addresses-cr-ncs5500/b-ncs5500-ip-addresses-cli-reference_chapter_010.html) | [Full index expansion](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L595) | [Fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_xr_show_arp.textfsm) · [Fixtures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_arp) | 2 accepted · 39 rows |
| [`routes`](https://matrix.ipfabric.io/8.2.0/family/200121761) | [Optional grammar](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L592) | [Fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_xr_show_ip_route.textfsm) · [Fixtures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_ip_route) | 2 accepted · 41 rows · 3 refused |
| [`ipv4_details`](https://matrix.ipfabric.io/8.2.0/family/200121761) | [Optional grammar](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L577) | [Fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_xr_show_ipv4_interface.textfsm) · [Fixtures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_ipv4_interface) | 7 accepted · 60 rows |
| [`ip_interfaces`](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/ip-addresses/b-ip-addresses-cr-8k/network-stack-commands.pdf#page=94) | [Optional grammar](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L547) | [Fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_xr_show_ipv4_vrf_all_interface_brief.textfsm) · [Fixtures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_ipv4_vrf_all_interface_brief) | 1 accepted · 17 rows |
| [`interface_descriptions`](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xr-software/215365-quick-reference-guide-to-collect-tac-req.pdf#page=3) | [Optional grammar](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L558) | [Fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_xr_show_interfaces_description.textfsm) · [Fixtures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_interfaces_description) | 1 accepted · 19 rows |
| [`ospf`](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/routing/b-ncs5500-routing-cli-reference/b-ncs5500-routing-cli-reference_chapter_010.html) | [Full index expansion](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L584) | [Fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_xr_show_ospf_neighbor.textfsm) · [Fixtures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_ospf_neighbor) | 1 accepted · 4 rows |
| [`ospf_vrf_neighbors`](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/routing/b-ncs5500-routing-cli-reference/b-ncs5500-routing-cli-reference_chapter_010.html) | [Optional grammar](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L561) | [Fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_xr_show_ospf_vrf_all_neighbor.textfsm) · [Fixtures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_ospf_vrf_all_neighbor) | 1 accepted · 6 rows |
| [`ospf_vrf_interfaces`](https://www.cisco.com/c/en/us/td/docs/ios_xr_sw/iosxr_r3-7/routing/command/reference/rr37ospf.html) | [Optional grammar](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L548) | [Fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_xr_show_ospf_vrf_all_interface_brief.textfsm) · [Fixtures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_ospf_vrf_all_interface_brief) | 1 accepted · 6 rows |
| [`bgp_vrf_summary`](https://www.cisco.com/c/en/us/td/docs/ios_xr_sw/iosxr_r3-7/routing/command/reference/rr37bgp.html) | [Full index expansion](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L544) | [Fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_xr_show_bgp_vrf_all_ipv4_unicast_summary.textfsm) · [Fixtures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_bgp_vrf_all_ipv4_unicast_summary) | 2 accepted · 11 rows |
| [`isis`](https://www.cisco.com/c/en/us/td/docs/routers/xr12000/software/xr12k_r4-3/routing/command/reference/b_routing_cr43xxr12k/b_routing_cr43xxr12k_chapter_0100.html) | [Full index expansion](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L579) | [Fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_xr_show_isis_neighbors.textfsm) · [Fixtures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_isis_neighbors) | 1 accepted · 4 rows |
| [`ldp`](https://www.cisco.com/c/en/us/td/docs/routers/xr12000/software/xr12k_r5-1/mpls/command/reference/b_mpls_cr51xxr12k.pdf#page=127) | [Full index expansion](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L556) | [Fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_xr_show_mpls_ldp_neighbor_brief.textfsm) · [Fixtures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_mpls_ldp_neighbor_brief) | 1 accepted · 3 rows |
| [`pim`](https://matrix.ipfabric.io/8.2.0/family/200121761) | [Full index expansion](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L589) | [Fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_xr_show_pim_neighbor.textfsm) · [Fixtures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_pim_neighbor) | 1 accepted · 3 rows |
| [`hsrp`](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5000/ip-addresses/b-ip-addresses-cr-ncs5000/hsrp-commands.pdf#page=41) | [Full index expansion](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L594) | [Fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_xr_show_hsrp.textfsm) · [Fixtures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_hsrp) | 2 accepted · 11 rows |
| [`lldp_summary`](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/Interfaces/b-interfaces-hardware-component-cr-8000/m-ethernet-interface-commands.pdf#page=55) | [Full index expansion](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L580) | [Fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_xr_show_lldp_neighbors.textfsm) · [Fixtures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_lldp_neighbors) | 1 accepted · 2 rows |
| [`redundancy`](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs6000/hardware-install/b-ncs6000-migration-guide/b-ncs6000-migration-guide_appendix_0101.pdf#page=2) | [Full index expansion](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L569) | [Fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_xr_show_redundancy_summary.textfsm) · [Fixtures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_redundancy_summary) | 1 accepted · 2 rows |

For the all-VRF IPv4 interface summary, the [IP Fabric XR matrix](https://matrix.ipfabric.io/8.2.0/family/200121761) lists the inventory form. The [Cisco interface grammar](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/ip-addresses/b-ip-addresses-cr-8k/network-stack-commands.pdf#page=94) allows the brief display and the [index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L547) selects its dedicated parser. The matrix's OSPF and HSRP detail displays differ from these selections. The ARP request here also differs from the matrix's adjacency task. No equivalence between those operations is assumed.

A second static audit found five exact command literals in Cisco's Genie source. See [interface inventory](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxr/show_interface.py#L1242), [descriptions](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxr/show_interface.py#L3005), [OSPF](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxr/show_ospf.py#L5816), [IS-IS](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxr/show_isis.py#L330) and [LDP](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxr/show_mpls.py#L1377). The BFD and RSVP forms considered during review were held out because the exact spellings in different evidence sources differed. RelayMap does not try an alternative.

**Release boundaries** — The specific references span different router families and releases. A template name, accepted transcript or documented syntax cannot establish a correct command on every release. A role or privilege failure is a collection gap. This release makes no SSH terminal setup change for XR.

## Recheck

The [source verifier](../tests/verify_xr_sources.py) reads the pinned index, template files, raw responses, YAML rows and optional Genie source without executing Cisco code. With PyYAML available, run it from an environment containing RelayMap and a local NTC checkout with the [pinned commit](https://github.com/networktocode/ntc-templates/commit/e60dae39a28d148253e751176bd3ff15e35bfd56). The optional `--genie` argument points to a local Git repository containing [Cisco revision 909afaccc1](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f).

```powershell
python -m tests.verify_xr_sources PATH_TO_NTC_CLONE --genie PATH_TO_GENIE_CLONE
uv run --locked python -m unittest tests.test_xr tests.test_xr_integrity tests.test_xr_sessions tests.test_named_dispatch
```

The [admission tests](../tests/test_named_dispatch.py) exercise all four profiles over loopback SSH and both supported device HTTPS transports. The [XR session tests](../tests/test_xr_sessions.py) use the prompt format shown in [Cisco's ARP example](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/ip-addresses/b-ip-addresses-cr-ncs5500/b-ncs5500-ip-addresses-cli-reference_chapter_010.html). [Integrity tests](../tests/test_xr_integrity.py) check a damaged journal, an interrupted run, retained tables, role changes and forced paging. The [browser workflow](../tests/check_xr_browser.py) follows an observation to the original bytes and checks route, endpoint, change and discovery behavior.

The HTML preview limits each XR summary table to 12,000 entries and identifies any limited view. The destination comparison uses the underlying route index. For the complete projection use `xr evidence`. As with other snapshots, keep raw replies, HTML and exported tables private.
