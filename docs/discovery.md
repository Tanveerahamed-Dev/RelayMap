# Why a device became eligible

The inventory is the outer boundary. Only literal addresses from this list can be contacted. There is no subnet scan, ping sweep, credential rotation, DNS lookup of advertised names, or automatic enrollment of new neighbors.

- A seed is eligible in round one.
- A [reviewed history seed](history-seeds.md) can start in round one without changing the inventory. Only explicitly selected devices qualify. An identity mismatch stops follow-ups.
- By default a non-seed waits for an exact LLDP or CDP management IP from a previously collected device.
- A non-seed can select its evidence sources explicitly using the local field `via`. The named sources **replace** the defaults. Include `lldp` and `cdp` in the list if they should still apply.
- A device is considered only once per run. A matching row must be accepted by its parser. A failed or missing table cannot supply candidates. Recognition of an address is independent of its reachability, vendor or actual session status.

Select **Build inventory** in the desktop launcher. Clear **Start with this device** to make that target conditional. Choose **Evidence sources** for each non-seed. Confirm the selection in **Review plan** before live use.

In current direct-device reports, open **Discovery rounds**. Select a round or review the devices without a round. Open a device to follow a qualifying observation, a contradictory name and address or an earlier identity record. The first eight qualifying rows and the first eight conflicting rows can be inspected independently. A contradiction cannot trigger a session. A separate, non-conflicting observation can still qualify.

## Sources

| Local key | Evidence before a listed target can enter the next round |
| --- | --- |
| `lldp`, `cdp` | An observed management IP. If a reported name identifies a different inventory address, the conflicting observation cannot trigger this target. |
| `bgp`, `ospf`, `eigrp` | The captured peer address. A router ID and a neighbor IP are different concepts. See [Cisco IOS OSPF evidence](ios-ospf.md). A peer can be observed while its protocol session is down. The ordinary keys ignore the new scoped XR peer tables. |
| `bgp.NAME`, `ospf.NAME` | [Cisco IOS XR](ios-xr.md) only. Require one exact matching VRF inventory record. Match the peer in the named VRF, plus a numeric prefix count for BGP or a full OSPF indication. |
| `route_next_hop` | An explicit next-hop address in a regular route table. Connected, local and marked XR backup rows are excluded. This generic choice excludes the separate `routes.NAME` datasets. |
| `route_next_hop.NAME` | An explicit next-hop IP from an accepted [named table](routing-scopes.md). The target must opt in to this exact scope. Connected, local, marked XR backups and known cross-VRF next hops are excluded. |
| `arp`, `ipv6_neighbors` | An exact observed IP with an individually addressed, nonzero MAC. An incomplete ARP entry or multicast adjacency cannot trigger a connection. |
| `routeros_neighbor` | One distinct eligible address on a [RouterOS](routeros.md) neighbor row. Its device name must not contradict the target. A generic neighbor row cannot satisfy a request for LLDP or CDP. |

Addresses from these sources are required to be literal IPs. The decision ignores self-references, link-local addresses, loopback, multicast, unspecified values and untrusted names. Address matching is limited to the supplied inventory. It does not establish identity or global routing-instance equivalence. Do not use the same management IP across tenants in one run. A switch's operational table must contain the relevant data. The collector does not add extra source commands to the plan.

## Cisco ASA BGP rows without an outgoing interface

An ASA route can show a BGP prefix, mask, distance, metric, next hop and elapsed time without a port. [Cisco's ASA BGP Routes example](https://www.cisco.com/c/en/us/support/docs/security/asa-5500-x-series-next-generation-firewalls/118050-config-bgp-00.html) documents three such rows. The [pinned ASA template](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_asa_show_route.textfsm#L18-L25) permits this last field to be absent. The comparison checks that each portless row is present in the original display on a single line, with a literal next hop and a complete clock. The source bytes are preserved.

The next hop stays visible in the route table. RelayMap cannot identify the outgoing port from this row and does not let it qualify a conditional collection target. An unrelated observation can still qualify the same device. A capture that ends exactly at a valid clock is indistinguishable from that documented rendering. Check independent capture evidence before concluding whether the display was complete. Older recordings that classified this layout as incomplete may fail strict replay in this version. Keep the original folder.

## PAN-OS interface routes

The PAN-OS virtual-router table can put the firewall's own interface address in the next-hop column. Before planning another connection, RelayMap checks the flags on each route. The native address and port remain visible in the stored row.

| Route flags | Interpretation | Discovery and route trace |
| --- | --- | --- |
| `A C` | Connected network | This row cannot qualify a target. The trace ends at the connected network. |
| `A H` | Local interface host | This row cannot qualify a target. The trace ends at the local host. |
| `A S` | Active static route | A literal next hop can qualify a listed target that allows `route_next_hop`. A trace still needs evidence of the next-hop interface owner. |

The [PAN-OS route flag definitions](https://docs.paloaltonetworks.com/ngfw/help/12-1/network/network-virtual-routers/more-runtime-stats-for-a-virtual-router/routing-tab) and the [vendor's five-row virtual-router example](https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000PNOTCA4) document these cases. They do not establish forwarding or reachability. A different observation can still qualify the same address.

The [pinned template](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/paloalto_panos_show_routing_route.textfsm) expects spaces for blank trailing fields. The parser can restore trailing whitespace for these three layouts when the heading and populated columns align with the example and the reported total matches. RelayMap checks the displayed values against each parsed row in order and retains the original bytes. The [public transcript](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/paloalto_panos/show_routing_route/paloalto_panos_show_routing_route.raw) declares 98 routes and supplies 28. It still fails the count check. A transcript without a total cannot establish completeness.

**Replaying older evidence.** A saved report, paged route index, parser outcome or earlier discovery round may disagree with the corrected interpretation. Strict verification stops on that difference. Keep the original folder and digest. Check the original evidence with the matching collector version and import the original responses into a separate folder to review the new decisions.

## Cisco IOS and IOS XE CDP addresses

Open **Neighbors → Inspect** and compare **Management IPv4** with **mgmt_address (entry)**. Cisco documents the entry list as the neighbor’s network addresses in [Table 3-23](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst4500/XE3-10-0E/command/reference/xe-310-cmd/show1.html). The [NTC IOS parser](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_cdp_neighbors_detail.textfsm#L9-L24) obtains its `mgmt_address` column from that entry list. Rows two and three of [this public sample](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_cdp_neighbors_detail/cisco_ios_show_cdp_neighbors_detail.raw#L23-L56) contain entry IPs and empty management sections.

RelayMap preserves the parser columns. It separately reads the explicit management section and checks the neighbor ID and port pair against the corresponding row. The [Cisco Genie parser](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_cdp.py#L308-L319) also distinguishes these headings. RelayMap’s local `cdp_context` entries record the state, IPv4 observation and one-based line references. Review the saved response and its SHA-256 when these values differ.

| Observation in this IOS CDP row | Effect on eligible collection |
| --- | --- |
| One explicit management IPv4 address in a recognized layout | Only that address can qualify a listed target, even when the entry IP differs. The normal address and name checks still apply. |
| Entry IP alone or empty management section | The neighbor stays visible. Its entry address cannot trigger collection. A unique exact name can still explain a topology match. |
| Multiple addresses, IPv6 management, conflicting record boundaries or an unsupported management layout | The row supplies no management candidate. A separately verified observation can still qualify a target. |

Earlier IOS CDP recordings can replay only when their original address decisions agree with independently reconstructed evidence on every accepted row. A mismatch stops replay. Preserve the original files and import a copy with the corrected reader into a new destination. Recheck any conditional devices that are now missing.

### Verify the distinction offline

The [independent check](../tests/verify_ios_cdp_sources.py) reads static [NTC examples](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_cdp_neighbors_detail) and [Genie examples](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowCdpNeighborsDetail/cli/equal) from the linked revisions. It checks 24 Git blobs and reads expected dictionaries as literals without importing the upstream test modules. Supply the original bytes with line endings preserved. Run in a RelayMap source checkout with PyYAML available.

```powershell
uv run --locked --with PyYAML==6.0.3 python -m tests.verify_ios_cdp_sources --ntc ..\ntc-templates\tests\cisco_ios\show_cdp_neighbors_detail --genie ..\genieparser\src\genie\libs\parser\iosxe\tests\ShowCdpNeighborsDetail\cli\equal
```

Both NTC files and nine of the ten unparameterized Genie files parsed. Among 21 accepted rows, 19 had a native entry IPv4 value and 11 had explicit management IPv4 evidence. In the offline inventory trial the eight entry-only observations were withheld. The [five-neighbor example](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowCdpNeighborsDetail/cli/equal/device_output_11_output.txt) was rejected as ambiguous. These checks use public fixtures. Physical-device behavior remains unverified.

### IOS XR and AireOS

These CDP rows remain visible in the native table. They cannot supply a management IP for discovery or topology matching. The [IOS XR reference](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/sysman/b-system-management-cr-ncs5500/b-system-management-cr-ncs5500_chapter_0100.html) describes the entry addresses as network addresses. For AireOS, the [public family matrix](https://matrix.ipfabric.io/8.2.0/family/200121767) confirms the command spelling. A separate management address layout remains unverified on both profiles.

The [IOS XR template](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_xr_show_cdp_neighbors_detail.textfsm#L10-L21) and the [AireOS template](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_wlc_ssh_show_cdp_neighbors_detail.textfsm#L9-L20) both read `mgmt_address` from the entry section. The [IOS XR sample](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_xr/show_cdp_neighbors_detail/cisco_xr_show_cdp_neighbors_detail.raw), [AireOS sample](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_wlc_ssh/show_cdp_neighbors_detail/cisco_wlc_ssh_show_cdp_neighbors_detail.raw) and [two independent XR examples](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxr/tests/ShowCdpNeighborsDetail/cli/equal) contain 29 entry observations and no explicit management address. RelayMap retained all 29 rows and withheld all 29 management matches. NX-OS, LLDP, access-point neighbor reports and other profiles keep their existing readers.

Older XR and AireOS reports can retain an unresolved entry address as historical text when the address is outside the inventory and its exclusions. It cannot authorize fresh work. Old reports that relied on entry addresses for a match or scheduling decision may fail replay.

To include these four fixtures in the offline check, add the following arguments to the preceding command. Use the same pinned repositories.

```text
--ntc-xr ..\ntc-templates\tests\cisco_xr\show_cdp_neighbors_detail --ntc-wlc ..\ntc-templates\tests\cisco_wlc_ssh\show_cdp_neighbors_detail --genie-xr ..\genieparser\src\genie\libs\parser\iosxr\tests\ShowCdpNeighborsDetail\cli\equal
```

## Reproduce offline

```powershell
relaymap plan examples/lab/discovery.csv
relaymap import examples/lab/discovery.csv examples/lab/before --out runs/trail
relaymap discovery runs/trail
```

The [example inventory](../examples/lab/discovery.csv) selects route, BGP or OSPF evidence for the border device and ARP for one floor switch. Both are explicitly listed already. The other non-seeds use their default LLDP/CDP selection. The source rows are in the [attributed campus simulation](../examples/lab/SOURCES.md).

The device inspector's **Session** tab links to supporting rows for each non-seed. Every entry includes the responding device, dataset, response digest, one-based row and discovery round. The first eight qualifying records from the earliest eligible round are retained along with their total. The route and peer observations remain available in full tables. The report makes no claim about which thread happened to finish first.

This behavior is an independent implementation informed by [IP Fabric's published discovery description](https://docs.ipfabric.io/latest/overview/How_Discovery_Works/CLI_discovery/). Its allowlist and per-device opt-ins are RelayMap design decisions. No model of proprietary vendor filtering or exact scheduling is assumed.
