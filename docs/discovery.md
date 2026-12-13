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
| `bgp`, `ospf`, `eigrp` | The captured peer address. A router ID and a neighbor IP are different concepts. A peer can be observed while its protocol session is down. The ordinary keys ignore the new scoped XR peer tables. |
| `bgp.NAME`, `ospf.NAME` | [Cisco IOS XR](ios-xr.md) only. Require one exact matching VRF inventory record. Match the peer in the named VRF, plus a numeric prefix count for BGP or a full OSPF indication. |
| `route_next_hop` | An explicit next-hop address in a regular route table. Connected, local and marked XR backup rows are excluded. This generic choice excludes the separate `routes.NAME` datasets. |
| `route_next_hop.NAME` | An explicit next-hop IP from an accepted [named table](routing-scopes.md). The target must opt in to this exact scope. Connected, local, marked XR backups and known cross-VRF next hops are excluded. |
| `arp`, `ipv6_neighbors` | An exact observed IP with an individually addressed, nonzero MAC. An incomplete ARP entry or multicast adjacency cannot trigger a connection. |
| `routeros_neighbor` | One distinct eligible address on a [RouterOS](routeros.md) neighbor row. Its device name must not contradict the target. A generic neighbor row cannot satisfy a request for LLDP or CDP. |

Addresses from these sources are required to be literal IPs. The decision ignores self-references, link-local addresses, loopback, multicast, unspecified values and untrusted names. Address matching is limited to the supplied inventory. It does not establish identity or global routing-instance equivalence. Do not use the same management IP across tenants in one run. A switch's operational table must contain the relevant data. The collector does not add extra source commands to the plan.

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

## Reproduce offline

```powershell
relaymap plan examples/lab/discovery.csv
relaymap import examples/lab/discovery.csv examples/lab/before --out runs/trail
relaymap discovery runs/trail
```

The [example inventory](../examples/lab/discovery.csv) selects route, BGP or OSPF evidence for the border device and ARP for one floor switch. Both are explicitly listed already. The other non-seeds use their default LLDP/CDP selection. The source rows are in the [attributed campus simulation](../examples/lab/SOURCES.md).

The device inspector's **Session** tab links to supporting rows for each non-seed. Every entry includes the responding device, dataset, response digest, one-based row and discovery round. The first eight qualifying records from the earliest eligible round are retained along with their total. The route and peer observations remain available in full tables. The report makes no claim about which thread happened to finish first.

This behavior is an independent implementation informed by [IP Fabric's published discovery description](https://docs.ipfabric.io/latest/overview/How_Discovery_Works/CLI_discovery/). Its allowlist and per-device opt-ins are RelayMap design decisions. No model of proprietary vendor filtering or exact scheduling is assumed.
