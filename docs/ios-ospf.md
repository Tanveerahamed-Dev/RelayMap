# Cisco IOS OSPF neighbors

Use the `cisco_ios` profile for IOS or IOS XE and select `ospf`. Review the plan before connecting. The fixed request is [`show ip ospf neighbor detail`](https://matrix.ipfabric.io/8.2.0/family/200121752). RelayMap uses the same reader for saved responses and new collections. No additional commands run to fill missing fields.

## Which address can trigger discovery?

In the report, open the OSPF peer's source row. Compare `neighbor_id` with `address`. The first identifies the router. The second is the observed address of its interface. These values can differ.

A conditional device must be in the approved inventory and explicitly allow the [`ospf` evidence source](discovery.md). Only an eligible interface address can qualify it through this rule. Seeing a peer in the two-way state does not establish full adjacency or forwarding. The [Cisco field reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_ospf/command/iro-cr-book/m_ospf-s1.pdf#page=38) distinguishes these values. [Cisco's neighbor states guide](https://www.cisco.com/c/en/us/support/docs/ip/open-shortest-path-first-ospf/13685-13.html) explains when a peer can remain in the two-way state.

## What a row preserves

The reader returns the 23 columns of the [pinned NTC template](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_ip_ospf_neighbor_detail.textfsm). It checks the source lines, order and values of each complete neighbor block against the template results. Fields the template cannot capture in the separate packet display are populated only when the corresponding native cells are empty. The original response bytes remain available for inspection.

| Source layout | Value in the existing `options` column |
| --- | --- |
| [Classic single option](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_ospf_neighbor_detail/cisco_ios_show_ip_ospf_neighbor_detail.raw) | The single mask, as in the [reference rows](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_ospf_neighbor_detail/cisco_ios_show_ip_ospf_neighbor_detail.yml). |
| [FULL with separate packet options](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpOspfNeighborDetail2/cli/equal/golden_output2_output.txt#L2-L38) | The Hello line followed by the database description (DBD) line, without indentation, separated by a newline. Even [identical masks](https://github.com/Netests/netests/blob/1a48bda461761c4ec854d6fa0c38629049009a4a/tests/features/src/outputs/ospf/ios/ssh/show_ip_ospf_neighbors.txt#L1-L12) retain their distinct labels. |
| [2WAY with a Hello line](https://github.com/dmarchak/Agentic_NMAS/blob/f6b8acc05c941a80596b9358a9200b90d3029788/tests/fixtures/operational/s3__show_ip_ospf_neighbor_detail.txt#L1-L24) | The Hello line alone. RelayMap does not create a missing DBD value. |

These cell conventions belong to RelayMap. [Cisco's Genie parser](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_ospf.py#L4128-L4144) distinguishes the two packet roles. Its [neighbor examples](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpOspfNeighborDetail2/cli/equal/golden_output3_output.txt#L14-L51) and an [independent IOSv recording](https://github.com/radek-cerny-soukr/netops/blob/2256bfc364efd32a8e99df1ed6422cb18dcf36a0/components/netops-helper/tests/fixtures/real/cisco_ios/iosv_15.9.3M12_router_routing/ospf_neighbor_detail.out#L4-L51) show additional queue positions, compact durations and spacing variants. [RFC 2328](https://www.rfc-editor.org/rfc/rfc2328.html) defines the area and router priority widths.

## When results stay unavailable

The supported states are `FULL` and `2WAY` in the layouts above. Every neighbor needs an address, area, interface, priority, state, router pair, recognized option display, timers, queue, packet references and both retransmission scan lines. If any neighbor fails the checks, the entire response stays unavailable for discovery. Original terminal output can be incomplete even at a clean row boundary. The reader cannot detect a wholly absent neighbor without independent evidence.

The current reader withholds additional context it cannot represent in the selected columns. Examples include [interface IDs and segment routing labels](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpOspfNeighborDetail2/cli/equal/golden_output1_output.txt#L3-L16), unsupported packet options and extra diagnostic lines. A reference to an excerpt describes those lines only. It does not qualify a complete file containing other layouts.

If strict replay reports a changed parser outcome or discovery round, preserve the earlier folder and digest. Check that recording using its original version. To review updated results, import the original replies into a new folder and compare the peer addresses and source rows. The [offline tests](../tests/test_ios_ospf.py) exercise complete, damaged and unsupported examples.
