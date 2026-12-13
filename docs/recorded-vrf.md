# Named Cisco VRFs in a saved archive

This reader is for previously recorded IOS and IOS XE responses. It issues no requests. The earlier evidence and these names belong to a single device log. A recorded scope must never supply a device target, a new inventory name or a live command argument.

## What qualifies

The public [IOS](https://matrix.ipfabric.io/8.2.0/family/200121752) and [IOS XE](https://matrix.ipfabric.io/8.2.0/family/200121755) tables include parameterized requests. [Cisco’s reference](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9200/software/release/17-18/configuration_guide/rtng/b_1718_rtng_9200_cg/configuring_multi_vrf_ce.html) documents per-VRF ARP and routing displays. The [routing reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_pi/command/iri-cr-book/iri-cr-s1.html) distinguishes complete, protocol-specific and destination-specific forms.

Only the three base forms below with an exact independently checked recording suffix qualify. They keep the original command fingerprint and the existing dataset names. `NAME` denotes one literal name already in the recording. No wildcard expansion, alternate request or inferred name is permitted.

| Documented base text | Additional evidence required |
| --- | --- |
| `show ip route vrf NAME` | One exact native routing-table heading. Every [parsed route](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_ip_route.textfsm) must carry the same VRF. |
| `show ip route vrf NAME summary` | One native routing-table name with its numeric identifier. The [summary](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_ip_route_summary.textfsm) must have distinct sources and a final total whose networks and subnets balance independently. |
| `show ip arp vrf NAME` | The [ARP fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_ip_arp.textfsm) contain no VRF label. Every complete row must map to an interface observed exclusively in that VRF. |

All three require exactly one earlier successful [VRF inventory](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_vrf_detail.textfsm) with a matching row digest. The named scope must be unique including case variations, with the exact spelling observed. The [routing name restrictions](routing-scopes.md) still apply. Evidence from another device, a later command or another snapshot cannot supply this prerequisite.

## Read the evidence

**Native heading** means the routing or summary display independently names the same VRF. A route summary uses network and subnet counts. A route can have several next hops. Do not equate the number of parsed route rows with the summary total.

This offline check accepts one complete printed path per prefix. Each prefix, next hop, optional next-hop VRF and displayed tail must agree with the [native columns](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_ip_route.textfsm#L24-L40). A next-hop VRF does not rename its routing table. Subnet groups must reconcile subnet and mask counts. For a single-mask grouping the length applies to child routes, which must share the displayed major network. [Cisco’s routing discussion](https://community.cisco.com/t5/routing-and-sd-wan/describing-sh-ip-route-o-p/td-p/1877542) describes these groupings. Wrapped or repeated paths, unexpected headings and unmatched printed rows withhold the response. A summary requires its total as the last nonblank line.

**Interface membership** describes an inference from the earlier inventory. Cisco’s [ARP field descriptions](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipaddr/command/ipaddr-cr-book/ipaddr-r1.html) distinguish an age in minutes from a local entry marked by a dash. This reader accepts a complete Internet/ARPA row with a reported interface. It checks each source cell. The supported full interface types are Ethernet, GigabitEthernet and BDI. The only permitted short-to-long mappings are [Cisco Genie’s Et, Gi and BD](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/utils/common.py#L52-L88), preserving all digits, slashes and subinterface numbers exactly. Another possible owner, a missing interface or a different VRF withholds the entire table. A complete address record does not prove endpoint attachment.

**Unconfirmed** means the command or response evidence was insufficient. No data rows qualify from a failed selection. An unqualified request remains independent. Do not aggregate two scopes merely because their dataset names match. Use the complete recorded request fingerprint and compare only independently paired devices.

The scope key is a digest of the exact name. It distinguishes names within an input and can still be sensitive. Keep reports private. These checks cannot authenticate an archive, prove a live exchange, or detect every omitted complete row. The [offline test cases](../tests/test_recorded_vrf.py) use simulated values and do not require any appliance.
