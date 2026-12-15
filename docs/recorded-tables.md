# Saved IOS route maps and standby groups

Use these readers in a saved archive review. Neither selection adds a live operation. A reply must already belong to the device and its task, pass delivery and framing checks, and match one complete approved spelling for IOS or IOS XE. No abbreviation, case folding, whitespace adjustment or general filter removal selects these readers. The existing brief standby reader has a different scope.

| RelayMap selection | Published request | [IOS rows](https://matrix.ipfabric.io/8.2.0/family/200121752) | [IOS XE rows](https://matrix.ipfabric.io/8.2.0/family/200121755) |
| --- | --- | --- | --- |
| `route_map` | `show route-map` | 150, 183 | 163, 200 |
| `standby_detail` | `show standby` | 62 | 64 |

A second full-request fingerprint for each selection covers an observed filtered recording. An exact base match and a filtered recording can produce different replies. The request digest identifies the saved spelling. The base command does not establish that a filtered result is complete.

## Read a policy section

The five [NTC fields](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_route-map.textfsm) preserve the original name, action, sequence and the ordered match and set lists. Consecutive cells in a list are separated by line breaks. Each displayed section requires a unique name and sequence pair, distinct match and set headings, supported clauses and a final pair of printed counters. A single unsupported or partial section withholds the entire reply.

The [Cisco field reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_pi/command/Cisco_IOS_IP_Routing_Protocol-Independent_Command_Reference/IP_Routing_Protocol-Independent_Commands_S_through_T.pdf#page=132) distinguishes match conditions, actions, continuation and activity counters. The row annotations preserve the displayed packet and byte counts. `continue_undefined` is a local observation for an exact saved marker immediately after an empty match heading and before the set heading. The marker is removed from the text given to NTC so it cannot become a condition. Its printed target is undefined. No numeric continuation or policy decision is inferred. Other continuation layouts are withheld.

The supported [peer-address action](https://www.cisco.com/c/en/us/td/docs/ios/iproute_bgp/command/reference/irg_book/irg_bgp4.pdf#page=62) stays symbolic. Literal IPv4 next hops and interface names remain display values. A policy entry and its counters cannot establish which rule applied to a particular packet, whether the next hop resolved, or whether forwarding succeeded.

## Read a standby section

The output uses the [NTC standby column names](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_standby.textfsm) with the authentication column omitted. The 25 remaining cells are text. An absent version or priority stays blank. Multiple secondary addresses preserve their original order. An exact method-only marker is discarded before template processing. Any other authentication form withholds the entire display. The original source files and selected table exports remain private.

Only complete supported Active, Standby or Listen sections qualify. The reader checks the [displayed state, local role and peer data](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipapp_fhrp/command/fhp-cr-book.pdf#page=57) against one another. Repeated interface and group identities, inconsistent roles, malformed addresses, unknown layouts and duplicate tracking sections are withheld. A display alone cannot establish reachability or failover.

The supported full interface names start with Vlan, Ethernet, GigabitEthernet or BDI. These are local coverage bounds. The reader rejects padded group numbers, aliases, a peer using the virtual IP and a non-unicast or all-zero MAC. Only the local MAC explicitly marked as the default must encode the group in the [version 1](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipapp_fhrp/command/fhp-cr-book/fhp-s2.pdf#page=16) or [version 2 and IPv6](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipapp_fhrp/configuration/xe-16/fhp-xe-16-book/fhp-hsrp.html) range. The active MAC is observed independently. Numeric runs within a standby line are limited to 20 digits.

Two corrections use physical source lines beyond the template result.

* The pinned [example](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_standby/cisco_ios_show_standby3.raw) reports 14 and 11 state changes in its second and third sections. The [published expectations](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_standby/cisco_ios_show_standby3.yml) contain 4 and 1. The template's greedy prefix can consume the leading digits. RelayMap restores the complete anchored count only when the template returned that count's final digit. Other discrepancies withhold the display.
* For the supported v2 link-local layout, `virtual_ip` and the peer cells can contain IPv6. [Cisco's HSRP example](https://www.cisco.com/c/en/us/support/docs/ip/hot-standby-router-protocol-hsrp/113216-ipv6-hsrp-00.html) and [Cisco's documented dual-family display](https://www.cisco.com/c/en/us/td/docs/routers/sdwan/17-x/systems-interfaces/systems-interfaces-guide-17-x/hot-standby-router-protocol.pdf#page=7) describe IPv6 sections. The [Genie reference](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_standby.py#L425-L431) independently records the configuration marker in a related all-groups display. This is a local extension to the IPv4-only template. The reader verifies the explicit version, link-local addresses, configured automatic marker and IPv6 MAC line. It excludes the IPv6-only lines from NTC, checks that the corresponding native cells remain blank, then adds the verified cells from those lines. Global IPv6 addresses, inferred zones and unverified variants are outside this reader.

## Reproduce the public checks

Run `python -m unittest tests.test_recorded_tables` using the repository's pinned packages. Run `python -m tests.verify_recorded_tables_sources PATH_TO_NTC_CHECKOUT` with an existing local checkout containing the pinned revision and PyYAML. The verifier checks two template blobs, five input and expectation pairs and the two change-count corrections. Two whole displays with unsupported authentication forms must remain withheld. No session is opened.
