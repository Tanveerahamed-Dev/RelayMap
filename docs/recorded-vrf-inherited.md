# Checking an inherited prefix length in a saved IOS route table

A [named IPv4 table](recorded-vrf.md) can print a single prefix length in a group heading and omit it from the child routes. A child can still print a different next-hop VRF and an age. The [NTC IOS route template](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_ip_route.textfsm#L22-L35) captures both cells on its explicit-mask rule. Its inherited-mask rule lacks the parenthesized VRF slot, so it can stop at the next-hop address and miss both cells.

[Cisco's route examples](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_pi/command/iri-cr-book/iri-cr-s1.html) show groups of routes with a shared length. [Cisco Genie's IPv4 grammar](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_routing.py#L425-L454) distinguishes the next-hop VRF and age. Its [field mapping](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_routing.py#L509-L606) applies the heading length to a child without a slash and keeps the next-hop VRF separate from the table name.

## When a saved reply qualifies

RelayMap allows one such discrepancy per named table. All of these local checks must pass.

1. The original parse must succeed. The [detailed](recorded-vrf.md) or [compact](recorded-legacy-vrf.md) earlier inventory must identify the selected VRF and the different next-hop VRF uniquely and with exact spelling.
2. A single-mask group must cover the child. Every printed prefix, path, group count and mask count must reconcile. The affected BGP path must have no flags, subtype or printed interface. It must end with a parenthesized name and an age in hours, minutes and seconds or in days and hours.
3. Another prefix with an explicit mask in that reply must match every resulting column except network address and metric. The metric remains the value printed on the child itself. Every other path through that next-hop address must agree on the next-hop VRF.
4. For this correction, lines must contain printable ASCII after line-ending normalization. Every numeric next hop must have a canonical decimal distance from 1 to 254 and an unsigned 32-bit decimal metric. A second in-memory parse makes only the verified prefix length explicit on the affected line. Every row and column must agree with the first parse plus the two independently read cells.

The recording and the standard catalog parser stay unchanged. The resulting private rows retain the existing `nexthop_vrf` and `uptime` columns. The successful route's local scope receipt includes `inherited_tail_rows` equal to one. Failure withholds the entire table. A header with no routes remains insufficient evidence of an empty table.

A later [named CEF response](recorded-scoped-cef.md) still needs all its route, ownership and recursive-path checks. Agreement cannot prove forwarding. A complete field removed in transit can leave another valid layout. A different valid metric can also be undetectable.

Run the [synthetic tests](../tests/test_recorded_vrf_inherited.py) offline with `python -m unittest tests.test_recorded_vrf_inherited tests.test_recorded_vrf tests.test_recorded_legacy_vrf tests.test_recorded_scoped_cef tests.test_recorded_cef`.
