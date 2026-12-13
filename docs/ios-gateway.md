# Cisco IOS gateway display in an archive

The archive reason `default_gateway_only` means the recorded response displayed an IPv4 default gateway, a host-cache heading and an explicitly empty ICMP redirect cache. The requested route table remains unavailable. Check the original capture before interpreting routing coverage.

The [Cisco Catalyst 4500 IOS XE guide](https://www.cisco.com/c/dam/en/us/td/docs/switches/lan/catalyst4500/XE3-11-0E/configuration/guide/xe-311-cg.pdf#page=133) shows this output for `show ip route`. Cisco Genie has an independent [three-line example](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpRouteWord/cli/equal/golden_output4_output.txt) with a [separate gateway and zero reported prefixes](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpRouteWord/cli/equal/golden_output4_expected.py). The [pinned IOS route template](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_ip_route.textfsm) emits no routing rows for this display.

- The explanation applies only to the IOS `routes` selection after a failed parse. Missing or extra lines, invalid gateway syntax, other profiles and named routing instances stay outside the match.
- The observation does not establish an empty routing table, the device's routing mode, a default route, packet delivery or reachability. It supplies no candidate for [next-hop discovery](discovery.md).
- The existing direct collector and its sealed snapshots retain `unrecognized_output` for this response. Only the offline archive reader provides the more specific explanation. No additional request is sent.

See the [offline regression tests](../tests/test_ios_gateway.py) for the accepted shape, refusal cases and direct replay checks.
