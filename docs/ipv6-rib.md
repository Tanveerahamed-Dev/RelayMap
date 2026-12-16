# Local IPv6 RIB evidence

Use **ipv6-rib** to explain one destination using an existing saved Cisco
IOS XE IPv6 route display. RelayMap does not connect to a device, run a
command, choose a neighbor, or add an IPv6 command to a collection plan.

The [Cisco Catalyst 9500 IOS XE 17.15 command reference](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9500/software/release/17-15/command_reference/b_1715_9500_cr/ip_addressing__services_commands.html)
describes printed prefix codes, distance/metric and the next-hop field.
The [IOS XE 17.x BGP configuration example](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/ip-routing/b-ip-routing/m_irg-bgp-ipv6-adm-distance.pdf#page=3)
shows explicit default-table labels and connected/receive/interface forms.
Those references establish the particular display syntax; they are not
evidence that all variants, modes or firmware releases qualify.

## Open the saved example

~~~powershell
relaymap ipv6-rib examples/ip-interfaces/ipv6-rib-example.txt 2001:db8:200::19 --scope default
relaymap ipv6-rib examples/ip-interfaces/ipv6-rib-example.txt 2001:db8:100::1 --scope default
relaymap ipv6-rib examples/ip-interfaces/ipv6-rib-example.txt 2001:db8:300::1 --scope default
~~~

All three addresses come from a fictional sample. The first finds a recorded
static route with a literal link-local next hop and its saved interface.
The second finds a more specific local row. The last sees the default prefix
but withholds qualification because the display does not give an egress
interface. Their respective outcomes are not ping, application or forwarding
tests.

**--expected** compares a separately retained SHA-256 of the entire saved
reply. The reply is not copied into the result. A selected path gives its
one-based prefix and next-hop line, route code and displayed distance/metric.
The printed address and interface remain separate. No shared zone or remote
owner is inferred from an identical link-local address.

## Where this stops

- A supported exact, explicit default-table header and count are required.
  Unlabelled or differently scoped input remains held, never silently default.
- The narrow grammar validates the whole saved body and file termination.
  A clipped section, invalid prefix, unexplained field, multiline format
  outside the reader, unknown route code or ambiguous content is not an
  empty answer. A syntactically closed local file cannot prove the device
  emitted its entire table.
- The destination is a native IPv6 unicast address, not loopback, multicast,
  an IPv4-mapped address or an unspecified address.
- Equal paths are preserved, not resolved by guessing. A literal Null
  interface is a display fact, not a test that a packet was dropped.
- No remote next-hop lookup, IPv6 adjacency resolution, FIB, ACL, NAT,
  return path, hardware state or delivery is established.

| Exit | Interpretation |
| --- | --- |
| 0 | One recorded local route candidate in the requested saved scope. |
| 2 | No matching captured prefix in a supported input, or unresolved evidence. Read the distinct status and reasons. |
| 1 | Invalid argument, missing input or wrong digest. |

This standalone reader does not alter a sealed RelayMap snapshot, run
history, reports or any CLI profile.
