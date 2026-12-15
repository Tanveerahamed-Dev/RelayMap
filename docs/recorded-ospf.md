# Cisco OSPFv2 interface details from saved replies

Use the archive reader `ospf_interfaces` to inspect printed interface state, timers and adjacency counts. A row represents one OSPF interface section. It cannot establish that a neighbor is reachable now, or that a routing path exists.

## Request evidence

The public base is `show ip ospf interface` in [IOS row 124](https://matrix.ipfabric.io/8.2.0/family/200121752) and [IOS XE row 137](https://matrix.ipfabric.io/8.2.0/family/200121755). The [IOS parser](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/show_ospf.py#L27-L51) inherits the [IOS XE full interface parser](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_ospf.py#L1759-L1767).

This binding requires one exact saved request fingerprint for IOS or IOS XE. It includes a filter that may change the response. The unfiltered base, interface-specific requests, the brief layout and the separate neighbor table do not activate this binding. There is no live selection or API operation associated with this reader.

## What is preserved

The 24 column names come from [Cisco Genie’s named capture groups](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_ospf.py#L1795-L1876). These are printed text captures. Empty strings indicate fields absent from a supported section. The string `0` requires an explicit observation.

| Captures | Interpretation |
| --- | --- |
| `interface`, `enable`, `line_protocol` | Printed interface and the two up/down tokens. An administratively down heading supplies the token `down`. |
| `address`, `intf_id`, `area`, `pid`, `router_id` | Address with prefix or the literal `unnumbered`, optional interface ID, area spelling, process and router. A borrowed address is never assigned to the borrower. No VRF name is inferred. |
| `interface_type`, `cost`, `delay`, `state`, `priority` | Network type, cost, transmit delay in seconds, OSPF state and election priority where shown. The printed base topology cost must agree. |
| `dr_router_id`, `dr_ip_addr`, `bdr_router_id`, `bdr_ip_addr` | Distinct router IDs and interface addresses of designated and backup routers. An explicit absence leaves the corresponding cells empty. |
| `hello`, `dead`, `wait`, `retransmit` | Configured timer intervals in whole seconds. The next hello countdown is a separate observation. |
| `nbr_count`, `adj_nbr_count`, `sup` | Reported neighbors, full adjacencies and suppression count. Adjacencies can be fewer than neighbors. The printed adjacency lines must account for the adjacency count. |

See the [Cisco IOS XE command reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_ospf/command/iro-xe-3se-3850-cr-book.pdf#page=100), [Cisco’s field guide](https://www.cisco.com/c/en/us/support/docs/ip/open-shortest-path-first-ospf/13689-17.html) and [OSPFv2 election procedure](https://www.rfc-editor.org/rfc/rfc2328.html#section-9.4) for the terminology.

## When a reply is withheld

RelayMap checks every section in the reply. A malformed tail, duplicate interface or neighbor, inconsistent role or counter, or unrecognized line withholds the entire table. It also withholds a process associated with multiple router IDs because scope cannot be established. An interface ending after the out-of-band timer while down needs a later verified section or an explicit passive line. A bare timer at the end of the reply is ambiguous. A blank or rejected reply establishes no row count.

The local evidence labels are `loopback`, `down`, `passive` and `adjacency_table`. Loopback and down sections can omit the neighbor display. The supported unnumbered form is a down point-to-point interface. A provider present in the same display must agree with the printed borrowed address. Active numbered interfaces require the reviewed timer, flood and adjacency sequence. The reader conservatively limits its layouts to ASCII, numbered interface spellings, positive bounded whole-second timers, one base topology and zero suppressed neighbors. Explicit VRFs, sham links, extra authentication detail and other layouts are outside this reader.

The supported labels use full `Ethernet`, `GigabitEthernet`, `TenGigabitEthernet`, `Loopback`, `Port-channel`, `Tunnel` or `Vlan` stems and unpadded numeric components. The [NTC interface example](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_interfaces/cisco_ios_show_interfaces.raw#L199) corroborates the VLAN spelling. Abbreviations are withheld. Duplicate interface IDs or inconsistent addresses borrowed from the same named interface withhold the table. Multicast and limited-broadcast values cannot supply a local or borrowed address. For prefixes shorter than /31 the network and broadcast endpoints are also withheld. Router and area IDs have different roles and never establish assigned addresses. The 65,535 limit on printed neighbor counts and whole-second intervals is a local validation bound.

A later complete header establishes a boundary for the preceding down section. It cannot tell whether an optional passive line disappeared before the header. No passive state is inferred from a down section. Even a complete-looking saved display cannot prove that every device interface was included.

The same interface spelling checks apply to a borrowing interface and its named provider. A VLAN interface accepts a single tag in the local [IOS VLAN selection range](vlan-queries.md) from 1 through 4094.

## Reproduce the public tests

Run `python -m unittest tests.test_recorded_ospf` for simulated layout and failure cases. Run `python -m tests.verify_recorded_ospf_sources GENIE_CHECKOUT MATRIX_DIRECTORY` with the [pinned Genie revision](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f) and the two original matrix pages saved as `200121752.html` and `200121755.html`. The verifier checks source hashes offline.

At this revision the [full interface fixture directory](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpOspfInterface/cli) only supplies an empty input. A separate [ShowIpOspfInterface2 suite](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpOspfInterface2/cli/equal) supplies printed examples and paired expected values. This second suite is layout evidence only. The verifier checks 10 explicitly delimited sections against both the capture definitions and the paired values. Both full examples contain unsupported material and must be withheld as whole replies. Production replay never extracts a passing subset from a failed table.
