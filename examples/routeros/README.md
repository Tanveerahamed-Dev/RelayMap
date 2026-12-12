# Quay simulation

Every response here is a simulated subset or adaptation of a public format. No appliance, device session or customer archive was used to generate these values. Node names, interface relationships, serials, addresses, labels, clock readings and routing contexts are fictional. The combination spans output variants. It does not certify a single model or release.

The first router supplies fifteen tables. Its generic neighbor entry qualifies `quay-02` because that target explicitly accepts `routeros_neighbor`. The ARP observation for `198.51.100.55` qualifies `buoy-01`. A second neighbor named `quiet-01` has only the normal LLDP or CDP permission. No file is provided or read for that device.

Run `relaymap routeros demo --out runs/quay`. The result has 25 accepted responses, 50 parsed rows, three directed neighbor observations and one deliberate coverage gap. In **RouterOS**, compare the bridge candidates and look up `203.0.113.140` in the BLUE and RED contexts. See [the complete guide](../../docs/routeros.md).

## Sample format sources

Adapted from [Network to Code's NTC Templates](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros), version 9.1.0. See the [license](../../third_party/ntc-templates/LICENSE) and [notice](../../third_party/ntc-templates/NOTICE). The samples replace identifiers, remove unrelated messages and rows, and combine selected output styles for the test cases. For example, the inventory follows the third routerboard fixture, the ARP table uses the status-bearing format, and the route table deliberately repeats an address under two marks.

| RelayMap selection | Pinned public response and expected table |
| --- | --- |
| `system` | [system_resource_print](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/system_resource_print) |
| `inventory` | [system_routerboard_print](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/system_routerboard_print) |
| `hostname` | [system_identity_print](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/system_identity_print) |
| `clock` | [system_clock_print](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/system_clock_print) |
| `interfaces` | [interface_print_detail](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/interface_print_detail) |
| `ethernet` | [interface_ethernet_print](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/interface_ethernet_print) |
| `vlans` | [interface_vlan_print_detail](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/interface_vlan_print_detail) |
| `bundles` | [interface_bonding_print_detail](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/interface_bonding_print_detail) |
| `ip_interfaces` | [ip_address_print](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/ip_address_print) |
| `arp` | [ip_arp_print_without-paging](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/ip_arp_print_without-paging) |
| `ipv6_neighbors` | [ipv6_neighbor_print_without-paging](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/ipv6_neighbor_print_without-paging) |
| `mac` | [interface_bridge_host_print_terse_without-paging](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/interface_bridge_host_print_terse_without-paging) |
| `ip_neighbors` | [ip_neighbor_print_detail](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/ip_neighbor_print_detail) |
| `route_entries` | [ip_route_print_terse_without-paging](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/ip_route_print_terse_without-paging) |
| `ospf` | [routing_ospf_neighbor_print](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/routing_ospf_neighbor_print) |
