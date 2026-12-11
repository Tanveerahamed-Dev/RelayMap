# Three-floor campus simulation

Use `inventory.json` and `responses/` together for offline replay. All four devices are simulated. Their management addresses use the documentation network `192.0.2.0/24`, and the office gateway uses `198.51.100.1`. The locally administered MAC addresses and device names are fictitious.

**Expected result** spans 20 requested datasets. Nineteen files supply 48 parsed rows. The missing `responses/floor-03/arp.txt` deliberately leaves one gap. A missing capture tells you nothing about the contents of that device's ARP table.

1. Find `floor-03` in the collection gaps and inspect its missing ARP capture.
2. Inspect `core-01` and compare its ARP row for `192.0.2.13` with the floor switch's management interface.
3. Check the six directional LLDP observations. The core reports three neighbors on `Eth1/1`, `Eth1/2` and `Eth1/3`. The floor switches each report their uplink on `Gi1/0/24`.

## Fixture provenance

Adapted from [Network to Code's ntc-templates v9.1.0](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests), under the [Apache License 2.0](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/LICENSE). See the distribution's third-party notices.

The files retain selected header and record formats. Changes include shortening the samples, combining LLDP excerpts, replacing identifiers, addresses and port assignments, adapting VLANs and interface state, and adjusting totals to describe this simulation. These excerpts test replay and parsing. They cannot establish platform or release compatibility.

| Dataset | Upstream source |
| --- | --- |
| interfaces | [`tests/cisco_ios/show_ip_interface_brief/cisco_ios_show_ip_interface_brief.raw`](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_interface_brief/cisco_ios_show_ip_interface_brief.raw) |
| ports | [`tests/cisco_ios/show_interfaces_status/cisco_ios_show_interfaces_status.raw`](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_interfaces_status/cisco_ios_show_interfaces_status.raw) |
| vlans | [`tests/cisco_ios/show_vlan/cisco_ios_show_vlan.raw`](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_vlan/cisco_ios_show_vlan.raw) |
| arp | [`tests/cisco_ios/show_ip_arp/cisco_ios_show_ip_arp.raw`](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_arp/cisco_ios_show_ip_arp.raw) |
| lldp | [`tests/cisco_ios/show_lldp_neighbors_detail/cisco_ios_show_lldp_neighbors_detail_01.raw`](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_lldp_neighbors_detail/cisco_ios_show_lldp_neighbors_detail_01.raw) |
| lldp | [`tests/cisco_ios/show_lldp_neighbors_detail/cisco_ios_show_lldp_neighbors_detail2.raw`](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_lldp_neighbors_detail/cisco_ios_show_lldp_neighbors_detail2.raw) |
| interfaces | [`tests/cisco_nxos/show_ip_interface_brief/cisco_nxos_show_ip_interface_brief.raw`](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_nxos/show_ip_interface_brief/cisco_nxos_show_ip_interface_brief.raw) |
| ports | [`tests/cisco_nxos/show_interface_status/cisco_nxos_show_interface_status2.raw`](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_nxos/show_interface_status/cisco_nxos_show_interface_status2.raw) |
| vlans | [`tests/cisco_nxos/show_vlan/cisco_nxos_show_vlan.raw`](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_nxos/show_vlan/cisco_nxos_show_vlan.raw) |
| arp | [`tests/cisco_nxos/show_ip_arp/cisco_nxos_show_ip_arp.raw`](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_nxos/show_ip_arp/cisco_nxos_show_ip_arp.raw) |
| lldp | [`tests/cisco_nxos/show_lldp_neighbors_detail/cisco_nxos_show_lldp_neighbors_detail.raw`](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_nxos/show_lldp_neighbors_detail/cisco_nxos_show_lldp_neighbors_detail.raw) |
