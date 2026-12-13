# Extended CLI coverage

The [original four profiles](catalog.md) keep their previous defaults. This catalog adds 207 fixed selections, including 18 more families. The table below is an explicit allowlist for SSH or offline import. The [named VRF operation](routing-scopes.md) has a separate grammar and prerequisite. An inventory can also select NX-OS and EOS commands through the [documented HTTPS transports](vendor-api.md). Device release, model, enabled features and account privileges determine actual availability. The live compatibility of these selections remains unverified.

Review [Cisco forwarding collection](forwarding.md) before selecting a forwarding or adjacency table. Full displays can be large. Select only the evidence you need. Existing routing-table count checks do not bound these separate requests.

Use `relaymap catalog` for the whole command set and `relaymap plan INVENTORY` for the actual choices. The left column contains RelayMap dataset names. Specify them in the device's `datasets` list. Omission selects these defaults on new profiles.

| Platform | Default datasets |
| --- | --- |
| `cisco_xr` | version, inventory, interfaces, lldp, cdp, vrfs |
| `cisco_asa` | version, inventory, interfaces, arp, routes |
| `huawei_vrp` | version, inventory, interfaces, lldp, arp, mac, vlans |
| `fortinet` | version, interfaces, arp, routes |
| `paloalto_panos` | version, management, arp, mac, routes |
| `aruba_aoscx` | version, interfaces, arp, mac, vlans, routes |
| `cisco_wlc_ssh` | system, inventory, interfaces, port_summary, access_points, wlans |
| `hp_comware` | inventory, ip_interfaces, lldp, vlans, arp, mac |
| `hp_procurve` | system, ip_interfaces, ports, lldp, vlans, arp, mac, routes |
| `aruba_os` | hostname, inventory, interfaces |
| `checkpoint_gaia` | version, inventory, interfaces, arp |
| `extreme_exos` | port_descriptions, interfaces, bundles |
| `cisco_s300` | system, version, interfaces, ip_interfaces, lldp, vlans, mac |
| `alcatel_sros` | interfaces, port_descriptions |
| `alcatel_aos` | system, inventory, port_states, lldp, vlans, mac |
| `brocade_fastiron` | version, interfaces, lldp, arp |
| `cisco_viptela` | interfaces, arp, control_connections, omp_peers |
| `mikrotik_routeros` | system, hostname, inventory, interfaces, ip_interfaces, ip_neighbors, arp |

Additional families require an explicit platform or inclusion in a [supported conditional plan](profile-branches.md). The original four retain their documented default `auto` scope. No inferred vendor fallback, configuration dump or privileged mode is used.

## `cisco_ios`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `bgp` | `show ip bgp summary` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121752) |
| `ospf` | `show ip ospf neighbor detail` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121752) |
| `bundles` | `show etherchannel summary` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121752) |
| `standby` | `show standby brief` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121752) |
| `vrrp` | `show vrrp brief` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121752) |
| `stp` | `show spanning-tree` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121752) |
| `switchports` | `show interfaces switchport` | [Cisco IOS XE 17.18](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-18/command_reference/b_1718_9300_cr.pdf#page=349) |
| `stp_roots` | `show spanning-tree root` | [Cisco IOS XE 17.17 root selector](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9200/software/release/17-17/command_reference/b_1717_9200_cr/layer_2_3_commands.html) |
| `ap_summary` | `show ap summary` | [Cisco Catalyst 9800 AP summary](https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/command-reference/b_wireless_cr/show-commands.html) |
| `ap_cdp` | `show ap cdp neighbors` | [Cisco Catalyst 9800 collected displays](https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/command-reference/b_wireless_cr/show-commands.html) |
| `snooping` | `show ip dhcp snooping binding` | [Cisco Catalyst 9000 DHCP snooping](https://www.cisco.com/c/en/us/support/docs/ip/dynamic-host-configuration-protocol-dhcp-dhcpv6/217055-operate-and-troubleshoot-dhcp-snooping.html) |
| `fib` | `show ip cef` | [Cisco Express Forwarding example](https://www.cisco.com/c/en/us/td/docs/ios/ipswitch/configuration/guide/convert/ips_cef/cef_basic_config.html) |
| `ip_interfaces` | `show ip interface` | [Cisco IOS IP Addressing Services](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipaddr/command/ipaddr-cr-book/ipaddr-r1.html) |
| `vrf_interfaces` | `show ip vrf interfaces` | [Cisco IOS VRF interfaces example](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/qos/command/qos-cr-book/qos-s3.html) |
| `cef_detail` | `show ip cef detail` | [Cisco IOS IP Switching reference](https://www.cisco.com/c/en/us/td/docs/ios/ipswitch/command/reference/isw_book/isw_s1.html) |
| `disabled_ports` | `show interfaces status err-disabled` | [Cisco Catalyst 9600 IOS XE 17.15](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9600/software/release/17-15/command_reference/b_1715_9600_cr/interface_and_hardware_commands.html) |
| `vrfs` | `show vrf detail` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121752) |
| `stack` | `show switch detail` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121752) |
| `ipv6_neighbors` | `show ipv6 neighbors` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121752) |
| `modules` | `show module` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121752) |
| `poe` | `show power inline` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121752) |
| `route_summary` | `show ip route summary` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121752) |
| `interface_detail` | `show interfaces` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121752) |
| `dhcp_bindings` | `show ip dhcp binding` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121752) |
| `lldp_summary` | `show lldp neighbors` | [Vendor command reference](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-11/configuration_guide/int_hw/b_1711_int_and_hw_9300_cg.pdf#page=89) |

## `cisco_nxos`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `bgp` | `show ip bgp summary` | [Vendor command reference](https://www.cisco.com/c/en/us/support/docs/ip/border-gateway-protocol-bgp/221029-configure-bgp-confederations-on-nexus-90.pdf#page=9) |
| `ospf` | `show ip ospf neighbor` | [Vendor command reference](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/92x/unicast/configuration/guide/b-cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide-92x.pdf#page=130) |
| `features` | `show feature` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121758) |
| `vrfs` | `show vrf` | [Cisco Nexus 9000 NX-OS 10.6(x), VRF list](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/programmability/cisco-nexus-9000-series-nx-os-programmability-guide-106x.pdf#page=82) |
| `hostname` | `show hostname` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121758) |
| `bundles` | `show port-channel summary` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121758) |
| `vpc` | `show vpc` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121758) |
| `vrf_interfaces` | `show vrf interface` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121758) |
| `ip_interfaces` | `show ip interface vrf all` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121758) |
| `interface_detail` | `show interface` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121758) |
| `switchports` | `show interface switchport` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121758) |
| `stp_roots` | `show spanning-tree root` | [Cisco NX-OS command reference](https://www.cisco.com/en/US/docs/switches/datacenter/nexus6000/sw/command/reference/layer2/7x/n6k-l2_cmds_show.pdf#page=122) |
| `fib` | `show forwarding ipv4 route` | [Nexus 3000 IPv4 FIB](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus3000/sw/unicast/7x/b_Cisco_Nexus_3000_Series_NX-OS_Unicast_Routing_Configuration_Guide_Release_7_x/b_Cisco_Nexus_3000_Series_NX-OS_Unicast_Routing_Configuration_Guide_Release_7_x_chapter_010001.html) · [Nexus 3600 route example](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus3600/105x/configuration/unicast/cisco-nexus-3600-switch-nx-os-unicast-routing-configuration-guide/m-configuring-unicast-rib-and-fib.html) |
| `forwarding_adjacency` | `show forwarding adjacency` | [Nexus 9000 FIB and adjacency verification](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/93x/unicast/configuration/guide/b-cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide-93x/b-cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide-93x_chapter_01111.html) · [Nexus 9000 command reference](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/show/b_n9k_show_commands_1063/m_f_showcmds.html) |
| `disabled_ports` | `show interface status err-disabled` | [Cisco Nexus 9000 interface guide](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/7-x/interfaces/configuration/guide/b_Cisco_Nexus_9000_Series_NX-OS_Interfaces_Configuration_Guide_7x/configuring_basic_interface_parameters.html) |
| `environment` | `show environment` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121758) |
| `nve_peers` | `show nve peers` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121758) |
| `nve_vni` | `show nve vni` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121758) |
| `lldp_summary` | `show lldp neighbors` | [Vendor command reference](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/show/b_n9k_show_commands_1063/m_l_showcmds.html) |

## `arista_eos`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `bgp` | `show ip bgp summary` | [Vendor command reference](https://www.arista.com/assets/data/pdf/user-manual/EOS-User-Manual.pdf#page=3570) |
| `ospf` | `show ip ospf neighbor` | [Vendor command reference](https://www.arista.com/assets/data/pdf/user-manual/EOS-User-Manual.pdf#page=2852) |
| `bundles` | `show port-channel summary` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121914) |
| `vrfs` | `show vrf` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121914) |
| `interface_detail` | `show interfaces` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121914) |
| `optics` | `show interfaces transceiver detail` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121914) |

## `juniper_junos`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `bgp` | `show bgp summary` | [Vendor command reference](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-bgp-summary.html) |
| `ospf` | `show ospf neighbor` | [Vendor command reference](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-ospf-ospf3-neighbor.html) |
| `bundles` | `show lacp interfaces` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121881) |
| `uptime` | `show system uptime` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121881) |
| `switchports` | `show ethernet-switching interfaces` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121881) |
| `cluster` | `show chassis cluster status` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121881) |

## `cisco_xr`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `version` | `show version` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121761) |
| `inventory` | `show inventory` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121761) |
| `interfaces` | `show interfaces` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121761) |
| `lldp` | `show lldp neighbors detail` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121761) |
| `cdp` | `show cdp neighbors detail` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121761) |
| `ipv6_neighbors` | `show ipv6 neighbors` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121761) |
| `vrfs` | `show vrf all detail` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121761) |
| `bgp_neighbors` | `show bgp neighbors` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121761) |
| `eigrp` | `show eigrp neighbors` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121761) |
| `arp` | `show arp` | [Cisco XR](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/ip-addresses/b-ip-addresses-cr-ncs5500/b-ncs5500-ip-addresses-cli-reference_chapter_010.html) · [NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L595) |
| `routes` | `show route` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121761) · [NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L592) |
| `ipv4_details` | `show ipv4 vrf all interface` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121761) · [NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L577) |
| `ip_interfaces` | `show ipv4 vrf all interface brief` | [Cisco XR](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/ip-addresses/b-ip-addresses-cr-8k/network-stack-commands.pdf#page=94) · [NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L547) |
| `interface_descriptions` | `show interfaces description` | [Cisco XR](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xr-software/215365-quick-reference-guide-to-collect-tac-req.pdf#page=3) · [NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L558) |
| `ospf` | `show ospf neighbor` | [Cisco XR](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/routing/b-ncs5500-routing-cli-reference/b-ncs5500-routing-cli-reference_chapter_010.html) · [NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L584) |
| `ospf_vrf_neighbors` | `show ospf vrf all neighbor` | [Cisco XR](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5500/routing/b-ncs5500-routing-cli-reference/b-ncs5500-routing-cli-reference_chapter_010.html) · [NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L561) |
| `ospf_vrf_interfaces` | `show ospf vrf all interface brief` | [Cisco XR](https://www.cisco.com/c/en/us/td/docs/ios_xr_sw/iosxr_r3-7/routing/command/reference/rr37ospf.html) · [NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L548) |
| `bgp_vrf_summary` | `show bgp vrf all ipv4 unicast summary` | [Cisco XR](https://www.cisco.com/c/en/us/td/docs/ios_xr_sw/iosxr_r3-7/routing/command/reference/rr37bgp.html) · [NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L544) |
| `isis` | `show isis neighbors` | [Cisco XR](https://www.cisco.com/c/en/us/td/docs/routers/xr12000/software/xr12k_r4-3/routing/command/reference/b_routing_cr43xxr12k/b_routing_cr43xxr12k_chapter_0100.html) · [NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L579) |
| `ldp` | `show mpls ldp neighbor brief` | [Cisco XR](https://www.cisco.com/c/en/us/td/docs/routers/xr12000/software/xr12k_r5-1/mpls/command/reference/b_mpls_cr51xxr12k.pdf#page=127) · [NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L556) |
| `pim` | `show pim neighbor` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121761) · [NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L589) |
| `hsrp` | `show hsrp` | [Cisco XR](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5000/ip-addresses/b-ip-addresses-cr-ncs5000/hsrp-commands.pdf#page=41) · [NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L594) |
| `lldp_summary` | `show lldp neighbors` | [Cisco XR](https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/Interfaces/b-interfaces-hardware-component-cr-8000/m-ethernet-interface-commands.pdf#page=55) · [NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L580) |
| `redundancy` | `show redundancy summary` | [Cisco XR](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs6000/hardware-install/b-ncs6000-migration-guide/b-ncs6000-migration-guide_appendix_0101.pdf#page=2) · [NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L569) |

## `cisco_asa`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `version` | `show version` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121764) |
| `inventory` | `show inventory` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121764) |
| `interfaces` | `show interface` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121764) |
| `arp` | `show arp` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121764) |
| `bgp` | `show bgp summary` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121764) |
| `failover` | `show failover` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121764) |
| `routes` | `show route` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121764) |

## `huawei_vrp`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `version` | `display version` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121932) |
| `inventory` | `display device` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121932) |
| `interfaces` | `display interface` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121932) |
| `arp` | `display arp all` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121932) |
| `mac` | `display mac-address` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121932) |
| `lldp` | `display lldp neighbor` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121932) |
| `vlans` | `display vlan` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121932) |
| `switchports` | `display port vlan` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121932) |
| `bundles` | `display eth-trunk` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121932) |
| `vrfs` | `display ip vpn-instance` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121932) |
| `route_detail` | `display ip routing-table verbose` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121932) |

## `fortinet`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `version` | `get system status` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121857) |
| `interfaces` | `get system interface` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121857) |
| `physical` | `get system interface physical` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121857) |
| `bgp` | `get router info bgp summary` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121857) |
| `arp` | `get system arp` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121857) |
| `routes` | `get router info routing-table all` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121857) |

## `paloalto_panos`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `version` | `show system info` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121872) |
| `management` | `show interface management` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121872) |
| `arp` | `show arp all` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121872) |
| `mac` | `show mac all` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121872) |
| `bgp` | `show routing protocol bgp summary` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121872) |
| `routes` | `show routing route` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121872) |

## `aruba_aoscx`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `version` | `show system` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121839) |
| `interfaces` | `show interface` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121839) |
| `stack` | `show vsf detail` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121839) |
| `vlans` | `show vlan` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121839) |
| `arp` | `show arp all-vrfs` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121839) |
| `mac` | `show mac-address-table` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121839) |
| `routes` | `show ip route all-vrfs` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121839) |
| `ntp` | `show ntp associations` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121839) |

## `cisco_wlc_ssh`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `system` | `show sysinfo` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121767) |
| `inventory` | `show inventory` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121767) |
| `redundancy` | `show redundancy summary` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121767) |
| `interfaces` | `show interface summary` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121767) |
| `port_summary` | `show port summary` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121767) |
| `port_counters` | `show stats port summary` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121767) |
| `cdp` | `show cdp neighbors detail` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121767) |
| `time` | `show time` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121767) |
| `access_points` | `show ap summary` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121767) |
| `ap_images` | `show ap image all` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121767) |
| `wlans` | `show wlan summary` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121767) |

## `hp_comware`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `inventory` | `display device manuinfo` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121830) |
| `ip_interfaces` | `display ip interface` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121830) |
| `interfaces` | `display interface` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121830) |
| `lldp` | `display lldp neighbor-information verbose` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121830) |
| `vlans` | `display vlan all` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121830) |
| `mac` | `display mac-address` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121830) |
| `arp` | `display arp` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121830) |
| `bundles` | `display link-aggregation verbose` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121830) |
| `bgp` | `display bgp peer ipv4` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121830) |
| `clock` | `display clock` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121830) |

## `hp_procurve`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `system` | `show system` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121836) |
| `ip_interfaces` | `show ip` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121836) |
| `ports` | `show interfaces brief` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121836) |
| `lldp` | `show lldp info remote-device detail` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121836) |
| `lldp_summary` | `show lldp info remote-device` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121836) |
| `vlans` | `show vlans` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121836) |
| `bundles` | `show trunks` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121836) |
| `mac` | `show mac-address` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121836) |
| `arp` | `show arp` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121836) |
| `routes` | `show ip route` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121836) |

## `aruba_os`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `hostname` | `show hostname` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121833) |
| `inventory` | `show inventory` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121833) |
| `interfaces` | `show ip interface brief` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121833) |

## `checkpoint_gaia`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `version` | `show version all` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121890) |
| `inventory` | `show asset all` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121890) |
| `interfaces` | `show interfaces all` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121890) |
| `arp` | `show arp dynamic all` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121890) |
| `domain` | `show domainname` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121890) |
| `dns` | `show dns` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121890) |
| `virtual_systems` | `show virtual-system all` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121890) |
| `ntp` | `show ntp servers` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121890) |

## `extreme_exos`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `port_descriptions` | `show ports description` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121908) |
| `interfaces` | `show ports information detail` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121908) |
| `bundles` | `show sharing` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121908) |

## `cisco_s300`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `version` | `show version` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121770) |
| `system` | `show system` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121770) |
| `ip_interfaces` | `show ip interface` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121770) |
| `interfaces` | `show interface status` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121770) |
| `port_descriptions` | `show interface description` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121770) |
| `switchports` | `show interfaces switchport` | [Cisco 300 Series CLI guide](https://www.cisco.com/en/US/docs/switches/lan/csbms/sf30x_sg30x/administration_guide/CLI_300.pdf#page=556) |
| `lldp` | `show lldp neighbors` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121770) |
| `vlans` | `show vlan` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121770) |
| `mac` | `show mac address-table` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121770) |

## `alcatel_sros`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `interfaces` | `show port` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200122004) |
| `port_descriptions` | `show port description` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200122004) |
| `services` | `show service service-using` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200122004) |

## `alcatel_aos`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `system` | `show system` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121728) |
| `inventory` | `show chassis` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121728) |
| `interfaces` | `show interfaces` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121728) |
| `port_states` | `show interfaces port` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121728) |
| `mac` | `show mac-address-table` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121728) |
| `lldp` | `show lldp remote-system` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121728) |
| `vlans` | `show vlan` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121728) |
| `vlan_members` | `show vlan port` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121728) |

## `brocade_fastiron`

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `version` | `show version` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121746) |
| `interfaces` | `show interfaces` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121746) |
| `lldp` | `show lldp neighbors detail` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121746) |
| `arp` | `show arp` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121746) |
| `stp` | `show span` | [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121746) |

## `cisco_viptela`

Use an explicit Viptela vEdge profile for the reviewed text layouts. The [guide](vedge.md) describes variants and VPN-scoped evidence. An explicit profile with no dataset list selects these four tables. No paging command or automatic detection is enabled.

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `interfaces` | `show interface` | [Cisco vEdge interface display](https://www.cisco.com/c/en/us/td/docs/routers/sdwan/command/sdwan-cr-book.pdf#page=860) |
| `arp` | `show arp` | [Cisco vEdge ARP table](https://www.cisco.com/c/en/us/td/docs/routers/sdwan/command/sdwan-cr-book.pdf#page=780) |
| `control_connections` | `show control connections` | [Cisco operational command reference](https://www.cisco.com/c/en/us/td/docs/routers/sdwan/command/sdwan-cr-book/operational-cmd.html) |
| `omp_peers` | `show omp peers` | [Cisco operational command reference](https://www.cisco.com/c/en/us/td/docs/routers/sdwan/command/sdwan-cr-book/operational-cmd.html) |

## `mikrotik_routeros`

Each fixed display uses a published [RouterOS command path](https://manual.mikrotik.com/docs/cli-reference/), [print grammar](https://manual.mikrotik.com/docs/developer-guides/scripting/) and the exact full spelling from the pinned public index. Only the three additional matrix links mean the exact form was also present there. The [RouterOS guide](routeros.md) explains the plain root prompt, application-specific limits and the missing interface row.

| Dataset | Literal command | Reference |
| --- | --- | --- |
| `system` | `/system resource print` | [MikroTik](https://manual.mikrotik.com/docs/cli-reference/system/resource/) · [NTC index 892](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L892) · [IP Fabric](https://matrix.ipfabric.io/8.2.0/family/200121938) |
| `inventory` | `/system routerboard print` | [MikroTik](https://manual.mikrotik.com/docs/cli-reference/system/routerboard/) · [NTC index 886](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L886) · [IP Fabric](https://matrix.ipfabric.io/8.2.0/family/200121938) |
| `hostname` | `/system identity print` | [MikroTik](https://manual.mikrotik.com/docs/cli-reference/system/identity/) · [NTC index 891](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L891) |
| `clock` | `/system clock print` | [MikroTik](https://manual.mikrotik.com/docs/cli-reference/system/clock/) · [NTC index 894](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L894) |
| `interfaces` | `/interface print detail` | [MikroTik](https://manual.mikrotik.com/docs/cli-reference/interface/) · [NTC index 888](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L888) · [IP Fabric](https://matrix.ipfabric.io/8.2.0/family/200121938) |
| `ethernet` | `/interface ethernet print` | [MikroTik](https://manual.mikrotik.com/docs/cli-reference/interface/ethernet/) · [NTC index 884](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L884) |
| `vlans` | `/interface vlan print detail` | [MikroTik](https://manual.mikrotik.com/docs/cli-reference/interface/vlan/) · [NTC index 879](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L879) |
| `bundles` | `/interface bonding print detail` | [MikroTik](https://manual.mikrotik.com/docs/cli-reference/interface/bonding/) · [NTC index 877](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L877) |
| `ip_interfaces` | `/ip address print` | [MikroTik](https://manual.mikrotik.com/docs/cli-reference/ip/address/) · [NTC index 896](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L896) |
| `arp` | `/ip arp print without-paging` | [MikroTik](https://manual.mikrotik.com/docs/cli-reference/ip/arp/) · [NTC index 880](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L880) |
| `ipv6_neighbors` | `/ipv6 neighbor print without-paging` | [MikroTik](https://manual.mikrotik.com/docs/cli-reference/ipv6/neighbor/) · [NTC index 873](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L873) |
| `mac` | `/interface bridge host print terse without-paging` | [MikroTik](https://manual.mikrotik.com/docs/cli-reference/interface/bridge/host/) · [NTC index 857](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L857) |
| `ip_neighbors` | `/ip neighbor print detail` | [MikroTik](https://manual.mikrotik.com/docs/cli-reference/ip/neighbor/) · [NTC index 885](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L885) |
| `route_entries` | `/ip route print terse without-paging` | [MikroTik](https://manual.mikrotik.com/docs/cli-reference/ip/route/) · [NTC index 871](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L871) |
| `ospf` | `/routing ospf neighbor print` | [MikroTik](https://manual.mikrotik.com/docs/cli-reference/routing/ospf/neighbor/) · [NTC index 881](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index#L881) |

## What was checked

The [Cisco IPv4 interface study](ip-interfaces.md) covers the additional IOS IP and VRF tables, the strengthened general display check and the remaining Nexus ambiguity. [Family coverage](family-coverage.md) distinguishes literal matches, repeated rows and bracketed text.

[IOS XR route and peer evidence](ios-xr.md) covers fifteen additional selections. The 25 accepted transcripts produced 228 rows across 120 table-specific fields. The audit verifies each catalog spelling against the index options. The linked Cisco and matrix references provide the syntax evidence.

The [VLAN evidence guide](switching.md) covers four opt-in selections across IOS, NX-OS and S300. The 11 pinned complete responses for those additions matched 140 expected rows. The optional verifier also checks all three sections in the IOS spanning-tree fixture and replays five simulated switches over SSH.

The [expanded profile notes](expanded.md) cover the 69 selections added in 0.9, including wireless controllers, documented prompt forms, differences between command and template names and coverage limits. [S300 VLAN continuations](expanded.md#s300-vlan-continuations) need a second check against the raw files because the upstream expected rows omit suffixes.

[NTC templates 9.1.0](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates) supply the original table keys. The [alternate Cisco vEdge output](vedge.md#command-and-field-provenance) also retains three literal display headings. The test harness compares templates with the pinned upstream Git blobs and accepted rows with the [corresponding YAML](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests). The IOS stack and module tables and Huawei VLAN table require multiple templates joined by their declared keys. The [index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index) assigns an admin-named template to both forms of the IOS XR inventory command. Only the literal command in the table is sent.

Each additional selection requires matching format evidence and nonempty records. A missing table has unknown coverage. No table completeness can be guaranteed from a parsed excerpt. Three of the new selections have only a contradictory full example. For these, the harness checks a separately identified first-record excerpt and rejects the full example. No totals are edited to make a test pass.

| Upstream sample | Outcome |
| --- | --- |
| IOS power inline 6807-XL and 6880-X, EOS port-channel summary none, VRP eth-trunk2 | Empty expected record sets. No claim of positive coverage. |
| NX-OS port-channel summary | 26 channels reported, 4 parsed. |
| XR routing table | Two responses include native refusal lines. A separate single-prefix detail example is outside the table layout. The named-section audit checks each scope separately. |
| ASA show route | Invalid network or mask values in the expected data. |
| VRP display VLAN | 3 in the banner, 5 parsed. |
| VRP routing-table verbose ipv41 | 363 routes declared, 8 parsed. |
| PAN-OS ARP and routing route | 5 versus 4 and 98 versus 28. Separate one-row excerpts also checked. |
| AOS-CX MAC table | 5 versus 6, including a port-access-security row. Counting semantics unconfirmed. A separate excerpt was checked. |
| AireOS AP summary, 2500 sample | A multi-word location shifts into the port column. |
| Catalyst 9800 AP summary | Separate controller format outside the AireOS profile. |
| Alcatel AOS MAC table R6 | 4 valid addresses reported, only 3 unstarred rows. |

EOS uses the [in-use flag](https://www.arista.com/assets/data/docs/Manuals/EOS-4.17.2F-Manual.pdf#page=562) for port-channel counts. Some multi-section outputs lack per-row context in the NTC templates. RelayMap rejects multiple routing contexts in FortiGate and PAN-OS transcripts whose rows do not retain that distinction. Untagged routing scope remains unknown. A MAC entry does not imply physical attachment.

## Reproduce

The optional extended test takes a local NTC clone with commit `e60dae39a28d148253e751176bd3ff15e35bfd56` available and PyYAML installed. The second invocation also checks encrypted loopback SSH. All responses are simulated, and some fixtures come from variants of the corresponding command.

```powershell
python -m tests.test_profiles PATH_TO_NTC_CLONE
python -m tests.test_profiles PATH_TO_NTC_CLONE --wire
python -m tests.verify_switching_samples PATH_TO_NTC_CLONE
```
