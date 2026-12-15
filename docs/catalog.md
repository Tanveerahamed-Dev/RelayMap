# What RelayMap collects

Choose a platform in the inventory. Use `cisco_ios` for the tested IOS and IOS XE output formats. Each dataset selects one fixed command from [catalog.py](../relaymap/catalog.py). Inventory data cannot supply a command, an argument, a fallback or an API payload. RelayMap uses the same selection when replaying a file.

These tables document the **38 original defaults**. See [the complete extension table](profiles.md) for additional selections. The identifiers in the first column are local to RelayMap. Column headings identify the selected profile. A dash means unsupported. Platform support depends on model, release, features and privileges. For example, the VLAN selection targets switches. No router-specific VLAN fallback is assumed.

## Cisco

The linked IP Fabric 8.2.0 [IOS][ios], [IOS XE][xe] and [NX-OS][nx] matrices list commands by task. Cisco sources below also document spellings used independently of those task lists.

| Dataset | `cisco_ios` | `cisco_nxos` | Command evidence |
| --- | --- | --- | --- |
| version | `show version` | `show version` | [Catalyst][version] · [Nexus][nxv] |
| inventory | `show inventory` | `show inventory` | [Catalyst][interfaces] · [Nexus][nxi] |
| interfaces | `show ip interface brief` | `show ip interface brief` | [Catalyst][interfaces] · [Nexus][nxi] |
| ports | `show interfaces status` | `show interface status` | [Catalyst][interfaces] · [Nexus][nxi] |
| lldp | `show lldp neighbors detail` | `show lldp neighbors detail` | [IOS][ios] · [IOS XE][xe] · [Nexus][nxl] |
| cdp | `show cdp neighbors detail` | `show cdp neighbors detail` | [IOS][ios] · [IOS XE][xe] · [Nexus][nxc] |
| vlans | `show vlan brief` | `show vlan brief` | [Catalyst][vlans] · [NX-OS matrix, Vlan][nx] |
| arp | `show ip arp` | `show ip arp` | [Catalyst][routing] · [NX-OS matrix, ARP][nx] |
| mac | `show mac address-table` | `show mac address-table` | [Catalyst][mac] · [Nexus][nxmac] |
| routes | `show ip route` | `show ip route` | [Catalyst][routing] · [Nexus][nxroutes] |

The generic Nexus selection collects inventory without the NX9000-specific extension in the matrix. The IPv4 interface and route commands use summaries or default views. Other routing instances, additional hardware and router-specific features can be missing.

## Arista and Juniper

The table lists the original template selections. [Junos chassis](junos-chassis.md) adds three exact operational requests and a separate reader for numbered version sections. They are optional and require an explicit Junos profile. [IOS health](ios-health.md) adds three optional commands under the explicit IOS profile. Neither these choices nor the Junos choices change the NTC template counts.

All EOS entries are listed in the [Arista EOS matrix][eos]. The [Junos matrix][junos] lists all selected Juniper commands except the interface and VLAN views, sourced separately below.

| Dataset | `arista_eos` | `juniper_junos` | Command evidence |
| --- | --- | --- | --- |
| version | `show version` | `show version` | [Arista][eosversion] · [Juniper][jversion] |
| hostname | `show hostname` | — | [EOS, Device info][eos] |
| inventory | `show inventory` | `show chassis hardware` | [EOS][eos] · [Junos][junos] |
| interfaces | `show ip interface brief` | `show interfaces` | [EOS, IS-IS][eos] · [Junos physical interfaces][jint] |
| ports | `show interfaces status` | — | [EOS, L2 Interfaces][eos] |
| lldp | `show lldp neighbors detail` | `show lldp neighbors` | [Arista][eoslldp] · [Juniper][jlldp] |
| vlans | `show vlan` | `show vlans` | [EOS][eos] · [Juniper][jvlan] |
| arp | `show ip arp` | `show arp no-resolve` | [EOS][eos] · [Junos][junos] |
| mac | `show mac address-table` | `show ethernet-switching table` | [EOS][eos] · [Junos][junos] |
| routes | `show ip route` | — | [EOS, Routing table][eos] |
| route_summary | — | `show route summary` | [Junos, Route summary][junos] |

Junos interface output can include physical and logical rows. Junos route counts cannot support route lookup. A Junos LLDP summary lacks management addresses. An EOS LLDP management address may be a MAC address. Treat addresses as observations and validate their type before matching.

### Reading cEOSLab inventory

The **Components** view excludes recognized port-type totals with an empty product ID, serial and revision. A summary count is still visible in the full inventory and in the archive request details. It cannot identify an individual module or a slot.

The [EOS reference](https://www.arista.com/en/um-eos/eos-session-management-commands) describes the inventory display. In the [public cEOSLab example](https://github.com/radek-cerny-soukr/netops/blob/2256bfc364efd32a8e99df1ed6422cb18dcf36a0/components/netops-helper/tests/fixtures/real/arista_eos/ceos_4.36.1F/inventory.txt#L1-L15), only the serial cell is populated in the hardware row. The [pinned NTC parser](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/arista_eos_show_inventory.textfsm#L10-L33) expects a revision and manufacturing date. Without the power and fan headings it can misread the last port type as a product ID.

RelayMap’s [independent layout check](../relaymap/eos_inventory.py) requires the exact cEOSLab model and description, column boundaries, a 32-character alphanumeric serial, the known incomplete template result and balanced port counts. These are limits of this reader. Other cEOS layouts may be withheld. The first row retains the reported model, description and serial. The revision stays blank. Following the [NTC sample](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/arista_eos/show_inventory/arista_eos_show_inventory1.yml#L38-L47), later rows use `descr` for a port type and `port` for its **count**. Never use those count values as interface IDs or treat the virtual serial as proof of a physical chassis. A missing serial or a header without data remains unavailable.

Use the original reader to reproduce a historical refusal. Preserve the original inputs and import them into a separate folder to compare interpretations. See the [offline checks](../tests/test_eos_inventory.py).

### Reading physical EOS inventory

In [eight additional upstream examples numbered 3 through 10](https://github.com/networktocode/ntc-templates/tree/5fe5569a3022ccae08d0656d9b8782ee248084aa/tests/arista_eos/show_inventory), the original reader returned 140 rows against 161 expected. Five examples had fewer rows. Two more differed after trimming spaces. RelayMap now checks column positions, complete sections and declared counts while keeping the installed NTC 9.1.0 template and the same five output fields. It matches all 161 reference rows in order. The original compact corpus retains its existing rows.

- A [split model and description](https://github.com/networktocode/ntc-templates/blob/5fe5569a3022ccae08d0656d9b8782ee248084aa/tests/arista_eos/show_inventory/arista_eos_show_inventory3.raw#L1-L12) occupies one chassis row. [Card modules](https://github.com/networktocode/ntc-templates/blob/5fe5569a3022ccae08d0656d9b8782ee248084aa/tests/arista_eos/show_inventory/arista_eos_show_inventory5.raw#L10-L24) keep their module labels in `descr`. Neither card text nor subcomponent serials belong to an adjacent power supply.
- Complete [transceiver revisions](https://github.com/networktocode/ntc-templates/blob/5fe5569a3022ccae08d0656d9b8782ee248084aa/tests/arista_eos/show_inventory/arista_eos_show_inventory10.raw#L32-L40) retain letters. An unreported revision stays blank. The number of transceiver slots is a capacity. A sparse list can pass even if an entire optical row was omitted. Check the original capture before treating any component as removed.
- Following the comparison data, storage, subcomponent details, empty slots, the precision-clock notice and a port repeating its parent line card model without a serial have no separate projected rows. Inspect those details in the original response.
- [Example 2](https://github.com/networktocode/ntc-templates/blob/5fe5569a3022ccae08d0656d9b8782ee248084aa/tests/arista_eos/show_inventory/arista_eos_show_inventory2.raw#L13-L30) lists one fan module out of four declared and 55 ports against 53. RelayMap withholds that capture despite its twelve expected YAML rows. Unsupported layouts and incomplete data can also withhold other replies.

For an independent check, use the unchanged `.raw` and `.yml` files numbered 2–10 from the linked comparison directory. The [offline verifier](../tests/verify_eos_inventory_sources.py) checks both file hashes per case before parsing. From a source checkout with PyYAML available, run `python -m tests.verify_eos_inventory_sources` followed by that local directory. No later template is installed. The fixed-width reader trims column padding. Retain the older reader when verifying historical snapshots that include trailing spaces or earlier field interpretations.

## How to interpret a row

The parser uses [Network to Code templates][templates] 9.1.0 with TextFSM 2.1.0. Keys come directly from the selected template's `Value` declarations, lowercased. Empty strings and lists stay intact. No vendor API schema or private IP Fabric field mapping is asserted. For example, version output uses `version` on IOS, `os` on NX-OS, `image` on EOS and `junos_version` on Junos. EOS hostname is a separate observation. On IOS LLDP, `neighbor_port_id` is the reported port ID and `neighbor_interface` is a port description.

The template filename is the platform, an underscore, the command with spaces replaced by underscores and the `.textfsm` extension. The IOS MAC template is named `cisco_ios_show_mac-address-table.textfsm`. Both Cisco VLAN views use the corresponding `show_vlan` template's first table. The upstream VLAN examples contain the full view. The demo checks the shortened first table. Fixture parsing cannot verify the response from a particular live device.

An accepted record means the chosen template returned data and passed the implemented checks. Optional fields, unrecognized lines, additional address families, module types and non-default routing instances may be absent. In particular, NTC templates can ignore unfamiliar lines. A missing capture, an empty table and a parse failure all leave coverage unknown. Review the raw response before relying on absence. Raw CLI may contain confidential data.

## Reproduce the corpus check

From the RelayMap directory on this machine, with the sibling local [NTC repository][fixtures] and PyYAML 6.0.3 available, run

```powershell
py -3.12 -m tests.test_catalog ..\inspection\ntc
```

This optional check reads Git blobs at `e60dae39a28d148253e751176bd3ff15e35bfd56` without checking out files. It checks the installed template contents and compares accepted rows with the corresponding upstream YAML. It examines the 128 raw examples in the 38 selected template folders, including variants that the collector does not send. Test excerpts are shortened and use example identifiers. See [NOTICE](../third_party/ntc-templates/NOTICE) and [LICENSE](../third_party/ntc-templates/LICENSE).

**118 complete examples matched.** The other ten were refused as listed below. For two commands the only full upstream sample contained a contradiction. The test also verified a separate header and first-record excerpt against each matching YAML row. Those two excerpt checks leave full-sample acceptance unverified.

| Upstream raw file, extension omitted | Why the collector refused it |
| --- | --- |
| `cisco_ios_show_mac-address-table13` | The displayed total is 87 while six rows are present. |
| `cisco_nxos_show_ip_arp` | The total is 22 while 23 rows are present, including one incomplete entry. Counting semantics are uncertain. A separate excerpt matched. |
| `cisco_nxos_show_ip_interface_brief_vrf_all_01` | The template skips an unnumbered interface. |
| `cisco_nxos_show_ip_route_vrf2` | An empty routing instance produces a record without a route. |
| `cisco_nxos_show_ip_route_vrf4` | The sample contains a prefix with host bits set. |
| `arista_eos_show_mac_address-table` | A non-hexadecimal MAC appears. A separate excerpt matched. |
| `juniper_junos_show_version_ex`, `juniper_junos_show_version_srx_cluster` | Repeated identities collapse into one upstream record. These full inputs remain refused by the original version reader. The [numbered section reader](junos-chassis.md) checks each section independently. |
| `juniper_junos_show_version_vmhost` | The template did not return a Junos version. |
| `juniper_junos_show_interfaces_irb` | A placeholder appears where a local IP address is expected. |

[ios]: https://matrix.ipfabric.io/8.2.0/family/200121752
[xe]: https://matrix.ipfabric.io/8.2.0/family/200121755
[nx]: https://matrix.ipfabric.io/8.2.0/family/200121758
[eos]: https://matrix.ipfabric.io/8.2.0/family/200121914
[junos]: https://matrix.ipfabric.io/8.2.0/family/200121881
[version]: https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-2/command_reference/b_172_9300_cr/system_management_commands.html
[interfaces]: https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-15/command_reference/b_1715_9300_cr/interface_and_hardware_commands.html
[vlans]: https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-15/command_reference/b_1715_9300_cr/vlan_commands.html
[routing]: https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-9/configuration_guide/rtng/b_179_rtng_9300_cg.pdf#page=94
[mac]: https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-7/command_reference/b_177_9300_cr/system_management_commands.html
[nxi]: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/101x/command-reference/show/b_n9k_show_commands_101x/m_i_showcmds.html
[nxv]: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/101x/command-reference/show/b_n9k_show_commands_101x/m_v_showcmds.html
[nxc]: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/101x/command-reference/show/b_n9k_show_commands_101x/m_c_showcmds.html
[nxl]: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/101x/command-reference/show/b_n9k_show_commands_101x/m_l_showcmds.html
[nxmac]: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/layer-2-switching/cisco-nexus-9000-series-nx-os-layer-2-switching-configuration-guide-106x/m-configuring-layer-2-switching.pdf#page=17
[nxroutes]: https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/102x/configuration/Unicast-routing/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide-release-102x/m_managing_the_unicast_rib_and_fib.html
[eosversion]: https://www.arista.com/assets/data/pdf/user-manual/EOS-User-Manual.pdf#page=107
[eoslldp]: https://www.arista.com/en/um-eos/eos-link-layer-discovery-protocol?tmpl=component
[jversion]: https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-version.html
[jint]: https://www.juniper.net/documentation/us/en/software/junos/interfaces-fundamentals/topics/topic-map/physical-interface-properties.html
[jlldp]: https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-lldp-neighbors.html
[jvlan]: https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-vlans-bridging-qfx-series.html
[templates]: https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates
[fixtures]: https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests
