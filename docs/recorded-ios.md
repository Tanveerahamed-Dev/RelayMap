# Cisco IOS archive spellings

The [offline reviewer](archives.md) can recognize eight additional complete request fingerprints. These bindings have no live command builder. Never use an archive observation to add a destination, infer a login, substitute a command, or carry an old scoped request into a new job. Use the [fixed collection catalog](catalog.md) to plan a fresh read.

| Local classification | Meaning | Limit |
| --- | --- | --- |
| `source_variant` | The unfiltered singular base appears in the public family matrix. The observed filtered form also agrees with a statically checked command branch. | This does not establish that a particular release executed it. The reader still needs an accepted response. |
| `observed_alias` | A complete historic request fingerprint with a narrower response check. The six bindings are restricted to the IOS family. | The exact abbreviations have no confirmed full spelling in the static source check. No abbreviation is expanded at runtime. |

The [IOS family table](https://matrix.ipfabric.io/8.2.0/family/200121752) lists the singular switchport base at positions 95 and 219 and the disabled-port base at 60. The [IOS XE family table](https://matrix.ipfabric.io/8.2.0/family/200121755) has positions 99 and 230, and 62 respectively. Positions start after the header. The complete saved form must match in its original family, including whitespace. The unfiltered matrix base, by itself, is insufficient. The [fixed-text coverage measure](family-coverage.md) is unchanged.

[Cisco’s IOS CLI guide](https://www.cisco.com/c/dam/en/us/td/docs/ios/vpdn/configuration/guide/vpd_cg.pdf#page=34) describes abbreviations that uniquely identify a command. A finite parser catalog cannot establish uniqueness across all firmware, features and device contexts. The [pinned index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index) is supporting evidence only. The ARP, general interface, route and route-summary base forms fully match the corresponding index rules. The abbreviated CDP base did not select its template. The VLAN base matched only a prefix. Both require direct response evidence.

## Response evidence

All eight bindings require an existing frame and successful parse by the current IOS reader. The [archive validator](../relaymap/recorded_ios.py) regenerates rows against the saved body before checking the physical display. Any failed gate withholds the entire table. A reported source error, empty body or unresolved boundary cannot become a successful observation.

| Dataset | Independent checks in addition to ordinary parsing |
| --- | --- |
| [ARP](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_ip_arp.textfsm) | One header and one matching token sequence per retained Internet row, including an optional printed interface. |
| [CDP](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_cdp_neighbors_detail.textfsm) | Unique neighbor and port combinations, matching section counts, final displayed total and the [separate management-address evidence](discovery.md). |
| [General interfaces](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_interfaces.textfsm) | One complete section per unique interface. Check hardware, MTU, encapsulation and the known closing line for the counter or short layout. |
| [IPv4 routes](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_ip_route.textfsm) | An unscoped legend, one gateway statement, matched prefixes and path lines, valid continuations, and reconciled subnet and mask counts. A gateway-only response provides no route table. |
| [Route summary](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_ip_route_summary.textfsm) | One default table, one heading, matching printed cells and a final total. Existing [summary checks](route-limits.md) must reconcile. |
| [VLAN summary](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_vlan.textfsm) | Unique IDs and exact name, status and ordered port list, including wrapped lines. An appended VLAN type table is outside this binding. |
| [Switchports](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_interfaces_switchport.textfsm) | Names and mode evidence must match individual sections. A shortened three-line section needs a following record boundary. A final short section could be clipped. |
| [Disabled ports](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_interfaces_status_err-disabled.textfsm) | An explicit heading, a reason and an err-disabled status per row. The pinned public example tests this path. A missing response cannot prove there are no affected ports. |

The checks do not establish receipt completeness where a table has no printed total. A complete-looking subset can still omit devices, rows or paths. Command-level errors remain distinct from task failure. A capability check or session setup is not a hardware or version table. The older text format cannot independently prove whether an attempted request succeeded. These rules cannot recover the intended routing scope from an unknown command.

### Additional integrity checks

The ARP reader accepts only a dash or a canonical nonnegative age in minutes and the two encapsulation types printed by the [pinned ARP example](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_arp/cisco_ios_show_ip_arp.raw). VLAN IDs must be canonical integers from 1 to 4094. The printed name and status boundaries must agree with the parsed cells. Status follows the [Cisco VLAN reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/lanswitch/command/lsw-cr-book/lsw-s2.html) and the [public VLAN sample](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_vlan/cisco_ios_show_vlan.raw). Duplicate ports within one VLAN are withheld.

The [route layout](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_pi/command/iri-cr-book/iri-cr-s1.html) must have a recognizable code legend without embedded routing-instance headings. Each counted prefix must belong to the displayed major network. A uniform subnet heading supplies the child mask. A second full prefix heading cannot stand in for a continuation path.

### Multiword VLAN names

The [upstream NTC VLAN template](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_vlan.textfsm#L1-L4) captures a single name token. A further word can occupy the status cell and displace the status into the port list. This archive reader checks the exact four headings at zero-based offsets 0, 5, 38 and 48. It allows one to three name tokens, checks the printed status and handles a wrapped list only when the following ports start in the original port column. A correction requires every original token to reconcile with its new role, in order. Earlier token assignments no longer pass validation.

The [Genie sample](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowVlan/cli/equal/golden_output_vlan_4_output.txt#L2-L8) contains four multiword names. The public check compares just that table with the [published expectations](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowVlan/cli/equal/golden_output_vlan_4_expected.py), including the wrapped port list. The complete multi-table display remains outside this binding. The live reader is unchanged.

## Reproduce with public files

Use the exact [NTC Templates](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56) and [Genie parser test directories](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests) at the linked commits. The NTC checkout needs the pinned Git objects. Supply the Genie IOS XE tests directory with original bytes. No Python from either test directory is executed.

```powershell
uv run --locked python -m unittest tests.test_recorded_ios
uv run --locked --with PyYAML==6.0.3 python -m tests.test_recorded_ios --ntc ..\ntc-templates --genie ..\genieparser\src\genie\libs\parser\iosxe\tests
```

The [public fixture check](../tests/test_recorded_ios.py) accepts 15 of 27 NTC inputs and 8 of 26 Genie inputs as complete bodies under these narrow rules. It also checks the VLAN excerpt above and one separate 17-row route body after removing the public example’s prompt and command echo. These separations are confined to the test. All 385 checks using other datasets are refused. These results test response interpretation. They do not reproduce private request fingerprints or verify live hardware compatibility.
