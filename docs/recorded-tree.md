# Reading recorded Cisco spanning-tree port details

The offline `stp_detail` reader recognizes one complete filtered request fingerprint for IOS and IOS XE. Its related base is `show spanning-tree detail` at [IOS rows 43, 221 and 226](https://matrix.ipfabric.io/8.2.0/family/200121752) and [IOS XE rows 45, 231 and 236](https://matrix.ipfabric.io/8.2.0/family/200121755). An unfiltered request, another platform or a summary alone cannot activate the reader. There is no live selection.

## Follow one observation

One row represents one printed port block in one instance. A port participating in several VLANs can appear in several rows. The current bridge and root header applies to the whole instance and is repeated for context. Do not sum repeated topology-change counters across ports. The BPDU counts belong to each displayed port.

The parser requires supported VLAN, G0-prefixed VLAN or MST0 sections, consistent identifiers, a complete timing preamble, one or more port blocks, and the final sent and received counters on each block. Unsupported layouts, duplicate identities and incomplete groups withhold the response. A separate no-instance statement yields `no_spanning_tree_instance`. A missing display cannot establish that spanning tree is disabled.

| Printed evidence | Interpretation |
| --- | --- |
| Instance and bridge header | Preserve the exact `inst` and `mode`, bridge priority, system ID extension and MAC. Preserve the displayed topology-change flags, count, age and optional historical source port. A past change can refer to a port absent from the current list. |
| Explicit local root statement | Only this statement fills `root_of_spanning_tree`. The four remote-root cells stay blank. |
| Current root and root-port lines | Keep `priority`, `root_id`, `root_port` and `root_cost` as printed. The reader must find that same numbered and named port with explicit root-forwarding status and consistent path costs. |
| Port header | Keep the original name, number and entire `status` phrase. Do not infer a root role from a MAC address or a forwarding state. |
| Port attributes and counters | Validate the printed identifier against local port number and priority. Preserve designated root, bridge, port, costs, timer values, transition count, link attributes and BPDU counters separately. |

The [Cisco LAN switching reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/lanswitch/command/lsw-cr-book/lsw-s1.html) describes the current root and port fields. The direct detail keys follow [Genie captures](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_spanning_tree.py#L219-L405). The four remote-root labels reuse [NTC root column names](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_spanning-tree_root.textfsm) in lowercase. Those values come entirely from the detail header. No other request or template result supplies them.

A broken port retains the printed inconsistency text. When its designated root disagrees with the current root, `broken_root_differs` marks that difference. The reader makes no assertion about a remote device, cabling, convergence or actual traffic. A designated-root conflict on an otherwise supported healthy port withholds the table. Conditions outside the supported subset may be legitimate on another software release.

For a remote root, the declared bridge ID must outrank the local bridge ID by priority and then MAC value, following [Cisco's root selection description](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9600/software/release/26-x/configuration_guide/lyr2/b_26x_lyr2_9600_cg/configuring_spanning_tree_protocol.html). The reader holds a root port naming the local bridge as designated. For ordinary port states it requires zero designated path cost exactly when the designated bridge identifies the root. Broken-port status keeps its independent printed values. These checks do not assume identical bridge MACs across instances.

## Compare a separate summary

The optional `compare_summary(rows, summary_rows)` function operates after both readers have completed. The caller is responsible for ensuring a unique qualifying pair on the same device and log. This comparison never fills a missing detail cell, admits an unverified reply or changes an existing table. It returns counts and a fixed reason without interface names or addresses.

* **Agreement** requires exact instance coverage, per-state counts and active totals.
* **Disagreement** records a difference in instance sets, total counts or directly comparable states. The underlying device may have changed between the observations.
* **Unknown** covers missing, duplicate, malformed or non-comparable data. A broken or inconsistent port contributes to the observed total but has no assigned summary state. It cannot be silently counted as blocking.

The supported detail displays have no independent footer count. Loss of a complete port or instance can remain undetectable if the remainder is internally coherent. A clipped decimal value can also look valid. Even a count agreement cannot prove port identities or total capture completeness.

## Verify offline

Run `python -m unittest tests.test_recorded_tree` in a checkout. For the independent reference replay, run `python -m tests.verify_recorded_tree_sources PATH_TO_GENIE_CHECKOUT PATH_TO_NTC_CHECKOUT` using local repositories at [Genie 909afac](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f) and [NTC e60dae3](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56). With `--flat`, the Genie input instead contains selected parser files and fixture pairs under `ios` and `xe`. Source hashes are checked before parsing. External Python source is read as data.

Ten fixture paths cover six distinct display blobs across [IOS](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/tests/ShowSpanningTreeDetail/cli/equal) and [IOS XE](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowSpanningTreeDetail/cli/equal). Eight fixture paths supply 21 verified port positions. Two paths share [a partial rapid-PVST display](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowSpanningTreeDetail/cli/equal/golden_output_rapid_pvst_output.txt) whose second instance names a root port without its matching port section. The reader withholds both copies.
