# Cisco spanning-tree summaries in saved sessions

The offline `stp_summary` reader recovers the port counts printed for each VLAN or MST instance. It requires an attributed IOS or IOS XE session, an exact saved-request fingerprint and a complete supported response. It has no command builder. Selecting a live profile or restoring a collection job cannot create this request.

## Reading one result

In an instance row, `id` retains the printed identifier including leading zeros. The four state columns `blocking`, `listening`, `learning` and `forwarding` must add up to `stp_active`. All six values stay as printed strings. The order follows the display, including across repeated headings.

A local annotation records the displayed `mode` and the row category `vlan_instance` or `mst_instance`. These counters are local to an instance. Adding them across instances cannot establish a count of unique physical ports, an individual port state or a working path.

| Evidence in the body | Result |
| --- | --- |
| Supported preamble, aligned heading, instance rows, divider and counted footer | Accept the table only when the stated instance count and every column total agree. |
| Complete supported summary with no instances and an explicit all-zero total | Return zero rows. `empty_summary` retains `explicit_zero` and the displayed mode. A classic summary without a mode retains a null value. |
| Missing or conflicting heading, unsupported mode, incomplete counts, duplicate instance, malformed line or trailing content | Withhold the entire table. |
| Blank, clipped before the final total, or carrying only a heading | Withhold the entire table. There is no proof of zero instances. |

The supported grids are a 22-character name column for wide summaries and a 20-character column for classic explicit zeros. Classic totals require their original right alignment. The preamble must have a reviewed combination of features, and every listed root or expanded root range must refer to a distinct instance in the table. The reader does not export a root list. A missing continuation that leaves an otherwise valid subset of roots is undetectable from instance totals alone. The reader cannot establish whether a filter omitted material before capture.

## Source boundaries

The published base spelling `show spanning-tree summary` appears on the [IOS family page](https://matrix.ipfabric.io/8.2.0/family/200121752) at row 223 and [IOS XE page](https://matrix.ipfabric.io/8.2.0/family/200121755) at row 233, counting data rows. The complete saved spelling contains a filter. The reader requires the full fingerprint and does not infer equivalence with an unfiltered request, abbreviation or another platform.

[Cisco's command reference, table 5](https://www.cisco.com/en/US/docs/ios-xml/ios/lanswitch/command/lsw-se-s1.pdf#page=36) documents the summary fields. [Cisco Genie for IOS XE](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_spanning_tree.py#L73-L107) names the six instance captures and separates totals. The [IOS parser](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/show_spanning_tree.py#L18-L28) inherits that definition. RelayMap independently checks the displayed numbers and rejects ambiguous or unsupported formats.

## Offline verification

Run the unit tests from the project root. The second command reads a separate local Genie checkout containing the [pinned public revision](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f). It verifies Git blob identities and reads expected Python literals without executing vendor code.

```text
python -m unittest tests.test_recorded_stp
python -m tests.verify_recorded_stp_sources PATH_TO_GENIEPARSER
```

The public fixture check covers 14 [IOS](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/tests/ShowSpanningTreeSummary/cli/equal) and [IOS XE](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowSpanningTreeSummary/cli/equal) paths with nine distinct input blobs. Four examples have an explicit command echo separated before parsing. Together the paths supply 133 instances, 798 instance cells, 70 footer cells and one classic explicit zero. These fixture results do not establish live device support.
