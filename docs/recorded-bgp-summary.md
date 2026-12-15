# Saved BGP summaries and their preceding peer details

`bgp_all_summary` checks the all-family summary against a [peer detail display](recorded-bgp.md) accepted immediately beforehand in the same device log. It adds no live operation. An ordinary summary, an intervening request, a detail from a different source or an unmatched request cannot establish this evidence.

The unfiltered base `show bgp all summary` occurs at [IOS row 27](https://matrix.ipfabric.io/8.2.0/family/200121752) and [IOS XE row 27](https://matrix.ipfabric.io/8.2.0/family/200121755). The [IOS class](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/show_bgp.py#L71-L75) inherits the [IOS XE binding](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_bgp.py#L2468-L2481). A separate stored digest recognizes an observed IOS abbreviation in historical logs. The abbreviated spelling is never generated or sent. This reader has no filter-removal rule or command expansion.

## What each cell means

The [pinned named capture groups](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_bgp.py#L2009-L2086) supply all 16 column names. Keep the selected table private because it contains operational values.

| Columns | Display evidence |
| --- | --- |
| `address_family`, `route_identifier`, `local_as` | The family header and the reported local router ID and AS. |
| `bgp_table_version`, `routing_table_version` | Separate local table counters. This bounded reader requires them to agree. |
| `our_entry`, `neighbor`, `version`, `as` | Peer heading cells. The optional marker is blank for the supported rows. The reader does not infer that a listed address belongs to the current router. |
| `msg_rcvd`, `msg_sent`, `tbl_ver`, `inq`, `outq` | Each printed message, table or queue value for this peer. |
| `up_down`, `state` | The displayed age or marker and the final state or prefix-count cell. |

The [Cisco field description](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_bgp/command/irg-cr-book/bgp-s1.pdf#page=119) distinguishes peer state from received prefixes. Keep the last cell as text. `Active`, `Idle` and `Idle (Admin)` remain different observed labels. A numeric cell can include an explicit zero. Missing or nonnumeric data never generates zero.

## What the comparison can establish

A physical candidate must first preserve the original field widths, parse all family blocks in order, and provide one row per unique peer within a family. Where a memory panel is present, the individual byte allocations must reconcile with its total. A numeric prefix cell requires a supporting network and path panel. Activity counters, elapsed times and message statistics are not required to remain identical across requests.

`confirm_detail` then rechecks the row projection and requires an accepted receipt from exactly the previous event. The caller enforces same-device provenance. The detail digest, witness role fields, peer cardinality and family/address/AS keys must agree. Duplicate peers that cannot be uniquely identified without VRF information withhold the entire candidate. These tests are local acceptance limits, not universal protocol constraints.

**A summary supplies no explicit VRF here.** A detail with a named scope contributes only to the aggregate count and peer-key checks. It is excluded from per-peer state agreement. No scope, default identity or endpoint is transferred from another request. For peers without a scope label, a numeric summary is compatible with an established detail. An administrative idle marker is compared at the broader idle level and counted separately.

An accepted row proves what the recorded summary printed. The detail does not independently establish how many prefixes were received. The proof preserves `prefix_counts_verified` as false. Loss of a complete optional qualifier that leaves valid text, a duplicated omission in both records, or an internally consistent edit can remain undetected. The observations do not establish forwarding or current reachability.

## Recheck offline

Run `python -m unittest tests.test_recorded_bgp_summary` for synthetic agreement, omission and receipt tests. Run `python -m tests.verify_recorded_bgp_summary_sources GENIE_CHECKOUT MATRIX_DIRECTORY` with the [pinned Genie checkout](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f) and the original `200121752.html` and `200121755.html` pages. The verifier reads source and fixtures as data.

Public examples 1 and 2 in the [IOS](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/tests/ShowBgpAllSummary/cli/equal) and [IOS XE](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowBgpAllSummary/cli/equal) directories yield two distinct projected tables. Across the four files, the verifier compares 38 physical rows, 608 named raw cells and 494 paired scalar values. All four samples lack an independently bound preceding detail, so archive acceptance remains withheld.
