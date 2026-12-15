# Reading a saved IOS CEF table for a named VRF

This archive-only extension to [CEF detail](recorded-cef.md) examines an existing response. It cannot create requests or restore a named table into a live job.

The selected request must have the complete recorded IOS form, including its reviewed filter, and one valid VRF name. The name is case sensitive. Reserved names, including any spelling of Default, do not select this reader. A default-looking reply is insufficient evidence of the selected table. The numbered report retains a scope digest and the earlier evidence positions. Only a private table export includes per-prefix values and the printed name.

## Required evidence

All of these observations must come from the same attributed device log, in order.

1. A previously accepted [VRF inventory](recorded-vrf.md) must have one exact case-sensitive match. A later inventory cannot substitute for a missing earlier one.
2. One accepted unscoped IPv4 route table must provide the independently printed host routes used to check labeled recursion.
3. One accepted route table in this specific VRF must carry an explicit routing-table heading, the same scope digest and the same earlier inventory record, row and digest.
4. The named CEF response must have a matching heading and a nonzero table ID. The declared prefix count, epoch count and number of distinct sorted prefixes must agree. The supported layout reports zero non-forwarding prefixes.

Missing, ambiguous, stale or contradictory evidence withholds the table. The restriction to this ordering is a local acceptance rule. It does not describe every possible appliance schedule.

## Reading the two levels of a path

A BGP route can print a recursive next hop while CEF lists one or two child paths below it. The reader checks the recursive address against the named route. It checks each child IP and interface against the **entire multiset** printed for the corresponding unscoped OSPF host route. Dropping one child can leave the prefix count unchanged. Comparing all the earlier paths catches that loss. The terminal path order stays as displayed by CEF.

A recursive attachment has different evidence. Its next hop must agree with the named route, a same-display attached host and an independently checked connected prefix. An explicit different next-hop VRF must itself appear in the same inventory. The reader checks observed interface ownership when the connected route or attachment establishes an expected owner. It holds conflicts, counts abbreviations separately, and makes no ownership assertion for an unreported interface. A BGP-imported prefix alone cannot identify the containing VRF as its port owner.

* `recursive_rows` counts labeled recursive prefixes. `recursive_paths` counts their child paths.
* `attached_rows` counts recursive attachments. `cross_scope_rows` counts earlier route rows explicitly naming a different next-hop VRF.
* `direct_paths` counts nonrecursive numeric next hops. `membership_rows` counts supporting inventory comparisons on eligible rows. `abbreviation_rows` counts the subset using a reviewed short interface spelling.

These are local evidence counts. Agreement does not establish route leaking, cross-VRF reachability, traffic distribution or packet delivery.

## Projection and limits

The four [NTC columns](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_ip_cef_detail.textfsm) remain `ip_address`, `prefix_length`, `nexthop` and `interface`. An independent pass checks every physical section. A second pass compares these four columns with the pinned template after setting aside the separately verified local-label lines and the labeled recursive parents that the template cannot retain alongside their child paths. For recursive attachments, the template checks the original parent address and attached interface together.

In a private table, `recursive via` and `label` preserve the separate parent cells. `outgoing_label` follows the terminal path order. `local_label_info` keeps the prefix-local text. The selected metadata also retains printed VRF, epoch, flags and applicable RR attributes. Labels on repeated paths to the same recursive address must be consistent within the display. A different valid label can remain undetectable in the absence of independent evidence. No inferred label stack, forwarding state, or configured membership is produced.

[Cisco's named CEF command reference](https://www.cisco.com/c/en/us/td/docs/ios/ipswitch/command/reference/isw_book/isw_s1.html) shows recursive and terminal labels on separate lines. [Cisco Genie](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_routing.py#L1978-L2010) provides the forwarding vocabulary. The [route template](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_ip_route.textfsm) distinguishes the route's VRF, next hop, next-hop VRF and interface.

## Verify offline

Use a local copy of the Cisco reference used by the [forwarding verifier](../tests/verify_forwarding_sources.py) and local Git checkouts at [NTC e60dae3](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56) and [Genie 909afac](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f).

```text
python -m unittest tests.test_recorded_scoped_cef tests.test_recorded_cef tests.test_recorded_vrf
python -m tests.verify_recorded_scoped_cef_sources PATH_TO_CEF_REFERENCE_HTML PATH_TO_NTC_TEMPLATES PATH_TO_GENIEPARSER
```

The verifier checks six separately identified cells in a Cisco example. Its repair branch is unsupported. That example, six NTC examples and five prefix-specific Genie examples all stay ineligible as complete named displays. Public examples alone do not establish a complete same-device sequence. The unit tests use simulated displays to exercise that sequence and conflicting observations.
