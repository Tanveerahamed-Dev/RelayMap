# Reading Cisco archive outcomes

A match selects a reader for one attempt. It says nothing yet about whether the response is usable. A parsed result has passed the checks for that reply. Open the original position to see the evidence.

| Outcome | What the reply supports |
| --- | --- |
| With rows | The reader verified one or more observations. A disabled setting and a printed counter value of zero can each be part of a populated row. |
| Verified zero | A complete, supported layout printed a numerical total of zero. |
| Explicit absence | The device stated that the selected configuration was absent. There was no numerical count. |
| Withheld | The reader could not establish a result. The status retains the reason. |

The four rows above partition matched attempts. Unmatched requests are counted separately. The previous archive parser may already have accepted a reply whose cells needed correction. **Corrected projection** preserves the original row digest. **Archive recovery** preserves the earlier refusal.

## When the reader reports an explicit zero

| Display | Required evidence | Still unknown |
| --- | --- | --- |
| [Spanning tree summary](recorded-stp.md) | Complete supported heading, grid and all-zero total with no instance records | An unprinted mode and the completeness of any root-list continuation |
| DHCP snooping binding table | Entire six-column heading, matching divider and printed binding total of zero | Whether the device had other entries outside this request or at a different time |
| [BGP advertised routes](recorded-advertised.md) | Exact standalone footer and delimiters, established peer, linked summary and earlier inventory for a named VRF | No table version, router ID or route distinguisher appears in the zero display |

The [pinned NTC table](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_dhcp_snooping_binding/provided_output.raw) confirms the column layout and a positive total. [Cisco shows an explicit zero](https://www.cisco.com/c/en/us/support/docs/cloud-systems-management/catalyst-center/224569-troubleshoot-dhcp-in-layer-2-only-vlan.pdf#page=48). RelayMap requires one of the two checked indentations and rejects any additional nonblank line. The saved-table recovery leaves the standard reader's refusal reason in `archive_recovery`. Only the archive reviewer can recover this result. Neither an ordinary response file nor a live collection job can be restored from it.

A query for a different DHCP role can print headings without a total. This remains unresolved. A blank, rejected login, missing echo, cut display, stale VRF inventory or ambiguous role also provides no positive zero evidence.

## Explicit absence and printed settings

[Peer policy templates and SPAN sessions](recorded-absence.md) have separate, complete absence statements. The filter, earlier failed attempts and exact command role matter. The result applies only to the selected role. An incomplete list, bare heading or silent response remains withheld.

[DHCP snooping status and statistics](recorded-dhcp-stats.md) are independent displays. A disabled observation does not erase the printed counters or establish the binding count. [UDLD](recorded-udld.md) includes only complete port-state sections. Each interface mentioned without a subblock is checked against the earlier inventory and retained separately in a private table. It contributes no state.

## Status without a table

The [IOS](https://matrix.ipfabric.io/8.2.0/family/200121752) and [IOS XE](https://matrix.ipfabric.io/8.2.0/family/200121755) references list the NetFlow export display. [Cisco's disabled example](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/netflow/configuration/15-s/nf-15-s-book/cfg-nflow-aggr-cache.pdf#page=29) and [counter definitions](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/netflow/command/nf-cr-book/nf-02.pdf#page=104) explain the main-cache status. In the saved exports, two exact layouts report version 1 disabled for that cache. After the session, echo, prompt and terminal checks, the reader requires the exact request digest and a full normalized five- or nine-line digest. Either form supports only the stated main-cache status. It provides no claim about missing counters, configured collectors, other caches or end-to-end flow delivery. This status stays in the unmatched tally.

[Multicast forwarding disabled](recorded-mroute.md) is also distinct from an empty route table. [PIM and IGMP](recorded-multicast.md) headers without records stay withheld. Interface replies require the immediately preceding PIM neighbor evidence on the same device and counter agreement.

## Cross-checks for Cisco results

| Evidence | What must agree | What stays separate |
| --- | --- | --- |
| [VRF routes and ARP](recorded-vrf.md) | A single earlier verified inventory and a matching named table or unambiguous interface membership. A newer failed inventory invalidates an earlier success. | Scope-specific evidence never supplies a default-table comparison. |
| [VRF detail](recorded-vrf-detail.md) | Verify source columns, wrapped labels and address families before using interface membership. | Stitching occurrences stay separate from ordinary route targets. The prior digest remains visible. |
| [Legacy VRFs](recorded-legacy-vrf.md) | Compact inventory and subsequent requests must have their own paired markers. | Compact scope evidence cannot establish a full detail table. |
| [Inherited route fields](recorded-vrf-inherited.md) | A complete path must reconcile with an independent projection of the same reply. | A whole omitted field can still look valid. |
| [Routing protocols](recorded-protocols.md) | Preserve each routing source under its own process. | A source record alone cannot confirm a live adjacency. |
| [BGP summary](recorded-bgp-summary.md) | Match the immediately preceding peer detail by family, neighbor and remote AS. | Received and advertised prefixes describe different directions. |
| [BGP advertisements](recorded-advertised.md) | Check the peer, earlier summary, complete grid and advertised total. A named inventory must precede the peer evidence. | Acceptance or installation by the other router remains unknown. |
| [CEF detail](recorded-cef.md) | Every numeric path must agree with the earlier unscoped routes. Local roles and adjacency checks have distinct evidence. | The order of printed paths is retained. No claim of reachability or packet delivery. |
| [Spanning tree detail](recorded-tree.md) | Detail and summary are interpreted independently. Compare counts only for a unique pair from one device log. | Broken port states remain unclassified. A later summary cannot admit a failed detail display. |
| [OSPF interfaces](recorded-ospf.md) | Visible sections and adjacency counts must match their printed roles. | Neighbor counts and adjacent neighbor counts can differ. |
| [BGP peers](recorded-bgp.md) | Peer and family fields are checked independently of the printed message statistics. | A grand total above the listed categories is labelled unreconciled. No hidden message count is invented. |
| [Routes and standby groups](recorded-tables.md) | The complete role-specific records must agree with printed headings and the corroborated cells. | Authentication data is excluded. A supported printed group is an observation of that display. |
| [Host tables](recorded-hosts.md) | The resolver settings and wrapped address lines must each be attributable to their own records. | Resolver-only evidence gives no host count. No name lookup occurs. |
| [Experimental versions](recorded-version.md) | A narrow fallback recovers only two fields and rechecks the rest against the ordinary row. | A version recovered this way cannot authorize a live platform choice. |
| [Saved IOS spellings](recorded-ios.md) | The whole request and supported response role must agree. | A legacy abbreviation cannot change the live allowlist. |

**Comparison rule.** A reordered table must still preserve each row's attached evidence. A mode or marker change remains a context change even when the rows moved. The comparison preserves duplicates.

### Label and VLAN evidence

The [MPLS reader](recorded-mpls.md) checks the complete set of global path tuples against earlier, qualified CEF rows from the same log. It records VPN paths separately. A missing CEF label cannot confirm that a label was popped.

The [LDP comparison](recorded-ldp.md) needs one qualifying CEF display, one LDP peer display and one MPLS forwarding display in that order. Open any of the three events to see which LDP discovery addresses and interfaces also appear in the other tables. A different interface and a missing address have distinct counts. A retry can make the comparison unavailable while leaving the individual tables usable. No printed peer total establishes completeness.

[Named CEF](recorded-scoped-cef.md) additionally requires one earlier matching inventory, ordinary route table and named route table. Each accepted display carries the linked event numbers and table digests. A route pointing to another scope does not establish packet delivery. The private name is suppressed in the default report.

[IGMP snooping](recorded-snooping.md) uses the `igmp_snooping` reader. The legacy `snooping` selection refers to DHCP bindings. IGMP global settings are display-level qualifiers, so repeated copies count once per display. Group membership and router ports require other observations.

## Choosing the next case to investigate

On the Coverage tab, distinguish a full published spelling from a public base followed by a recognized filter. Only the exact base is shown for filtered references. The saved hash covers the whole request. A filter link cannot select a reader or authorize another command. A nonempty reply is a candidate for review. Diagnostic and control screens are intentionally conservative and do not infer hardware support.

`events.csv` distinguishes private scope identifiers by hash and reports the source event used for corroboration. `devices.csv` and `coverage.csv` keep unbound reply reasons separate. `archive.json` holds machine-readable status and digests. Explicitly selecting a table replays the original inputs and writes sensitive rows into a separate private folder. Keep all reports and receipts local.
