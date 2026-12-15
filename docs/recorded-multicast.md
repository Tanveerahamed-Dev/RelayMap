# PIM and IGMP displays in saved Cisco IOS sessions

RelayMap reads these three IPv4 displays offline. A match requires an attributed IOS or IOS XE session and the fingerprint of the complete recorded request, including its filter. A matching base command, a named VRF or a different filter cannot select the reader. No dataset here creates a live request.

| Dataset | Published base text | [IOS](https://matrix.ipfabric.io/8.2.0/family/200121752) row | [IOS XE](https://matrix.ipfabric.io/8.2.0/family/200121755) row |
| --- | --- | ---: | ---: |
| `pim_neighbors` | `show ip pim neighbor` | 135 | 148 |
| `pim_interfaces` | `show ip pim interface` | 134 | 147 |
| `igmp_groups` | `show ip igmp groups detail` | 64 | 66 |

The row references count data rows in each family matrix. A heading alone is withheld, including a complete legend followed by no data. A display with just one malformed or ambiguous record also withholds the table. Matching headers, validated tokens and consistent counts still cannot prove a complete wire exchange.

## Checking two adjacent PIM displays

Each peer row preserves `nei_address`, `intf`, `uptime`, `expires`, `ver`, `dr_prio` and `mode`. The `DR` token is evidence of a marker in the saved legend. Its absence alone does not identify another router. The interface rows preserve `address`, `interface`, `version`, `mode`, `nbr_count`, `query_interval`, `dr_priority` and `dr_address`. The reader checks fixed column positions and keeps zero addresses distinct from addresses that equal the local address.

A clipped IPv4 address can still be syntactically valid. To accept interface rows in an archive, RelayMap also requires an accepted neighbor display immediately before them in that device's log. It checks the event number and the digest of the peer rows, then performs these checks.

1. Match interfaces using their exact displayed names. Never expand abbreviations.
2. Count distinct neighbor addresses on each interface and reconcile the printed count. Reject a local address listed as its own neighbor.
3. Match every nonlocal, nonzero designated-router address to a single peer marked `DR` on the same interface. A local or zero address cannot have a conflicting flagged peer.
4. Reject an unaccounted peer port, a missing preceding event or any discrepancy.

These are local corroboration rules. The checks can reject valid displays after a topology change. They cannot detect every omission, including a whole missing interface with no peers, or establish forwarding or connectivity. The interface annotation and peer receipt describe separate evidence.

The [Cisco PIM reference](https://www.cisco.com/en/US/docs/ios-xml/ios/ipmulti/command/imc-xe-3se-3850-cr-book.pdf#page=168) explains the interface display. The field names are the [Cisco Genie interface captures](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_pim.py#L528-L580) and [neighbor captures](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_pim.py#L1748-L1862). The [IOS parser](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/show_pim.py#L49-L90) inherits those definitions. This reader preserves the displayed values as strings. It supports the observed version-2 layouts only.

## Reading IGMP membership

Each row represents one printed interface and group pair. The columns `intf`, `group`, `flags`, `up_time`, `group_mode`, `expire` and `last_reporter` keep the group values. An empty `expire` means the layout did not print that cell. The literal timer `never` remains a separate value.

The local row annotation records either `explicit_no_sources` for a printed empty source list, or `source_table` for a populated one. The ordered `source` entries keep the displayed `source`, `up_time`, `v3_exp`, `csr_exp`, `forward` and `source_flags` cells. A source's uptime can differ from the group's uptime. Source-only changes affect the annotation digest even when the parent rows are identical.

Supported records have a known flag and mode combination plus a complete source section. Duplicate groups on one interface, repeated addresses in a group and missing list evidence stop the reader. No source is manufactured from an empty list. The absence of another complete group or source cannot be inferred because there is no independent grand total.

The reader recognizes only the reviewed interface stems and numeric component order. VLAN identifiers are limited to 1 through 4094. Day and week counters use a conservative local limit of 9999. The reader excludes the [IANA reserved multicast base address](https://www.iana.org/assignments/multicast-addresses/multicast-addresses.xhtml).

See the [Cisco IGMP reference](https://www.cisco.com/en/US/docs/ios-xml/ios/ipmulti/command/imc-xe-3se-3850-cr-book.pdf#page=125), [Cisco Genie group and source captures](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_igmp.py#L430-L596) and the [IOS inheritance](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/show_igmp.py#L18-L28). The [archive table export](archives.md) can contain operational addresses and names. Keep it private.

## Offline source checks

Run the tests from the project root. The second command reads a local Genie checkout containing the pinned [IOS](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/tests) and [IOS XE](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests) examples. It verifies the raw, argument and expected Git blob IDs. It reads expected values as literals without loading the upstream parser.

```text
python -m unittest tests.test_recorded_multicast
python -m tests.verify_recorded_multicast_sources PATH_TO_GENIEPARSER
```

The public check covers 15 paths with nine distinct input blobs, including six examples supplied with scope or group arguments. These six establish body layouts only. Across the paths the verifier checks 5 peers, 8 interfaces, 56 groups and 24 associated sources, a total of 635 cells. The independent public examples do not establish adjacency in a single recorded session.
