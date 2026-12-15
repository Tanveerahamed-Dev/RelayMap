# Reading Cisco archive outcomes

Each attempt has one original log position. A match identifies a reader. A parsed result has passed the checks for its specific reply. Check the row count and the evidence for an explicit zero before using a result as evidence of absence.

## When the reader reports an explicit zero

| Display | Required evidence | Still unknown |
| --- | --- | --- |
| [Spanning tree summary](recorded-stp.md) | Complete supported heading, grid and all-zero total with no instance records | An unprinted mode and the completeness of any root-list continuation |
| DHCP snooping binding table | Entire six-column heading, matching divider and printed binding total of zero | Whether the device had other entries outside this request or at a different time |

The [pinned NTC table](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_dhcp_snooping_binding/provided_output.raw) confirms the column layout and a positive total. [Cisco shows an explicit zero](https://www.cisco.com/c/en/us/support/docs/cloud-systems-management/catalyst-center/224569-troubleshoot-dhcp-in-layer-2-only-vlan.pdf#page=48). RelayMap requires one of the two checked indentations and rejects any additional nonblank line. The saved-table recovery leaves the standard reader's refusal reason in `archive_recovery`. Only the archive reviewer can recover this result. Neither an ordinary response file nor a live collection job can be restored from it.

A query for a different DHCP role can print headings without a total. This remains unresolved. A blank, rejected login, missing echo, cut display, stale VRF inventory or ambiguous role also provides no positive zero evidence.

## Status without a table

The [IOS](https://matrix.ipfabric.io/8.2.0/family/200121752) and [IOS XE](https://matrix.ipfabric.io/8.2.0/family/200121755) references list the NetFlow export display. [Cisco's disabled example](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/netflow/configuration/15-s/nf-15-s-book/cfg-nflow-aggr-cache.pdf#page=29) and [counter definitions](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/netflow/command/nf-cr-book/nf-02.pdf#page=104) explain the main-cache status. In the saved exports, two exact layouts report version 1 disabled for that cache. After the session, echo, prompt and terminal checks, the reader requires the exact request digest and a full normalized five- or nine-line digest. Either form supports only the stated main-cache status. It provides no claim about missing counters, configured collectors, other caches or end-to-end flow delivery. This status stays in the unmatched tally.

[Multicast forwarding disabled](recorded-mroute.md) is also distinct from an empty route table. [PIM and IGMP](recorded-multicast.md) headers without records stay withheld. Interface replies require the immediately preceding PIM neighbor evidence on the same device and counter agreement.

## Choosing the next case to investigate

On the Coverage tab, distinguish a full published spelling from a public base followed by a recognized filter. Only the exact base is shown for filtered references. The saved hash covers the whole request. A filter link cannot select a reader or authorize another command. A nonempty reply is a candidate for review. Diagnostic and control screens are intentionally conservative and do not infer hardware support.

`events.csv` distinguishes private scope identifiers by hash and reports the source event used for corroboration. `devices.csv` and `coverage.csv` keep unbound reply reasons separate. `archive.json` holds machine-readable status and digests. Explicitly selecting a table replays the original inputs and writes sensitive rows into a separate private folder. Keep all reports and receipts local.
