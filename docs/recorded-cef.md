# Reading labeled IOS CEF tables from saved sessions

RelayMap can recover a narrow default-table layout when the ordinary `cef_detail` parser reports `unrecognized_output`. This is an archive-only check. It cannot authorize a device session, change a live parser, restore a different request or establish packet delivery.

## What qualifies

The [IOS matrix](https://matrix.ipfabric.io/8.2.0/family/200121752) lists `show ip cef detail` in data row 185. Recovery requires the exact fingerprint of one previously observed **filtered** IOS request and a correctly attributed, framed reply. A similar command, another family, a named VRF or a body that merely looks like the default table cannot qualify. Replay testing found two differently scoped requests that returned body bytes identical to an eligible default display. Both stayed outside the reader.

The reader requires the earlier accepted route display and the CEF display to come from one attributed log. It then checks all of the following.

1. The CEF header identifies the default VRF and table ID `0x0`. The advertised total, forwarding count, epoch count and number of unique printed prefixes agree. This supported layout reports zero non-forwarding prefixes.
2. Prefixes are canonical and in order. Each section has the same epoch as the table. All seven supported special dispositions retain their exact prefixes and actions. Unrecognized lines, control bytes, duplicate labels within the local label space, and mismatched roles stop recovery.
3. A connected prefix owns distinct network and broadcast receive entries, a local receive entry and supported adjacent hosts on the same printed interface. The dependent records and counts must agree. The opaque terminal hexadecimal token in the adjacency line is checked for shape only and is never exported as an identity.
4. Every numeric next hop requires a same-port attached host and a covering connected prefix in the CEF display. A narrow exception permits a single default-route subinterface outside the connected networks when the earlier routing table prints that exact tuple. It cannot point back at a local receive address. The exception has no independent CEF adjacency.
5. One earlier, accepted, unscoped IOS route table must have a verified row digest. RelayMap compares every prefix, next-hop address and interface as a multiset, including multiplicity. It separately checks the corresponding connected and local entries. A missing earlier table, later table, duplicated candidate, named VRF, conflicting peer, or missing parallel path withholds the entire result.

The two displays can list equivalent paths in different orders. The multiset check permits that variation while the output preserves **CEF display order**. It does not conflate simultaneous route alternatives or expand interface abbreviations. A valid device that changes between commands can fail this conservative check. A route tuple with no printed VRF label does not establish VRF membership, inter-VRF forwarding or neighbor reachability.

## Reading the rows

The [NTC template](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_ip_cef_detail.textfsm) defines `ip_address`, `prefix_length`, `nexthop` and `interface`. RelayMap first validates every original section, including the prefix's local label. It excludes only those already validated local-label lines from a second pass through the unmodified, digest-checked template. Every native cell and list position must match the independent reading. The resulting rows are not a graph of actual forwarded packets.

The private table's row annotations keep the displayed epoch, flags, sharing marker and local disposition separate. A local label remains on its prefix. The ordered `outgoing_label` list corresponds to numeric next hops, with an empty string for an unprinted value and the printed `explicit-null` token preserved. A receive or drop action has no outgoing label list. Changing a label can change the annotation digest while leaving the four table columns unchanged.

The masked receipt records the earlier event and its row digest. `route_prefixes` counts prefixes with numeric next hops. `route_paths` counts those path positions. `adjacent_paths` counts the subset corroborated by a same-display attached host. `prior_paths` counts only the exceptional path that lacks this corroboration and has an earlier `route_row` reference. Every numeric path requires the earlier table.

## Evidence and limits

[Cisco's CEF command reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipswitch/command/isw-cr-book/isw-s1.html) documents the table and epoch counters. [Cisco's label example](https://www.cisco.com/c/en/us/td/docs/routers/asr920/configuration/guide/iproute/iri-xe-3s-asr920-book.pdf#page=21) distinguishes local labels, RR metadata and labeled next hops. [Cisco Genie](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_routing.py#L1978-L2010) documents the prefix, interface, flag and path-label vocabulary. Its [prefix capture expressions](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_routing.py#L2072-L2105) and [RR source fields](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_routing.py#L2979-L2980) are additional field references. RelayMap uses these terms for local annotations. Ordinary numeric labels are bounded to 16 through 1,048,575. [RFC 3032](https://www.rfc-editor.org/rfc/rfc3032#section-2.1) describes the 20-bit field and reserved values.

These checks cannot detect a plausible, distinct, in-range substitution for a label when no independent source supplies the expected value. They cannot establish that a filter retained everything, that two displays omitted nothing in common, or that the device actually installed a working path. Recursive entries, repair paths, bracketed backup labels, older version-based headers, named tables and unconfirmed layouts stay unsupported by this additional reader.

## Reproducing the public checks

Run the unit tests from the repository root. The second invocation reads existing local Git objects from the pinned NTC and Genie checkouts. It does not run the upstream Python fixtures.

```text
python -m unittest tests.test_recorded_cef tests.test_forwarding
python -m tests.verify_recorded_cef_sources PATH_TO_NTC_TEMPLATES PATH_TO_GENIEPARSER
```

The six [NTC examples](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_ip_cef_detail) retain their ordinary outcomes. The complete example corroborates seven special dispositions. Five [Genie examples](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpCefDetail/cli/equal/) target individual prefixes and are held as whole-table evidence. In case 5 the [argument](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpCefDetail/cli/equal/golden_output_5_arguments.json) and [printed prefix](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpCefDetail/cli/equal/golden_output_5_output.txt) differ. The check explicitly preserves this discrepancy. No public example in this set independently demonstrates an entire labeled table paired with an earlier route display. The unit tests exercise the full relationship with simulated data.
