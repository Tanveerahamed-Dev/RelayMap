# Saved IOS label forwarding detail

The offline `mpls_forwarding_detail` reader recognizes one complete filtered request fingerprint for IOS and IOS XE, plus one distinct legacy fingerprint seen in IOS recordings. The public base `show mpls forwarding-table detail` appears at [IOS row 110](https://matrix.ipfabric.io/8.2.0/family/200121752) and [IOS XE row 123](https://matrix.ipfabric.io/8.2.0/family/200121755). The base alone, abbreviations guessed from it and named or label-selecting variants do not qualify. The archive keeps the original framing and full request digest. There is no new active operation.

## Follow one path

A local label can have several outgoing observations. Each qualified path becomes one row in the original order. The first line must print the local label. Only a subsequent path in a verified sharing group may inherit it. The [IOS XE Genie source](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_mpls.py#L1777-L1824) supplies the 13 capture names. The projection preserves the displayed text, abbreviated interface names, counters and label markers.

| Cells | Evidence |
| --- | --- |
| `local_label`, `outgoing_label`, `prefix_or_tunnel_id`, `bytes_label_switched`, `interface`, `next_hop` | Fixed-width route or continuation. Only canonical IPv4 prefixes and the supported marked VPN form are admitted. A long marked prefix may use the exact observed backslash continuation. |
| `mac`, `encaps`, `mru`, `label_stack` | Printed lengths, receive unit and label-stack text. The encoded line corroborates the announced lengths, supported tag and numeric label. Raw link-layer addresses and encoded bytes stay out of the table. |
| `vpn_route` | Requires the VPN prefix marker, the associated printed scope and an exact scope match in an aggregate selector when present. |
| `method`, `slots` | Sharing lines stay with their original path. Two paths must jointly cover two slots, or four paths must jointly cover sixteen. An overlap or gap withholds the table. |

The [Cisco command reference](https://www.cisco.com/c/en/us/td/docs/ios/mpls/command/reference/mp_s2.pdf#page=53) explains the displayed table and encapsulation roles. This reader supports a bounded Ethernet layout. It keeps a numeric outgoing label, the explicit marker, a pop marker, a no-label marker and an aggregate observation distinct. A blank printed stack remains blank even if an encoded zero is present. Unsupported tunnels, arbitrary label stacks, mixed tables, unexpected scope lines or partial groups withhold the entire response.

## Independent global-path check

The archive caller must establish one earlier, qualified, unscoped CEF observation in the same attributed device log. The helper `confirm_cef` only receives its event number, rows, annotations and corresponding digests. These digests can bind the values but cannot independently establish device identity or chronology.

The check re-parses the MPLS response and compares every global tuple of local label, IPv4 prefix, verified Ethernet suffix and next hop against the earlier labeled CEF observations. Numeric outgoing labels must match. The receipt counts corresponding explicit markers separately. It also counts each MPLS pop marker paired with an absent CEF label. That absence cannot establish that a pop occurred.

The receipt contains fixed reason or basis information, event and table digests, and counts. Its `vpn_paths` count is outside the global comparison. Those paths rely on their own printed scope. A missing complete VPN section could go undetected. The comparison also cannot establish a physical path, forwarding equivalence, actual packet delivery or consistency between different collection times. Keep selected table exports and original evidence private.

## Verify offline

Run `python -m unittest tests.test_recorded_mpls` for simulated paths, shared groups, physical wraps, corruption and prior-evidence controls. For public sources run `python -m tests.verify_recorded_mpls_sources PATH_TO_IOSXE` using the directory containing [the pinned parser](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe). The optional `--fixtures` argument selects a separate [ShowMplsForwardingTableDetail equal directory](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowMplsForwardingTableDetail/cli/equal).

The verifier checks the source and three input pairs by Git blob identity, without importing the external parser. All three full fixture bodies are outside the supported layout. They include a named VPN request, a table containing additional prefix identifiers and a selected-label tunnel. The verifier separately checks the second example's first complete metadata section after changing indentation to tabs. This provides public field-level corroboration only. It does not demonstrate an accepted complete public device transcript or live hardware behavior.
