# BGP peer details in saved IOS displays

The archive-only `bgp_peer_detail` reader yields one row per supported peer section, in printed order. Use it to inspect the state, address family and timers recorded at collection time. Nothing here sends a request, identifies a new target or proves present reachability. The private table can contain peer IPs, local addresses, router IDs and VRF names. Keep it with the source archive.

## Selection

The full base `show bgp all neighbors` appears at positions 19 and 26 in both the [IOS](https://matrix.ipfabric.io/8.2.0/family/200121752) and [IOS XE](https://matrix.ipfabric.io/8.2.0/family/200121755) CLI tables. See [Cisco’s command and field reference](https://www.cisco.com/c/en/us/td/docs/ios/iproute_bgp/command/reference/irg_book/irg_bgp4.html) and the pinned [IOS XE command binding](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_bgp.py#L4150-L4174). The [IOS class](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/show_bgp.py#L86-L91) inherits the same parser.

Only two full saved request hashes qualify. One covers an observed filtered recording in either family. The second covers a historical abbreviation observed in IOS. The second fingerprint has no independent live equivalence claim. The reader cannot generate the abbreviation. Base text alone, prefixes, the neighbor summary and an unsupported family do not select this table. Task ownership, delivery and response boundaries must pass first.

## Read a row

These strings use [Cisco Genie’s named groups](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_bgp.py#L2870-L2935) and its [connection and reset captures](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_bgp.py#L3020-L3056). Blank cells require an omitted optional field in a supported layout. A printed zero stays a zero.

| Columns | Meaning |
| --- | --- |
| `af`, `neighbor`, `vrf` | The outer address-family heading and printed peer identity. The VRF cell stays blank without an explicit label. |
| `remote_as`, `local_as`, `no_prepend`, `replace_as`, `link` | Printed AS spellings, supported local-AS modifiers and internal or external link label. The dotted form is preserved. |
| `bgp_version`, `router_id` | The reported protocol version and remote router ID. A reported all-zero ID on an inactive session never identifies another device. |
| `session_state`, `state`, `time` | Protocol state and optional up/down duration. The duration is not a wall-clock timestamp. |
| `last_read`, `last_write`, `hold_time`, `keepalive` | Activity ages and negotiated timer values where displayed. |
| `sessions`, `established`, `dropped`, `reset` | Active session count, connection totals and last-reset marker. No cause text is exported. |
| `local_host` | Local endpoint on the corroborated connection. Port numbers, detailed transport counters, descriptions, authentication and free-text details are outside the projection. |

The local annotation `state` records the lowercase protocol state. A separate `statistics` check reconciles the five printed message categories in both directions. `balanced` means exact agreement. `unreconciled` means a printed grand total exceeds the visible category sum in at least one direction. The cause is unknown. Do not infer missing traffic. A lower reported total withholds the table. `not_displayed` applies to supported idle sections without that panel. None of the message totals is projected as a peer or prefix count.

## Completeness and limits

The supported layouts use IPv4 endpoints in IPv4 Unicast or VPNv4 Unicast sections. Other reviewed family headings can appear without peer rows. A named VPN peer can advertise IPv4 Unicast. The capability and transport checks preserve these roles. A VRF label on a connected peer must agree with the nonzero connection table and the VRF option marker. For a connected peer, the remote endpoint must match the peer, and the active or passive role must agree with the observed port direction. The hold time must support the [BGP timer requirements](https://www.rfc-editor.org/rfc/rfc4271.html#section-4.2) in the supported nonzero-timer layout.

The reader checks each section through its final transport line or an explicit absence of an active connection. Unsupported layouts, explicit error text, duplicate identities, unexpected lines and contradictory session or connection counts withhold the entire display. Six ordered family layouts and their associated panels limit acceptance. Absence of a peer in a saved response does not prove absence from the device. A missing whole peer, an omitted optional line, or a truncated numeric field that is still valid can escape detection. In particular, a shortened router ID may still be a valid dotted value. Do not use this table as an identity or forwarding decision.

## Reproduce the checks offline

Run `python -m unittest tests.test_recorded_bgp` on the synthetic displays. Run `python -m tests.verify_recorded_bgp_sources GENIE_CHECKOUT MATRIX_DIRECTORY` with the [pinned checkout](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f) and unmodified family pages saved as `200121752.html` and `200121755.html`. The verifier reads the original expressions and paired [public fixtures 6 and 7](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowBgpAllNeighbors/cli/equal) as inert data. Their first physical lines are prompt echoes. It checks both complete post-echo bodies, all 44 raw cells, the paired expected values and 28 altered inputs. These fixtures cover two layouts. Other or older software may differ.
