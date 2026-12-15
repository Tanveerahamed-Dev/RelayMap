# Saved Cisco IOS LDP peers

The private `ldp_peers` table contains one row per accepted Label Distribution Protocol (LDP) peer section, in display order. It records what the device reported at collection time. A row cannot establish present reachability, a physical link, a label forwarding decision or packet delivery.

## Which records qualify

The archive must establish the IOS family, request and reply boundaries. The reader compares the full saved request against two distinct fingerprints. One belongs to a filtered structured request. Its base, `show mpls ldp neighbor all detail`, appears at [IOS matrix row 114](https://matrix.ipfabric.io/8.2.0/family/200121752). The other fingerprint belongs to an observed legacy recording. The legacy spelling has no proven equivalence to the published base.

The base alone, alternative spellings and other families cannot select this table. The reader adds no live command. Keep the archive and selected tables private.

## Follow one peer

The peer header establishes the two identifiers. The TCP line must agree with both addresses in this layout. The discovery source and its two timers belong to that peer, followed by the peer's bound addresses. A separate session timer line follows the addresses. The reader checks both capability lists before it accepts the section.

| Saved cells | How to read them |
| --- | --- |
| `peer_ldp`, `label_space_id`, `local_ldp_ident` | The peer address and its label space are separate cells. The local identifier retains its suffix. Both spaces must be zero. |
| `state`, `msg_sent`, `msg_rcvd`, `last_tib_rev_sent`, `uptime` | The printed session state, counters, revision and elapsed time. The reader preserves time text in clock or day-and-hour form. |
| `interface`, `ip_address` | The discovery interface and the source address on its line. The source can differ from the peer identifier. This layout requires two distinct addresses. |
| `holdtime_ms`, `hello_interval_ms` | Discovery hold time and hello interval, in milliseconds. |
| `address_bound` | The ordered list of addresses advertised by this peer. The peer identifier and discovery source must both appear. |
| `peer_holdtime_ms`, `ka_interval_ms`, `peer_state` | Session hold time and keepalive interval, in milliseconds, followed by the printed peer state. |

For example, a simulated discovery pair of 15,000 and 5,000 ms gives the hello timeout and send interval. A separate 180,000 and 60,000 ms pair describes the session. The table keeps all four printed numbers as text. It preserves address order across wrapped lines. Authentication text, TCP ports and internal identifiers stay out of the projection.

[Cisco IOS Table 73](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/mpls/command/mp-cr-book/mp-s2.html#wp1028137600) explains these roles. [Genie's IOS class](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/show_mpls.py#L42-L77) inherits the [IOS XE field schema and captures](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_mpls.py#L532-L671). Its [detail selector](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_mpls.py#L898-L914) differs from the published all-scope base. The field comparison gives no authority to substitute requests.

## Acceptance limits

The supported IOS layout has one local identifier, no printed VRF, one Ethernet discovery source per peer, the printed states `Oper` and `estab`, one recognized authentication-status marker and matching four-item capabilities in each direction. An absent VRF header supplies no VRF name. Targeted discovery, multiple sources, nonzero label spaces, named scopes, other states and unrecognized lines withhold the entire reply.

The reader requires peer ordinals from zero without gaps, distinct positive UIDs, distinct interfaces and non-overlapping bound addresses. It accepts fixed 16-character address cells in the observed wraps of two, four or four plus four plus three. The local address cannot appear among these cells. These restrictions describe a narrow archive layout. Other valid Cisco displays can fall outside it.

The lower TCP address must carry port 646 and the other port must be in the supported range 1024 through 65535. See [RFC 5036 on connection roles](https://www.rfc-editor.org/rfc/rfc5036.html#section-2.5.2) and [the LDP port](https://www.rfc-editor.org/rfc/rfc5036.html#section-3.10.1). Both finite hold times must represent whole seconds, and each positive send interval must be shorter than its own hold. The reader excludes the reserved infinite [hello hold](https://www.rfc-editor.org/rfc/rfc5036.html#section-3.5.2) and checks the separate [session hold](https://www.rfc-editor.org/rfc/rfc5036.html#section-3.5.3) against its own range.

**Completeness remains unknown.** There is no printed peer or address total. Losing a whole final peer can leave a valid shorter display. Losing both continuations from an eleven-address list can also leave a valid four-address list if the peer and discovery addresses remain. A failed or empty read supplies no evidence of zero peers.

## Compare the same log's forwarding observations

The optional comparison asks where the printed LDP **discovery address and interface** also occur. It uses neither the peer identifier nor another address in the bound list as a substitute. The three comparison groups are as follows.

| Group | What counts once |
| --- | --- |
| `cef_adjacencies` | An attached host in the qualified [default CEF display](recorded-cef.md). An attached network prefix or local receive entry cannot stand for a peer. |
| `cef_via_paths` | Each next hop on each prefix, including individual paths in a sharing group and the default route. A default route on a subinterface can lack an attached host or an LDP counterpart. |
| `mpls_global_paths` | Each unscoped [MPLS path](recorded-mpls.md) already checked against that CEF display. Only the printed `Et` prefix is expanded to `Ethernet`. The numeric suffix must match exactly. Named VPN paths are counted separately and excluded. |

For each group, `paired`, `different_interface` and `address_absent` partition the printed entries. A different interface means the address occurs in the other table but no complete pair agrees. The corresponding `sources_` counts ask the reverse question, once per LDP source. If ten next hops use one discovery pair, they contribute ten paired paths and one paired source. `sources_in_all_three` counts the LDP pairs present in every group.

The archive caller establishes a single attributed IOS log and one eligible observation of each kind, ordered default CEF, LDP and then MPLS. A missing, failed, repeated or out-of-order observation leaves the comparison unavailable. The comparison rechecks table digests, CEF annotations and the prior CEF reference and label counts in the MPLS receipt. It also checks that each attached host belongs to the connected network on its printed interface. That network must retain its network address, broadcast address and local receive entry. The original CEF reader checks printed cover references and totals before this comparison.

The result contains event positions, SHA-256 fingerprints and aggregate counts only. A conflicting or incomplete receipt leaves the comparison unavailable. The original observations retain their own status. Digests bind the projected values. They cannot establish origin or detect an internally consistent substitution with recomputed digests. For example, a reordered LDP table or loss of an unrelated loopback may leave every compared pair intact. The archive caller must verify identity, order and available completeness evidence against the original log.

These are correspondences between saved displays taken at different times. A missing counterpart alone does not establish a fault. The comparison cannot establish how a peer was discovered, complete peer inventory, a physical connection, actual forwarding or packet delivery.

## Reproduce the checks offline

Run `python -m unittest tests.test_recorded_ldp tests.test_archive_ldp_check` for simulated displays, role checks, corruption, directional counts and receipt validation. Run `python -m tests.verify_recorded_ldp_sources PATH_TO_PARSER` with the [pinned Genie parser directory](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser) containing both `ios` and `iosxe`.

The verifier checks Git blob identities for both source files and three fixture pairs. IOS and IOS XE share one pair, leaving two distinct displays with three distinct peer sections. Both full displays are withheld. Their extra features include additional capabilities, other interfaces and targeted discovery. The verifier checks the overlapping fields against the expected public results without importing the external parser. For the separate simulated archive comparison only, it removes a trailing semicolon from the uptime line before applying Genie's pattern. RelayMap requires that delimiter in the saved layout.
