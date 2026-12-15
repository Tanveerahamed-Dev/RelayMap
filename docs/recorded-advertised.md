# Saved BGP advertised routes

`bgp_advertised_routes` reads a historical, structured IOS-family reply for one peer. A row records the values shown by the local router. It cannot establish the attributes transmitted on the wire, acceptance by the peer, forwarding, or present reachability.

## How a display qualifies

1. The archive reader verifies the device, request echo, prompt and delivery. The selector requires an entire observed spelling and the exact recorded filter ending. A bare public command, a different filter, a legacy log or a related BGP display cannot qualify. The unscoped form is recognized for IOS and IOS XE. The named VPNv4 form is limited to IOS. These historical spellings carry no claim about which software version produced them. This reader adds no live requests.
2. A single earlier accepted [peer detail](recorded-bgp.md) in that device log must identify an established IPv4 peer in the correct family and exact scope. For a named scope, the [VRF inventory](recorded-vrf.md) must precede the peer detail and independently contain the same spelling exactly once. A refreshed inventory needs fresh peer evidence, including for zero prefixes. On a populated table, its numeric route distinguisher must agree with the one printed beside the same name.
3. The [all-family summary](recorded-bgp-summary.md) immediately after the detail must also have been accepted before this request. The reader rechecks the receipt digests, event order and complete family, peer and remote AS keys. A summary cannot disambiguate duplicate peers in different VRFs. Its local router ID and table version must agree with the populated display. The summary has no authority to assign a scope. Its last numeric column concerns received prefixes and can differ from the advertised total.
4. A populated reply needs the version line, full legend, aligned header, at most one matching scope line, one complete physical row per distinct explicit IPv4 prefix and the original count footer. The printed total must equal the row count. A clipped footer can lose a digit at the same time that rows disappear, so the reader requires the space after the number and the terminal newline. Unknown lines, wrapped paths, duplicate prefixes, missing metrics, malformed addresses and unsupported status or path forms withhold the whole table.

**Zero needs its own evidence.** The only empty form is the standalone printed zero with its observed blank line and terminal delimiters. It requires the same accepted earlier receipts. It prints no router ID, version or route distinguisher, so those display comparisons are unavailable. For a named zero, `rd_confirmed` remains false. A diagnostic, an empty response or a missing heading never supplies a zero.

## Reading the private table

The [Cisco IOS command reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/mpls/command/mp-cr-book/mp-s1.html) documents the neighbor and VPNv4 forms, including the advertised direction. The [pinned Cisco Genie bindings](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_ip_bgp.py#L659-L694) confirm the unfiltered stems. The [schema and named captures](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_bgp.py#L4315-L4466) supply the column names. The archived ending is checked separately by digest.

| Columns | Evidence |
| --- | --- |
| `neighbor`, `address_family` | Bound peer and family from the accepted detail. The table itself does not repeat the peer address. |
| `bgp_table_version`, `local_router_id` | The display's own version line, checked against the summary. |
| `route_distinguisher`, `default_vrf` | Printed named scope and its distinguisher, checked against the inventory. Both stay blank on an unscoped display. |
| `status_codes`, `prefix`, `next_hop` | The exact status symbols, explicit network and displayed next hop. An unspecified hop stays visible. |
| `metric`, `localprf`, `weight` | Right-aligned text. An empty local preference stays blank, distinct from a printed zero. |
| `path`, `origin_codes` | No AS or one decimal AS, followed by the separate origin marker. Only the observed IGP and incomplete markers are supported. |

The default proof contains event and row positions, digests, counts and fixed labels. Keep requests and extracted rows private. Event order and matching values cannot prove simultaneous observations or detect every internally consistent edit.

## Recheck offline

Run `python -m unittest tests.test_recorded_advertised` for synthetic controls. With TextFSM, PyYAML and the pinned repositories available locally, run `python -m tests.verify_recorded_advertised_sources GENIE_CHECKOUT NTC_CHECKOUT`. The verifier reads the [Genie revision](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f) as data and uses the [NTC template](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_ip_bgp_neighbors_advertised-routes.textfsm) at its pinned commit.

The verifier checks four named family sections and reproduces eleven NTC rows. Five individual rows in the [Genie IOS XE example](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpBgpNeighborsAdvertisedRoutes/cli/equal/golden_output3_output.txt#L8-L22) fit the reviewed grid. All forty cells agree with NTC. **Line 14 differs from the [paired Genie expectation](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpBgpNeighborsAdvertisedRoutes/cli/equal/golden_output3_expected.py#L72-L84).** The value 51712 ends under Metric, while the paired expectation places it under local preference. The verifier checks both differences explicitly. None of these public examples supplies a complete same-device receipt chain.
