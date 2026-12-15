# Saved IOS routing processes

The offline `routing_protocols` reader is tied to the complete stored request for IOS and IOS XE. A separate full fingerprint covers the observed legacy IOS spelling. The related public base is `show ip protocols` at [IOS row 171](https://matrix.ipfabric.io/8.2.0/family/200121752) and [IOS XE row 188](https://matrix.ipfabric.io/8.2.0/family/200121755). Neither the base text alone nor a named VRF argument selects the reader. There is no live operation.

## What qualifies

A non-stop forwarding awareness banner by itself yields `routing_protocol_banner_only`. It supplies no process row or evidence of an empty routing table. The reader checks the entire response. A vendor diagnostic, duplicate process, unavailable required section, unrecognized panel, unsupported control, unbalanced area count or clipped footer withholds the table.

Every supported process must have its own heading, expected body, information-source title, aligned column heading and final distance statement. The reader accepts the reviewed application, OSPF, BGP, EIGRP and RIP layouts. It checks process-specific context before qualifying the source table. It does not expose filter names, redistributed network lists, operator policies, keys, credential values or an inventory of peers. A nonempty ancillary field in the supported RIP interface layout withholds the response.

## Read the result

Each main row covers one process section. Text values preserve printed numbers. Unsupported cells stay blank. The [Cisco field descriptions](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_pi/command/iri-cr-book/iri-cr-s1.html) distinguish process attributes from the list of routing information sources. The names used here are [Cisco Genie captures](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_protocols.py#L318-L405) and [RIP timer captures](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_protocols.py#L441-L447).

| Fields | Scope |
| --- | --- |
| `protocol`, `pid` | Printed process name and identifier, if present |
| `router_id`, `max` | Displayed router identifier where available and maximum path count |
| `areas`, `normal`, `stub`, `nssa` | OSPF area counts, checked against their printed total |
| `num`, `internal`, `external`, `local` | Single default distance or the applicable named distances |
| `update_interval`, `next_update`, `invalid_interval`, `holddown_interval`, `flush_interval` | RIP update and expiration timers |

The EIGRP layout is checked independently, including repeated distance and maximum-path fields. [Cisco's EIGRP reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_eigrp/command/ire-cr-book.pdf#page=200) documents the process identifier, router identifier, timer and distance roles. A header naming a process does not certify that a peer is operating.

## Check the attached sources

Each corresponding observation in the selected local table has a `routing_information_sources` list. Read `gateway`, `distance` and `last_update` together at the same position. The timer is the recorded age. No wall-clock date or live reachability is inferred. The source area is separate from neighbor, network and interface lists.

* `sources_displayed` indicates physical source lines for the process.
* `no_source_rows_displayed` means the complete source heading and distance footer enclosed no visible rows.
* `repeated_source_rows` preserves both lines of one reviewed repeated pattern. A shifted occurrence requires the same values in the following aligned occurrence. No claim about why they repeat is made. Count positions separately from distinct gateways.

The format has no independent count of all processes or all source entries. A missing whole section or an entirely removed line can leave a coherent remainder. A shorter numeric field that still satisfies the supported spelling can also go undetected. The reader makes no forwarding or topology decision from this evidence. Protect the original archive and selected rows as private network data.

## Reproduce the checks

Run `python -m unittest tests.test_recorded_protocols`. For a separate public replay, run `python -m tests.verify_recorded_protocols_sources PATH_TO_IOSXE` with the directory containing [the pinned IOS XE parser](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe). Use `--fixtures` to specify a separate [ShowIpProtocols equal folder](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpProtocols/cli/equal).

The verifier checks the parser and six input and expectation pairs by Git blob identity. It reads expected literals without executing upstream source. One public reply after separating its command echo corroborates three process rows and six source entries. Five other examples include unsupported IS-IS, alternate RIP or named-scope evidence and stay withheld. The public replay does not establish live-device behavior.
