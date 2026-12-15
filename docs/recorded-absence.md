# Explicit absence in IOS and IOS XE recordings

A device can answer a request by stating that the requested configuration is absent. RelayMap records this as `explicit_absence`. The response has no table rows, vendor fields or printed numerical count. The empty list alone does not establish absence. Read the state in the event or selected table.

| RelayMap dataset | What the saved reply states | What remains unknown |
| --- | --- | --- |
| `bgp_peer_policy_templates` | The local device reports no BGP peer policy templates for this request. | Directly assigned policies, peer session templates and the presence or state of BGP neighbors. |
| `span_sessions` | The local device reports no SPAN configuration in this display. | Other monitoring mechanisms, another device's configuration and whether any traffic was copied. |

## Why these observations qualify

The archive must first establish the device, a structured session, successful delivery, an exact request echo and the closing prompt. The reader pairs a full saved request fingerprint with one full reply fingerprint for that role. The saved filter, spaces and line endings matter. A bare public command, a legacy marker, a similar sentence, an empty body, headings alone or a second line of data cannot establish absence. The proof belongs to that one event. Earlier errors remain errors, even when a later request succeeds.

The reader withholds populated displays. It never issues a command and adds no live or restore option. Fingerprints bind these observations to specific bytes. They cannot establish authenticity of the original archive, prove unfiltered equivalence or establish current network state.

## Sources and checks

The [IOS matrix](https://matrix.ipfabric.io/8.2.0/family/200121752) lists the base requests in rows 30 and 152. The [IOS XE matrix](https://matrix.ipfabric.io/8.2.0/family/200121755) lists them in rows 30 and 165. The public references establish the scope of each base request. The two accepted reply fingerprints come from reviewed recordings.

- Cisco describes the scope of [local BGP peer policy templates](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/iproute_bgp/command/irg-cr-book/bgp-s1.pdf#page=122). [Genie's IOS class](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/show_bgp.py#L113-L115) inherits the [IOS XE template reader](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_ip_bgp.py#L1201-L1219), which distinguishes named and general requests.
- Cisco documents the [SPAN session display](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst3650/software/release/3e/consolidated_guide/command_reference/b_consolidated_3650_3e_cr/b_consolidated_3650_3e_cr_chapter_0111.pdf#page=27). The [Genie monitor reader](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_monitor.py#L67-L89) takes a session argument. Its [published fixture](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowMonitor/cli/equal/golden_output7_arguments.json) selects all sessions.

Run `python -m unittest tests.test_recorded_absence` for simulated paired fingerprints and corruption checks. With the project dependencies, PyYAML, a local [pinned Genie checkout](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f) and the two original matrix pages named by family number with the `.html` extension, run `python -m tests.verify_recorded_absence_sources GENIE_CHECKOUT MATRIX_DIRECTORY`. This verifies the source bytes, compares the public selectors and checks that the reader withholds all four populated public examples. No public example in this check establishes an accepted absence.
