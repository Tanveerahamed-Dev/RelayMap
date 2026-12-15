# Saved Cisco IOS DHCP snooping status and counters

The archive reviewer keeps the switch state, packet counters and lease bindings separate. A saved display can report the switch disabled and still contain three valid counter readings in a different reply. Each accepted reply here contributes **one observation**, even when every printed counter is zero.

| Saved reader | What the selected private table contains |
| --- | --- |
| `dhcp_snooping_status` | A Boolean `enabled` value of `false` only when the complete supported display explicitly says the switch feature is disabled. |
| `dhcp_snooping_statistics` | Three separate decimal strings. `packets_forwarded`, `packets_dropped` and `packets_dropped_from_untrusted_ports` preserve the displayed counts, including `0`. |
| Existing `snooping` | The independent DHCP binding reader. Only a binding reply can establish its displayed count. |

## What qualifies

The caller must establish a structured IOS session, exact saved request, delivery, echo and prompt boundaries. Each reader checks its own complete recorded spelling by digest. Neither public base alone selects a reader. No live operation is added. Other device families and legacy markers stay outside these bindings.

- The [Cisco IOS switch reference](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960/software/release/15-2_1_e/command/reference/cr_2960/cli2.html#show_ip_dhcp_snooping) distinguishes the feature state from the binding display. The switch base also appears at [IOS matrix row 52](https://matrix.ipfabric.io/8.2.0/family/200121752). The corresponding [IOS XE row 54](https://matrix.ipfabric.io/8.2.0/family/200121755) does not establish an IOS XE reply layout.
- The [Cisco IOS statistics reference](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960/software/release/15-2_1_e/command/reference/cr_2960/cli2.html#show_ip_dhcp_snooping_statistics) shows the three summary counters and a separate detail form. The field names follow the [pinned Cisco Genie summary schema](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_dhcp.py#L561-L606). The statistics base is absent from both cited matrix pages. Its evidence comes from Cisco and the saved request.

## Reading the result

**Switch state.** IOS prints a text label. RelayMap normalizes the explicit disabled indication to the Boolean `enabled` used by the reviewed saved-device projection. This key describes the local table. It makes no claim about a Cisco API. Both supported layouts independently print `none` for configured and operational VLANs. One has a disabled gleaning line. The other has a pair of Smartlog VLAN sections. The reader checks the remaining labels, address syntax and interface table ending. It exports no remote identifier, port policy or trust list. An absent status, a partial heading, a different layout or an enabled switch receives no disabled result.

**Counters.** Read the three printed values independently. The local checks require canonical unsigned decimals below 2³² and withhold an untrusted-port drop count greater than the displayed drop count. These conservative checks describe the supported displays. Device counter width, reset history and sampling interval remain unverified. No total, rate or activation state is calculated. In particular, the last counter is never added to the drop count.

**Evidence limits.** The saved-device summary can retain only the disabled switch state even when the session also contains a separate statistics display. The source for those counters is the reply itself. Both readers require the observed terminal blank line. This rejects a simple cut through the last decimal. A changed but well-formed number, a substituted valid address or missing complete rows followed by an intact ending may remain undetectable. The display alone cannot establish receipt or delivery of any individual client packet.

## Reproduce the public checks

Run `python -m unittest tests.test_recorded_dhcp_stats` for synthetic state and counter controls. With the project dependencies and PyYAML available for the matrix verifier, run `python -m tests.verify_recorded_dhcp_stats_sources GENIE_CHECKOUT MATRIX_DIRECTORY` using the [pinned Genie tree](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f) and the original matrix pages saved as `200121752.html` and `200121755.html`.

The verifier checks the source and fixture hashes without importing external code. The [public summary fixture](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpDhcpSnoopingStatistics/cli/equal/golden_output_output.txt) ends after a single newline. The reader withholds it as received. A separate comparison adds the terminal blank for testing and checks all three fields against the public expected values. The original public fixture supplies no evidence for a disabled switch.
