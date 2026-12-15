# IGMP snooping settings from saved IOS and IOS XE replies

The archive reader `igmp_snooping` returns one observation per printed VLAN. It preserves the separate global section and the precise spelling of printed options. No membership, multicast-router port, forwarding path or DHCP binding is inferred.

## Scope and sources

The base text `show ip igmp snooping` appears in [IOS row 69](https://matrix.ipfabric.io/8.2.0/family/200121752) and [IOS XE row 71](https://matrix.ipfabric.io/8.2.0/family/200121755). Only the complete reviewed filtered recording hash activates this reader. There is no live selector. The separate existing `snooping` choice reads DHCP bindings.

The [pinned Cisco Genie IOS XE parser](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_igmp.py#L1695-L1879) provides the capture names, including its spelling `report_supression`. Its [public fixture](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowIpIgmpSnooping/cli/equal/golden_output_output.txt) has separate administrative and operational states. The [IOS module at the same revision](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/show_igmp.py) does not define this parser. The classic layouts rely on recorded physical evidence, the [Cisco IOS reference](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960x/software/15-2_7_e/command_reference/b_1527_2960x_cr/igmp_snooping_and_mvr_commands.html) and the [Catalyst command examples](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst3850/software/release/16-1/command_reference/b_161_consolidated_3850_cr/b_161_consolidated_3850_cr_chapter_0101.pdf#page=30). Full IOS release coverage remains unverified.

## Read the evidence

- `vlan` is the printed tag. Keep each row within this device and this display. No active VLAN inventory is inferred.
- `igmp_snooping` preserves the classic switch state. In the other supported layout, inspect `igmp_snooping_admin_state` and `igmp_snooping_oper_state` separately. The local row annotation `state` reflects the printed operational or classic state.
- The remaining fields report only settings present on that VLAN, including immediate leave, host tracking, report suppression, multicast-router learning, CGMP mode and query parameters. Blank cells indicate that this layout omitted the field. A printed database count of zero remains the string `0`.
- `global_settings` is one display-level observation repeated in each row annotation. Read it once per display. Reordering the VLANs cannot associate a new setting with the first row. Never backfill missing VLAN cells from this context.
- The local `version3_label` keeps a minimal-capability heading distinct from the ordinary heading. A printed unsupported state remains `Not supported`. An additional CAPWAP line in one verified older layout is checked as a fixed marker. `auxiliary_line_present` records only the marker's presence.

## Limits

The reader checks the global block, the complete sequence of fields for each supported layout and the uniqueness of every VLAN. A truncated last interval could still look numeric. The current layouts therefore require the independently observed final interval value of 1000. Local coverage uses tags 1 through 4094, robustness values 1 through 3, last-member counts 1 through 7 and [TCN flood query counts](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960cx_3650cx/software/release/15-2_6_e/configuration_guide/b_1526e_consolidated_3560cx_2960cx_cg/b_1526e_consolidated_3560cx_2960cx_cg_chapter_01011101.pdf#page=20) 1 through 10. These are acceptance bounds for saved displays. They do not certify device configuration limits.

An empty reply or a complete global section without any VLAN is withheld. The operational-state layout exists with and without the TCN flood query line. Where this line is absent, its global key stays absent. No independent total proves that an entire VLAN block or an optional line was never lost.

The [Cisco global control description](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960x/software/15-2_7_e/command_reference/b_1527_2960x_cr/igmp_snooping_and_mvr_commands.html) documents the effect of globally disabled snooping. An enabled VLAN conflicts with a disabled global operational state. In the dual-state profile, a VLAN marked administratively disabled and operationally enabled is also withheld. A disabled VLAN can still appear with global enablement.

## Verify locally

Run `python -m unittest tests.test_recorded_snooping`. For the public reference replay, run `python -m tests.verify_recorded_snooping_sources GENIE_CHECKOUT MATRIX_DIRECTORY` with the [pinned Genie checkout](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f) and the original family pages saved as `200121752.html` and `200121755.html`. The verifier checks three pinned files, both matrix positions, the 25 displayed values including the VLAN ID, the paired expected result, 51 refusals and one explicitly shorter supported layout. No external module is imported.
