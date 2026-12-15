# Saved Cisco IOS UDLD status

The private `udld_status` table records printed UniDirectional Link Detection (UDLD) settings. One row corresponds to one complete interface status block. In this supported layout, UDLD is operationally disabled and bidirectionality is unknown. This tells you nothing conclusive about the link being up, down or faulty. It creates no active UDLD adjacency.

## Read the evidence

| Private column | What it preserves |
| --- | --- |
| `interface` | The local label exactly as printed, including its abbreviation. |
| `port_enable_administrative_configuration_setting` | The administrative value. The display distinguishes an explicit disabled setting from following the device default. |
| `port_enable_operational_state` | Whether the local protocol is running. The supported value is `Disabled`. |
| `current_bidirectional_state` | The reported direction state. This layout prints `Unknown`. |

The state-machine phase is a separate field in [Cisco's Table 6](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960xr/software/15-2_2_e/layer2/command_reference/b_Layer2_3_1522e_2960xr_cr.pdf#page=81). These blocks do not print it. A port following a device default can still show disabled operation. An active-interface list can therefore be empty even when the saved reply has many status blocks.

Some interface labels appear beside a `no UDLD subblock` remark. The reader returns these labels separately, in display order. They contribute no status rows. A remark alone cannot establish a setting, a neighbor count or even why the status block is absent. Keep all interface labels private.

## How a reply qualifies

The archive must tie the record to IOS and confirm the response boundaries from the structured echo and prompt or the paired legacy markers. Both observed formats use the same complete request fingerprint. The related base is [IOS matrix row 240](https://matrix.ipfabric.io/8.2.0/family/200121752). [Cisco's IOS command reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/lanswitch/command/lsw-cr-book/lsw-s1.pdf#page=142) describes `show udld` without an interface argument. The bare base, a per-interface request or any other family cannot select this reader. No live command was added.

Every line must belong to a complete block or a supported remark. The parser checks the position of blank lines, the separator and the terminal blank. It requires consistent line endings. It holds the entire reply on an error, conflicting data, an enabled state, unsupported sections, duplicate interfaces or a partial group.

The supported numbering patterns are deliberately narrow.

- Compact `Et` displays contain one through six consecutive banks of four ports starting at zero. Compact `Gi` displays contain two four-port banks. The four port numbers in each `Gi` bank can appear out of order and retain their printed order.
- A numbered member can contain 52 `Gi` sections on one member, or 28 `Gi` followed by two `Te` labels per member across one or two members. A group of remarks must account for the whole 30-label member. A reply with only remarks supplies no usable status table.

**Completeness remains unknown.** These are checks on the observed display shapes. Other valid displays can fall outside them. A complete trailing group can disappear and leave another valid layout. No printed total proves that all interfaces are present.

## Verify offline

The [pinned Genie fields](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_udld.py#L69-L85) supply all four named captures. Its [schema](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_udld.py#L18-L38) and [assignment logic](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_udld.py#L139-L177) cover a single selected interface on IOS XE. That source provides field evidence only. RelayMap retains each printed abbreviation and independently checks the full saved layout.

Run `python -m unittest tests.test_recorded_udld` for the synthetic cases. Run `python -m tests.verify_recorded_udld_sources PATH_TO_PARSER` with the [pinned parser directory](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser) containing the `iosxe` folder. The verifier checks seven Git blob identities, reads six regular expressions without importing the external code and compares the projected fields on three public sample pairs and 34 simulated interface blocks. All three public samples show enabled UDLD and remain outside the accepted layout.
