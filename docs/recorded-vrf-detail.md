# Checking archived IOS VRF detail lists

The archive reader can restore labels printed side by side on a supported `show vrf detail` reply. It uses only that reply and the original `vrfs` rows. It makes no device requests and never uses [compact membership](recorded-legacy-vrf.md), later records or a different device to complete a list.

## Why a nonempty row can still be incomplete

The [pinned NTC IOS template](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_vrf_detail.textfsm#L30-L41) captures individual interfaces and route targets on lines containing one value. A line with two or three values can pass through those states without a capture. A subsequent singleton can survive, making the resulting list look complete.

[Cisco's ASR 920 IOS XE 16 guide, PDF pages 75–76](https://www.cisco.com/c/en/us/td/docs/routers/asr920/configuration/guide/iproute/16-12-1/b-irg-xe-16-12-asr920.pdf#page=75) illustrates ownership and the address-family sections. [Genie’s IOS example](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/tests/ShowVrfDetail/cli/equal/golden_output_output.txt) shows two interfaces on one line. Its [expected data](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/tests/ShowVrfDetail/cli/equal/golden_output_expected.py) expands their names. RelayMap retains the spelling actually printed. [Two-column](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowVrfDetail/cli/equal/golden_output2_output.txt) and [three-column](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowVrfDetail/cli/equal/golden_output_5_output.txt) Genie examples independently show import and export lists that differ.

## Which cells qualify

* The original table must match a fresh catalog parse of the same bytes with the pinned NTC template. A prior catalog rejection cannot be rescued here.
* The reader checks owner names, identifiers, route distinguishers, family order, table identifiers, flags, members, positive or negative direction headings, closing controls and any trailing material. Only the reviewed IPv4 layout with a table identifier equal to its owner qualifies for repair. Active IPv6 needs its own distinct printed table identifier. No arithmetic relationship to the owner is assumed for IPv6.
* Interface columns begin at 5, 30 and 55. A continuation requires a preceding full three-column line. The reader checks every occupied cell and its padding. It rejects repeated interface ownership. The target grid uses the same starts with one line per direction and a separately checked 64-character three-value layout. Numeric target components are decimal values below 65536 in this subset.
* A correction must account for all the original singleton values in exact order and leave every scalar unchanged. Lists remain in printed order, including repeated target occurrences across families. The reader checks duplicate targets within each direction and family separately.
* Without an omitted grid the original rows still need a supported complete layout. The short older display permits exactly one unpadded interface and requires explicit negative targets. Mixing padded and unpadded labels with that interface is ambiguous. Every active table identifier, including one on an older empty section, must be unique across the reply.
* Native-only checks also cover descriptions and the NTC sample's single-value continuation. These variants cannot authorize recovery of a neighboring multi-column section.
* Damaged, incompatible or ambiguous evidence causes `vrf_detail_loss_unconfirmed` for the entire reply. A valid-looking value changed in transit, or a whole missing section without a count, can remain undetectable. A listed interface does not establish adjacency, forwarding or delivery.

## Reading the receipt

An unchanged table has no correction receipt. A recovered table carries the SHA-256 of the original canonical rows, the number of corrected rows and addition counts for `interfaces`, `rt_import` and `rt_export`. Each entry in `cells` identifies one source line. The location uses one-based `row`, `line` and `first` positions. The last position is the start within the corrected list. `labels` counts the values on that line. `field` identifies the list and `family` identifies the unicast section or is null for interfaces. The receipt contains no device, VRF, interface or target labels. The original capture and the selected data rows are sensitive.

## When stitching targets are listed separately

[Cisco's IOS XE EVPN guide](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/application-services/application-services/m-evpn-vxlan-l3.html) distinguishes ordinary and stitching import and export targets. The NTC template matches a broad direction prefix and can collect a stitching value into the ordinary list. Even an identical decimal pair can appear in different roles.

RelayMap clears those two ordinary lists only for a verified IPv4 section that explicitly reports no ordinary exports and no ordinary imports, then prints one separate stitching target per direction. The reader requires both original list values to match those exact lines, an inactive IPv6 unicast section and both multicast terminators. It withholds an incomplete or mixed layout. A missing heading alone never establishes an empty list.

This separate correction has zero additions and an empty `cells` list. The extra `separated_rt_export` and `separated_rt_import` counts identify the excluded occurrences. Each `separated_cells` entry points to the original capture line and the **original** row and list position. Use the source and `original_rows_sha256` to reconstruct that projection. These are local evidence fields. No new vendor field is added to the private rows.

## Reproducing the checks offline

```text
python -m unittest tests.test_recorded_vrf_detail tests.test_recorded_vrf tests.test_recorded_legacy_vrf tests.test_recorded_scoped_cef
python -m tests.verify_recorded_vrf_detail_sources NTC_REPOSITORY GENIE_PARSER_DIRECTORY CISCO_GUIDE_PDF
```

The second command uses a local NTC Git repository containing the pinned blobs, the `src/genie/libs/parser` directory at the Genie revision above, the linked Cisco PDF and PyYAML. It checks the Cisco file digest, the installed template, the original [NTC input and expected rows](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_vrf_detail), and three pinned Genie input and expectation pairs. Expected Python literals are read as data. The first complete IOS section is also tested in isolation. All three full Genie inputs remain outside the recovery grammar. Devices, other parser engines and live grammar equivalence are outside this check.
