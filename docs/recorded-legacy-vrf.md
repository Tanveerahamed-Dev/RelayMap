# Compact IOS VRF membership in saved sessions

An earlier three-column table can establish that a named VRF and a displayed interface were present in a particular log. RelayMap treats that table as a separate offline dataset called `vrf_membership`. It never substitutes the [detailed inventory](recorded-vrf.md), borrows a later response or enables a command on a device.

## How to read a membership row

[Cisco's Layer 3 VPN guide](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/mp_l3_vpns/configuration/15-s/mp-l3-vpns-15-s-book.pdf#page=141) shows the three fields of the `show ip vrf` display. [Cisco Genie's related VRF grammar](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_vrf.py#L23-L78) and the [NTC detailed VRF declarations](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_vrf_detail.textfsm#L1-L7) independently support the column vocabulary. These references describe related displays. They do not establish that a shorter spelling is interchangeable with a live request.

| Column | Evidence retained |
| --- | --- |
| `vrf` | The exact printed name. A displayed Default entry stays visible in a selected table but cannot authorize a named selection. |
| `rd` | The two-part decimal route distinguisher or the literal indication that it was not set. |
| `interfaces` | The printed members in order, including aligned continuation lines. An explicitly padded blank cell creates an empty list and cannot qualify a later short-form lookup. |

The compact display has no protocol column. The reader does not add one. It accepts the two reviewed grid widths, bounded names, decimal components, and a limited set of interface labels. A duplicate name, repeated interface owner, damaged continuation, missing heading, unexpected field or terminal control withholds the table. A complete row dropped in transit or a terminal number clipped to another valid number can be impossible to detect from the grid alone.

## Which saved records may use it

* The two supported inventory forms have separate complete fingerprints. The shorter form is limited to an attributed IOS legacy transcript. The source-confirmed form is also recognized on IOS XE.
* Three separate observed legacy request forms identify per-VRF ARP, route summaries and route tables. A fixed digest checks every constant byte on each side of the one permitted name and a separate check covers the full filter. This is a bounded lookup on stored text. No arbitrary prefix or token completion is used.
* The inventory must be an earlier, unique, accepted compact table from that device log. The reader checks its digest, row schema, exact name and listed membership. Route and summary bodies need their own matching headings. ARP needs independent, unambiguous membership for each displayed interface. Unknown membership does not turn into a zero table.
* [Scoped CEF](recorded-scoped-cef.md) additionally requires the earlier accepted named route table and an earlier unscoped route witness. The same scope, prefix counts, recursive paths and terminal-interface checks apply to both log formats.

A compact record and a later detailed display may differ in scope, order, completeness and timing. Neither is evidence of delivery or of what happened between the two commands. The default report uses scope digests and evidence positions. Keep the original capture and any selected private table exports outside public source checkouts.

## Offline checks

```text
python -m unittest tests.test_recorded_legacy_vrf tests.test_recorded_vrf tests.test_recorded_scoped_cef tests.test_recorded_cef
```

The tests use synthetic layouts and isolated digest stand-ins for historical forms. They check full and damaged records, missing protocol data, role separation, ownership changes, malformed and stale receipts, reversed chronology, scope conflict and digest mismatches. They do not execute any upstream parser or contact network equipment.
