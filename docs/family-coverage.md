# Compare published CLI coverage

Open **Command sources → Open source browser → Family coverage**. Choose **cisco@ios-xe**, enter row **6** and select **Find**. Thirteen published rows in that family use the same command. **Inspect ip_interfaces** opens the actual RelayMap selection, parser fields, references and sample outcomes.

![The family report shows thirteen positions for one IOS XE request and links to the selected dataset.](family-coverage.png)

## What the numbers mean

This compares the fixed, reviewed operations with the 23 IP Fabric Feature Matrix 8.2.0 pages listed below. It is a text comparison. Hardware qualification, execution by a particular appliance, complete device support, field accuracy and product parity remain unverified.

| Question | Result | Counting rule |
| --- | --- | --- |
| How many distinct published CLI texts have an exact match? | 220 of 1,719, about 12.8% | Count each text once per family. IOS and IOS XE count separately. |
| How many published row positions match? | 499 of 2,697 | Count repeated tasks separately. A row labelled both CLI and API counts once. |
| How many fixed RelayMap commands have a family match? | 195 of 251 | Count each command once per local profile. One profile can map to multiple families. |
| How many template selections have a match? | 189 of 245 | Count NTC-backed choices alone. The three optional IOS health and four Junos choices also match their reference pages. One Junos option reuses the version request. |

The family tables have 2,875 rows. There are 178 API-only rows and 2,697 CLI rows, including 36 that also have an API badge. Removing 978 repeated CLI rows within their own family leaves 1,719 texts. Of these, 1,499 do not exactly match a fixed selection. The 246 entries with angle or square bracket notation were left unexpanded. Unmatched rows do not authorize the application to try an alternative.

The comparison trims surrounding whitespace only. The checker preserves case, spacing within the command, spelling, repeated rows, and the published transport labels. The source index retains an ordered row map and a SHA-256 of each distinct text. A hash confirms an exact spelling against an independently obtained value. It cannot prove what ran. No unpublished command text is reconstructed.

## Family results

**Distinct** and **Row positions** give matches over the corresponding family total. **Bracketed** counts distinct CLI texts containing angle or square bracket notation. **API only** counts published rows outside the CLI comparison. Follow the family link to check the original material.

| Family source | Local profile | Distinct | Row positions | Bracketed | API only |
| --- | --- | ---: | ---: | ---: | ---: |
| [alcatel@aos](https://matrix.ipfabric.io/8.2.0/family/200121728) | `alcatel_aos` | 8 / 62 | 10 / 72 | 11 | 0 |
| [arista@eos](https://matrix.ipfabric.io/8.2.0/family/200121914) | `arista_eos` | 14 / 87 | 30 / 116 | 12 | 0 |
| [brocade@fastiron](https://matrix.ipfabric.io/8.2.0/family/200121746) | `brocade_fastiron` | 5 / 24 | 9 / 39 | 1 | 0 |
| [checkpoint@gaia](https://matrix.ipfabric.io/8.2.0/family/200121890) | `checkpoint_gaia` | 8 / 55 | 23 / 109 | 6 | 18 |
| [cisco@asa](https://matrix.ipfabric.io/8.2.0/family/200121764) | `cisco_asa` | 7 / 55 | 22 / 101 | 3 | 0 |
| [cisco@ios](https://matrix.ipfabric.io/8.2.0/family/200121752) | `cisco_ios` | 26 / 151 | 59 / 249 | 23 | 0 |
| [cisco@ios-xe](https://matrix.ipfabric.io/8.2.0/family/200121755) | `cisco_ios` | 27 / 184 | 68 / 299 | 32 | 0 |
| [cisco@ios-xr](https://matrix.ipfabric.io/8.2.0/family/200121761) | `cisco_xr` | 12 / 95 | 26 / 134 | 16 | 0 |
| [cisco@nx-os](https://matrix.ipfabric.io/8.2.0/family/200121758) | `cisco_nxos` | 18 / 123 | 40 / 194 | 7 | 0 |
| [cisco@sg](https://matrix.ipfabric.io/8.2.0/family/200121770) | `cisco_s300` | 8 / 43 | 15 / 66 | 3 | 0 |
| [cisco@viptela](https://matrix.ipfabric.io/8.2.0/family/200121782) | `cisco_viptela` | 0 / 13 | 0 / 19 | 3 | 67 |
| [cisco@wlc-air](https://matrix.ipfabric.io/8.2.0/family/200121767) | `cisco_wlc_ssh` | 11 / 50 | 33 / 101 | 11 | 0 |
| [extreme@exos](https://matrix.ipfabric.io/8.2.0/family/200121908) | `extreme_exos` | 3 / 52 | 3 / 74 | 6 | 0 |
| [fortinet@fortigate](https://matrix.ipfabric.io/8.2.0/family/200121857) | `fortinet` | 6 / 120 | 25 / 205 | 8 | 0 |
| [hpe@aruba](https://matrix.ipfabric.io/8.2.0/family/200121833) | `aruba_os` | 3 / 39 | 6 / 61 | 10 | 21 |
| [hpe@arubacx](https://matrix.ipfabric.io/8.2.0/family/200121839) | `aruba_aoscx` | 8 / 68 | 15 / 94 | 4 | 34 |
| [hpe@arubasw](https://matrix.ipfabric.io/8.2.0/family/200121836) | `hp_procurve` | 10 / 55 | 22 / 85 | 8 | 38 |
| [hpe@comware](https://matrix.ipfabric.io/8.2.0/family/200121830) | `hp_comware` | 10 / 92 | 22 / 123 | 16 | 0 |
| [huawei@vrp](https://matrix.ipfabric.io/8.2.0/family/200121932) | `huawei_vrp` | 11 / 87 | 23 / 121 | 13 | 0 |
| [juniper@junos](https://matrix.ipfabric.io/8.2.0/family/200121881) | `juniper_junos` | 13 / 113 | 23 / 192 | 23 | 0 |
| [mikrotik@routeros](https://matrix.ipfabric.io/8.2.0/family/200121938) | `mikrotik_routeros` | 3 / 51 | 3 / 59 | 0 | 0 |
| [nokia@timos](https://matrix.ipfabric.io/8.2.0/family/200122004) | `alcatel_sros` | 3 / 42 | 8 / 66 | 17 | 0 |
| [paloalto@pan-os](https://matrix.ipfabric.io/8.2.0/family/200121872) | `paloalto_panos` | 6 / 58 | 14 / 118 | 13 | 0 |
| **All reviewed pages** | **22 profiles** | **220 / 1,719** | **499 / 2,697** | **246** | **178** |

A zero in this table means there was no literal match under that counting rule. The independent [vEdge study](vedge.md), for instance, documents separate evidence for the four selected CLI operations. Controller GET patterns, API field mappings, HTTPS envelopes, optional SSH setup and parameterized examples are outside this comparison.

## Use the offline index

The following PowerShell commands use the local application and the installed index. For the portable Windows build replace `uv run --locked relaymap` with `.\RelayMap-CLI.exe`.

```powershell
uv run --locked relaymap sources coverage
uv run --locked relaymap sources coverage --family cisco@ios-xe --row 6
uv run --locked relaymap sources coverage --family juniper@junos --row 20
$index = uv run --locked relaymap sources build --out runs/references | ConvertFrom-Json
uv run --locked relaymap sources verify runs/references --expected $index.sha256
Invoke-Item -LiteralPath .\runs\references\coverage.html
```

The Junos row has two local readers for one literal version request. The [Cisco interface study](ip-interfaces.md) describes the difference between a matching parser expression and a matching documented spelling. The [offline rebuild instructions](command-sources.md#rebuild-the-index-offline) explain how to check every binding and row against independently obtained public sources.

**Correction for earlier copies.** The About text in 0.32 and 0.33 referred to the older 608-input set. Both releases actually used 626 inputs, including 588 direct YAML matches and 35 refused inputs. Current totals are derived from [the verified source index](../relaymap/source-index.json) when the report opens. Keep old reports intact and regenerate the source browser from the current catalog.
