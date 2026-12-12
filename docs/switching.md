# VLAN path evidence

Start with one VLAN and two inventory devices. **VLAN paths** shows a shortest chain of links with consistent evidence. Click a port pair to inspect its two neighbor observations and the port, VLAN, spanning tree and root rows at both ends. **Coverage** distinguishes a failed input from a table that was never selected. The result applies to the recorded data only. It cannot prove packet delivery or rule out a different path.

## Run the example

In the Windows launcher, choose **Campus demo**, enable **Compare VLAN paths and spanning-tree evidence**, then choose **Run VLAN demo**. Open **VLAN paths**. The [example inventory](../examples/switching/inventory.json) has one seed and four listed neighbors. It is also available in the installed CLI.

```powershell
uv run --locked relaymap plan examples/switching/inventory.json
uv run --locked relaymap switching-demo --out runs/switching
uv run --locked relaymap switching runs/switching --vlan 10 --source core-01 --target access-01
uv run --locked relaymap switching runs/switching --vlan 20 --source core-01 --target access-01
uv run --locked relaymap switching runs/switching --vlan 10 --table coverage
Invoke-Item -LiteralPath .\runs\switching\report.html
```

Use both endpoint options or neither. The names must be distinct exact inventory names. The selector accepts a decimal ID from 1 through 4094. Optional `--table` values are `links`, `ports`, `roots` and `coverage`. A path references the one-based positions in the unfiltered link list. Save the original digest separately and pass it to `--expected` for independent comparison. Analysis always verifies the snapshot, raw responses, journal and report before producing output.

| Exit | Meaning |
| --- | --- |
| 0 with endpoints | At least one supported chain was found for these endpoints. Issues elsewhere are still visible. |
| 0 without endpoints | There is link evidence, every assessed link is supported, the listed input checks have rows and there is no retained or recovered device. |
| 2 | Insufficient evidence for the requested chain, or unresolved assessments in an unscoped review. The example coverage query deliberately returns 2. |
| 1 | Invalid local request or failed verification. |

The report embeds up to 48 observed VLAN IDs with a combined budget of 14,000 port, circuit and inventory positions. IDs seen in a spanning-tree table take precedence. Access, native, voice and explicit S300 membership IDs can also be included. It does not expand trunk ranges into thousands of pages. Check the omission notice and use the CLI to inspect an individual ID, including one outside the preview. A CSV contains the filtered table and the underlying assessment codes. Keep exported evidence private.

## What to collect

The labels below belong to RelayMap. [Each added selection](profiles.md) has a public command reference. The [original catalog](catalog.md) covers the basic tables. These selections are opt-in. No additional setup command is sent by selecting a table.

| Profile | Useful inputs | Evidence limit |
| --- | --- | --- |
| Cisco IOS / XE | `lldp` or `cdp`, `ports`, `switchports`, `vlans`, `stp`, `stp_roots` | The reviewed layout has per-VLAN STP state and a separate root summary. |
| Cisco NX-OS | `lldp` or `cdp`, `ports`, `switchports`, `vlans`, `stp_roots` and [one request per selected VLAN](vlan-queries.md) | A root summary alone cannot confirm port forwarding. Per-port evidence is supported for the reviewed Rapid PVST+ layout only. |
| Cisco 300 Series | `lldp`, `interfaces`, `switchports`, `vlans` | Reported membership, tagging, forbidden entries and link state can be inspected. Active VLAN and per-port forwarding are unverified. |

When supported, `lldp_summary` may help disambiguate a missing local label in a detail response. [Neighbor resolution](discovery.md) never grants a new login based on a name. For this view, a matching numeric slot sequence can correlate the documented [IOS Gi and GigabitEthernet forms](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960xr/software/15-2_2_e/int_hw_components/configuration_guide/b_int_1522e_2960xr_cg/b_int_152ex1_2960-xr_cg_chapter_010.pdf#page=13) or the [Nexus Eth and Ethernet forms](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/configuration/interfaces/cisco-nexus-9000-series-nx-os-interfaces-configuration-guide-release-104x.pdf#page=381). Original labels remain visible. Other spellings are matched literally. No physical member is mapped to a bundle by name alone.

From 0.14, IOS can select [specific VLANs](vlan-queries.md) instead of the complete `stp` table. The same selection on NX-OS enables per-port checks. Confirmed virtual port channel entries prevent a simple chain assessment. The original five-device demo deliberately has no per-port selection for its Nexus switch.

## How a link is assessed

1. Resolve both directions to the same two inventory identities and port labels. A shared endpoint, disagreement with a summary, one-sided record or unresolved neighbor cannot support a chain.
2. Require one usable row per required input and the same collection run. A [refresh](refresh.md) or continuation can retain earlier evidence. Links touching retained devices or an unsealed recovery are excluded. Acquisition times still differ inside a run.
3. Check local link state, switchport enablement, operational mode, VLAN state and membership. A trunk requires a well-formed allowed list and matching native IDs. [Cisco documents VLAN membership and the ID range](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/16-6/configuration_guide/vlan/b_166_vlan_9300_cg.pdf#page=52). Access ports must agree on the access VLAN. A voice-only match cannot establish ordinary access. Operational fields missing from the display, monitor ports, unassigned values and ambiguous bundle modes prevent a positive decision.
4. Check the per-port [STP state and role](https://www.cisco.com/c/en/us/td/docs/ios/lanswitch/command/reference/lsw_book/lsw_s1.pdf#page=112). Both ends must report `FWD`. The recorded pair must have one designated and one root role. The [root port and designated port roles](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/lyr2-fwd/stp/stp-configuration-guide/m-stp.html) and [received path cost calculation](https://community.cisco.com/sites/default/files/legacy/5/4/8/19845-CCNPSwitching.pdf#page=521) inform this conservative rule. The downstream root cost must equal the upstream cost plus the receiving root port cost. Unknown or internally inconsistent cost evidence cannot support a link.
5. Independently read the STP section headings from the hashed IOS response. Compare the ID and priority to that device's root summary, the summary port to the observed root role, and the two switches' roots to each other. An unrecognized section layout keeps the native table available but withholds the chain. The browser exposes the original heading line numbers and source hashes.
6. Traverse supported links in order of hop count. Inventory name then observation order break ties. Each edge retains all its reasons. The first applicable category in priority order is earlier evidence, conflicting evidence, an explicit blocker, an unknown, then fully supported evidence. A blocker may come from membership, state or STP and applies only to that link.

## Provenance and boundaries

- Cisco documents [IOS switchport status](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-18/command_reference/b_1718_9300_cr.pdf#page=349), [IOS spanning-tree selectors](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9200/software/release/17-17/command_reference/b_1717_9200_cr/layer_2_3_commands.html), [NX-OS root output](https://www.cisco.com/en/US/docs/switches/datacenter/nexus6000/sw/command/reference/layer2/7x/n6k-l2_cmds_show.pdf#page=122) and the [300 Series CLI](https://www.cisco.com/en/US/docs/switches/lan/csbms/sf30x_sg30x/administration_guide/CLI_300.pdf#page=556). The spellings differ between the NX-OS and IOS switchport queries. Use the plan for the selected profile.
- The [NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index) and [matching templates](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates) define the original table keys. The [fixture verifier](../tests/verify_switching_samples.py) compares all 11 new complete samples against their YAML, independently checks three IOS STP sections and runs 27 ordered commands against five encrypted loopback simulators. The S300 selection separates individual port blocks. MAC-based classification rows are refused because the template assigns them to forbidden-VLAN columns.
- The assessment, input coverage, header coordinates and chain are independent RelayMap calculations. They are not vendor output fields. The inputs cannot establish MST instance mapping, end-to-end forwarding, pruning, translation, filters, every link aggregation state, unobserved connections or convergence during collection. A clean run can still be incomplete. Hardware behavior remains unverified.
