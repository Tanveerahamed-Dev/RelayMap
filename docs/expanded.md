# Additional device profiles and wireless observations

The [command table](profiles.md) lists the exact default datasets, 69 added command literals and a public source for each. RelayMap 0.9 supports these ten explicit profiles for SSH and file imports. Live compatibility with any hardware or software release is **not verified**.

## Review a plan first

Use the simulated inventory without credentials. The first two commands inspect the local plan and the installed parser. The last three exercise the offline collector and its verified snapshot.

```powershell
uv run --locked relaymap plan examples/wireless/inventory.json
uv run --locked relaymap fields cisco_wlc_ssh access_points
uv run --locked relaymap wireless-demo --out runs/wireless
uv run --locked relaymap wireless runs/wireless --table access_points
uv run --locked relaymap wireless runs/wireless --table wired
```

In a real plan, select the exact platform and only the required datasets. The ten profiles do not expand the default automatic selection or paging setup commands. Starting in 0.12, S300 and FastIron are among the [eight optional candidates](profile-branches.md). See [session evidence](sessions.md) for access and trust requirements. The [simulated campus](../examples/wireless/README.md) uses documentation addresses and fictional device identifiers.

| Platform | Observations and limits |
| --- | --- |
| `cisco_wlc_ssh` | Cisco AireOS controller, AP, WLAN, clock, redundancy and port observations. Catalyst 9800 AP summary columns are outside the reviewed scope. |
| `hp_comware` | Manufacturing rows can identify individual components. Their serials stay separate from chassis identity. BGP states and peer counts retain the observed representation. |
| `hp_procurve` | ProCurve and ArubaOS-Switch style transcripts. MAC addresses in six-digit groups can be matched to other supported formats. The gateway cell can contain a label. It cannot supply an inferred IP address. |
| `aruba_os` | Hostname, hardware and IP interface tables. CPU and interface card serials remain separate from the system serial. |
| `checkpoint_gaia` | The asset table must have a single row identifying the system with platform, model and serial. Other rows remain available as component evidence. |
| `extreme_exos` | Inventory of ports, descriptions and sharing groups. No inferred model or firmware identity. |
| `cisco_s300` | Native LLDP lists contain wrapped port and system labels. Only full-width continuation fragments are joined. Uncertain or absent names cannot create name matches. |
| `alcatel_sros` | Nokia SR OS port and service tables. The IP Fabric matrix calls the family `nokia@timos`. |
| `alcatel_aos` | Alcatel chassis, interfaces, MAC, VLAN and LLDP evidence. Starred invalid addresses remain in raw parsed rows and are excluded from endpoint matches. |
| `brocade_fastiron` | Software, module, interface, spanning tree, LLDP and ARP observations. Sparse lists remain lists. Their positions do not prove a model-to-serial pairing. |

## Command and parser evidence

1. Each selection appears literally in the linked family page of the [IP Fabric public matrix](https://matrix.ipfabric.io/8.2.0). That confirms an entry in that version. It does not prove availability on a particular device.
2. [NTC Templates 9.1.0](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates) supplies the response schema. [Contract tests](../tests/test_expanded.py) require an exact full-length platform and command match against the pinned index. All selected templates have matching public example rows. The matrix and parser index have separate purposes. RelayMap never turns a filename into an outbound command.
3. Four resource names differ from normalized command text. The AireOS `wlans` selection uses `show_wlan_sum`. S300 `interfaces` and `port_descriptions` use `show_interfaces_status` and `show_interfaces_description`. Alcatel AOS `interfaces` uses `show_interfaces_ethernet`. These are parser resource stems only.
4. Official references include the [Cisco AireOS 8.10 AP summary](https://www.cisco.com/c/en/us/td/docs/wireless/controller/8-10/cmd-ref/b-cr810/show_commands_a_to_i.html), [port summary](https://www.cisco.com/c/en/us/td/docs/wireless/controller/8-10/cmd-ref/b-cr810/show_commands_j_to_q.html), [port statistics and WLAN summary](https://www.cisco.com/c/en/us/td/docs/wireless/controller/8-10/cmd-ref/b-cr810/show_commands_r_to_z.html) and [AP image checks](https://www.cisco.com/c/en/us/td/docs/wireless/controller/8-10/config-guide/b_cg810/managing_software.html). The selected statistics request is the documented form without a port argument. A separate [ArubaOS-Switch guide](https://arubanetworking.hpe.com/techdocs/AOS-S/16.11/FCI/content/fci/s%20commands%2016.08.htm) covers switch system and port data.
5. [Upstream fixture pairs](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests) provide the raw inputs and YAML expectations. Missing data, shifted columns, count mismatches and untrusted formats can produce refusals. Empty outputs remain unknown. Reported totals are only checked where the count has a reviewed interpretation. A parse success alone cannot establish complete capture.

Additional candidates were left out where platform evidence conflicted, the only sample contradicted its own total, or an exact supported literal could not be established. Model, release and site acceptance still require sanitized device observations.

## S300 VLAN continuations

The [Cisco 300 series CLI guide, page 530](https://www.cisco.com/en/US/docs/switches/lan/csbms/sf30x_sg30x/administration_guide/CLI_300.pdf#page=530) describes the VLAN display, its privilege requirement and the 32-character name limit. RelayMap never requests a privilege change. The two reviewed [raw fixtures and YAML expectations](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_s300/show_vlan) demonstrate four- and five-column forms. The [pinned template](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_s300_show_vlan.textfsm) explicitly flags wrapped lines as unsupported.

In one loopback test the upstream parser took longer on the first fixture than the simulator's five-second idle limit. The next exchange disconnected. Matching the YAML alone also missed nine partial rows across the two fixtures. The [S300 adapter](../relaymap/s300.py) keeps the original response for replay, checks the exact header and column ruler, then sends only primary rows to TextFSM. Each primary cell must agree with the fixed-width reading. A name can continue only after a full 17-character name cell. A port list can continue only after a comma. Both suffixes must start at the original column boundary. Ambiguous or incomplete forms fail closed. A table can still lack an undetectable final line.

The [corpus harness](../tests/test_profiles.py) first runs the pinned parser on each complete original and compares every upstream field with its YAML. It separately checks the literal extensions on lines 4, 7, 9, 12 and 15 of the first fixture and lines 6, 9, 12 and 15 of the second. The collector results are compared with these independently extended records. The 15 rows span six unmodified rows and nine with restored values. This is an explicit local interpretation of the two formats. Other layouts need separate verification.

## Session framing

The explicit profile limits which fixed commands can reach the SSH channel. The normal inventory and reviewed plan further restrict what the engine selects. The generic operational prompt and quiet interval remain heuristic. These additional prompt formats apply only to their selected family.

- The [Cisco controller reference](https://www.cisco.com/c/en/us/td/docs/wireless/controller/8-10/cmd-ref/b-cr810/show_commands_a_to_i.html) illustrates `(Cisco Controller) >`. A restricted parenthesized system name with the same terminator is also accepted as a local framing rule.
- [ArubaOS 8](https://arubanetworking.hpe.com/techdocs/ArubaOS/oxygen/AOS-8%20Command%20Line%20Interface%20Guide/s/show-inventory.html) illustrates `(host) [mynode] #`. The original system and node labels must stay identical.
- [ExtremeXOS](https://documentation.extremenetworks.com/exos_31.3/GUID-5FFD1609-0C96-4C34-ACCB-0C9133BC984D.shtml) documents the sequential line number, unsaved-change marker and privilege terminators. For a recognized numbered prompt, RelayMap requires exactly the next number, the same marker, system label and terminator. Changes and skipped lines can time out.

No session sends an additional probe to resolve an unfamiliar prompt. Confirm the operational prompt, paging behavior and read-only account permissions for each target before live use.

## Wireless interpretation

`relaymap wireless RUN` returns local projections. Use `--table` with `controllers`, `access_points`, `images`, `wlans`, `interfaces`, `ports`, `counters`, `wired` or `review`. Dataset names, match reasons, summaries and evidence references are **RelayMap-local**. The [field list](../relaymap/wireless.py) selects actual lowercase template columns. A reference includes the inventory device, dataset, one-based row and raw response SHA-256. Inspect those coordinates in **Technology tables** or the row links in **Wireless**.

| Relationship | Evidence required |
| --- | --- |
| Controller associations | If both system and inventory are present, their reported burned-in addresses must agree. A conflict leaves the individual tables intact and withholds associations. |
| AP and image | Same controller and exact unique AP name in both responses. Repeated AP Ethernet addresses on that controller also prevent image association. No serial or image identity is inferred from a name alone. |
| WLAN and logical interface | Unique WLAN ID and exact interface name on one controller. An unmatched reference might identify a group or another scope. No conclusion about SSID deployment follows. |
| Physical port and counters | One identical port label in each table on that controller. Each of the six reported totals must equal its parsed column sum. Nonzero cumulative values alone cannot establish a rate. |
| AP and wired records | An unambiguous AP Ethernet MAC across the snapshot and a matching, valid ARP or MAC table address. Same MAC with another IP is marked separately. VLANs, VRFs, ports and acquisition times keep their own scope. This match never schedules another session. |

A requested but rejected source is unavailable. An omitted source remains unrequested. An unmatched value requires a successful source table. Review indicators are observations for follow-up. A file import time cannot prove when the originating device was queried. Selective refresh can combine records collected at different times, so check **Evidence age** before interpreting a match.

The wired view counts all eligible matches and displays up to 5,000 source rows. The report warns when truncated. The CLI returns code 2 when the requested projection is truncated, the run is incomplete or no supported controller is present. Use `relaymap locate RUN MAC` or **Endpoint lookup** for an individual address. A table omission or missing match cannot prove absence.

## Reproduce the added checks

Use a local NTC clone containing the [pinned commit](https://github.com/networktocode/ntc-templates/commit/e60dae39a28d148253e751176bd3ff15e35bfd56). The fixture harness uses Git objects without lazy fetching. PyYAML is needed only for the external corpus. The browser check needs Playwright and a local Chromium installation.

```powershell
uv run --locked python -m unittest tests.test_expanded tests.test_wireless
uv run --locked --with pyyaml python -m tests.verify_expanded_samples PATH_TO_NTC_CLONE
uv run --locked --with pyyaml python -m tests.test_profiles PATH_TO_NTC_CLONE --wire
uv run --locked --with playwright python tests/check_wireless_browser.py runs/wireless --chromium PATH_TO_CHROMIUM
```

The additional 148 full inputs exercise one synthetic position per sample, including all three [expected refusals](profiles.md#what-was-checked). No relationships between independent fixture positions describe a real site. A previous encrypted run exposed an S300 LLDP list-handling error after parsing. The regression covers wrapped labels, missing names and incomplete fragments.
