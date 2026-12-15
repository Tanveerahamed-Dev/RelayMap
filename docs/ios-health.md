# Read IOS memory, clock and NTP observations

The three selections below use fixed requests on the `cisco_ios` profile. Review the exact plan and source records before collecting. None of these tables authorizes contact with another device.

| Selection | CLI request | What to inspect | Sources |
| --- | --- | --- | --- |
| `memory` | `show memory statistics` | Per-pool byte counts and the largest available block | [Genie](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_memory.py#L19-L56) · [Cisco](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/fundamentals/command/Cisco_IOS_Configuration_Fundamentals_Command_Reference/show_gsr_through_show_monitor_event_trace.html) |
| `clock` | `show clock` | The displayed local date, time, timezone label and leading symbol | [Genie](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_system.py#L26-L61) · [NTC](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_clock.textfsm) · [Cisco](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/bsm/command/bsm-cr-book/bsm-cr-n1.html) |
| `ntp` | `show ntp associations` | Association lines in original order, with the symbol meanings from this display | [Genie](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_ntp.py#L62-L94) · [Fields](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_ntp.py#L84-L94) · [Cisco](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/bsm/command/bsm-cr-book/bsm-cr-n1.html) |

The [IOS](https://matrix.ipfabric.io/8.2.0/family/200121752) and [IOS XE](https://matrix.ipfabric.io/8.2.0/family/200121755) family pages list these requests. The public [Cisco Genie memory](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_memory.py#L19-L56), [clock](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_system.py#L26-L61) and [NTP](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_ntp.py#L62-L94) definitions give independent literal references. These readers store displayed cells as text. Diagnostics belong to RelayMap and describe the corresponding source row.

## Select the three readers

In **Build inventory**, select the explicit `cisco_ios` profile and only the datasets you need. In **Command sources → Native CLI → IOS health**, inspect the two family references and the column names. Nothing is added to an existing inventory. The three choices are unavailable in automatic branches, vendor HTTPS plans or Cisco migration toolkit imports.

Choose **IOS health demo → Run example** in Windows or use the [offline exercise](../examples/ios-health/README.md) before trying a reviewed session. The example uses synthetic addresses and never needs a password.

## Memory pools

Read the `Processor` row separately. The display alone does not establish a whole-device total across pools. The supported pool labels are `Processor`, `I/O`, `Driver te` and `lsmpi_io`. The table requires one processor pool, unique pool labels and all seven fields per row.

- `name` identifies the displayed pool. `head` retains the hexadecimal value, including any leading zeros.
- `total`, `used` and `free` are bytes. The reported used and free counts must add up to the total for that pool.
- `lowest` and `largest` describe the low-water mark and the largest available block. Each must fit within the currently reported free count.

The [Cisco field definitions](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/fundamentals/command/Cisco_IOS_Configuration_Fundamentals_Command_Reference/show_gsr_through_show_monitor_event_trace.html) describe these quantities. A [Catalyst memory example](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst3750x_3560x/software/release/15-2_2_e/configuration/guide/b_1522e_consolidated_3750x_3560X_cg/b_1522e_consolidated_3750x_3560X_cg_chapter_0111010.html) confirms the two-word pool label in a related display. This does not enable another request. The [Genie example](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowMemoryStatistics/cli/equal/golden_output_output.txt) also shows an optional trace reference. The local `tracekey_present` indicator records its presence. Keep the original response private. An individual pool value does not diagnose exhaustion.

## Clock

The six [NTC clock columns](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_clock.textfsm) are `time`, `timezone`, `dayweek`, `month`, `day` and `year`. The [asterisk](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_clock/cisco_ios_show_clock.raw) and [period](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/cisco_ios/show_clock/cisco_ios_show_clock_2.raw) examples have identical cell values. Compare the separate `marker` diagnostic before drawing a conclusion.

| Leading symbol | Local state | Interpretation |
| --- | --- | --- |
| `*` | `asterisk` | The device does not consider its clock authoritative. |
| `.` | `period` | The clock is marked authoritative, but NTP synchronization was lost. |
| None | `unmarked` | The displayed time can also have been set manually. |

See the [Cisco software clock reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/bsm/command/bsm-cr-book/bsm-cr-n1.html). RelayMap checks the calendar, weekday and time on a single clock line. A timezone abbreviation alone does not establish a UTC offset, clock accuracy, capture time or current synchronization. Extra timestamp prologues, command echoes and unsupported layouts remain withheld.

## NTP peers

The reader follows the [named capture groups in Cisco Genie](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/show_ntp.py#L84-L94). A complete display must contain the heading, at least one supported IPv4 association and one recognized legend. An empty or unsupported response cannot establish the absence of peers.

| Fields | Reading the display |
| --- | --- |
| `mode_code`, `configured`, `remote`, `refid` | Keep the selection symbol, literal configuration indicator, remote IPv4 value and reference value separately. Symbolic references are limited to the observed `.INIT.`, `.STEP.` and `.LOCL.` forms. |
| `stratum`, `receive_time`, `poll` | Read the displayed stratum, elapsed seconds token and interval. A dash stays a dash. |
| `reach` | The device prints an octal bit string. A zero or nonzero value describes this one observation. |
| `delay`, `offset`, `disp` | Keep the displayed delay, signed offset and dispersion. The [Cisco command reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/bsm/command/bsm-cr-book/bsm-cr-n1.html) explicitly labels the last column dispersion. RelayMap retains the `disp` token, including the [documented trailing point](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/tests/ShowNtpAssociations/cli/equal/golden_output_2_output.txt#L4-L7). No jitter measurement is inferred. |

The same symbol can carry different meanings. For example, `+` means candidate in the [system-peer legend](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/tests/ShowNtpAssociations/cli/equal/golden_output_1_output.txt) and selected in the [older master legend](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/ios/tests/ShowNtpAssociations/cli/equal/golden_output_3_output.txt). The local `legend` and `role` observations preserve this distinction. [Repeated peers](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/iosxe/tests/ShowNtpAssociations/cli/equal/golden_output_1_output.txt) retain separate row positions.

RelayMap withholds a display that marks two different peer addresses with `*`. Repeated rows for the same peer keep their original positions. As a local parsing limit, a delay, offset or dispersion token longer than 16 characters is unsupported. The clock reader requires hours from 00 to 23 and never moves a displayed date forward to accommodate 24:00.

## Reproduce the checks

The [unit tests](../tests/test_ios_health.py) use synthetic responses. The [optional public source verifier](../tests/verify_ios_health_sources.py) reads pinned Git objects from existing NTC Templates and Cisco Genie parser checkouts. It needs PyYAML and performs no fetch, login or device query. With both revisions already present, run from the RelayMap checkout.

```powershell
python -m unittest tests.test_ios_health
python -m tests.verify_ios_health_sources ..\ntc-templates ..\genieparser
```

The verifier checks the original input and expectation blob IDs before comparing fields. It reads two complete NTC clock inputs, two full Genie memory files and eight Genie body excerpts below command or timestamp lines. The ten Genie input files represent eight distinct blobs. Original files containing prompts must still fail if supplied directly to the parser. These checks do not establish full command provenance for an unlabeled text file, detect an entirely absent row or qualify a live platform.
