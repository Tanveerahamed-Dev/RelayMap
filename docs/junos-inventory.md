# Junos inventory displays

For an explicitly selected `juniper_junos` device, the `inventory` selection uses the existing `show chassis hardware` command. It supports two complete vSRX layouts in addition to the [pinned NTC reader](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/juniper_junos_show_chassis_hardware.textfsm). The command and its 69 declared columns are unchanged. No new permission, automatic profile choice or collection target is introduced.

## Supported virtual hardware

The virtual reader requires a single table with the five printed column headings at the documented positions. It verifies the complete section order and accepts one twelve-digit hexadecimal chassis identifier other than all zeros. The chassis description must identify VSRX. The two approved routing-engine displays each have their own FPC layout.

| Public evidence | Accepted layout |
| --- | --- |
| [Juniper vSRX command example](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-chassis-hardware-security.html) | The 2-CPU, 8-GB example uses blank FPC part and serial cells. The full fixed-width excerpt is checked directly. |
| [Juniper Mist onboarding example](https://www.mist.com/documentation/assign-spoke-templates-to-sites/) | The 2-CPU, 4-GB example prints `BUILTIN` in both FPC cells. The article compresses spaces. The reference test aligns the displayed values to the Juniper header as a **simulation** and rejects the compressed transcript as a capture. |

There are five sparse records. The reader checks the label-only midplane and system I/O lines as boundaries. It leaves all unreported fields empty.

| Record | Populated NTC fields |
| --- | --- |
| Chassis | `chassis_serial_number`, `chassis_description` |
| Routing engine | `re_description` |
| FPC | `fpc_number`, `fpc_description` and, when printed, `fpc_part` and `fpc_serial_number` |
| PIC | `pic_number`, `pic_description` |
| Power supply | `ps_number` records only the printed slot. Power state and physical presence are unknown. |

A printed `BUILTIN` value is preserved in the table and excluded from serial identity. The collector never copies a parent serial to a child. A missing section, changed column position, extra row, mixed layout or unsupported vSRX form withholds the table. Other platforms and the [Virtual Chassis readers](junos-chassis.md) keep their previous selection rules. These checks do not qualify other Junos releases, physical hardware or incomplete vMX displays.

## Verify the evidence

[The local tests](../tests/test_junos_inventory.py) check both supported shapes and altered displays, file acquisition, row inspection and replay. If an older recording was rejected under the previous parser and now has a different parse result, verification can stop. Preserve that recording and reimport the original response into a new destination.

Run the [independent verifier](../tests/verify_junos_inventory_sources.py) with the original [seven NTC fixture pairs](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/juniper_junos/show_chassis_hardware), [two Genie fixture pairs](https://github.com/CiscoTestAutomation/genieparser/tree/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/junos/tests/ShowChassisHardware/cli/equal) and saved source HTML for both vendor articles. Supply the named directories with unmodified bytes and the two HTML paths. The test checks Git blob IDs and the digests of the relevant public examples. Keep the downloaded references outside the repository.

```powershell
uv run --locked --with PyYAML==6.0.3 python -m tests.verify_junos_inventory_sources --ntc ..\ntc-templates\tests\juniper_junos\show_chassis_hardware --genie ..\genieparser\src\genie\libs\parser\junos\tests\ShowChassisHardware\cli\equal --juniper ..\references\juniper.html --mist ..\references\mist.html
```

The verifier reproduces all 131 original NTC rows. The two differently formatted Genie examples remain withheld. Matching a fixture confirms the representation expected by that reader. It cannot independently establish that a parsed value is a trustworthy device identifier.
