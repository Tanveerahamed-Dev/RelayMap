# Junos chassis collection

For standalone vSRX hardware, see [Junos inventory displays](junos-inventory.md). The inventory reader and these Virtual Chassis selections use different evidence.

These four local dataset keys are optional on an explicitly selected `juniper_junos` device. The ordinary Junos defaults, automatic identification and previous recording formats stay unchanged. No command is built from a member number, a neighbor record or a device response.

## Reviewed requests

| RelayMap selection | CLI sent | Printed evidence | Source |
| --- | --- | --- | --- |
| `vc_members` | `show virtual-chassis` | Chassis or fabric ID, member and FPC assignment, status, serial, model, priority, role, optional modes and neighbor list | [Juniper member reference](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-virtual-chassis.html) · [EX member example](https://www.juniper.net/documentation/us/en/software/junos/virtual-chassis/topics/task/virtual-chassis-ex4200-member-id-role-neighbor-connection.html) |
| `vc_ports` | `show virtual-chassis vc-port all-members` | Per-FPC interface or PIC/port, type, trunk, status, speed, neighbor ID and interface | [Juniper VCP reference](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-virtual-chassis-vc-port.html) · [EX port example](https://www.juniper.net/documentation/us/en/software/junos/virtual-chassis/topics/task/virtual-chassis-ex4200-ports-status.html) |
| `vc_topology` | `show virtual-chassis device-topology` | Observer, member and device numbers, status, system ID and neighbor member, device and interface | [Juniper device topology](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-virtual-chassis-device-topology-ex-series.html) |
| `member_versions` | `show version` | Numbered FPC or node sections with hostname, model and release | [Juniper version reference](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-version.html) · [Published version captures](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/juniper_junos/show_version) · [Version template](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/juniper_junos_show_version.textfsm) |

The [Junos family matrix](https://matrix.ipfabric.io/8.2.0/family/200121881) has exact CLI entries at rows 159, 175 and 160 for the three Virtual Chassis requests. Row 161 uses a different final token. Only the spelling documented by Juniper and printed in row 175 is selected here. The version request already exists in the template catalog. This separate reader splits a numbered display first and applies the pinned version template to each section. Choose either `version` or `member_versions` on a given device. Automatic platform confirmation and seed identity checks still require the original version selection.

Column names below are **RelayMap-local** mappings of the printed evidence. The source browser lists them with each request. Juniper syntax and output availability on a particular hardware and software combination are **not verified**. These layouts do not define a vendor API or an XML interface.

## Try it offline

Select **Junos chassis demo → Run example** in the Windows launcher. From a checkout in PowerShell, use a new destination for each operation.

```powershell
$demo = uv run --locked relaymap chassis demo --out runs/junos | ConvertFrom-Json
uv run --locked relaymap chassis evidence runs/junos --table pairs --expected $demo.sha256
uv run --locked relaymap chassis evidence runs/junos --table review --expected $demo.sha256
uv run --locked relaymap fields juniper_junos vc_ports
uv run --locked relaymap sources build --plan examples/junos-chassis/inventory.json --out runs/junos-sources
Invoke-Item -LiteralPath .\runs\junos\report.html
```

The [example](../examples/junos-chassis/README.md) is simulated and uses documentation addresses. In the portable folder, substitute `.\RelayMap-CLI.exe` for `uv run --locked relaymap`. The demo and replay return 0 because all four requested tables were accepted. The separate evidence command returns 2 because a port conflict needs review.

![Three simulated Junos members with two supported pairs and a conflicting report from FPC 0](junos-chassis.png)

1. On **edge-stack**, select the line between members 0 and 1. The supporting records are two port rows, two member rows and the device observations from three topology sections for each endpoint. The line represents those reports. Current forwarding is unknown.
2. Select the amber finding. Inspect the port link to row 5. Member 0 reports its second port Up while member 2 reports its corresponding port Down. The membership table and topology alone cannot supply the missing operational agreement. This pair has no line.
3. Choose **Topology**. Nine raw device rows from three observers resolve to three scoped device summaries. A repeated view does not introduce more members. In the main navigation, **Components** keeps the three reported member serials separate from the chassis identity.
4. Select **lab-pair** in the device picker. The two version sections have the same model, release and reported name. Their `fpc0` and `fpc1` labels keep them distinct. The other device’s member IDs supply no identity evidence here.

The overview draws up to ten member records and 30 matching pairs. The underlying tables remain available beyond those drawing limits. Select any node, line, finding or evidence count to open its original source coordinates. For a larger evidence set the drawer provides up to 12 references and indicates any additional count. Use **Technology tables** for the full records and **Coverage** for refused inputs.

## Choose a collection

Open **Build inventory**, select the explicit Junos profile and choose the reviewed datasets. File mode expects one response named for each selected key, such as `vc_ports.txt`, inside the directory named for that device. The [inventory](../examples/junos-chassis/inventory.json) shows two different selections. To test the selection offline, use the following local commands.

```powershell
uv run --locked relaymap plan examples/junos-chassis/inventory.json
uv run --locked relaymap import examples/junos-chassis/inventory.json examples/junos-chassis/responses --out runs/junos-files
uv run --locked relaymap chassis evidence runs/junos-files --table observers
uv run --locked relaymap sources show juniper_junos member_versions
```

For authorized equipment, prepare your own [reviewed SSH inventory and trust file](operator.md). Examine the exact printed plan and the **Junos chassis** tab of [Command sources](command-sources.md). These additional choices are unavailable to automatic branches, the Cisco toolkit and vendor HTTPS transports. When a filter omits either version reader on an explicit Junos device it also removes the other, since both use the same literal. If that device needs version confirmation it is excluded when the required request is removed. The collector never uses a chassis neighbor as a new target.

## Interpreting the evidence

| Evidence | How RelayMap handles it |
| --- | --- |
| Member identity | Only unique present members with a single unambiguous FPC assignment and usable, distinct serials qualify for port pairs. An FPC range, duplicated serial, unknown serial or placeholder stays unresolved. The asterisk on a role identifies the reporting member. |
| Port reports | Exact local and remote strings, two Up reports, matching speed and a unique claim at each end are required. Trunk numbers are kept per side. A short PIC/port value is never expanded to an interface name. The membership list must associate that exact port with the same peer in each direction. |
| Topology | When selected, each observer must supply an agreeing device record. Member and device IDs remain separate. Each end must refer to the other’s identifiers on the recorded interface. A missing or rejected selected topology table holds out all pairs. An unselected topology table leaves that comparison explicitly unchecked. |
| Numbered versions | FPC and node sections are split before parsing. A software record can reference an identified member only within the same device, on the same single FPC and with an exact model match. A numbered node has no automatic member association. Version evidence does not grant permission for follow-up commands. |
| Time | A [retained](refresh.md) or [recovered](recovery.md) transaction is labelled and treated as incomplete for current coverage. Each association uses evidence from a single recorded transaction on one inventory device. |
| Scope | `chassis evidence` supports `members`, `ports`, `pairs`, `observers`, `versions`, `review` and `coverage`. A summary without review items says only that these checks found no issue in the selected inputs. No packet flow or physical state has been tested. |

The [reader](../relaymap/junos_tables.py) accepts only the reviewed text layouts. Member rows require the published present status and neighbor fields. The all-member port reader expects numbered FPC sections. A local-only view or an unknown port layout cannot substitute for this selection. A topology block must retain its observer. Limits are 256 numbered sections, 256 neighbor entries per applicable row, 256 member records, and 32,768 port or topology rows per selected table. Normal session and [storage limits](large-tables.md) also apply. Empty, malformed, truncated or mixed headings can cause a refusal. A cut exactly at a complete row or section boundary can be undetectable without an authoritative total.

## Independent source checks

The [offline verifier](../tests/verify_junos_chassis.py) includes the input SHA-256 values. Save the six official pages from the request table as `members.html`, `member-task.html`, `ports.html`, `port-task.html`, `topology.html` and `version.html` respectively. Use the pinned [NTC repository](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56) and the local family page saved as `200121881.html`. Website bytes can change. Inspect any mismatch before making a new comparison.

```powershell
uv run --locked --with PyYAML==6.0.3 python -m tests.verify_junos_chassis OFFICIAL_DIR NTC_REPO MATRIX_DIR --wire
```

Replace the three directory arguments with your local paths. The loopback option uses separate, temporary SSH servers for unrelated examples. No vendor script runs. The current comparison found 32 rows and 75 neighbor assignments in seven member examples, 38 port records in two all-member examples, and 65 device observations with 208 neighbor reports in two topology examples. A further member example had an inconsistent printed status and was refused.

Four published version captures provided six independently checked sections. The original EX and SRX cluster YAML references each describe a single row. The new per-section results were checked against each original printed section. They do not count as two new full-file YAML matches. The unnumbered VM host example remains unavailable. Separate [transport tests](../tests/test_junos_wire.py) cover order, individual selection, invalid commands and withheld follow-ups. No hardware or live appliance was used.
