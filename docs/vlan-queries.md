# Per-VLAN spanning-tree collection

Use this option to collect a short, explicit list of VLANs on Cisco IOS or NX-OS. RelayMap first reads the VLAN list. It sends a query only for a selected ID with one matching active record in the same transaction. A returned value can block work but cannot define a new request. No additional address is authorized.

A [follow-up](gaps.md) can request a single VLAN list or a Nexus switchport display even when it omits the per-VLAN request. RelayMap preserves the stricter layout checks using its local `require_vlan_layout` boolean. It accepts this option on explicit IOS and NX-OS inventories with a VLAN list or on NX-OS with the switchport table. The flag changes no command and permits no additional query.

## Try the two-switch example

In **Campus demo**, select **Review individual VLAN queries on IOS and NX-OS**, then **Run query demo**. Open **VLAN queries**. Select **Withheld** to inspect the two different reasons. Open a successful record for leaf-02 and use its link to **VLAN paths**. VLAN 10 uses the first link and VLAN 20 uses the second. No live traffic is generated.

```powershell
uv run --locked relaymap plan examples/switching/per-vlan/inventory.json
uv run --locked relaymap switching-demo --per-vlan --out runs/per-vlan
uv run --locked relaymap vlan-queries runs/per-vlan
uv run --locked relaymap vlan-queries runs/per-vlan --device leaf-02 --vlan 10
uv run --locked relaymap inspect runs/per-vlan core-01 stp.1002
uv run --locked relaymap switching runs/per-vlan --vlan 20 --source core-01 --target leaf-02
Invoke-Item -LiteralPath .\runs\per-vlan\report.html
```

The demonstration and unfiltered review return exit code 2 because two of the six VLAN requests were withheld. The selected VLAN 10 query and the VLAN 20 path return 0. The CLI checks an optional separately retained digest with `--expected`. An invalid request or a failed verification returns 1. A review with no matching requests or any earlier, withheld, failed or unattempted selection returns 2.

## Prepare a plan

The following is a RelayMap inventory. The addresses are examples. The local `stp.N` selection is never sent as written.

```json
{
  "devices": [
    {
      "name": "reviewed-switch",
      "host": "192.0.2.37",
      "platform": "cisco_nxos",
      "datasets": ["vlans", "stp_roots", "stp.10", "stp.20"]
    }
  ]
}
```

In **Build inventory**, select the platform and enter `10, 20` under **STP VLAN IDs**. The editor includes the prerequisite `vlans` dataset before the selected requests. Review the precise commands with `relaymap plan` or **Review plan**. The complete [sample inventory](../examples/switching/per-vlan/inventory.json) also selects the inputs used by [VLAN paths](switching.md).

- Use an explicit profile, SSH or individual text files. The existing [Nexus ASCII transport](vendor-api.md) is also supported. Automatic branches and indexed toolkit imports do not provide this conditional selection.
- RelayMap permits up to 32 different per-device selections. Use canonical decimal IDs with no ranges, wildcards, signs or leading zeros. Choose either the whole IOS `stp` table or individual VLAN requests on one device. Do not repeat the same logical table.
- The local permitted range is 1 through 4094 on IOS and 1 through 3967 on NX-OS. The latter excludes the [default reserved block](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/101x/configuration/layer-2-switching/cisco-nexus-9000-series-nx-os-layer-2-switching-configuration-guide-101x/m-configuring-vlans.html). Reserved IDs can vary by release and configuration. The device must still report an active row.
- File import reads `responses/DEVICE/vlans.txt` before `responses/DEVICE/stp.10.txt`. If the prerequisite fails, that response file stays unread even if it is present. A declined request has a receipt but no response digest, delivery timestamp or parser measurement. Other permitted queries can continue.
- Each network session checks the original response again before its first scoped dispatch. Each permitted query can be used once. The raw list is cleared from the guard on use or close. Recovery and selective refresh use the same decision check when reconstructing a journal. Earlier evidence cannot establish a current link.

## Decision evidence

| Observation | Response |
| --- | --- |
| One matching row with active status | Attempt the approved selection once. |
| No matching row or an unsupported state | Withhold the request and record the missing ID or the exact state. |
| Repeated matching rows | Withhold the ambiguous selection. |
| No usable VLAN list or inconsistent status columns | Withhold dependent queries. |
| Wrong or repeated VLAN heading, unsupported protocol or incomplete table | Retain the returned bytes and digest. Accept no STP rows. |
| Virtual port channel in the observed tree | Keep the native rows visible. Do not infer a simple single-root forwarding chain. |

**VLAN queries** displays the original list row and hash, exact selected command, delivery, response rows and any refusal. The CLI `inspect` result includes the prerequisite decision. The eligibility decision remains distinct from request delivery. A session can end before an eligible query. An accepted table is only evidence of the observation, never a reachability guarantee.

## Public command and column references

[Catalyst IOS XE 17.9](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-9/configuration_guide/lyr2/b_179_lyr2_9300_cg.pdf#page=40) and [Nexus 9000 NX-OS Release 7.x](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/7-x/layer2/configuration/guide/b_Cisco_Nexus_9000_Series_NX-OS_Layer_2_Switching_Configuration_Guide_7x.pdf#page=121) document the per-VLAN selector. Cisco's [Nexus 9000 example](https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/spanning-tree-commands/) shows the text response for `show spanning-tree vlan 10`. The [NTC IOS spanning-tree template](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/cisco_ios_show_spanning-tree.textfsm) supplies the exact row keys. There is no separate Nexus template for this selection in the pinned NTC version. RelayMap reuses the tested table layout and independently checks the single heading, protocol, root metadata and every port line. This binding is limited to the reviewed formats.

The [source verifier](../tests/verify_vlan_queries.py) checks three sections of a full IOS fixture against their expected YAML rows. It also checks nine port rows against a saved Cisco DevNet text block, including two root roles in a virtual topology. The accompanying structured example declares nine ports but contains only one port entry without the complete role and state columns. The implementation makes no inference about missing JSON fields or actual production behavior from this illustration. It uses the existing ASCII transport without changing the request envelope.

With PyYAML and the [pinned NTC Git objects](profiles.md#reproduce) available, save the unmodified [DevNet page](https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/spanning-tree-commands/) as HTML and run the following checks. The verifier reads files only. A changed text example requires a fresh review.

```powershell
python -m tests.verify_vlan_queries PATH_TO_NTC_CLONE PATH_TO_SAVED_DEVNET_HTML
python -m unittest tests.test_vlan_queries tests.test_vlan_wire -v
```

The tests use documentation addresses, public examples and local SSH and HTTPS simulators. Physical devices, full firmware coverage, multiple spanning tree instance mapping, virtual port channel forwarding and convergence remain unverified.
