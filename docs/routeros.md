# MikroTik RouterOS

Choose `mikrotik_routeros` explicitly in **Build inventory**. This profile accepts a reviewed SSH session or local response files. It provides 15 fixed selections. The seven defaults cover system resources, identity, board inventory, interfaces, IPv4 assignments, neighbors and ARP. See [all command literals and their sources](profiles.md#mikrotik_routeros).

## Try the example

From **Routing demo**, select **Explore MikroTik RouterOS neighbors and routing marks**. Click **Run RouterOS demo**. Choose **Review RouterOS** in the report. The same simulation works from the CLI.

```powershell
uv run --locked relaymap routeros demo --out runs/quay
uv run --locked relaymap routeros evidence runs/quay
uv run --locked relaymap discovery runs/quay
uv run --locked relaymap locate runs/quay 198.51.100.55
uv run --locked relaymap routeros route runs/quay quay-01 203.0.113.140
uv run --locked relaymap routeros route runs/quay quay-01 203.0.113.140 --context-row 3
uv run --locked relaymap routeros route runs/quay quay-01 203.0.113.140 --context-row 4
```

The [simulation](../examples/routeros/README.md) contains 25 accepted tables out of 26 selections. The demo, overall evidence and discovery review return 2 for one deliberate gap. The endpoint lookup has partial coverage. The first route lookup requires a context. The last two calls return the recorded matches.

| Context in this example | First row | Active longest match |
| --- | ---: | --- |
| No routing table or mark label | 1 | `0.0.0.0/0` |
| BLUE mark | 3 | `203.0.113.0/24` |
| RED mark | 4 | `203.0.113.128/25`, reported as blackhole |


The context argument is the one-based evidence row within the device's route response. Any row in a context can select it. The lookup compares the exact pair of routing table and routing mark values, including absent labels. It does not infer that an unlabeled table is the global table. The VRF interface and immediate gateway remain evidence fields. Only active rows are considered. All equal longest matches are returned. A [routing decision](https://manual.mikrotik.com/docs/user-guides/routing-and-networking-protocols/routing-decision/) can also involve policy, recursion and other state. No forwarding or drop verdict is inferred.

The selection `route_entries` is separate from other profiles' generic route tables. It cannot qualify a next-hop discovery. A RouterOS lookup needs its own context. Browser summaries omit complete device tables once the route or combined ARP and bridge budget passes 10,000 rows. The full captured tables and the CLI remain available.

### Review an offline recovery

Use `routeros route ... --expected SHA256` with the independently kept
digest of the recovered snapshot. A matched route in an ordinary
Files recovery remains a historical observation. The lookup preserves
the exact context row, native route row, raw response digest and the
original plan's `transaction` label. It also reports
`saved_authority.status: historical_only` and exits 2. The reference is
the interrupted snapshot ID, not an externally verified original seal.
Current means assigned to the selected saved run, not observed live.

A saved `blackhole` token remains a table observation. It does not show
that a real packet was dropped. A missing context or unobserved context
continues to withhold the lookup independently of evidence age. Archived
report HTML is not rewritten.

## Discovery and bridge evidence

MikroTik's [neighbor discovery](https://manual.mikrotik.com/docs/system-information-and-utilities/neighbor-discovery/) can combine several protocols. The generic table stays separate from LLDP and CDP. For a listed non-seed, explicitly select `routeros_neighbor` in **Evidence sources** to permit it. At most one distinct usable IP from the neighbor record can qualify. A repeated address in two fields still counts once. Link-local, multicast, loopback, unusable and conflicting observations cannot qualify a new address. A name that identifies another inventory address blocks the observation.

**Bridge candidates** associates confirmed ARP observations with eligible bridge host rows from the same device. Inspect the ARP row and the separate bridge rows. The comparison excludes disabled, invalid and local bridge hosts and unusable MAC addresses. A matching MAC cannot prove the same VLAN, physical attachment or ownership. Multiple candidates remain visible with their total and up to eight direct links. The normal address-owner projection excludes invalid or disabled IPv4 assignments.

## Evidence and limits

- Each literal has a [MikroTik CLI path](https://manual.mikrotik.com/docs/cli-reference/), the documented [print parameters](https://manual.mikrotik.com/docs/developer-guides/scripting/) and an exact fully expanded, slash-prefixed spelling in the [pinned NTC index](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/index). The [IP Fabric 8.2.0 matrix](https://matrix.ipfabric.io/8.2.0/family/200121938) independently lists the same forms for system resources, board inventory and interface details. Other tasks in that matrix may use different options. No substitution occurs at runtime.
- The [RouterOS console](https://manual.mikrotik.com/docs/management-tools/console/) documents the root prompt. RelayMap requires a plain bracketed user and system name followed by a space and the greater-than sign. Names are limited to 1–64 ASCII letters, digits, dots, underscores or hyphens each. The SSH terminal requests a width of 1,024 characters. The collector sends no submenu navigation, paging continuation, login modifier, alternative syntax or preparatory terminal command. Colored, decorated, wrapped or unexpected prompts can cause a timeout or refusal.
- Thirty-two complete input files matched their paired expected YAML directly. One additional [numbered interface display](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/interface_print_detail/mikrotik_routeros_interface_print_detail_01.raw#L48) contains 27 numbered interfaces. Its [expected file](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/tests/mikrotik_routeros/interface_print_detail/mikrotik_routeros_interface_print_detail_01.yml) omits row 18. The [template](https://github.com/networktocode/ntc-templates/blob/e60dae39a28d148253e751176bd3ff15e35bfd56/ntc_templates/templates/mikrotik_routeros_interface_print_detail.textfsm#L28) requires L2 MTU and MAC values in that branch. Both are absent from this PPPoE row. RelayMap accepts the exact witnessed shape and keeps unavailable fields empty. The output ID is the displayed row number. The separate lowercase device attribute is outside this projection. An unexplained omission refuses the table.
- The [source audit](../tests/verify_routeros.py) independently tokenizes that row, checks all 26 other rows unchanged, rejects an altered shape and verifies all 15 index and template bindings. It exercised 131 rows in 33 displays, 462 wrong dataset refusals and a 71-row SSH loopback session. Template fields, local dataset names and operator controls are distinct. No RouterOS REST or binary API is implemented.

```powershell
uv run --locked python -m unittest tests.test_routeros
uv run --locked --with PyYAML python -m tests.verify_routeros PATH_TO_NTC_CLONE
```

The wire and browser checks use simulations. Firmware-specific console behavior and hardware support are unverified. Protect raw responses, which may include unsolicited system messages and private device information.
