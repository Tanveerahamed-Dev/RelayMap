# Filter an inventory before collection

A saved collection scope contains the original RelayMap inventory, its filters and a digest that binds them to the reviewed commands and results of filtering. Use it as the inventory input to **Response files**, **Cisco toolkit** or **Live collection**. It can only reduce work. It never generates host addresses or accepts command text.

**Keep the scope file and the resulting snapshot private.** Both include original device names, addresses, account labels, removed tasks and filters. An excluded device may still appear in an active device's neighbor response. Filtering changes collection, not the content of other responses. It does not anonymize a report.

On an explicit Junos device, excluding `version` also excludes `member_versions` and vice versa. Both select the same CLI text. If version confirmation is required, the whole device is held out. Other profiles retain their own selections. See the [Junos collection guide](junos-chassis.md).

## Test the example

Choose **Collection scope** in the Windows launcher. Leave the six simulated devices selected and run the demo. Open **Collection scope** in the report. Inspect floor-03 for an address exclusion, lab-01 for a device rule and floor-01 for omitted tables. **Omitted selections** includes the original command and the applicable rule. **Filter rules** exposes unmatched selectors. Select **Review filters** to see the local scope digest.

The following commands use the [example inventory](../examples/lab/inventory.json), [filters](../examples/lab/filters.json), and [original site limits](../examples/lab/session-limits.json). Run them from the repository root with a new local destination.

```powershell
uv run --locked relaymap scope demo --out runs/scope
uv run --locked relaymap scope preview examples/lab/inventory.json examples/lab/filters.json
uv run --locked relaymap scope save examples/lab/inventory.json examples/lab/filters.json --out runs/selected.json
uv run --locked relaymap scope review runs/selected.json
uv run --locked relaymap plan runs/selected.json --limits examples/lab/session-limits.json
uv run --locked relaymap import runs/selected.json examples/lab/before --limits examples/lab/session-limits.json --out runs/limited
uv run --locked relaymap scope evidence runs/limited
Invoke-Item -LiteralPath .\runs\limited\report.html
```

The original plan contains 51 selections. Removing two whole devices accounts for 14. Six more are omitted on three active devices. The remaining four devices have 31 selections and 66 rows. Each one of those 31 datasets matches its original observation. A comparison marks the deliberate omissions separately from missing captures and changed rows. For multi-profile identification, totals include all possible follow-ups. Actual requests depend on identification and prerequisites.

## Create a scope in Windows

1. Choose **Collection scope**, clear **Use six simulated devices and example filters** and select the original JSON or CSV inventory. Choose **Edit filters**.
2. Enter optional literal IPs or CIDRs separated by commas. Use **Load filters** for a prepared rule file. Network entries are filters on existing addresses only.
3. Select the devices for a rule. Select datasets to omit or choose **Exclude these devices**. Give the rule a name and select **Add rule**. Repeat as needed.
4. Select **Review scope**. Open each decision to inspect the original command text removed and the remaining selections. Counts are alternatives across branches. Session setup is separate.
5. Use **Save new scope** for a new JSON file. The editor verifies the saved data and selects it under **Response files**. To use a live session, separately choose **Live collection** and review the retained requests. The original inventory stays intact. Return to the original inventory to prepare different filters.

## Filter format

The example below uses RelayMap-local keys and documentation addresses. It applies to the six-device simulation.

```json
{
  "include": [
    "192.0.2.0/24"
  ],
  "exclude": [
    "192.0.2.13"
  ],
  "rules": [
    {
      "name": "Lab offline",
      "devices": [
        "lab-01"
      ],
      "omit_device": true
    },
    {
      "name": "Access privacy",
      "platforms": [
        "cisco_ios"
      ],
      "omit": [
        "arp",
        "mac"
      ]
    },
    {
      "name": "Border maintenance",
      "devices": [
        "border-01"
      ],
      "omit": [
        "bgp",
        "ospf"
      ]
    }
  ]
}
```

| Key | Meaning |
| --- | --- |
| `include` | If present, only original addresses within at least one listed IP or network remain eligible. |
| `exclude` | Matching addresses are always excluded. One exclusion wins even when another prefix includes the address. |
| `rules` | One to 128 named exclusions. Rules accumulate. They cannot restore a blocked selection. |
| `name` | A distinct plain-text label for the decision trail. Keep sensitive information out of labels. |
| `devices`, `accounts` | Exact, case-sensitive names or labels from the original inventory. |
| `platforms` | Declared profile IDs. An automatic inventory row has the declared profile `auto` regardless of the platform subsequently observed. |
| `networks` | A per-rule list of IPv4 and IPv6 addresses or network boundaries. |
| `omit` | Dataset IDs from the local catalog or exact conditional keys in the source. Applied to all matching branches. |
| `omit_device` | Set to true to remove the entire matching device. Use exactly one of this key and `omit`. |

All selectors within one rule must agree. A list matches any of its entries. A rule with no selectors applies to every row. A match count includes overlaps and counts matching devices even if an address filter has already excluded them. Multiple matching rules may remove the same task. That task counts once. A valid rule matching no device is flagged. Unknown device and account names, invalid network boundaries, duplicate labels, extra fields and a plan with no remaining seed fail review. The current filter budget is 256 address or network entries in total. Use a new file in an existing local directory for each scope. Save files are created exclusively.

## What happens to dependencies

- Omitting `version` excludes the entire row when automatic selection or explicit platform confirmation requires it. Removing every task also excludes the device. Removing follow-ups preserves the original candidate profiles and their order. A permitted version-only choice remains possible.
- Omitting `vrfs` also removes named routing table requests. Omitting `routes` removes the base and named requests. Omitting just `routes.BLUE` leaves other routing scopes eligible. For [limited tables](route-limits.md), omitting a summary or the corresponding full table removes the pair. Removing `route_summary` removes all limited route requests on that device.
- Omitting `vlans` removes dependent per-VLAN spanning-tree requests. Omitting `stp` covers the whole table and the individual requested VLANs. A separate `stp_roots` table remains independent. An exact `stp.10` rule only affects that selection.
- Removing neighbor or routing observations can leave non-seeds unobserved. No new seed or evidence type replaces a removed input. Excluded inventory names still count as conflicts when someone else claims their identity.
- Account review and trust checks use only retained inventory entries. The scheduler accepts a complete set of site limits for the original or effective inventory. It validates all assignments before reducing them, drops sites left empty and preserves each remaining limit. Partial lists, duplicate memberships and unrecognized names are rejected.

## Verification and operational limits

Retain the scope digest separately. Use `--scope-sha256` with `plan`, `preflight`, `import` or `collect` to require that exact scope. The `--expected` option of `scope review` checks the scope digest. For `scope evidence`, `--expected` checks the snapshot digest. The two digests have different purposes. A digest cannot establish who approved a plan. A changed file with a recomputed digest needs a separate trusted comparison.

The collector rechecks the effective device list and binds the filters to the journal. Refresh and continuation require both the same scope and the same inventory. A newly prepared scope calls for a new run. Device results are separate from the scope decision. An excluded device has no transaction, while a selected but unobserved device has a skipped record. An offline file import cannot establish live authentication or reachability. Dashboard collection still uses its [separate organization and network scope](meraki.md).

The [offline load exercise](../tests/verify_filter_scale.py) builds 4,096 documented IPv6 addresses across four simulated profiles. It retains 128 version requests with existing site and account limits. Run `python -m tests.verify_filter_scale` in the installed environment. The test blocks sockets, checks every file read and verifies the resulting evidence. This establishes local filtering behavior only.

[IP Fabric address scope](https://docs.ipfabric.io/latest/IP_Fabric_Settings/Discovery_and_Snapshots/Discovery_Settings/discovery/ip_scope/) and [disabled discovery tasks](https://docs.ipfabric.io/8.0/IP_Fabric_Settings/Discovery_and_Snapshots/Discovery_Settings/disabled_discovery_tasks/) are public references for the feature area. The filters, digest, failure modes and file format described here are unique to RelayMap.
