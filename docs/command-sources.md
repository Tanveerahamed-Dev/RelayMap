# Trace a collection request to the source

Choose **Command sources** in the Windows launcher, leave **Plan** empty and select **Open source browser**. Search by command, field, profile, operation ID, dataset or template name. The browser works offline. Selecting a public reference opens a separate browser tab.

![The Native CLI tab shows the three optional IOS health readers, their two family references and the 11 NTP association fields.](command-sources.png)

## Review a plan before providing credentials

Choose a [follow-up assignment](gaps.md) named `followup.site.json` to inspect the reduced operations, including any required discovery evidence. The plan digest displayed in that view is the job digest. It is separate from the digest of the follow-up report.

From the **Mixed collection** review dialog, **Open command sources** writes the references for the jobs on screen and leaves every job unstarted. A [selected repeat](repeat.md) includes only those jobs in **My plan**. The numbered source picker uses their new positions. Other tabs still show the full catalog.

To recheck this selection later, choose the saved `batch-plan.json` in the result folder. RelayMap reconstructs its command and field references offline using the recorded scope and current supported definitions. It will reject an inconsistent operation projection. Compare the new report's plan digest to the independently retained reviewed digest. This view cannot verify the captured responses, supply credentials or authorize the archived record for another collection.

A [batch plan](batch.md) shows a source picker. Each job retains its local or live mode. File jobs show reference operations for identifying inputs. In an export-only Manager job the six table definitions describe possible columns without requesting any endpoints. An APIC export lists 30 possible object classes and zero requests. Searching for GET or POST alone filters by the defined method.

Use **Browse** to select a direct inventory in JSON or CSV, a saved [collection scope](collection-scope.md), a [site assignment](sites.md), or a [Dashboard](meraki.md), [Manager](manager.md), [Catalyst Center](catalyst-center.md) or [APIC](apic.md) scope. After selecting a file in a collection pane, open **Command sources** and choose **Use selected inventory** or the corresponding scope button. Select **Clear plan** to return to the full catalog. Building an inventory in this pane keeps you in offline review.

**My plan** groups identical selections by one-based row number in the effective inventory. Two rows can use different accounts, hosts or session limits even when their command selections are identical. The view deliberately omits addresses, credentials, account names, device names, tenant IDs and paths. It can reveal VRF names, VLANs, conditional discovery criteria and thresholds. Save the report privately.

- Open the [routing example](../examples/route-limits/inventory.json) and search for `RED`. Inspect the required summary and the BGP ceiling. A single selected VRF name or VLAN ID matches that scope exactly, ignoring case. Other searches include field names, notes and sources. The label **exact scope** identifies this special search.
- In the [identification example](../examples/identification/inventory.json), select the first request. It has eight possible parser sources. A device gets one shared identification command. The subsequent profile branches are alternatives.
- In the [forwarding plan](../examples/forwarding/inventory.json), select the detailed CEF entry. Its full command is present in both associated families. The three additional operations have independent [Cisco references](forwarding.md).
- In the [Junos example](../examples/junos-chassis/inventory.json), choose **Native CLI → Chassis tables** or **Version sections**. Check the difference between the per-section version selection and the original single-version reader. Both have the same literal request.
- In the [APIC scope](../examples/apic/scope.json), review the 11 class reads. Search for `fvTenant` to distinguish the plain list from the export-only child classes. The [APIC source audit](apic.md#check-the-implementation-independently) checks every selected property against the published objects.
- In the [Catalyst Center scope](../examples/catalyst/scope.json), inspect the count checks around the two page groups. These are operation patterns. Actual page counts, per-device requests and eligibility depend on future responses.
- Review the original [collection plan](collection.md) before running a job. The source report cannot approve a target, determine effective privileges, replace a trusted site manifest or establish that a command ran. History selections, recovery and refresh can change which devices are eligible.

From a checkout, use a new directory for each report.

```powershell
uv run --locked relaymap sources build --out runs/sources
$proof = uv run --locked relaymap sources build --plan examples/route-limits/inventory.json --out runs/route-sources | ConvertFrom-Json
uv run --locked relaymap sources verify runs/route-sources --plan examples/route-limits/inventory.json --expected $proof.sha256
uv run --locked relaymap sources show cisco_nxos arp
uv run --locked relaymap sources show cisco_sdwan_manager control_connections_history
Invoke-Item -LiteralPath .\runs\route-sources\report.html
```

For the portable Windows build, run these commands from the extracted RelayMap directory, replacing `uv run --locked relaymap` with `.\RelayMap-CLI.exe`. The arguments after the executable are RelayMap options.

## What each entry establishes

| View | Evidence | Limits |
| --- | --- | --- |
| CLI | 245 fixed platform and command choices, 250 [NTC Templates](https://github.com/networktocode/ntc-templates/tree/e60dae39a28d148253e751176bd3ff15e35bfd56) and 2,560 table-specific field bindings. Select a field to open its original declaration. | The lowercase keys come from TextFSM. Three [vEdge printed headings](vedge.md) retain their displayed names. Joined templates can repeat a field. |
| [Native CLI · IOS health](ios-health.md) | Three optional reads and 24 printed fields. Each request has an exact reference on both IOS and IOS XE family pages. | The source view links the public evidence. Marker meanings belong to each display and are stored separately. |
| [Native CLI · Junos chassis](junos-chassis.md) | Four choices with 35 RelayMap columns. All four spellings have a corresponding matrix row. Three add new operations. | The version selection reuses a command. It separates numbered sections before applying the pinned template. The other three use local text readers. |
| Controllers | 37 bodyless GET patterns covering 16 Dashboard, five Manager, five Catalyst Center and 11 APIC reads. Native property names are shown in order through nested objects. | No credentials, live IDs or payloads. Manager history and 19 nested APIC classes are export-only. Path placeholders are those in the published specification. Optional fields may be absent. |
| Scoped requests | Four [VRF](routing-scopes.md), two [VLAN](vlan-queries.md) and five [summary](route-limits.md) forms. Examples use reviewed local selectors. | The forms overlap the fixed catalog. Never substitute an example value for an inventory value. A reused parser proves a field binding only. |
| Session and HTTPS | Four optional [SSH setup](sessions.md) choices and the [two POST transports](vendor-api.md) used to carry CLI text. | The POST fields describe the selected request shape. No executable request body is exported. |

RelayMap keys, profile names, group numbers, evidence identifiers, file names and digest records are local. The [fixed command sources](catalog.md) and [extended selections](profiles.md) are recorded separately from the parsing evidence. Availability on a particular release and performance at production scale remain unverified.

### Matrix comparison

Open **Family coverage** for the [comparison in the other direction](family-coverage.md). Of 1,719 distinct family and CLI text pairs, 220 have an exact match. Select a published row to see its other occurrences. Use a matching command link to return to the catalog. No unsupported string can start a session.

The [23 family links](reference.md) cover 22 CLI profiles, with separate IOS and IOS XE tables. For each choice the verifier compares the exact command text to rows with a CLI transport badge in the corresponding IP Fabric 8.2.0 family. It trims outer whitespace only. Row numbers start at one after the header. Repeated rows and multiple matching families count once per local choice.

Of the 245 template choices, 189 have an exact CLI string on at least one associated family page. Each of the other 56 links to another published command source. A missing exact row does not establish incompatibility. These counts measure spelling, without evaluating aliases, variables, notes, firmware restrictions or actual appliance behavior.

The NTC parser index is a different comparison. Its regular expressions can select a parser after matching only a prefix. The **Index prefix only** filter identifies four choices, IOS and NX-OS VLANs, the IOS MAC table and Junos inventory. The CSV records this distinction and the index line. The literal commands and the raw samples are independently referenced. RelayMap chooses each template by reviewed filename. It never expands an index expression into a device request.

The [Cisco access guide](campus-access.md) explains a compact AP summary in the manufacturer documentation. The five verified keys of that layout are also listed in the AP source record. Other columns are absent from that response.

### Sample outcomes

The verifier compares all accepted rows and fields to the checked-in expected data in NTC Templates. Of 636 full inputs, 594 matched their YAML exactly. Two [S300 samples](profiles.md) had wrapped values completed from the original display. One [RouterOS sample](routeros.md) retained a displayed interface missing from the expected file. Thirty-nine full inputs were refused. Five excerpts were tested separately, leaving their original refusal status intact. Public sample links open the pinned upstream revision.

## Files and verification

The folder contains `report.html`, `sources.json`, `fields.csv`, `coverage.html`, `coverage.csv`, `source-receipt.json` and `sources.sha256`. The coverage files map the 23 published family pages and their row counts. The fields CSV covers the full reference catalog and stores component names as JSON arrays. The JSON includes any optional plan. The receipt records content hashes and lengths. Keep its SHA-256 separately. Verification reconstructs every file with the same app version and plan and rejects unexpected files. The plan digest covers validated configuration or the original site job. Formatting changes to a standalone JSON file need not alter its digest. An adjacent checksum alone provides no independent proof of origin.

## Rebuild the index offline

Use the [verifier](../tests/verify_operation_sources.py) in a source checkout with a local Git repository containing the [pinned NTC revision](https://github.com/networktocode/ntc-templates/commit/e60dae39a28d148253e751176bd3ff15e35bfd56) and its templates, index, raw samples and YAML files. Save the HTML for each [family page](reference.md) using the numeric family ID and a `.html` suffix in a single directory. Public web pages may change. The comparison digest covers the ordered command cells and transport badges. The public index contains row references, hashes, reviewed bindings and citations. It does not contain the original web pages or sample transcripts.

```powershell
uv run --locked --with PyYAML==6.0.3 python -m tests.verify_operation_sources ..\ntc-templates ..\family-pages
```

The default mode compares the installed index byte for byte. Use `--write` with a separate new file to investigate changes. A candidate remains inactive until reviewed. Controller contracts and conditional selectors have additional checks in the linked guides. The packaged [index](../relaymap/source-index.json) can never extend the collection allowlist.
