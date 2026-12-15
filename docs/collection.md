# Collection engine

The [offline archive reader](archives.md) can stage a subset of earlier responses for this pipeline or issue a separate job to review. It uses an independently supplied inventory. Stored command strings never reach the transport. A [loopback test](../tests/test_archive_wire.py) verifies the boundary from the approved inventory to the exact requests received by a simulated device.

[Mixed collection](batch.md) coordinates these independent pipelines within one local process. It validates source selections before dispatch and replays each eligible result before linking it into the combined inventory. A [selected repeat](repeat.md) verifies the earlier batch and recompiles just the requested positions from the original manifest. Repeating a source never supplies a retained response or activates an omitted controller.

Use the [offline source browser](command-sources.md) to check selected operations before collection. It maps a validated plan to the command and parser references. It cannot grant permission to send requests.

This page describes the direct-device pipeline. The [Dashboard](meraki.md), [Cisco SD-WAN Manager](manager.md), [Cisco Catalyst Center](catalyst-center.md) and [Cisco APIC](apic.md) adapters each use a separate explicit scope, GET selection and receipt format. All five pipelines support offline review, verification and recovery.

RelayMap starts with a reviewed list of literal IP addresses. A seed can supply neighbor evidence that activates another listed device in a later round. Each listed address gets at most one session. Optional [collection filters](collection-scope.md) can remove original devices or tasks before credential selection. A network prefix only filters existing addresses. Inventory rows cannot include address ranges, external discovery services, shell fragments or credentials.

The [IP Fabric discovery overview](https://docs.ipfabric.io/main/overview/How_Discovery_Works/CLI_discovery/) describes a broader scope, including discovery beyond a seed and per-device failures. The reference software separates scheduling, worker execution and platform-specific parsing. RelayMap implements those responsibilities independently using a bounded local thread pool, pinned SSH, a sourced command catalog and pinned public TextFSM templates. Its JSON fields, storage and CLI are local designs. There is no compatibility claim for an IP Fabric endpoint, database or payload.

[Missing tables](gaps.md) traces selected gaps to earlier observations, adds the necessary command prerequisites and prepares a new, reduced assignment. Discovery eligibility is recomputed from fresh responses on the next collection. An excluded inventory name can still contradict an identity claim.

## Inside a run

The [Junos chassis reader](junos-chassis.md) checks reported port pairs against the member list and, when selected, observer-specific topology records. Every observation stays within one device transaction. No member, interface or system ID activates a new session.

[Cisco access evidence](campus-access.md) joins the selected controller and switch tables within a single snapshot. These selections do not expand a device's default plan or introduce a discovery trigger.

The optional [activity view](activity.md) shows the active position and latest stages. It uses a separate in-memory log. Device journals, controller receipts, the snapshot seal and verification are independent of that display.

For [separate site jobs](sites.md), the collector binds the issued inventory, source method and session limits to the current plan. Continuations and refreshes require that assignment again. Independent returns may contain overlapping addresses. A site review never activates another run.

For a [limited route selection](route-limits.md), the engine inserts the reviewed summary command, validates scope and checks the counts before reading the full table. The transport independently checks the same response. A withheld route does not stop unrelated requests.

By default only inventory seeds start in round one. [History seeds](history-seeds.md) require an earlier snapshot and a separate selection. The collector rechecks the source and selection before any session. It checks the first version record again before further device requests.

1. Validate every device before opening a session. Reject duplicate names or addresses, unknown fields, unsupported platform and dataset pairs, nonliteral hosts and invalid ports. Print the plan with `relaymap plan INVENTORY`.
2. Process seeds concurrently. One device’s commands run sequentially in inventory order. [Session controls](sessions.md) and [optional HTTPS adapters](vendor-api.md) have separate evidence contracts. Store received response body bytes after removing the matching prompt and exact leading command echo. No general terminal cleaning runs on the stored bytes.
3. Apply the selected template or explicit Junos reader and format checks. Preserve original lowercase template keys, lists and missing values. A parser refusal retains the response digest and leaves no parsed rows. A failed exchange without a complete response has no body digest. An unsuccessful session setup marks all commands skipped. A fatal exchange skips remaining work for that device.
4. Start another round only for previously unprocessed inventory IPs matching the selected [discovery criteria](discovery.md). Unobserved non-seeds are skipped. Empty, missing and rejected responses cannot identify eligible peers.
5. Checkpoint completed command prefixes, then publish the [device journal](recovery.md). Build a snapshot in inventory order, compute directed LLDP/CDP observations, render the offline report and publish the checksum last. The order in the progress display follows device completion time.
6. Before analysis, re-read the plan and journals, hash each saved response, reparse it and compare generated data. Report verification also checks the HTML bytes. Replay makes no device connections.

| File | Use |
| --- | --- |
| `plan.json` | Requested devices and datasets, source, parser versions and response limit |
| `schedule.json` | Ordered slot reservations and releases, bound to the reviewed plan for [runs with session limits](session-limits.md) |
| `raw/<index>-<dataset>.bin` | Complete received body, possibly empty or unparsable. Zero-based inventory index |
| `raw/<index>-<dataset>.json` | Validated vendor API response envelope, if applicable |
| `raw/<index>-paging.bin` | Terminal setup response when requested and received |
| `journal/<index>.json` | Completion record with command, status, time and digest per request. New device captures include local byte and processing measurements. |
| `tables/*.json.gz` | Large parsed tables stored in verified [pages](large-tables.md) |
| `snapshot.json` | Coverage, inline rows, page references, discovery and directed observations |
| `snapshot.sha256` | SHA-256 of the materialized snapshot |
| `report.html` | Self-contained view of the parsed snapshot |

All files in a run belong together. Keep a separate trusted copy of the digest if you need to detect a replaced run. A local digest cannot authenticate an untrusted source. Never publish real snapshots. Store them in a private local directory outside Git.

## Reading gaps

A complete device has accepted rows in every requested dataset. It does not establish the health of the device or coverage of unrequested features. A partial device has some usable results. A failed device has no accepted results, including the case where it was never observed. Check the dataset-level status for the reason.

| Example | Meaning |
| --- | --- |
| `unknown_host_key`, `host_key_mismatch` | Resolve identity out of band. The collector did not submit account credentials. |
| `credential_reflected`, `api_credential_reflected` | The response matched a credential marker and was discarded. See [account handling](accounts.md). |
| `timeout`, `disconnected`, `pager`, `output_limit` | The session did not provide a trusted response boundary within the chosen limits. |
| `ssh_idle_timeout` | No new data arrived before the optional [SSH silence limit](ssh-responses.md). The command may have been sent. No partial text is accepted. |
| `session_aborted` | An earlier exchange ended that session. |
| `not_observed` | No eligible neighbor management address triggered this non-seed. |
| `empty_output`, `unrecognized_output`, `incomplete_output`, `ambiguous_output` | No reliable row set for this command. Check stored evidence and the parser's documented scope. |
| `interrupted` | Recovery found no committed journal for this device. |

A management address and an inconsistent known name leave the match unresolved. An exact name can match when no management IP is advertised. Address conflicts stay visible. A missing local port cannot establish a port-to-port link. The topology view only pairs reciprocal reports when both port labels match exactly. Separate addresses can represent one chassis. A shared name alone cannot disambiguate multiple candidates.

## Validation

Run the test suite offline from a checkout with the locked dependencies installed. Two JavaScript logic tests also use Node.js when available. The window tests need Tk and a working desktop.

```powershell
uv run --locked python -m unittest discover -s tests -t . -v
```

The [optional corpus verification](catalog.md#reproduce-the-corpus-check) additionally requires the pinned public NTC source repository and PyYAML. Tests use a localhost-only SSH simulator with ephemeral keys. The demo uses documentation addresses and adapted public examples. No real network credentials are required.

For the optional browser check, generate the campus snapshot from the README. With Playwright and Chromium available, run the following command. Supply `--chromium PATH` to select a specific local Chromium executable.

```powershell
uv run --isolated --no-project --with playwright python tests/check_report_browser.py runs/campus/report.html
```

### What was exercised

| Check | Evidence and remaining limits |
| --- | --- |
| [Reference comparison](reference.md) | The IP Fabric search examples produce equivalent inventory rows. The published device file is partial. The six-device simulation checks pairing and source attribution offline. |
| [History seeds](history-seeds.md) | Twenty version samples permit a single serial to be checked. Five two-session loopback cases verified the expected rows. Changed serials withheld follow-ups in separate SSH and HTTPS simulations. |
| [Collection scope](collection-scope.md) | A synthetic inventory of 4,096 entries retained 128 requests and verified 128 response files. The original 20,480 selections included 20,352 deliberate omissions. A separate loopback test confirmed that removed commands did not reach SSH or HTTPS. |
| [IOS health](ios-health.md) | Three explicit selections with 24 columns. The [session tests](../tests/test_ios_health_collection.py) check exact order against a local SSH simulator, replay with networking disabled, a clipped reply, journal consistency and clock markers. |
| [Saved Cisco evidence](archive-outcomes.md) | The [archive tests](../tests/test_archive_cisco_tables.py) independently check request identity, scope, reply boundaries, cross-table evidence and the distinction between a printed zero and absent input. |
| Junos member tables | [Separate verification](junos-chassis.md#independent-source-checks) covers seven accepted member displays, two all-member port displays, two device topology displays and four supported version captures. Five original examples were replayed independently over local SSH. |
| [Cisco forwarding](forwarding.md) | Four additional selections matched 210 rows in ten published inputs. Eight full inputs were refused. Only the detailed IOS command had an exact match in the reviewed IP Fabric family pages. |
| [IPv4 interface readers](ip-interfaces.md) | The general and IP-only layouts require different evidence. All 104 general rows remained available. The two new optional selections matched 97 pinned rows. Four other full files were refused. |
| Encrypted SSH loopback | Twenty-two profiles were selected across 245 fixed template selections. The same NX-OS and EOS fixtures were also delivered over loopback HTTPS. Neither establishes device compatibility. |
| Parser corpus | 594 full examples matched pinned YAML directly. An additional [RouterOS interface](routeros.md) was independently checked against the numbered transcript. Two more S300 VLAN examples use [separately verified continuations](expanded.md#s300-vlan-continuations). Another 39 were refused and five separate excerpts passed. Wrong-dataset checks rejected 11,304 combinations. See the [original cases](catalog.md#reproduce-the-corpus-check) and [extended cases](profiles.md#what-was-checked). |
| [Cisco APIC](apic.md) | Eleven fixed GETs and 82 selected property bindings were checked against pinned Cisco DevNet references. Loopback responses are simulations. The local synthetic export contains 65 objects across 30 classes, including 19 classes outside the live plan. |
| [Catalyst Center](catalyst-center.md) | Five GETs, two pagination parameters and 64 projected row fields were checked against Cisco's 2.3.7.9 SDK, validator definitions and static sample responses. A ten-request loopback test tied two link observations to the inventory and interface records. Recovery checked all ten nonempty receipt prefixes. |
| [SD-WAN Manager](manager.md) | Five GET paths and 92 table-specific property bindings were checked against pinned public sources. The 12-device export has 424 records and nine uncertain empty groups. Separate simulated HTTPS checks cover plan ordering, owner consistency, endpoint trust and refusal behavior. |
| [Route count limits](route-limits.md) | Five documented forms were checked against Cisco source. The separate route-limit example reads 11 of 16 datasets. Four full requests and one summary are withheld. |
| [Cisco IOS XR](ios-xr.md) | Fifteen additional commands matched 228 public fixture rows. Eleven backup markers were checked against the route display. Three unsuitable full responses remained unavailable. Separate scoped tests checked collection order and recovery from a stopped run. |
| [Viptela CLI](vedge.md) | The four command literals match the pinned index. Five NTC examples yielded 44 matching rows. A separate Cisco text-layout check matched 22 rows over loopback SSH and refused one incomplete controller display. |
| [VLAN paths](switching.md) | Five loopback switches completed 27 requests in three discovery rounds. The 66 rows support two different chains, with one intentionally blocked alternative, one native VLAN conflict and an endpoint without port-level STP evidence. |
| [Wireless and switching](expanded.md) | The 148 added full inputs were also replayed through the file collector. They produced 1,007 checked rows including nine S300 rows with restored suffixes, and three deliberate refusals. The separate campus demo includes a reciprocal wired link and eight wired matches for four APs. |
| [Routing scopes](routing-scopes.md) | Each named request requires a matching inventory observation. Ten named route sections matched 105 rows. A section with no expected records remained unverified. |
| [Selective refresh](refresh.md) | A 96-device synthetic file run replaced only two transactions, preserved 94 parent records and replayed 1,152,000 distinct MAC rows. A separate loopback test verified device and account selection. |
| [Session limits and timings](session-limits.md) | Four loopback SSH servers confirmed two concurrent compatible exchanges with one per site and account. Another test serialized HTTPS and SSH for one account. A 96-device file replay peaked at six active readers with 12 available workers, four sites and three accounts. The follow-up processed 12 devices and verified the 84 retained ones. |
| Recovery and evidence | A simulated interruption during the final checksum write is recoverable. Altered response bytes, parsed rows, journals and HTML are rejected by replay. |
| Offline report | Browser checks cover 1420 × 915 and 390 × 844 layouts, filtering, refocusing, LLDP and MAC evidence, and the missing capture. Only the local report file is requested. |

An earlier stalled-PTY test exposed a timeout misclassified as a disconnect. The watchdog now records its action before closing the socket, with a regression test for the early clock tick. An earlier Windows wheel install linked demo files to an installer cache. The launcher now checks installed demo resources against the wheel metadata and stages private copies. User-provided hard-linked responses remain rejected.

## Limits to qualify in a lab

- Validate prompt framing, terminal dimensions, authorization, paging and timeouts on the exact target releases. Prompt recognition and table completeness are heuristic.
- Compare sanitized raw responses with the rows and directional links, including inconsistent counts and duplicate identities. A result describes the supplied evidence only.
- Measure memory and disk on representative inventories. The current implementation caps the serialized manifest at 128 MiB and moves large address and route tables to disk. See [memory and storage limits](large-tables.md). Maximum worker and inventory settings are input limits, not measured capacity.
- Unimplemented areas include private appliance compatibility, broader controller coverage beyond the selected Dashboard, Manager, Catalyst Center and APIC operations, distributed workers, broader technology and vendor coverage, scheduled service operation and end-to-end forwarding simulation.
